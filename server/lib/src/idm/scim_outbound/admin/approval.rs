//! Re-resolve the approvers' current authority in the transaction reading
//! candidates. The original session authorised an edit, not future exports.
//! No approval result is cached across transactions or replicated as a grant.
use super::*;
use crate::idm::account::Account;

#[derive(Default)]
pub(crate) struct Inputs {
    sources: Option<Vec<Source>>,
    primary: bool,
    display: bool,
    restricted: AliasRestrictions,
}

impl Inputs {
    pub(crate) fn rule<'a>(&'a self, id: Uuid, config: &'a RuleConfig) -> Rule<'a> {
        let mut input = Rule::from_config(
            id,
            config,
            self.sources.as_deref().unwrap_or_default(),
            self.restricted.clone(),
        );
        if self.sources.is_none() && !config.retired {
            input.sources = None;
        }
        if !self.primary {
            input.approved_primary = None;
        }
        input.display_name_approved &= self.display;
        input
    }
}

pub(crate) struct Revalidation<'a> {
    config: &'a Config,
    now: Duration,
    published: Option<mapping::Published>,
    actors: BTreeMap<Uuid, Option<(Identity, DestinationAccess)>>,
    next_validity_change: Option<Duration>,
}

impl<'a> Revalidation<'a> {
    pub(crate) fn new(config: &'a Config, now: Duration) -> Self {
        Self {
            config,
            now,
            published: None,
            actors: BTreeMap::new(),
            next_validity_change: None,
        }
    }

    fn actor<'b>(
        &mut self,
        tx: &mut impl QueryServerTransaction<'b>,
        id: Option<Uuid>,
    ) -> Option<&(Identity, DestinationAccess)> {
        let id = id?;
        self.actors
            .entry(id)
            .or_insert_with(|| {
                let entry = tx.internal_search_uuid(id).ok()?;
                // Include future-valid and already-expired approvers before
                // rejecting them. Their next boundary can change the decision.
                let boundary = [Attribute::AccountValidFrom, Attribute::AccountExpire]
                    .into_iter()
                    .filter_map(|attr| entry.get_ava_single_datetime(attr))
                    .filter_map(|time| (time - time::OffsetDateTime::UNIX_EPOCH).try_into().ok())
                    .filter(|time: &Duration| *time > self.now)
                    .min();
                self.next_validity_change =
                    self.next_validity_change.into_iter().chain(boundary).min();
                if !entry.has_class(&EntryClass::Account)
                    || !Account::check_within_valid_time(
                        self.now,
                        entry
                            .get_ava_single_datetime(Attribute::AccountValidFrom)
                            .as_ref(),
                        entry
                            .get_ava_single_datetime(Attribute::AccountExpire)
                            .as_ref(),
                    )
                {
                    return None;
                }
                // Only resolve ACPs for the actual approving account. This identity
                // is never used to mutate the directory or to dispatch a request.
                let ident = Identity::from_impersonate_entry_readwrite(entry);
                let target = DestinationAccess::load(tx, &ident, self.config.id).ok()?;
                target.visible(RULES).then_some((ident, target))
            })
            .as_ref()
    }

    pub(crate) fn next_validity_change(&self) -> Option<Duration> {
        self.next_validity_change
    }

    pub(crate) fn inputs<'b>(
        &mut self,
        tx: &mut impl QueryServerTransaction<'b>,
        id: Uuid,
        person: &Arc<EntrySealedCommitted>,
    ) -> Inputs {
        let Some(config) = self.config.rules.get(&id) else {
            return Inputs::default();
        };
        let approval = self.config.approvals.get(&id);
        let mut sources = Vec::new();
        let mut matched = false;
        // Never interpret denied access to a qualifying source as removal.
        // Conversely, expiry, retirement and loss of all membership paths
        // remain independent evidence even if all approvals have lapsed.
        for source in config
            .sources
            .iter()
            .filter(|s| mapping::matches(person, s))
        {
            matched = true;
            let actor = approval.and_then(|a| a.sources.get(source)).copied();
            let Some((ident, target)) = self.actor(tx, actor) else {
                continue;
            };
            let right = match source {
                Source::Group(_) if target.can(RULES) => GROUP,
                Source::Person(_) => ASSIGN,
                _ => continue,
            };
            if target.can(right)
                && source_access(tx, ident, *source)
                    .is_ok_and(|access| permits(&access, &right.into()))
                && effective(tx, ident, person)
                    .is_ok_and(|access| review::scope_visible(&access.search))
            {
                sources.push(*source);
            }
        }
        // An alias edit approves its own mapping and its own selectors.
        // A denied selector must never silently turn into a removal.
        let published = self
            .published
            .get_or_insert_with(|| mapping::published(tx))
            .clone();
        let mut restricted = alias_restrictions(tx, person, &published);
        restricted.denied = !config.aliases.iter().all(|(alias_id, alias)| {
            let selected: Vec<_> = alias
                .sources
                .iter()
                .flatten()
                .filter(|source| mapping::matches(person, source))
                .collect();
            if alias.sources.is_some() && selected.is_empty() {
                return true;
            }
            let actor = approval.and_then(|a| a.aliases.get(alias_id)).copied();
            self.actor(tx, actor).is_some_and(|(ident, target)| {
                target.can(RULES)
                    && target.can(ROUTING)
                    && target.allows_extensions(&alias.value, MappingKind::Alias)
                    && effective(tx, ident, person).is_ok_and(|access| {
                        review::scope_visible(&access.search)
                            && review::readable(&access.search, &alias.value, MappingKind::Alias)
                    })
                    && (alias.sources.is_none()
                        || selected.into_iter().any(|source| {
                            let right = match source {
                                Source::Person(_) => ASSIGN,
                                Source::Group(_) => GROUP,
                            };
                            target.can(right)
                                && source_access(tx, ident, *source)
                                    .is_ok_and(|access| permits(&access, &right.into()))
                        }))
            })
        });
        let mut mapping = |actor, right, value: Option<&Mapping>, kind| {
            self.actor(tx, actor).is_some_and(|(ident, target)| {
                target.can(RULES)
                    && target.can(right)
                    && value.is_none_or(|value| {
                        target.allows_extensions(value, kind)
                            && mapping::extensions_permitted(value, kind, |attr| {
                                published.contains(attr)
                            })
                    })
                    && effective(tx, ident, person).is_ok_and(|access| {
                        review::scope_visible(&access.search)
                            && value.map_or_else(
                                || permits(&access.search, &Attribute::DisplayName),
                                |value| review::readable(&access.search, value, kind),
                            )
                    })
            })
        };
        Inputs {
            sources: (!matched || !sources.is_empty()).then_some(sources),
            restricted,
            primary: mapping(
                approval.and_then(|a| a.primary),
                ROUTING,
                Some(&config.primary),
                MappingKind::Primary,
            ),
            display: mapping(
                approval.and_then(|a| a.display),
                DISPLAY,
                config.display_mapping.as_ref(),
                MappingKind::Display,
            ),
        }
    }
}
