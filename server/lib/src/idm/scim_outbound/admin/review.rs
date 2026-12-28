use super::*;
use crate::server::scim_outbound::Snapshot;
use kanidm_proto::scim_outbound::{EnableAccount, EnablePreview, Issue};

fn qualify<'a>(
    dest: &Destination<'a>,
    person: &'a EntrySealedCommitted,
    id: Uuid,
    config: &RuleConfig,
    now: Duration,
) -> Result<bool> {
    let sources: Vec<_> = config.sources.iter().copied().collect();
    let rule = Rule::from_config(id, config, &sources, AliasRestrictions::default());
    let results = dest.evaluate(now, [(Person::Committed(person), &rule)]);
    match results.values().next().map(|row| &row.eligibility) {
        Some(Eligibility::Assigned) => Ok(true),
        Some(Eligibility::ConfirmedRemoval) => Ok(false),
        _ => Err(OperationError::InvalidState),
    }
}

fn routing_changed(old: &RuleConfig, next: &RuleConfig) -> bool {
    old.primary != next.primary || old.aliases != next.aliases
}

fn display_changed(old: &RuleConfig, next: &RuleConfig) -> bool {
    old.display_name != next.display_name
        || old.display_mapping != next.display_mapping
        || old.display_ownership != next.display_ownership
}

/// Whether a rule only loses people, groups or extra addresses. Everything that it keeps still
/// means the same.
fn only_removes(old: &RuleConfig, next: &RuleConfig) -> bool {
    old != next
        && old.retired == next.retired
        && old.name == next.name
        && old.primary == next.primary
        && !display_changed(old, next)
        && next.sources.is_subset(&old.sources)
        && next.aliases.iter().all(|(id, next)| {
            old.aliases.get(id).is_some_and(|old| {
                old.value == next.value
                    && old.required == next.required
                    && match (&old.sources, &next.sources) {
                        (None, None) => true,
                        (Some(old), Some(next)) => next.is_subset(old),
                        _ => false,
                    }
            })
        })
}

// Retirement remains irreversible. A later repair can only remove saved
// selectors, preserving every mapping and its stable ID.
fn retired_cleanup(old: &RuleConfig, next: &RuleConfig) -> bool {
    next.retired && old.aliases.len() == next.aliases.len() && only_removes(old, next)
}

struct Validation<'a> {
    published: &'a mapping::Published,
    reapprove: bool,
}

impl Target {
    pub(super) fn preview_subject_visible<'a>(
        &self,
        tx: &mut impl QueryServerTransaction<'a>,
        ident: &Identity,
        person: Uuid,
        rule: Uuid,
    ) -> bool {
        self.config.rules.get(&rule).is_some_and(|config| {
            source_access(tx, ident, Source::Person(person))
                .is_ok_and(|access| scope_visible(&access) && mapping_visible(&access, config))
        })
    }

    /// Whether claims of a live person that the caller can't see take part in a decision. The caller
    /// must not learn that they do, so this doesn't depend on whether the claims collide.
    /// Removed subjects retain opaque reservations.
    pub(super) fn has_hidden_claims<'a>(
        &self,
        tx: &mut impl QueryServerTransaction<'a>,
        ident: &Identity,
        records: &BTreeMap<Uuid, storage::Assignment>,
        is_visible: impl Fn(&Uuid, &storage::Assignment) -> bool,
    ) -> Result<bool> {
        for (assignment, row) in records {
            if !is_visible(assignment, row)
                && row.claims().next().is_some()
                && !self.preview_subject_visible(tx, ident, row.person, row.rule)
                && !source_removed(tx, Source::Person(row.person))?
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub(super) fn preview_enable<'a>(
        &self,
        tx: &mut impl QueryServerTransaction<'a>,
        ident: &Identity,
        now: Duration,
    ) -> Result<Reply> {
        if ident.access_scope() != AccessScope::ReadWrite
            || !self.can(CONFIGURE)
            || !self.visible(RULES)
        {
            return Ok(Reply::EnablePreview(None));
        }
        let snapshot = Snapshot::read_at(tx, self.config.id, now)?;
        if !self
            .rule_visibility(tx, ident, Some(&snapshot.assignments))
            .can_enable()
        {
            return Ok(Reply::EnablePreview(None));
        }

        let Some((accounts, visible)) = snapshot.evaluate_local(|results| -> Result<_> {
            let mut accounts = Vec::new();
            let mut visible = BTreeSet::new();
            for (assignment, mut row) in results {
                match row.eligibility {
                    Eligibility::Assigned => {}
                    Eligibility::Unknown if row.provider_id.is_none() => {
                        // A purged subject cannot qualify for a new account. Its
                        // historical reservation still participates in evaluation.
                        if row.issues.contains(&Issue::UnknownPerson)
                            && source_removed(tx, Source::Person(row.person))?
                        {
                            continue;
                        }
                        return Ok(None);
                    }
                    Eligibility::Unknown | Eligibility::ConfirmedRemoval => continue,
                }
                // A linked account can also contribute competing mapping values.
                if !self.preview_subject_visible(tx, ident, row.person, row.rule) {
                    return Ok(None);
                }
                visible.insert(assignment);
                if row.provider_id.is_some() {
                    continue;
                }
                row.issues
                    .retain(|issue| *issue != Issue::IncompleteProvider);
                accounts.push(EnableAccount {
                    assignment,
                    person: row.person,
                    rule: row.rule,
                    issues: row.issues,
                });
            }
            Ok(Some((accounts, visible)))
        })?
        else {
            return Ok(Reply::EnablePreview(None));
        };

        if !accounts.is_empty()
            && self.has_hidden_claims(tx, ident, &snapshot.assignments, |assignment, _| {
                visible.contains(assignment)
            })?
        {
            return Ok(Reply::EnablePreview(None));
        }
        Ok(Reply::EnablePreview(Some(EnablePreview {
            revision: self.config.revision,
            accounts,
        })))
    }

    fn validate_rule<'a>(
        &self,
        tx: &mut impl QueryServerTransaction<'a>,
        ident: &Identity,
        id: Uuid,
        next: &RuleConfig,
        validation: &Validation<'_>,
    ) -> Result<()> {
        let Validation {
            published,
            reapprove,
        } = *validation;
        require(self.can(ASSIGN) || self.can(RULES))?;
        let previous = self.config.rules.get(&id);
        if previous.is_some_and(|old| {
            (old.retired && (reapprove || !retired_cleanup(old, next)))
                || (!reapprove && old == next)
        }) || (next.retired && previous.is_none())
            || id.is_nil()
        {
            return Err(OperationError::InvalidState);
        }
        let empty = BTreeSet::new();
        let old_sources = previous.map_or(&empty, |r| &r.sources);
        let routing = reapprove || previous.is_none_or(|old| routing_changed(old, next));
        let display = reapprove || previous.is_none_or(|old| display_changed(old, next));
        let renamed = previous.and_then(|old| old.name.as_ref()) != next.name.as_ref();
        if renamed || routing || display || next.retired {
            require(self.can(RULES))?;
        }
        if routing {
            require(self.can(ROUTING))?;
        }
        if display {
            require(self.can(DISPLAY))?;
        }
        storage::validate_name(next.name.as_deref())?;
        mapping::validate(next, &self.config.policy)
            .map_err(|_| OperationError::InvalidValueState)?;
        // Revocation must still allow retirement of a stale mapping.
        if !next.retired || routing || display {
            // Removing selectors from an already-retired rule preserves every
            // mapping value. A withdrawn publication cannot block that repair.
            if !previous.is_some_and(|old| old.retired && retired_cleanup(old, next)) {
                mapping::check_published(next, published)?;
            }
            require(self.permissions.allows_rule(next))?;
        }
        // Several sources can have been deleted. Removing one of them must not depend on the
        // others, which stay as they are.
        let removes = !reapprove && previous.is_some_and(|old| only_removes(old, next));
        // An alias can independently delegate mail delivery. Recheck both
        // sides of each changed mapping, even for a retained source UUID.
        for config in previous.into_iter().chain([next]) {
            for (alias_id, alias) in &config.aliases {
                let changed = reapprove
                    || previous.and_then(|p| p.aliases.get(alias_id)) != next.aliases.get(alias_id);
                for &source in alias.sources.iter().flatten() {
                    let old = previous
                        .and_then(|p| p.aliases.get(alias_id))
                        .and_then(|alias| alias.sources.as_ref())
                        .is_some_and(|sources| sources.contains(&source));
                    let retained = next
                        .aliases
                        .get(alias_id)
                        .and_then(|alias| alias.sources.as_ref())
                        .is_some_and(|sources| sources.contains(&source));
                    let removal = !reapprove && old && (!retained || next.retired || removes);
                    match source_access(tx, ident, source) {
                        Ok(access) => {
                            if changed {
                                require(
                                    self.can_repair_source(source)
                                        && permits(&access, &source_right(source).into()),
                                )?;
                            }
                        }
                        Err(_) => require(
                            removal
                                && self.can_repair_source(source)
                                && source_removed(tx, source)?,
                        )?,
                    }
                }
            }
        }
        // Only existing, authoritatively deleted sources may bypass source ACPs
        // for removal or retirement. Hidden live entries, additions and any other
        // change to a rule that keeps a deleted source fail.
        for &source in old_sources.union(&next.sources) {
            let changed =
                reapprove || old_sources.contains(&source) != next.sources.contains(&source);
            let removal = !reapprove
                && old_sources.contains(&source)
                && (!next.sources.contains(&source) || next.retired || removes);
            match source_access(tx, ident, source) {
                Ok(access) => {
                    if changed {
                        require(
                            self.can_repair_source(source)
                                && permits(&access, &source_right(source).into()),
                        )?;
                    }
                }
                Err(_) => require(
                    removal && self.can_repair_source(source) && source_removed(tx, source)?,
                )?,
            }
        }
        Ok(())
    }

    pub(super) fn review<'a>(
        &self,
        tx: &mut impl QueryServerTransaction<'a>,
        ident: &Identity,
        proposal: Proposal,
        now: Duration,
    ) -> Result<Review> {
        self.review_rules(tx, ident, proposal, now, false)
    }

    pub(super) fn reapprove<'a>(
        &self,
        tx: &mut impl QueryServerTransaction<'a>,
        ident: &Identity,
        rule: Uuid,
        now: Duration,
    ) -> Result<()> {
        require(ident.access_scope() == AccessScope::ReadWrite && self.visible(RULES))?;
        let config = self
            .config
            .rules
            .get(&rule)
            .ok_or(OperationError::NoMatchingEntries)?;
        self.review_rules(
            tx,
            ident,
            Proposal {
                revision: self.config.revision,
                rules: [(rule, config.clone())].into(),
                loss_threshold: None,
            },
            now,
            true,
        )
        .map(|_| ())
    }

    fn review_rules<'a>(
        &self,
        tx: &mut impl QueryServerTransaction<'a>,
        ident: &Identity,
        proposal: Proposal,
        now: Duration,
        reapprove: bool,
    ) -> Result<Review> {
        require(ident.access_scope() == AccessScope::ReadWrite && self.visible(RULES))?;
        self.revision(proposal.revision)?;
        if proposal.loss_threshold.is_some() {
            require(self.can(CONFIGURE))?;
        } else if proposal.rules.is_empty() {
            return Err(OperationError::EmptyRequest);
        }
        let dest = Destination {
            id: self.config.id,
            policy: self.config.policy.clone(),
            claims: None,
            observations: BTreeMap::new(),
        };
        let published = mapping::published(tx);
        for (id, next) in &proposal.rules {
            self.validate_rule(
                tx,
                ident,
                *id,
                next,
                &Validation {
                    published: &published,
                    reapprove,
                },
            )?;
        }

        let mut losses = BTreeSet::new();
        let mut additions = BTreeSet::new();
        // Never use a filtered person list for impact. Provider suspension does
        // not end a directory assignment, and additions cannot offset losses.
        if !proposal.rules.is_empty() {
            let people =
                tx.internal_search(filter!(f_eq(Attribute::Class, EntryClass::Person.into())))?;
            for person in people {
                for (id, next) in &proposal.rules {
                    let previous = self.config.rules.get(id);
                    let before = previous
                        .map(|old| qualify(&dest, &person, *id, old, now))
                        .transpose()?
                        .unwrap_or(false);
                    let after = qualify(&dest, &person, *id, next, now)?;
                    let mapping_changed = reapprove
                        || previous.is_none_or(|old| {
                            routing_changed(old, next) || display_changed(old, next)
                        });
                    if before == after && !(after && mapping_changed) {
                        continue;
                    }
                    let access = effective(tx, ident, &person)?.search;
                    require(scope_visible(&access))?;
                    if after {
                        require(mapping_visible(&access, next))?;
                        let restricted = alias_restrictions(tx, &person, &published);
                        require(mapping::extensions_permitted(
                            &next.primary,
                            MappingKind::Primary,
                            |attr| restricted.routable(attr),
                        ))?;
                        for alias in next.aliases.values() {
                            if alias.sources.as_ref().is_none_or(|sources| {
                                sources.iter().any(|s| mapping::matches(&person, s))
                            }) {
                                require(restricted.permits(&alias.value))?;
                            }
                        }
                        if !before {
                            additions.insert(Loss {
                                assignment: assignment_id(self.config.id, person.get_uuid(), *id),
                                person: person.get_uuid(),
                                rule: *id,
                            });
                        }
                    } else {
                        losses.insert(Loss {
                            assignment: assignment_id(self.config.id, person.get_uuid(), *id),
                            person: person.get_uuid(),
                            rule: *id,
                        });
                    }
                }
            }
        }
        Ok(Review {
            actor: ident.get_uuid(),
            destination: self.config.id,
            proposal,
            losses,
            additions,
            previous_threshold: self.config.loss_threshold,
        })
    }
}

pub(super) fn scope_visible(access: &Access) -> bool {
    [
        Attribute::Class,
        Attribute::Uuid,
        Attribute::MemberOf,
        Attribute::AccountExpire,
        Attribute::AccountValidFrom,
    ]
    .iter()
    .all(|attr| permits(access, attr))
}

pub(super) fn readable(access: &Access, mapping: &Mapping, kind: MappingKind) -> bool {
    mapping::render(mapping.into(), kind, |attr| {
        permits(access, &attr)
            .then_some("sample")
            .ok_or(super::super::Issue::InvalidMapping)
    })
    .is_ok()
}

pub(super) fn routing_visible(access: &Access, rule: &RuleConfig) -> bool {
    readable(access, &rule.primary, MappingKind::Primary)
        && rule
            .aliases
            .values()
            .all(|alias| readable(access, &alias.value, MappingKind::Alias))
}

pub(super) fn display_visible(access: &Access, rule: &RuleConfig) -> bool {
    !rule.display_name
        || rule.display_mapping.as_ref().map_or_else(
            || permits(access, &Attribute::DisplayName),
            |display| readable(access, display, MappingKind::Display),
        )
}

pub(super) fn mapping_visible(access: &Access, rule: &RuleConfig) -> bool {
    routing_visible(access, rule) && display_visible(access, rule)
}
