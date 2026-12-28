//! Outbound administration under the domain level 1.14 access controls.
//! The ACP attribute names below are rights only, never writeable directory
//! values. In particular standard group membership and person edit rights do
//! not imply the right to use them as sources for this destination.
use super::{
    assignment_id, mapping,
    storage::{self, Change, Config, Mapping, RuleConfig},
    AliasRestrictions, Destination, Eligibility, Observation, Person, Provider, Rule, Source,
};
use crate::{
    prelude::*,
    server::access::{Access, AccessEffectivePermission},
};
use kanidm_proto::scim_outbound::{
    Command, Designation, EffectiveAccess, Explanation, Loss, Mutation, Proposal, Query, Reply,
    Review, Status,
};
use mapping::MappingKind;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

mod approval;
pub(crate) use approval::{Inputs, Revalidation};
pub mod catalog;
mod details;
mod domains;
mod review;
mod view;

type Result<T> = std::result::Result<T, OperationError>;

use crate::migration_data::scim_outbound::access::*;

fn require(permitted: bool) -> Result<()> {
    permitted.then_some(()).ok_or(OperationError::AccessDenied)
}

fn permits(access: &Access, attr: &Attribute) -> bool {
    match access {
        Access::Grant => true,
        Access::Deny => false,
        Access::Allow(attrs) => attrs.contains(attr),
    }
}

fn can_view_destination(search: &Access) -> bool {
    permits(search, &STATUS.into()) && permits(search, &Attribute::Uuid)
}

fn effective<'a>(
    tx: &impl QueryServerTransaction<'a>,
    ident: &Identity,
    entry: &Arc<EntrySealedCommitted>,
) -> Result<AccessEffectivePermission> {
    let permission = tx
        .get_accesscontrols()
        .effective_permission_check(ident, None, std::slice::from_ref(entry))?
        .pop()
        .ok_or(OperationError::InvalidState)?;
    require(permission.ident == ident.get_uuid() && permission.target == entry.get_uuid())?;
    Ok(permission)
}

struct DestinationAccess(AccessEffectivePermission);

impl DestinationAccess {
    fn load<'a>(
        tx: &mut impl QueryServerTransaction<'a>,
        ident: &Identity,
        id: Uuid,
    ) -> Result<Self> {
        require(
            matches!(ident.origin, IdentType::User(_))
                && ident.access_scope() != AccessScope::Synchronise,
        )?;
        storage::check_schema(tx).map_err(|_| OperationError::NoMatchingEntries)?;
        let entry = tx.impersonate_search_uuid(id, ident)?;
        let permissions = effective(tx, ident, &entry)?;
        require(can_view_destination(&permissions.search))?;
        Ok(Self(permissions))
    }

    fn can(&self, right: &str) -> bool {
        let attr = right.into();
        permits(&self.0.modify_pres, &attr) && permits(&self.0.modify_rem, &attr)
    }

    fn visible(&self, right: &str) -> bool {
        permits(&self.0.search, &right.into())
    }

    // A search grant for an extension on this destination allows its use
    // here only. It grants neither person visibility nor routing/display.
    fn allows_extensions(&self, value: &Mapping, kind: MappingKind) -> bool {
        mapping::extensions_permitted(value, kind, |attr| permits(&self.0.search, attr))
    }

    fn allows_rule(&self, config: &RuleConfig) -> bool {
        mapping::mappings(config).all(|(value, kind)| self.allows_extensions(value, kind))
    }
}

struct Target {
    config: Config,
    permissions: DestinationAccess,
}

impl Target {
    fn load<'a>(
        tx: &mut impl QueryServerTransaction<'a>,
        ident: &Identity,
        id: Uuid,
    ) -> Result<Self> {
        Ok(Self {
            permissions: DestinationAccess::load(tx, ident, id)?,
            config: Config::read(tx, id)?,
        })
    }

    fn revision(&self, revision: Uuid) -> Result<()> {
        if revision != self.config.revision {
            return Err(OperationError::InvalidState);
        }
        Ok(())
    }

    fn can(&self, right: &str) -> bool {
        self.permissions.can(right)
    }

    fn visible(&self, right: &str) -> bool {
        self.permissions.visible(right)
    }
}

pub(crate) fn source_access<'a>(
    tx: &mut impl QueryServerTransaction<'a>,
    ident: &Identity,
    source: Source,
) -> Result<Access> {
    let (id, class) = match source {
        Source::Group(id) => (id, EntryClass::Group),
        Source::Person(id) => (id, EntryClass::Person),
    };
    let entry = tx
        .impersonate_search_uuid(id, ident)
        .map_err(|_| OperationError::AccessDenied)?;
    let access = effective(tx, ident, &entry)?.search;
    require(is_visible_source(&entry, class, &access))?;
    Ok(access)
}

fn is_visible_source(
    entry: &Arc<EntrySealedCommitted>,
    class: EntryClass,
    access: &Access,
) -> bool {
    entry.has_class(&class)
        && permits(access, &Attribute::Class)
        && permits(access, &Attribute::Uuid)
}

/// What [`source_access`] returns for each of these people, without those whom it refuses. This
/// resolves the caller's access controls once, and not for every person.
pub(crate) fn people_access<'a>(
    tx: &mut impl QueryServerTransaction<'a>,
    ident: &Identity,
    people: &BTreeSet<Uuid>,
) -> Result<BTreeMap<Uuid, Access>> {
    if people.is_empty() {
        return Ok(BTreeMap::new());
    }
    let wanted = people
        .iter()
        .map(|id| f_eq(Attribute::Uuid, PartialValue::Uuid(*id)))
        .collect();
    let entries = tx.internal_search(filter!(f_or(wanted)))?;
    // A search by UUID needs access to this attribute.
    let searched = filter_all!(f_pres(Attribute::Uuid))
        .validate(tx.get_schema())
        .map_err(OperationError::SchemaViolation)?;
    let access = tx.get_accesscontrols();
    let entries = access.filter_entries(ident, &searched, entries)?;
    let permissions = access.effective_permission_check(ident, None, &entries)?;
    require(permissions.len() == entries.len())?;
    let mut found = BTreeMap::new();
    for (entry, permission) in entries.iter().zip(permissions) {
        require(permission.ident == ident.get_uuid() && permission.target == entry.get_uuid())?;
        if is_visible_source(entry, EntryClass::Person, &permission.search) {
            found.insert(entry.get_uuid(), permission.search);
        }
    }
    Ok(found)
}

/// Only an authoritative lookup distinguishes a removed source from a live
/// entry hidden by ACPs. This proof authorises repair, never export.
pub(super) fn source_removed<'a>(
    tx: &mut impl QueryServerTransaction<'a>,
    source: Source,
) -> Result<bool> {
    let id = match source {
        Source::Person(id) | Source::Group(id) => id,
    };
    let entries = tx.internal_search(filter_all!(f_eq(Attribute::Uuid, PartialValue::Uuid(id))))?;
    Ok(entries.iter().all(|entry| {
        entry.has_class(&EntryClass::Recycled) || entry.has_class(&EntryClass::Tombstone)
    }))
}

fn source_right(source: Source) -> &'static str {
    match source {
        Source::Person(_) => ASSIGN,
        Source::Group(_) => GROUP,
    }
}

impl Target {
    fn can_repair_source(&self, source: Source) -> bool {
        self.can(source_right(source)) && (matches!(source, Source::Person(_)) || self.can(RULES))
    }
}

pub(crate) fn alias_restrictions<'a>(
    tx: &impl QueryServerTransaction<'a>,
    person: &Arc<EntrySealedCommitted>,
    published: &mapping::Published,
) -> AliasRestrictions {
    let actor = Identity::from_impersonate_entry_readwrite(person.clone());
    let rights = effective(tx, &actor, person);
    let editable = |attr: &Attribute| {
        rights.as_ref().map_or(true, |rights| {
            permits(&rights.modify_pres, attr) || permits(&rights.modify_rem, attr)
        })
    };
    AliasRestrictions {
        denied: false,
        published: published.clone(),
        editable: published
            .iter()
            .filter(|attr| editable(attr))
            .cloned()
            .collect(),
        name: editable(&Attribute::Name),
        display_name: editable(&Attribute::DisplayName),
    }
}

fn alias_sources(rule: &RuleConfig) -> impl Iterator<Item = &Source> {
    rule.aliases
        .values()
        .flat_map(|alias| alias.sources.iter().flatten())
}

/// The read actor supplies one validated identity and one directory snapshot.
pub fn query<'a>(
    tx: &mut impl QueryServerTransaction<'a>,
    ident: &Identity,
    destination: Uuid,
    query: Query,
    now: Duration,
) -> Result<Reply> {
    let target = Target::load(tx, ident, destination)?;
    match query {
        Query::Status => target.status(tx, ident),
        Query::Details => target.details(tx, ident, now),
        Query::Explain { person } => target.explain(tx, ident, person, now),
        Query::Preview(proposal) => {
            let review = target.review(tx, ident, proposal, now)?;
            Ok(Reply::Impact {
                confirmation_required: review.requires_confirmation(),
                review,
            })
        }
        Query::PreviewAllowedDomains(change) => target
            .review_allowed_domains(tx, ident, change, now)
            .map(|found| {
                found.map_or_else(Reply::AllowedDomainsBlocked, Reply::AllowedDomainsPreview)
            }),
        Query::PreviewEnable => target.preview_enable(tx, ident, now),
    }
}

/// A directory edit must be committed before replying. Host operations are
/// performed under the write lock, dispatch only after dropping the transaction.
pub enum MutationResult {
    Applied {
        destination: Uuid,
        revision: Uuid,
    },
    Activate {
        destination: Uuid,
        designation: Designation,
    },
    Deactivate {
        destination: Uuid,
        designation: Designation,
    },
    Drain {
        destination: Uuid,
    },
    Dispatch(Dispatch),
}

/// A bounded operation, never supplied by the client as a capability.
#[derive(Clone)]
pub struct Dispatch {
    pub destination: Uuid,
    pub revision: Uuid,
    pub operation: Operation,
}

#[derive(Clone)]
pub enum Operation {
    TestCredential,
    ReviewRecovery {
        generation: Uuid,
    },
    FinishRecovery {
        review: kanidm_proto::scim_outbound::RecoveryReview,
    },
    Retry {
        person: Uuid,
        rule: Uuid,
    },
}

impl Dispatch {
    /// Revalidate against the current caller and directory before sending.
    pub fn check<'a>(
        &self,
        tx: &mut impl QueryServerTransaction<'a>,
        ident: &Identity,
    ) -> Result<()> {
        require(ident.access_scope() == AccessScope::ReadWrite)?;
        let target = Target::load(tx, ident, self.destination)?;
        match &self.operation {
            Operation::TestCredential => require(target.can(CREDENTIAL))?,
            Operation::ReviewRecovery { .. } | Operation::FinishRecovery { .. } => {
                require(target.can(CONFIGURE) && target.visible(RULES))?;
                let records = Config::assignments(tx, self.destination)?;
                require(
                    target
                        .rule_visibility(tx, ident, Some(&records))
                        .can_enable(),
                )?;
                let generation = match &self.operation {
                    Operation::ReviewRecovery { generation } => *generation,
                    Operation::FinishRecovery { review } => {
                        if review.destination != self.destination
                            || review.revision != self.revision
                        {
                            return Err(OperationError::InvalidState);
                        }
                        review.generation
                    }
                    _ => return Err(OperationError::InvalidState),
                };
                if !target
                    .config
                    .designation
                    .is_some_and(|designation| designation.generation == generation)
                {
                    return Err(OperationError::InvalidState);
                }
            }
            Operation::Retry { person, rule } => {
                require(target.can(RETRY) && target.visible(RULES))?;
                let access = source_access(tx, ident, Source::Person(*person))?;
                let config = target
                    .config
                    .rules
                    .get(rule)
                    .ok_or(OperationError::NoMatchingEntries)?;
                require(
                    target.permissions.allows_rule(config)
                        && review::scope_visible(&access)
                        && review::mapping_visible(&access, config),
                )?;
                for source in config.sources.iter().chain(alias_sources(config)) {
                    source_access(tx, ident, *source)?;
                }
            }
        }
        target.revision(self.revision)
    }
}

fn applied(config: &Config) -> MutationResult {
    MutationResult::Applied {
        destination: config.id,
        revision: config.revision,
    }
}

#[cfg(test)]
pub(crate) fn mutate_without_writer(
    tx: &mut QueryServerWriteTransaction,
    ident: &Identity,
    mutation: Mutation,
) -> Result<MutationResult> {
    mutate(tx, ident, mutation, |_| None)
}

/// The caller commits only a successful change. Tests/probes are not mutations
/// of directory state and cannot bypass local writer activation.
pub fn mutate(
    tx: &mut QueryServerWriteTransaction,
    ident: &Identity,
    mutation: Mutation,
    local_activation: impl FnOnce(Uuid) -> Option<Designation>,
) -> Result<MutationResult> {
    require(
        matches!(ident.origin, IdentType::User(_))
            && ident.access_scope() == AccessScope::ReadWrite,
    )?;
    let Some(id) = mutation.destination else {
        let Command::Create {
            name,
            endpoint,
            policy,
        } = mutation.command
        else {
            return Err(OperationError::InvalidValueState);
        };
        storage::check_schema(tx).map_err(|_| OperationError::NoMatchingEntries)?;
        let config =
            Config::create_checked(tx, Uuid::new_v4(), endpoint, policy, name, Some(ident))?;
        return Ok(applied(&config));
    };
    let target = Target::load(tx, ident, id)?;
    let change = match mutation.command {
        Command::Create { .. } => return Err(OperationError::InvalidValueState),
        Command::RenameDestination { revision, name } => {
            require(target.can(CONFIGURE))?;
            target.revision(revision)?;
            Change::Name((!name.is_empty()).then_some(name))
        }
        Command::Apply {
            proposal,
            confirmation,
        } => {
            let review = target.review(tx, ident, proposal, tx.get_curtime())?;
            let confirmed = confirmation.as_ref() == Some(&review);
            security_info!(actor = %ident.get_uuid(), destination = %id, losses = review.losses.len(),
                           additions = review.additions.len(),
                           ?confirmed, rules = ?review.proposal.rules.keys(), "Outbound SCIM scope review");
            if (review.requires_confirmation() || confirmation.is_some()) && !confirmed {
                return Err(OperationError::InvalidState);
            }
            let next = target.config.apply_rules(
                tx,
                ident.get_uuid(),
                review.proposal.rules,
                review
                    .proposal
                    .loss_threshold
                    .unwrap_or(review.previous_threshold),
            )?;
            return Ok(applied(&next));
        }
        Command::ApplyAllowedDomains { review } => {
            // Another preview says why, if this can't be reviewed any more.
            let current = target
                .review_allowed_domains(tx, ident, review.change.clone(), tx.get_curtime())?
                .map_err(|_| OperationError::InvalidState)?;
            if current != review || !current.blocked_removals.is_empty() {
                return Err(OperationError::InvalidState);
            }
            security_info!(actor = %ident.get_uuid(), destination = %id,
                           assignments = current.assignments.len(), "Outbound SCIM allowed domains reviewed");
            Change::AllowedDomains(current.change.allowed_domains)
        }
        Command::Reapprove { revision, rule } => {
            target.revision(revision)?;
            target.reapprove(tx, ident, rule, tx.get_curtime())?;
            security_info!(actor = %ident.get_uuid(), destination = %id, %rule,
                           "Outbound SCIM rule explicitly reapproved");
            return Ok(applied(&target.config.reapprove(
                tx,
                ident.get_uuid(),
                rule,
            )?));
        }
        Command::Endpoint { revision, endpoint } => {
            // An endpoint change also drops the credential and writer.
            require(target.can(CONFIGURE) && target.can(CREDENTIAL) && target.can(DESIGNATE))?;
            target.revision(revision)?;
            Change::Endpoint(endpoint)
        }
        Command::Designate { revision, replica } => {
            require(target.can(DESIGNATE))?;
            target.revision(revision)?;
            Change::Designate(replica)
        }
        Command::SetCredential { revision, token } => {
            require(target.can(CREDENTIAL))?;
            target.revision(revision)?;
            Change::Credential(Some(token))
        }
        Command::ClearCredential { revision } => {
            require(target.can(CREDENTIAL))?;
            target.revision(revision)?;
            Change::Credential(None)
        }
        Command::Enable {
            revision,
            generation,
        } => {
            // Enable only what the administrator could review. Never renew
            // source or mapping approvals, activate a host or clear a hold.
            require(target.can(CONFIGURE) && target.visible(RULES))?;
            let records = Config::assignments(tx, id)?;
            require(
                target
                    .rule_visibility(tx, ident, Some(&records))
                    .can_enable(),
            )?;
            target.revision(revision)?;
            let designation = Designation {
                replica: tx.scim_outbound_replica(),
                generation,
            };
            if target.config.designation != Some(designation)
                || local_activation(id) != Some(designation)
            {
                return Err(OperationError::InvalidState);
            }
            return Ok(applied(&target.config.enable(tx, generation)?));
        }
        Command::Activate {
            revision,
            generation,
            ..
        }
        | Command::Drain {
            revision,
            generation,
        }
        | Command::Deactivate {
            revision,
            generation,
        } => {
            require(target.can(DESIGNATE))?;
            target.revision(revision)?;
            let designation = target
                .config
                .designation
                .filter(|d| d.generation == generation && d.replica == tx.scim_outbound_replica())
                .ok_or(OperationError::InvalidState)?;
            if matches!(mutation.command, Command::Drain { .. }) {
                return Ok(MutationResult::Drain { destination: id });
            }
            return Ok(
                if let Command::Activate {
                    previous_writer_isolated,
                    ..
                } = mutation.command
                {
                    if !previous_writer_isolated {
                        return Err(OperationError::InvalidValueState);
                    }
                    let health = storage::Health::read(tx, id)?;
                    if health.drained && health.ready == Some(generation) {
                        return Err(OperationError::InvalidState);
                    }
                    MutationResult::Activate {
                        destination: id,
                        designation,
                    }
                } else {
                    MutationResult::Deactivate {
                        destination: id,
                        designation,
                    }
                },
            );
        }
        Command::Pause { revision } | Command::Resume { revision } => {
            require(target.can(CONFIGURE))?;
            target.revision(revision)?;
            Change::Paused(matches!(mutation.command, Command::Pause { .. }))
        }
        Command::ReviewRecovery {
            revision,
            generation,
        } => {
            let dispatch = Dispatch {
                destination: id,
                revision,
                operation: Operation::ReviewRecovery { generation },
            };
            dispatch.check(tx, ident)?;
            return Ok(MutationResult::Dispatch(dispatch));
        }
        Command::FinishRecovery {
            review,
            previous_writer_isolated,
            inflight_work_accounted_for,
        } => {
            if !previous_writer_isolated || !inflight_work_accounted_for {
                return Err(OperationError::InvalidValueState);
            }
            let dispatch = Dispatch {
                destination: id,
                revision: review.revision,
                operation: Operation::FinishRecovery { review },
            };
            dispatch.check(tx, ident)?;
            return Ok(MutationResult::Dispatch(dispatch));
        }
        Command::TestCredential { revision } | Command::Retry { revision, .. } => {
            let operation = match mutation.command {
                Command::Retry { person, rule, .. } => Operation::Retry { person, rule },
                _ => Operation::TestCredential,
            };
            let dispatch = Dispatch {
                destination: id,
                revision,
                operation,
            };
            dispatch.check(tx, ident)?;
            return Ok(MutationResult::Dispatch(dispatch));
        }
    };
    target
        .config
        .change(tx, change)
        .map(|config| applied(&config))
}

impl QueryServerWriteTransaction<'_> {
    /// Even an ACP for raw attributes cannot authorise bypassing the typed
    /// administration path. Check both sides so changing class cannot evade it.
    pub(crate) fn guard_outbound_records<'e, V: 'e, S: 'e>(
        &self,
        ident: &Identity,
        mut entries: impl Iterator<Item = &'e Entry<V, S>>,
    ) -> Result<()> {
        use crate::{migration_data::scim_outbound::*, schema::SchemaTransaction};
        if !ident.is_internal()
            && self
                .get_schema()
                .get_classes()
                .get(DESTINATION)
                .is_some_and(|class| class.uuid == DESTINATION_UUID)
            && entries.any(|entry| {
                entry
                    .get_ava_as_iutf8(Attribute::Class)
                    .is_some_and(|classes| {
                        classes.contains(DESTINATION) || classes.contains(ASSIGNMENT)
                    })
                    || entry
                        .get_ava_names()
                        .any(|attr| matches!(attr, CONFIG | CREDENTIAL | HISTORY | HEALTH))
            })
        {
            return Err(OperationError::AccessDenied);
        }
        Ok(())
    }
}
