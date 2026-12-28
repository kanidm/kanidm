//! Committed state for the outbound SCIM writer in `kanidmd_core`.
//!
//! This reads what the evaluator needs from one transaction, and wakes the writer after a commit.
//! It sends nothing and never permits sending. The storage refuses to work until a release
//! registers its schema, so all of this is inert outside of this crate's own tests.

use super::*;
use crate::{
    idm::scim_outbound::{
        admin::{Inputs, Revalidation},
        assignment_id,
        storage::{Assignment, Config, Handover, Health, Outcome, Request, User},
        Claim, Destination, Eligibility, Evaluation, Observation, Person, Provider, Rule, Source,
    },
    migration_data::scim_outbound::{CONFIG, DESTINATION},
};
use kanidm_proto::scim_outbound::AddressPolicy;

#[cfg(test)]
mod tests;

#[cfg(test)]
thread_local! {
    /// How often this thread searched the whole directory for the people of assignments.
    pub(crate) static CORRELATIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Forgets that this host is an active writer. After an error it may still be one.
pub type Invalidate = dyn Fn() -> Result<(), OperationError> + Send + Sync;

impl QueryServer {
    /// Call this before a replication refresh replaces the database. A failure stops the refresh.
    pub fn with_scim_outbound_invalidation(mut self, invalidate: Arc<Invalidate>) -> Self {
        self.scim_outbound_invalidate = Some(invalidate);
        self
    }

    /// Notified after a commit that can change what the writer has to do. It only supports one
    /// waiting task.
    pub fn scim_outbound_wake(&self) -> Arc<Notify> {
        self.scim_outbound_wake.clone()
    }
}

impl QueryServerReadTransaction<'_> {
    /// How a writer designation identifies this server.
    pub fn scim_outbound_replica(&self) -> Uuid {
        self.s_uuid
    }
}

impl QueryServerWriteTransaction<'_> {
    /// How a writer designation identifies this server.
    pub fn scim_outbound_replica(&self) -> Uuid {
        self.get_server_uuid()
    }

    /// This transaction only records the writer's own progress, so it must not wake the writer.
    pub fn scim_outbound_status_only(&mut self) {
        self.scim_outbound_status_only = true;
    }

    pub(crate) fn scim_outbound_invalidate(&self) -> Result<(), OperationError> {
        self.scim_outbound_invalidate.map_or(Ok(()), |f| f())
    }
}

pub fn destinations<'a>(
    tx: &mut impl QueryServerTransaction<'a>,
) -> Result<Vec<Uuid>, OperationError> {
    let found = tx.internal_search(filter!(f_eq(
        Attribute::Class,
        PartialValue::new_iutf8(DESTINATION)
    )))?;
    Ok(found.iter().map(|entry| entry.get_uuid()).collect())
}

/// Whether a database has destinations, before a restore of it is committed or reindexed.
pub fn has_destinations(
    tx: &mut crate::be::BackendWriteTransaction<'_>,
) -> Result<bool, OperationError> {
    tx.contains_class(DESTINATION)
}

/// Whether replication only brought another server's progress with a destination. Waking the writer
/// for that would let two servers keep waking each other.
pub(crate) fn is_progress(before: &EntrySealedCommitted, after: &EntrySealedCommitted) -> bool {
    let config = |entry: &EntrySealedCommitted| entry.get_ava_set(Attribute::from(CONFIG)).cloned();
    after.attribute_equality(Attribute::Class, &PartialValue::new_iutf8(DESTINATION))
        && before.get_ava_set(Attribute::Class) == after.get_ava_set(Attribute::Class)
        && config(before).is_some()
        && config(before) == config(after)
}

/// A User with an assignment's identifier, but without a link to it. An earlier writer may have
/// created it, and may have been unable to share that.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Unresolved {
    pub provider_id: String,
    pub external_id: Uuid,
    pub active: Option<bool>,
    /// The person and rule with this identifier, if both are still known.
    pub assignment: Option<(Uuid, Uuid)>,
    /// Whether the person qualifies. If they don't, then this User may be overdue for suspension.
    pub qualifies: Option<bool>,
}

/// What a read of the provider shows about one assignment.
pub enum Observed {
    Incomplete,
    /// Something matches, but nothing proves that it belongs to the assignment.
    Uncertain,
    Absent,
    User(User),
}

/// The User as evidence. Without `active`, nothing shows whether it is suspended.
fn provider<'a>(id: &Uuid, user: &'a User) -> Provider<'a> {
    if user.external_id.as_ref() != Some(&id.to_string()) {
        return Provider::Uncertain;
    }
    user.active
        .map_or(Provider::Incomplete, |active| Provider::User {
            id: &user.id,
            login: &user.login,
            display_name: user.display_name.as_deref(),
            active,
            aliases: Some(&user.aliases),
        })
}

/// One destination, with everyone who does or did qualify for one of its rules.
pub struct Snapshot {
    pub read_at: Duration,
    pub config: Config,
    pub health: Health,
    pub assignments: BTreeMap<Uuid, Assignment>,
    /// This includes recycled people. Nothing is known about a person without an entry.
    people: BTreeMap<Uuid, Option<Arc<EntrySealedCommitted>>>,
    inputs: BTreeMap<(Uuid, Uuid), Inputs>,
    approver_change: Option<Duration>,
    /// The person and rule of each assignment.
    candidates: BTreeMap<Uuid, (Uuid, Uuid)>,
}

impl Snapshot {
    pub fn read<'a>(
        tx: &mut impl QueryServerTransaction<'a>,
        destination: Uuid,
    ) -> Result<Self, OperationError> {
        Self::read_at(tx, destination, duration_from_epoch_now())
    }

    /// Evaluate people and their approving accounts against the same clock.
    pub fn read_at<'a>(
        tx: &mut impl QueryServerTransaction<'a>,
        destination: Uuid,
        now: Duration,
    ) -> Result<Self, OperationError> {
        let config = Config::read(tx, destination)?;
        let health = Health::read(tx, destination)?;
        let assignments = Config::assignments(tx, destination)?;

        let mut people = BTreeMap::new();
        let mut candidates: BTreeSet<_> = assignments
            .values()
            .map(|row| (row.person, row.rule))
            .collect();
        for (rule, settings) in config.rules.iter().filter(|(_, rule)| !rule.retired) {
            for source in &settings.sources {
                match source {
                    Source::Person(person) => {
                        candidates.insert((*person, *rule));
                    }
                    Source::Group(group) => {
                        for entry in tx.internal_search(filter!(f_and!([
                            f_eq(Attribute::Class, EntryClass::Person.into()),
                            f_eq(Attribute::MemberOf, PartialValue::Refer(*group))
                        ])))? {
                            candidates.insert((entry.get_uuid(), *rule));
                            people.insert(entry.get_uuid(), Some(entry));
                        }
                    }
                }
            }
        }
        for (person, _) in &candidates {
            if !people.contains_key(person) {
                let entry = match tx.internal_search_all_uuid(*person) {
                    Ok(entry) => Some(entry),
                    Err(OperationError::NoMatchingEntries) => None,
                    Err(err) => return Err(err),
                };
                people.insert(*person, entry);
            }
        }

        let mut policy = Revalidation::new(&config, now);
        let inputs = candidates
            .iter()
            .filter_map(|&(person, rule)| {
                let entry = people.get(&person)?.as_ref()?;
                Some(((person, rule), policy.inputs(tx, rule, entry)))
            })
            .collect();
        let approver_change = policy.next_validity_change();
        Ok(Snapshot {
            read_at: now,
            inputs,
            approver_change,
            candidates: candidates
                .into_iter()
                .map(|(person, rule)| (assignment_id(config.id, person, rule), (person, rule)))
                .collect(),
            config,
            health,
            assignments,
            people,
        })
    }

    /// Capture all independently confirmed removals before the first network
    /// request can fail. No provider observation participates in this decision.
    pub fn read_and_record_removals(
        tx: &mut QueryServerWriteTransaction,
        destination: Uuid,
        now: Duration,
        only: Option<Uuid>,
    ) -> Result<(Self, bool), OperationError> {
        let mut snapshot = Self::read_at(tx, destination, now)?;
        let changes = snapshot.evaluate(now, &BTreeMap::new(), None, |all| {
            let mut changes = BTreeMap::new();
            for (id, found) in all {
                if only.is_some_and(|requested| requested != id) {
                    continue;
                }
                let (Some(row), Some(Some(entry))) = (
                    snapshot.assignments.get(&id),
                    snapshot.people.get(&found.person),
                ) else {
                    continue;
                };
                if let Some(next) =
                    row.record_eligibility(tx, &snapshot.config, &found, entry, now.as_secs())?
                {
                    changes.insert(id, next);
                }
            }
            Ok::<_, OperationError>(changes)
        })?;
        let changed = !changes.is_empty();
        snapshot.assignments.extend(changes);
        Ok((snapshot, changed))
    }

    /// Record every suspended User that these Users show as active. Returns whether there was any.
    pub fn record_reactivations(
        &self,
        tx: &mut QueryServerWriteTransaction,
        users: &[User],
    ) -> Result<bool, OperationError> {
        let mut changed = false;
        for row in self.assignments.values() {
            if row.is_reactivated(users) {
                row.observe_reactivation(tx, self.read_at.as_secs())?;
                changed = true;
            }
        }
        if changed && self.health.missing_ids.is_some() {
            // One of these Users can be in it.
            Health {
                missing_ids: None,
                ..self.health.clone()
            }
            .save(tx, self.config.id)?;
        }
        Ok(changed)
    }

    /// Whether the designated writer knows about everything that was sent before it. Until then it
    /// may not create anything.
    pub fn handover(&self) -> Handover {
        self.health
            .handover(&self.config, !self.assignments.is_empty())
    }

    pub(crate) fn candidate(&self, assignment: &Uuid) -> Option<(Uuid, Uuid)> {
        self.candidates.get(assignment).copied()
    }

    /// Whether the directory has no entry for a candidate, not even a recycled one.
    pub(crate) fn is_purged(&self, person: &Uuid) -> bool {
        matches!(self.people.get(person), Some(None))
    }

    /// The Users of an inventory that carry an assignment's identifier, but aren't linked to it.
    pub fn unresolved<'a>(
        &'a self,
        inventory: &'a [User],
    ) -> impl Iterator<Item = (Uuid, &'a User)> {
        inventory.iter().filter_map(|user| {
            let id: Uuid = user.external_id.as_ref()?.parse().ok()?;
            if id.get_version() != Some(uuid::Version::Sha1) {
                return None;
            }
            let link = self.assignments.get(&id).and_then(Assignment::link);
            link.is_none_or(|link| link.provider_id != user.id)
                .then_some((id, user))
        })
    }

    /// Correlate assignment IDs even for people who no longer qualify or were removed.
    pub(crate) fn correlate<'a>(
        &self,
        tx: &mut impl QueryServerTransaction<'a>,
        wanted: &BTreeSet<Uuid>,
    ) -> Result<BTreeMap<Uuid, (Uuid, Uuid)>, OperationError> {
        let mut known = BTreeMap::new();
        if wanted.is_empty() {
            return Ok(known);
        }
        #[cfg(test)]
        CORRELATIONS.with(|count| count.set(count.get() + 1));
        let people = tx.internal_search(filter_all!(f_or!([
            f_eq(Attribute::Class, EntryClass::Person.into()),
            f_eq(Attribute::Class, EntryClass::Recycled.into()),
            f_eq(Attribute::Class, EntryClass::Tombstone.into())
        ])))?;
        for person in people.iter().map(|entry| entry.get_uuid()) {
            for rule in self.config.rules.keys() {
                let id = assignment_id(self.config.id, person, *rule);
                if wanted.contains(&id) {
                    known.insert(id, (person, *rule));
                    if known.len() == wanted.len() {
                        return Ok(known);
                    }
                }
            }
        }
        Ok(known)
    }

    /// Find the people of unresolved Users, including those who no longer qualify or were removed.
    /// `tx` must be the transaction of this snapshot.
    pub fn identify<'a>(
        &self,
        tx: &mut impl QueryServerTransaction<'a>,
        now: Duration,
        inventory: &[User],
    ) -> Result<BTreeSet<Unresolved>, OperationError> {
        let found: Vec<_> = self.unresolved(inventory).collect();
        let wanted = found.iter().map(|(id, _)| *id).collect();
        let known = self.correlate(tx, &wanted)?;
        let eligibility = self.evaluate(now, &BTreeMap::new(), None, |all| {
            all.into_iter()
                .map(|(id, result)| (id, result.eligibility))
                .collect::<BTreeMap<_, _>>()
        });
        Ok(found
            .into_iter()
            .map(|(external_id, user)| {
                let assignment = known.get(&external_id).copied();
                Unresolved {
                    provider_id: user.id.clone(),
                    external_id,
                    active: user.active,
                    assignment,
                    qualifies: match eligibility.get(&external_id) {
                        Some(Eligibility::Assigned) => Some(true),
                        Some(Eligibility::ConfirmedRemoval) => Some(false),
                        Some(Eligibility::Unknown) => None,
                        // Everyone who qualifies was evaluated.
                        None => assignment.map(|_| false),
                    },
                }
            })
            .collect())
    }

    /// Evaluate every assignment, and pass the results to `decide`.
    ///
    /// `observed` has fresh reads of single assignments. `inventory` has every User of the
    /// provider, if that could be read completely. Without it, nobody can be given a login.
    pub fn evaluate<R>(
        &self,
        now: Duration,
        observed: &BTreeMap<Uuid, Observed>,
        inventory: Option<&[User]>,
        decide: impl FnOnce(BTreeMap<Uuid, Evaluation<'_>>) -> R,
    ) -> R {
        let claims: Option<Vec<_>> = inventory.map(|users| {
            let history = self.assignments.values().flat_map(Assignment::claims);
            let logins = users
                .iter()
                .map(|user| (user.login.as_str(), Claim::ProviderLogin(&user.id)));
            let aliases = users.iter().flat_map(|user| {
                user.aliases
                    .iter()
                    .map(|alias| (alias.as_str(), Claim::ProviderAlias(&user.id)))
            });
            history.chain(logins).chain(aliases).collect()
        });
        self.evaluate_with_evidence(
            now,
            &self.config.policy,
            claims.as_deref(),
            |id| Observation {
                link: self.assignments.get(id).and_then(Assignment::link),
                provider: match observed.get(id) {
                    Some(Observed::Incomplete) => Provider::Incomplete,
                    Some(Observed::Uncertain) => Provider::Uncertain,
                    Some(Observed::Absent) => self.absent(id, inventory),
                    Some(Observed::User(user)) => provider(id, user),
                    None => self.find(id, inventory),
                },
            },
            |_| true,
            decide,
        )
    }

    /// Review committed directory inputs and durable reservations offline.
    /// The provider remains unknown, including for assignments with no history.
    pub(crate) fn evaluate_local<R>(
        &self,
        decide: impl FnOnce(BTreeMap<Uuid, Evaluation<'_>>) -> R,
    ) -> R {
        self.evaluate_local_with_policy(&self.config.policy, decide)
    }

    /// Apply a proposed policy to the same approvals, people and durable reservations.
    pub(crate) fn evaluate_local_with_policy<R>(
        &self,
        policy: &AddressPolicy,
        decide: impl FnOnce(BTreeMap<Uuid, Evaluation<'_>>) -> R,
    ) -> R {
        let claims: Vec<_> = self
            .assignments
            .values()
            .flat_map(Assignment::claims)
            .collect();
        self.evaluate_with_evidence(
            self.read_at,
            policy,
            Some(&claims),
            |id| {
                let row = self.assignments.get(id);
                let provider = if row.is_some_and(Self::outstanding_create) {
                    Provider::Uncertain
                } else {
                    Provider::Incomplete
                };
                Observation {
                    link: row.and_then(Assignment::link),
                    provider,
                }
            },
            |_| true,
            decide,
        )
    }

    /// Evaluate these candidates from saved records only. `observation` is what a record says
    /// about its User. The claims of every record count, also of those that are left out.
    pub(crate) fn evaluate_records<'s, R>(
        &'s self,
        observation: impl Fn(&'s Assignment) -> Observation<'s>,
        is_included: impl Fn(&Uuid) -> bool,
        decide: impl FnOnce(BTreeMap<Uuid, Evaluation<'_>>) -> R,
    ) -> R {
        let claims: Vec<_> = self
            .assignments
            .values()
            .flat_map(Assignment::claims)
            .collect();
        self.evaluate_with_evidence(
            self.read_at,
            &self.config.policy,
            Some(&claims),
            |id| {
                self.assignments.get(id).map_or(
                    Observation {
                        link: None,
                        provider: Provider::Incomplete,
                    },
                    &observation,
                )
            },
            is_included,
            decide,
        )
    }

    fn evaluate_with_evidence<'s, R>(
        &'s self,
        now: Duration,
        policy: &AddressPolicy,
        claims: Option<&'s [(&'s str, Claim<'s>)]>,
        observation: impl Fn(&Uuid) -> Observation<'s>,
        is_included: impl Fn(&Uuid) -> bool,
        decide: impl FnOnce(BTreeMap<Uuid, Evaluation<'s>>) -> R,
    ) -> R {
        let rules: BTreeMap<_, _> = self
            .candidates
            .values()
            .map(|key @ (_, id)| {
                let rule = match (self.inputs.get(key), self.config.rules.get(id)) {
                    (Some(inputs), Some(config)) => inputs.rule(*id, config),
                    _ => Rule::unknown(*id),
                };
                (*key, rule)
            })
            .collect();

        let destination = Destination {
            id: self.config.id,
            policy: policy.clone(),
            observations: self
                .candidates
                .keys()
                .map(|id| (*id, observation(id)))
                .collect(),
            claims,
        };

        let candidates = self
            .candidates
            .iter()
            .filter(|(id, _)| is_included(id))
            .filter_map(|(id, key @ (person, rule))| {
                let person = match self.people.get(person) {
                    Some(Some(entry)) => Person::Committed(entry),
                    Some(None)
                        if self.config.rules.contains_key(rule)
                            && self
                                .assignments
                                .get(id)
                                .is_some_and(Assignment::confirmed_removal) =>
                    {
                        Person::PreviouslyRemoved(*person)
                    }
                    _ => Person::Unknown(*person),
                };
                Some((person, rules.get(key)?))
            });
        decide(destination.evaluate(now, candidates))
    }

    fn outstanding_create(row: &Assignment) -> bool {
        row.attempts.last().is_some_and(|last| {
            matches!(last.request, Request::Create { .. })
                && matches!(
                    last.outcome,
                    Outcome::Uncertain | Outcome::Unverified { .. }
                )
        })
    }

    /// What the inventory shows about an assignment.
    fn find<'a>(&self, id: &Uuid, inventory: Option<&'a [User]>) -> Provider<'a> {
        let Some(users) = inventory else {
            return Provider::Incomplete;
        };
        let row = self.assignments.get(id);
        if let Some(link) = row.and_then(Assignment::link) {
            return users
                .iter()
                .find(|user| user.id == link.provider_id)
                .map_or(Provider::Absent, |user| provider(id, user));
        }
        if row.is_some_and(Self::outstanding_create) || users.iter().any(|user| user.names(id)) {
            Provider::Uncertain
        } else {
            Provider::Absent
        }
    }

    /// What it means that a direct read found nothing. The inventory must agree, and the records
    /// must be complete, because an earlier writer may have seen the User active again.
    fn absent<'a>(&self, id: &Uuid, inventory: Option<&[User]>) -> Provider<'a> {
        let suspended = self
            .assignments
            .get(id)
            .filter(|row| row.suspension_confirmed(&self.config.endpoint))
            .and_then(Assignment::link);
        match (suspended, inventory) {
            (Some(link), Some(users))
                if self.handover() == Handover::Ready
                    && !users
                        .iter()
                        .any(|user| user.id == link.provider_id || user.names(id)) =>
            {
                Provider::AbsentAfterSuspension
            }
            _ => Provider::Absent,
        }
    }

    /// When someone next becomes valid or expires. Nothing is written to the directory then.
    pub fn next_validity_change(&self, now: Duration) -> Option<Duration> {
        self.people
            .values()
            .flatten()
            .flat_map(|entry| {
                [Attribute::AccountValidFrom, Attribute::AccountExpire]
                    .into_iter()
                    .filter_map(|attribute| entry.get_ava_single_datetime(attribute))
            })
            .filter_map(|time| (time - OffsetDateTime::UNIX_EPOCH).try_into().ok())
            .chain(self.approver_change)
            .filter(|time| *time > now)
            .min()
    }
}
