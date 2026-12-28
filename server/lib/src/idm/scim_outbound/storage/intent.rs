//! Provisional evidence contract based on the local C1 fixture. The provider's
//! clock (Date, meta.created) is distinct from writer times (Unix seconds).
use super::*;
use crate::idm::scim_outbound::{policy, Link};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct User {
    pub id: String,
    pub external_id: Option<String>,
    pub login: String,
    pub display_name: Option<String>,
    pub active: Option<bool>,
    pub aliases: BTreeSet<String>,
    pub created: Option<i64>,
    pub version: Option<String>,
    pub etag: Option<String>,
}

impl User {
    /// Whether a complete observation of the linked User changed its state or addresses.
    pub fn is_changed(&self, now: &User) -> bool {
        now.active.is_some() && (self.state_changed(now) || now.aliases != self.aliases)
    }

    fn state_changed(&self, now: &User) -> bool {
        now.active != self.active || now.login != self.login
    }

    fn addresses(&self) -> impl Iterator<Item = &str> {
        std::iter::once(self.login.as_str()).chain(self.aliases.iter().map(String::as_str))
    }

    /// Whether the User claims an assignment's identifier, in any spelling. This proves no
    /// ownership.
    pub(crate) fn names(&self, id: &Uuid) -> bool {
        self.external_id
            .as_ref()
            .is_some_and(|value| value.parse() == Ok(*id))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lookup {
    pub complete: bool,
    pub provider_time: Option<i64>,
    pub matches: Vec<User>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evidence {
    pub observed_at: u64,
    pub login: String,
    pub by_external_id: Lookup,
    pub by_login: Lookup,
}

impl Evidence {
    fn absent_at(&self) -> Option<i64> {
        if self.by_external_id.complete
            && self.by_login.complete
            && self.by_external_id.matches.is_empty()
            && self.by_login.matches.is_empty()
        {
            Some(
                self.by_external_id
                    .provider_time?
                    .max(self.by_login.provider_time?),
            )
        } else {
            None
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Desired {
    Present {
        login: String,
        display_name: Option<String>,
        #[serde(default)]
        aliases: BTreeMap<Uuid, String>,
    },
    Suspended,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkedRead {
    pub observed_at: u64,
    pub user: User,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Request {
    Create {
        login: String,
        display_name: Option<String>,
        aliases: BTreeSet<String>,
        preflight: Evidence,
    },
    UpdateAliases {
        id: String,
        etag: String,
        add: BTreeSet<String>,
        remove: BTreeSet<String>,
        before: BTreeSet<String>,
    },
    UpdateDisplayName {
        id: String,
        display_name: String,
        etag: String,
    },
    Suspend {
        id: String,
        /// Older draft records have only an ETag. A new suspension requires a
        /// fresh read of the linked active User, even when it has no ETag.
        #[serde(default)]
        preflight: Option<LinkedRead>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Outcome {
    Uncertain,
    Unverified {
        location: Url,
    },
    NotSent,
    Rejected {
        status: u16,
        scim_type: Option<String>,
        /// Absolute deadline, rounded up. Include writer backoff on 429
        /// even without a usable Retry-After header.
        retry_at: Option<u64>,
    },
    /// A verified direct response or a read of the expected resource.
    Confirmed(User),
}

impl Outcome {
    fn outstanding(&self) -> bool {
        matches!(self, Self::Uncertain | Self::Unverified { .. })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attempt {
    pub correlation_id: Uuid,
    pub revision: u32,
    pub config_revision: Uuid,
    pub endpoint: Url,
    pub started_at: u64,
    pub request: Request,
    #[serde(default)]
    pub alias_mappings: BTreeMap<Uuid, String>,
    pub outcome: Outcome,
    pub observed_at: Option<u64>,
    pub recovery: Option<Evidence>,
}

impl Attempt {
    fn outstanding_addresses(&self, pending_suspension: bool) -> impl Iterator<Item = &str> {
        let (aliases, linked) = match &self.request {
            Request::UpdateAliases { remove, .. } => (Some(remove), None),
            Request::Suspend { preflight, .. } if pending_suspension => {
                (None, preflight.as_ref().map(|read| &read.user))
            }
            _ => (None, None),
        };
        let recovered = self.recovery.iter().flat_map(|evidence| {
            evidence
                .by_external_id
                .matches
                .iter()
                .chain(&evidence.by_login.matches)
        });
        self.alias_mappings
            .values()
            .map(String::as_str)
            .chain(aliases.into_iter().flatten().map(String::as_str))
            .chain(
                linked
                    .into_iter()
                    .chain(recovered)
                    .flat_map(User::addresses),
            )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Removal {
    observed_at: u64,
    person_revision: Cid,
    config_revision: Uuid,
    /// Empty only while this assignment's own create is outstanding. Bind it
    /// to the verified response/recovery ID before it can prove removal after
    /// purge. Option<String> also decodes the previous string representation.
    provider_id: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Assignment {
    // Historical UUIDs, deliberately never ReferenceUuid. Refint must not erase
    // the identity of an orphaned provider User when its person disappears.
    pub destination: Uuid,
    pub person: Uuid,
    pub rule: Uuid,
    pub revision: u32,
    pub desired: Desired,
    /// Positive directory evidence for this link or its outstanding create.
    /// A pending intent or a missing person alone is not evidence.
    #[serde(default)]
    removal: Option<Removal>,
    pub completed_revision: Option<u32>,
    pub first_failure_at: Option<u64>,
    /// When the writer found that the User must be suspended. This is empty once it is.
    #[serde(default)]
    pub suspension_due_at: Option<u64>,
    pub attempts: Vec<Attempt>,
    /// Latest confirmed observation, including any disputed provider rename.
    /// Incomplete email responses retain the last known alias values.
    /// Use link() for the immutable provider ID and initial login.
    pub confirmed: Option<User>,
    /// When `confirmed` came from a linked read of an inactive User. It
    /// satisfies removal but does not attribute the suspension to this writer.
    #[serde(default)]
    pub inactive_observed_at: Option<u64>,
    /// When a linked read showed an external change to the User's state or addresses.
    #[serde(default)]
    pub change_observed_at: Option<u64>,
    /// Only values actually provisioned. A matching observed alias is not proof.
    #[serde(deserialize_with = "managed_aliases")]
    pub managed_aliases: BTreeMap<Uuid, String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Recovery<'a> {
    Hold,
    Retry,
    Link(&'a User),
}

// Before mappings, K2 always persisted an empty set. Never attribute any
// legacy nonempty list to a mapping from an address match.
fn managed_aliases<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<BTreeMap<Uuid, String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Saved {
        Mapped(BTreeMap<Uuid, String>),
        Empty([String; 0]),
    }
    Ok(match Saved::deserialize(deserializer)? {
        Saved::Mapped(values) => values,
        Saved::Empty(_) => BTreeMap::new(),
    })
}

fn contains(values: &BTreeSet<String>, address: &str) -> bool {
    values.iter().any(|v| v.eq_ignore_ascii_case(address))
}

impl Assignment {
    pub fn external_id(&self) -> Uuid {
        assignment_id(self.destination, self.person, self.rule)
    }

    pub fn link(&self) -> Option<Link<'_>> {
        self.attempts
            .iter()
            .find_map(|a| match (&a.request, &a.outcome) {
                (Request::Create { login, .. }, Outcome::Confirmed(user)) => Some(Link {
                    provider_id: &user.id,
                    confirmed_login: login,
                    managed_aliases: Some(&self.managed_aliases),
                }),
                _ => None,
            })
    }

    /// The provider last confirmed that the linked User is active.
    pub(crate) fn is_active(&self) -> bool {
        self.link().is_some() && self.confirmed.as_ref().and_then(|user| user.active) == Some(true)
    }

    /// When the provider last confirmed something about the User.
    pub(crate) fn last_observed_at(&self) -> Option<u64> {
        let confirmed = self
            .attempts
            .iter()
            .rev()
            .find(|attempt| matches!(attempt.outcome, Outcome::Confirmed(_)))
            .and_then(|attempt| attempt.observed_at);
        self.inactive_observed_at
            .max(self.change_observed_at)
            .max(confirmed)
    }

    /// The last read showed that the User is suspended, no matter by whom.
    pub fn is_suspended(&self) -> bool {
        self.confirmed.as_ref().and_then(|user| user.active) == Some(false)
    }

    pub fn pending_suspension(&self) -> bool {
        self.desired == Desired::Suspended && self.completed_revision != Some(self.revision)
    }

    pub(crate) fn confirmed_removal(&self) -> bool {
        self.desired == Desired::Suspended
            && self.removal.as_ref().is_some_and(|removal| {
                self.link()
                    .is_some_and(|link| Some(link.provider_id) == removal.provider_id.as_deref())
            })
    }

    /// The User was suspended when it was last seen, as the recorded removal requires. The last
    /// request must be for `endpoint`, because another one could belong to another provider.
    pub fn suspension_confirmed(&self, endpoint: &Url) -> bool {
        self.confirmed_removal()
            && !self.pending_suspension()
            && self.is_suspended()
            && self
                .attempts
                .last()
                .is_some_and(|last| last.endpoint == *endpoint)
    }

    /// Whether these Users show that somebody activated the suspended User again. Any spelling of
    /// its `externalId` counts, because this only withdraws evidence.
    pub fn is_reactivated(&self, users: &[User]) -> bool {
        self.desired == Desired::Suspended
            && self.is_suspended()
            && self.link().is_some_and(|link| {
                users.iter().any(|user| {
                    user.id == link.provider_id
                        && user.active == Some(true)
                        && user.names(&self.external_id())
                })
            })
    }

    /// Record that the User was active when it was last seen, so that its suspension is due again.
    /// Do this wherever it is seen, because it can disappear before it is read again. Only a direct
    /// read can confirm the suspension again.
    pub(crate) fn observe_reactivation(
        &self,
        tx: &mut QueryServerWriteTransaction,
        now: u64,
    ) -> Result<()> {
        self.check_current(tx)?;
        let mut next = self.clone();
        if let Some(confirmed) = &mut next.confirmed {
            confirmed.active = Some(true);
        }
        next.inactive_observed_at = None;
        next.change_observed_at = Some(now);
        if self.confirmed_removal() {
            next.completed_revision = None;
            next.suspension_due_at.get_or_insert(now);
        }
        next.save(tx)
    }

    /// Called only with the full committed directory evaluation. A fresh
    /// qualification invalidates the old proof even if a provider is down.
    pub(crate) fn record_eligibility(
        &self,
        tx: &mut QueryServerWriteTransaction,
        config: &Config,
        evaluation: &Evaluation,
        person: &EntrySealedCommitted,
        now: u64,
    ) -> Result<Option<Self>> {
        let provider_id = self.link().map(|link| link.provider_id);
        if config.id != self.destination
            || evaluation.destination != self.destination
            || evaluation.rule != self.rule
            || evaluation.person != self.person
            || person.get_uuid() != self.person
            || evaluation.provider_id != provider_id
        {
            return Err(OperationError::InvalidState);
        }
        // An unbound observation belongs only to our unresolved create. It
        // never authorises adopting an inventory match or a foreign link.
        let awaiting_create = self.attempts.last().is_some_and(|attempt| {
            matches!(attempt.request, Request::Create { .. }) && attempt.outcome.outstanding()
        });
        let next = match evaluation.eligibility {
            Eligibility::ConfirmedRemoval
                if self.removal.is_none() && (provider_id.is_some() || awaiting_create) =>
            {
                let mut next = self.clone();
                next.set_desired(Desired::Suspended, false)?;
                if next.pending_suspension() {
                    next.suspension_due_at.get_or_insert(now);
                }
                next.removal = Some(Removal {
                    observed_at: now,
                    person_revision: *person.get_changestate().get_max_cid(),
                    config_revision: config.revision,
                    provider_id: provider_id.map(str::to_owned),
                });
                next
            }
            Eligibility::Assigned if self.removal.is_some() => {
                let mut next = self.clone();
                next.removal = None;
                next.suspension_due_at = None;
                next
            }
            _ => return Ok(None),
        };
        self.check_current(tx)?;
        next.save(tx)?;
        Ok(Some(next))
    }

    /// Complete login history, including unlinked creates. Never release an
    /// address based on a retry, retirement, purge or provider disappearance.
    pub fn claims(&self) -> impl Iterator<Item = (&str, Claim<'_>)> {
        self.attempts
            .iter()
            .filter_map(|attempt| {
                let Request::Create { login, .. } = &attempt.request else {
                    return None;
                };
                let assignment = self.external_id();
                let claim = if attempt.outcome.outstanding()
                    || matches!(attempt.outcome, Outcome::Confirmed(_))
                {
                    Claim::Attempt {
                        assignment,
                        person: self.person,
                    }
                } else {
                    Claim::Reservation(Some(assignment))
                };
                Some((login.as_str(), claim))
            })
            .chain(self.attempts.iter().flat_map(|attempt| {
                let added = match &attempt.request {
                    Request::Create { aliases, .. } => Some(aliases),
                    Request::UpdateAliases { add, .. } => Some(add),
                    _ => None,
                };
                added
                    .into_iter()
                    .flatten()
                    .map(|alias| (alias.as_str(), Claim::AliasReservation(self.external_id())))
            }))
    }

    /// Address domains whose eligibility must survive an allowlist edit. Retain
    /// historical reservations even when the linked provider User is gone.
    pub(in crate::idm::scim_outbound) fn address_domains(&self) -> impl Iterator<Item = &str> {
        self.domain_addresses()
            .filter_map(|address| address.rsplit_once('@').map(|(_, domain)| domain))
    }

    fn domain_addresses(&self) -> impl Iterator<Item = &str> {
        let (desired_login, desired_aliases) = match &self.desired {
            Desired::Present { login, aliases, .. } => (Some(login), Some(aliases.values())),
            Desired::Suspended => (None, None),
        };
        // Use preflight evidence only while the last attempt is unresolved. A read can confirm
        // inactivity independently of the request's outcome. Claims still cover old reservations.
        let outstanding = self
            .attempts
            .last()
            .filter(|attempt| self.inactive_observed_at.is_none() && attempt.outcome.outstanding());
        let pending_suspension = self.pending_suspension() && self.confirmed_removal();
        self.claims()
            .map(|(address, _)| address)
            .chain(desired_login.into_iter().map(String::as_str))
            .chain(desired_aliases.into_iter().flatten().map(String::as_str))
            .chain(self.managed_aliases.values().map(String::as_str))
            .chain(self.confirmed.iter().flat_map(User::addresses))
            .chain(
                outstanding
                    .into_iter()
                    .flat_map(move |attempt| attempt.outstanding_addresses(pending_suspension)),
            )
    }

    /// Both lookups must be fresh and for the attempted login. No local clock
    /// comparison can establish remote ownership. C3 must wait for the provider
    /// clock separation before sending and verify the provisioning domain.
    pub fn recovery<'a>(&self, evidence: &'a Evidence, eligible: bool, now: u64) -> Recovery<'a> {
        let Some(attempt) = self.attempts.last() else {
            return Recovery::Hold;
        };
        let Request::Create {
            login, preflight, ..
        } = &attempt.request
        else {
            return Recovery::Hold;
        };
        if !evidence.by_external_id.complete
            || !evidence.by_login.complete
            || evidence.observed_at < attempt.observed_at.unwrap_or(attempt.started_at)
            || evidence.observed_at > now
        {
            return Recovery::Hold;
        }
        if let ([user], [same]) = (
            evidence.by_external_id.matches.as_slice(),
            evidence.by_login.matches.as_slice(),
        ) {
            let owned = self.confirmed.as_ref().is_some_and(|u| u.id == user.id)
                || (attempt.outcome.outstanding()
                    && preflight
                        .absent_at()
                        .and_then(|t| t.checked_add(2))
                        .zip(user.created)
                        .is_some_and(|(minimum, created)| created >= minimum));
            if owned
                && !user.id.is_empty()
                && user == same
                && user.external_id == Some(self.external_id().to_string())
                && login.to_lowercase() == user.login.to_lowercase()
                && evidence.login == *login
            {
                return Recovery::Link(user);
            }
        }
        let Desired::Present { login, .. } = &self.desired else {
            return Recovery::Hold;
        };
        if self.confirmed.is_some()
            || !eligible
            || evidence.login != *login
            || evidence.absent_at().is_none()
            || !self.retry_allowed(evidence.observed_at)
        {
            return Recovery::Hold;
        }
        Recovery::Retry
    }

    /// Only a new active=false PATCH can safely follow an uncertain change.
    /// Creates and other profile updates remain blocked. Alias and display
    /// changes never activate a User, so suspension can supersede either.
    pub fn can_repeat_suspension(&self) -> bool {
        self.attempts.last().is_some_and(|last| {
            last.outcome == Outcome::Uncertain
                && matches!(&last.request,
                    Request::Suspend { id, .. }
                    | Request::UpdateDisplayName { id, .. }
                    | Request::UpdateAliases { id, .. }
                    if self.link().is_some_and(|link| link.provider_id == id))
        })
    }

    fn check_linked_read(
        &self,
        observed_at: u64,
        user: &User,
        active: bool,
        now: u64,
    ) -> Result<()> {
        let last = self.attempts.last().ok_or(OperationError::InvalidState)?;
        if observed_at > now
            || observed_at < last.observed_at.unwrap_or(last.started_at)
            || self.inactive_observed_at.is_some_and(|at| observed_at < at)
            || user.active != Some(active)
            || user.external_id != Some(self.external_id().to_string())
            || self.link().is_none_or(|link| link.provider_id != user.id)
        {
            return Err(OperationError::InvalidState);
        }
        Ok(())
    }

    fn retry_allowed(&self, now: u64) -> bool {
        self.attempts.last().is_none_or(|last| match &last.outcome {
            Outcome::Rejected {
                status, retry_at, ..
            } => {
                retry_at.is_none_or(|until| now >= until)
                    && (*status == 429 || self.revision != last.revision)
            }
            other => !other.outstanding(),
        })
    }

    fn set_desired(&mut self, desired: Desired, operator_retry: bool) -> Result<()> {
        if let Desired::Present {
            login,
            display_name,
            ..
        } = &desired
        {
            if login.trim().is_empty()
                || display_name.as_ref().is_some_and(|s| s.trim().is_empty())
                || self
                    .link()
                    .is_some_and(|link| login != link.confirmed_login)
            {
                return Err(OperationError::InvalidValueState);
            }
        }
        if desired != self.desired || operator_retry {
            self.revision = self
                .revision
                .checked_add(1)
                .ok_or(OperationError::InvalidState)?;
            if self.desired != desired {
                self.first_failure_at = None;
                self.suspension_due_at = None;
            }
            if desired != Desired::Suspended {
                self.removal = None;
            }
            self.desired = desired;
        }
        Ok(())
    }

    fn save(&self, tx: &mut QueryServerWriteTransaction) -> Result<()> {
        tx.internal_modify_uuid(
            self.external_id(),
            &ModifyList::new_set(HISTORY.into(), ValueSetPrivateBinary::new(encode(self)?)),
        )
    }

    fn check_current(&self, tx: &mut QueryServerWriteTransaction) -> Result<()> {
        check_schema(tx)?;
        let entry = tx.internal_search_uuid(self.external_id())?;
        if decode::<Self>(&entry, ASSIGNMENT, HISTORY)? != *self {
            return Err(OperationError::InvalidState);
        }
        Ok(())
    }

    /// Advance intent even while a create may be in flight. A retry request
    /// advances revision but never discards uncertainty or a retry deadline.
    pub fn revise(
        &self,
        tx: &mut QueryServerWriteTransaction,
        desired: Desired,
        operator_retry: bool,
    ) -> Result<Self> {
        self.check_current(tx)?;
        let mut next = self.clone();
        next.set_desired(desired, operator_retry)?;
        if next != *self {
            next.save(tx)?;
        }
        Ok(next)
    }

    /// Mark suspension due whether or not anything can be sent. Durable
    /// directory proof is recorded separately by record_eligibility.
    pub fn require_suspension(
        &self,
        tx: &mut QueryServerWriteTransaction,
        now: u64,
    ) -> Result<Self> {
        self.check_current(tx)?;
        let mut next = self.clone();
        next.set_desired(Desired::Suspended, false)?;
        if next.pending_suspension() {
            next.suspension_due_at.get_or_insert(now);
        }
        if next != *self {
            next.save(tx)?;
        }
        Ok(next)
    }

    /// Retire stale attribution or retain a managed value under a different
    /// mapping UUID without issuing an empty PATCH. A fresh read can drop
    /// ownership, but never establish it. Historical reservations stay intact.
    pub fn reconcile_alias_ownership(
        &self,
        tx: &mut QueryServerWriteTransaction,
        evaluation: &Evaluation,
        user: &User,
    ) -> Result<()> {
        self.check_current(tx)?;
        let link = self.link().ok_or(OperationError::InvalidState)?;
        let desired = &evaluation.aliases.desired;
        let config = Config::read(tx, self.destination)?;
        if !config.policy.manages_aliases()
            || evaluation.destination != self.destination
            || evaluation.rule != self.rule
            || evaluation.person != self.person
            || evaluation.action != Action::UpdateAliases
            || !evaluation.aliases.metadata_only()
            || !evaluation.issues.is_empty()
            || self.attempts.last().is_none_or(|a| a.outcome.outstanding())
            || user.active != Some(true)
            || user.external_id != Some(self.external_id().to_string())
            || user.id != link.provider_id
            || !user.login.eq_ignore_ascii_case(link.confirmed_login)
            || desired.values().any(|value| {
                !self
                    .managed_aliases
                    .values()
                    .any(|v| v.eq_ignore_ascii_case(value))
            })
            || self.managed_aliases.values().any(|value| {
                contains(&user.aliases, value)
                    && !desired.values().any(|v| v.eq_ignore_ascii_case(value))
            })
        {
            return Err(OperationError::InvalidState);
        }
        policy::validate_login(&config.policy, link.confirmed_login)
            .map_err(|_| OperationError::InvalidValueState)?;
        for alias in desired.values() {
            policy::validate_alias(&config.policy, alias)
                .map_err(|_| OperationError::InvalidValueState)?;
        }
        let mut next = self.clone();
        next.managed_aliases.clone_from(desired);
        if evaluation.display_ownership
            != kanidm_proto::scim_outbound::DisplayOwnership::Authoritative
            || user.display_name == evaluation.display_name
        {
            next.completed_revision = Some(next.revision);
        }
        next.save(tx)
    }

    /// Persist both lookups on an unresolved create, including inconclusive
    /// evidence. Only verified ownership can advance it to a confirmed link.
    pub fn record_recovery(
        &self,
        tx: &mut QueryServerWriteTransaction,
        evidence: Evidence,
        now: u64,
    ) -> Result<Self> {
        self.check_current(tx)?;
        let attempt = self.attempts.last().ok_or(OperationError::InvalidState)?;
        if !matches!(attempt.request, Request::Create { .. })
            || !attempt.outcome.outstanding()
            || evidence.observed_at > now
            || evidence.observed_at < attempt.observed_at.unwrap_or(attempt.started_at)
            || attempt
                .recovery
                .as_ref()
                .is_some_and(|r| r.observed_at > evidence.observed_at)
        {
            return Err(OperationError::InvalidState);
        }
        let mut next = match self.recovery(&evidence, false, now) {
            Recovery::Link(user) => self.apply_outcome(
                tx,
                attempt.correlation_id,
                evidence.observed_at,
                Outcome::Confirmed(user.clone()),
                false,
            )?,
            _ => self.clone(),
        };
        next.attempts
            .last_mut()
            .ok_or(OperationError::InvalidState)?
            .recovery = Some(evidence);
        next.save(tx)?;
        Ok(next)
    }

    /// The outcome belongs to the attempt, even if its desired revision has
    /// since been superseded. Only the attempted revision may be completed.
    pub fn record(
        &self,
        tx: &mut QueryServerWriteTransaction,
        correlation_id: Uuid,
        observed_at: u64,
        outcome: Outcome,
    ) -> Result<Self> {
        // A late response may legitimately arrive after a new desired revision.
        // Reload the current row and compare the immutable attempt instead of
        // overwriting newer work with the caller's old snapshot.
        check_schema(tx)?;
        let entry = tx.internal_search_uuid(self.external_id())?;
        let current: Self = decode(&entry, ASSIGNMENT, HISTORY)?;
        let last = current
            .attempts
            .last()
            .ok_or(OperationError::InvalidState)?;
        if current.external_id() != self.external_id()
            || self.attempts.last() != Some(last)
            || current.inactive_observed_at.is_some()
            || (matches!(
                last.request,
                Request::Create { .. } | Request::Suspend { .. }
            ) && matches!(last.outcome, Outcome::Uncertain)
                && (last.observed_at.is_some() || last.recovery.is_some()))
        {
            // Resolve uncertain creates via record_recovery. An inactive
            // read must not become a successful suspension response.
            return Err(OperationError::InvalidState);
        }
        let next = current.apply_outcome(tx, correlation_id, observed_at, outcome, true)?;
        next.save(tx)?;
        Ok(next)
    }

    fn apply_outcome(
        &self,
        tx: &mut QueryServerWriteTransaction,
        correlation_id: Uuid,
        observed_at: u64,
        outcome: Outcome,
        direct: bool,
    ) -> Result<Self> {
        let mut next = self.clone();
        let attempt = next
            .attempts
            .last_mut()
            .ok_or(OperationError::InvalidState)?;
        if attempt.correlation_id != correlation_id
            || !attempt.outcome.outstanding()
            || observed_at < attempt.observed_at.unwrap_or(attempt.started_at)
            || attempt
                .recovery
                .as_ref()
                .is_some_and(|r| r.observed_at > observed_at)
            || ((attempt.observed_at.is_some() || attempt.recovery.is_some())
                && !matches!(outcome, Outcome::Confirmed(_)))
        {
            return Err(OperationError::InvalidState);
        }
        match &outcome {
            Outcome::Rejected {
                status, retry_at, ..
            } if !(400..500).contains(status)
                || *status == 408
                || (*status == 429 && retry_at.is_none()) =>
            {
                return Err(OperationError::InvalidValueState)
            }
            Outcome::Unverified { location } => {
                validate_endpoint(location)?;
                let path = format!("{}/Users/", attempt.endpoint.path().trim_end_matches('/'));
                if location.origin() != attempt.endpoint.origin()
                    || !location
                        .path()
                        .strip_prefix(&path)
                        .is_some_and(|id| !id.is_empty() && !id.contains('/'))
                    || !matches!(attempt.request, Request::Create { .. })
                {
                    return Err(OperationError::InvalidValueState);
                }
            }
            Outcome::Confirmed(user) => {
                if user.id.is_empty() || user.external_id != Some(self.external_id().to_string()) {
                    return Err(OperationError::InvalidValueState);
                }
                let complete = match &attempt.request {
                    Request::Create {
                        login,
                        display_name,
                        aliases,
                        ..
                    } => {
                        if self.confirmed.is_some()
                            || user.login.to_lowercase() != login.to_lowercase()
                            || Config::assignments(tx, self.destination)?
                                .values()
                                .any(|row| row.confirmed.as_ref().is_some_and(|u| u.id == user.id))
                        {
                            return Err(OperationError::InvalidState);
                        }
                        // The caller has verified this attempt's own User.
                        // Only now may pre-link directory evidence follow its
                        // opaque ID after the person is purged.
                        if let Some(removal) = next.removal.as_mut() {
                            if removal.provider_id.is_none() {
                                removal.provider_id = Some(user.id.clone());
                            }
                        }
                        // A later lookup can establish the User's identity,
                        // never who added an alias.
                        if attempt.observed_at.is_none() && direct {
                            for (mapping, value) in &attempt.alias_mappings {
                                if aliases.contains(value) && contains(&user.aliases, value) {
                                    next.managed_aliases.insert(*mapping, value.clone());
                                }
                            }
                        }
                        display_name
                            .as_ref()
                            .is_none_or(|name| user.display_name.as_ref() == Some(name))
                            && user.active == Some(true)
                            && next.managed_aliases.len() == aliases.len()
                    }
                    Request::UpdateAliases {
                        id,
                        add,
                        remove,
                        before,
                        ..
                    } => {
                        if id != &user.id
                            || !direct
                            || attempt.observed_at.is_some()
                            || !self.link().is_some_and(|link| {
                                link.confirmed_login.eq_ignore_ascii_case(&user.login)
                            })
                            || !add.iter().all(|v| contains(&user.aliases, v))
                            || remove.iter().any(|v| contains(&user.aliases, v))
                            || before
                                .difference(remove)
                                .any(|v| !contains(&user.aliases, v))
                        {
                            return Err(OperationError::InvalidState);
                        }
                        next.managed_aliases = attempt
                            .alias_mappings
                            .iter()
                            .filter(|(_, value)| {
                                add.contains(*value)
                                    || self
                                        .managed_aliases
                                        .values()
                                        .any(|old| old.eq_ignore_ascii_case(value))
                            })
                            .map(|(id, value)| (*id, value.clone()))
                            .collect();
                        user.active == Some(true)
                    }
                    Request::UpdateDisplayName {
                        id, display_name, ..
                    } => {
                        if id != &user.id || user.display_name.as_ref() != Some(display_name) {
                            return Err(OperationError::InvalidState);
                        }
                        self.link().is_some_and(|link| {
                            link.confirmed_login.to_lowercase() == user.login.to_lowercase()
                        })
                    }
                    Request::Suspend { id, .. } => {
                        if id != &user.id || user.active != Some(false) {
                            return Err(OperationError::InvalidState);
                        }
                        true
                    }
                };
                next.confirmed = Some(user.clone());
                next.inactive_observed_at = None;
                if complete
                    && attempt.revision == self.revision
                    && Config::read(tx, self.destination)?.revision == attempt.config_revision
                {
                    next.completed_revision = Some(attempt.revision);
                    next.first_failure_at = None;
                    next.suspension_due_at = None;
                }
            }
            _ => (),
        }
        if !matches!(outcome, Outcome::Confirmed(_)) && attempt.revision == self.revision {
            next.first_failure_at.get_or_insert(observed_at);
        }
        attempt.observed_at = Some(observed_at);
        attempt.outcome = outcome;
        Ok(next)
    }
}

impl Config {
    /// Provisional complete scan until the destination index is finalised.
    /// Include hidden history so a recycled or malformed row fails closed.
    pub fn assignments<'a>(
        tx: &mut impl QueryServerTransaction<'a>,
        destination: Uuid,
    ) -> Result<BTreeMap<Uuid, Assignment>> {
        Ok(Self::all_assignments(tx)?
            .remove(&destination)
            .unwrap_or_default())
    }

    /// The assignments of every destination that has any, from a single scan.
    pub fn all_assignments<'a>(
        tx: &mut impl QueryServerTransaction<'a>,
    ) -> Result<BTreeMap<Uuid, BTreeMap<Uuid, Assignment>>> {
        check_schema(tx)?;
        let mut records = BTreeMap::<_, BTreeMap<_, _>>::new();
        for entry in tx.internal_search(filter_all!(f_eq(
            Attribute::Class,
            PartialValue::new_iutf8(ASSIGNMENT)
        )))? {
            // Two servers created this record while they were isolated from each other.
            // Replication kept the older one and recycled a copy of the other. The kept one
            // decides, so what only the copy has is held for review.
            if entry.attribute_equality(Attribute::Class, &EntryClass::Conflict.into())
                && !entry.attribute_equality(
                    Attribute::SourceUuid,
                    &PartialValue::Uuid(entry.get_uuid()),
                )
            {
                continue;
            }
            let row: Assignment = decode(&entry, ASSIGNMENT, HISTORY)?;
            if row.external_id() != entry.get_uuid() || row.attempts.is_empty() {
                return Err(OperationError::InvalidEntryState);
            }
            records
                .entry(row.destination)
                .or_default()
                .insert(row.external_id(), row);
        }
        Ok(records)
    }

    /// Settle an uncertain remove-only request from a complete routed email array read by
    /// opaque ID. This retires only the ownership that the read disproves. It cannot attribute
    /// an addition or complete the current desired revision without another evaluation.
    pub fn observe_alias_removals(
        &self,
        tx: &mut QueryServerWriteTransaction,
        row: &Assignment,
        observed_at: u64,
        user: &User,
        now: u64,
    ) -> Result<bool> {
        let Some(attempt) = row.attempts.last() else {
            return Ok(false);
        };
        let Request::UpdateAliases {
            id, add, remove, ..
        } = &attempt.request
        else {
            return Ok(false);
        };
        if attempt.outcome != Outcome::Uncertain
            || attempt.recovery.is_some()
            || !add.is_empty()
            || remove.is_empty()
            || !self.policy.manages_aliases()
            || row.destination != self.id
            || attempt.endpoint != self.endpoint
            || row.inactive_observed_at.is_some()
            || id != &user.id
            || row
                .link()
                .is_none_or(|link| !link.confirmed_login.eq_ignore_ascii_case(&user.login))
            || row.check_linked_read(observed_at, user, true, now).is_err()
            || remove.iter().any(|value| contains(&user.aliases, value))
        {
            return Ok(false);
        }
        self.check_current(tx)?;
        row.check_current(tx)?;

        let mut next = row.clone();
        let attempt = next
            .attempts
            .last_mut()
            .ok_or(OperationError::InvalidState)?;
        attempt.outcome = Outcome::Confirmed(user.clone());
        attempt.observed_at = Some(observed_at);
        next.confirmed = Some(user.clone());
        next.managed_aliases
            .retain(|_, value| !contains(remove, value));
        next.save(tx)?;
        Ok(true)
    }

    /// An earlier writer's confirmed create can establish a link, but it
    /// cannot complete the new configuration. Require a current evaluation
    /// and a fresh read by opaque ID before marking the present intent done.
    /// Never turn a still-outstanding operation into a success here. A settled one
    /// may be from before an endpoint change, because the read alone is the evidence.
    pub fn observe_present(
        &self,
        tx: &mut QueryServerWriteTransaction,
        row: &Assignment,
        evaluation: &Evaluation,
        read: LinkedRead,
        now: u64,
    ) -> Result<()> {
        self.check_current(tx)?;
        row.check_current(tx)?;
        row.check_linked_read(read.observed_at, &read.user, true, now)?;
        let Desired::Present {
            login,
            display_name,
            aliases,
        } = &row.desired
        else {
            return Err(OperationError::InvalidState);
        };
        let last = row.attempts.last().ok_or(OperationError::InvalidState)?;
        if row.destination != self.id
            || evaluation.destination != self.id
            || evaluation.person != row.person
            || evaluation.rule != row.rule
            || evaluation.provider_id != Some(read.user.id.as_str())
            || evaluation.eligibility != Eligibility::Assigned
            || evaluation.action != Action::NoChange
            || !evaluation.issues.is_empty()
            || last.outcome.outstanding()
            || evaluation.login.as_ref() != Some(login)
            || evaluation.create_display_name() != *display_name
            || evaluation.aliases.desired != *aliases
            || aliases
                .values()
                .any(|value| !contains(&read.user.aliases, value))
            || row.link().is_none_or(|link| link.confirmed_login != login)
            || read.user.login.to_lowercase() != login.to_lowercase()
            || (evaluation.display_ownership
                == kanidm_proto::scim_outbound::DisplayOwnership::Authoritative
                && read.user.display_name != *display_name)
        {
            return Err(OperationError::InvalidState);
        }
        let mut next = row.clone();
        next.confirmed = Some(read.user);
        next.inactive_observed_at = None;
        next.completed_revision = Some(row.revision);
        next.first_failure_at = None;
        next.save(tx)
    }

    /// Record an external change to a linked User without changing its ownership or attempts.
    /// A suspension that somebody undid is due again. Return the assignment as it was if the
    /// read does not prove a change.
    pub fn observe_change(
        &self,
        tx: &mut QueryServerWriteTransaction,
        row: &Assignment,
        evaluation: &Evaluation,
        read: &LinkedRead,
        now: u64,
    ) -> Result<Assignment> {
        self.check_current(tx)?;
        row.check_current(tx)?;
        let mut next = row.clone();
        let (Some(confirmed), Some(active)) = (&row.confirmed, read.user.active) else {
            return Ok(next);
        };
        if !confirmed.is_changed(&read.user)
            || row.destination != self.id
            || evaluation.destination != self.id
            || evaluation.person != row.person
            || evaluation.rule != row.rule
            || row
                .check_linked_read(read.observed_at, &read.user, active, now)
                .is_err()
        {
            return Ok(next);
        }
        next.confirmed = Some(read.user.clone());
        next.change_observed_at = Some(read.observed_at);
        if active && confirmed.state_changed(&read.user) {
            next.inactive_observed_at = None;
            if row.desired == Desired::Suspended
                && evaluation.eligibility == Eligibility::ConfirmedRemoval
            {
                next.completed_revision = None;
                next.suspension_due_at.get_or_insert(now);
            }
        }
        next.save(tx)?;
        Ok(next)
    }

    /// A fresh read can satisfy current removal without a successful PATCH.
    /// Keep the original attempt history, including any uncertain response.
    pub fn observe_inactive(
        &self,
        tx: &mut QueryServerWriteTransaction,
        row: &Assignment,
        evaluation: &Evaluation,
        read: LinkedRead,
        now: u64,
    ) -> Result<()> {
        self.check_current(tx)?;
        row.check_current(tx)?;
        row.check_linked_read(read.observed_at, &read.user, false, now)?;
        if row.destination != self.id
            || evaluation.destination != self.id
            || evaluation.person != row.person
            || evaluation.rule != row.rule
            || evaluation.provider_id != Some(read.user.id.as_str())
            || evaluation.eligibility != Eligibility::ConfirmedRemoval
            || evaluation.action != Action::NoChange
            || row.desired != Desired::Suspended
        {
            return Err(OperationError::InvalidState);
        }
        let mut next = row.clone();
        next.confirmed = Some(read.user);
        next.inactive_observed_at = Some(read.observed_at);
        next.suspension_due_at = None;
        next.completed_revision = Some(row.revision);
        next.first_failure_at = None;
        next.save(tx)
    }

    /// Persist the immutable request, its revision and uncertainty in one write.
    /// This does not authorise dispatch. The caller supplies a fresh K1 decision
    /// including provider and alias claims, and the exact previous row if any.
    pub fn prepare(
        &self,
        tx: &mut QueryServerWriteTransaction,
        previous: Option<&Assignment>,
        evaluation: &Evaluation,
        request: Request,
        now: u64,
    ) -> Result<Assignment> {
        self.check_current(tx)?;
        let assignments = Self::assignments(tx, self.id)?;
        let id = assignment_id(self.id, evaluation.person, evaluation.rule);
        let rule = self
            .rules
            .get(&evaluation.rule)
            .ok_or(OperationError::InvalidState)?;
        if evaluation.destination != self.id
            || assignments.get(&id) != previous
            || (evaluation.action != Action::Suspend
                && (evaluation.display_ownership != rule.display_ownership
                    || evaluation
                        .aliases
                        .desired
                        .keys()
                        .any(|key| !rule.aliases.contains_key(key))))
            || (rule.retired && evaluation.action != Action::Suspend)
            || previous
                .and_then(Assignment::link)
                .map(|link| link.provider_id)
                != evaluation.provider_id
        {
            return Err(OperationError::InvalidState);
        }
        if evaluation.eligibility == Eligibility::Assigned {
            let login = evaluation
                .login
                .as_deref()
                .ok_or(OperationError::InvalidState)?;
            policy::validate_login(&self.policy, login)
                .map_err(|_| OperationError::InvalidValueState)?;
            if let Some(value) = &evaluation.primary_difference {
                policy::validate_login(&self.policy, value)
                    .map_err(|_| OperationError::InvalidValueState)?;
            }
            for alias in evaluation.aliases.desired.values() {
                policy::validate_alias(&self.policy, alias)
                    .map_err(|_| OperationError::InvalidValueState)?;
            }
        }
        let desired = match (&evaluation.action, &evaluation.eligibility, &request) {
            (
                Action::Create,
                Eligibility::Assigned,
                Request::Create {
                    login,
                    display_name,
                    aliases,
                    preflight,
                },
            ) => {
                if *aliases != evaluation.aliases.add
                    || !evaluation.aliases.remove.is_empty()
                    || *aliases != evaluation.aliases.desired.values().cloned().collect()
                    || aliases.len() != evaluation.aliases.desired.len()
                    || display_name.as_ref().is_some_and(|s| s.trim().is_empty())
                    || evaluation.login.as_ref() != Some(login)
                    || evaluation.create_display_name() != *display_name
                    || !evaluation.issues.is_empty()
                    || evaluation.provider_id.is_some()
                    || preflight.absent_at().is_none()
                    || preflight.login != *login
                    || preflight.observed_at > now
                {
                    return Err(OperationError::InvalidState);
                }
                self.check_claims(&assignments, id, evaluation.person, login)?;
                self.check_aliases(&assignments, id, login, aliases)?;
                Desired::Present {
                    login: login.clone(),
                    display_name: display_name.clone(),
                    aliases: evaluation.aliases.desired.clone(),
                }
            }
            (
                Action::UpdateAliases,
                Eligibility::Assigned,
                Request::UpdateAliases {
                    id: provider_id,
                    etag,
                    add,
                    remove,
                    before,
                },
            ) => {
                let row = previous.ok_or(OperationError::InvalidState)?;
                let link = row.link().ok_or(OperationError::InvalidState)?;
                if !self.policy.manages_aliases()
                    || etag.is_empty()
                    || link.provider_id != provider_id
                    || Some(link.confirmed_login) != evaluation.login.as_deref()
                    || !evaluation.issues.is_empty()
                    || !evaluation.aliases.changed()
                    || evaluation.aliases.metadata_only()
                    || add != &evaluation.aliases.add
                    || remove != &evaluation.aliases.remove
                    || add.iter().any(|a| contains(before, a))
                    || remove.iter().any(|a| {
                        !before.contains(a)
                            || a.eq_ignore_ascii_case(link.confirmed_login)
                            || !row
                                .managed_aliases
                                .values()
                                .any(|v| v.eq_ignore_ascii_case(a))
                    })
                {
                    return Err(OperationError::InvalidState);
                }
                self.check_aliases(&assignments, id, link.confirmed_login, add)?;
                Desired::Present {
                    login: link.confirmed_login.to_string(),
                    display_name: evaluation.create_display_name(),
                    aliases: evaluation.aliases.desired.clone(),
                }
            }
            (
                Action::UpdateDisplayName,
                Eligibility::Assigned,
                Request::UpdateDisplayName {
                    id,
                    display_name,
                    etag,
                },
            ) if !etag.is_empty()
                && rule.display_ownership
                    == kanidm_proto::scim_outbound::DisplayOwnership::Authoritative
                && evaluation.provider_id == Some(id.as_str())
                && evaluation.display_name.as_ref() == Some(display_name)
                && previous
                    .and_then(Assignment::link)
                    .map(|link| link.confirmed_login)
                    == evaluation.login.as_deref()
                && evaluation.issues.is_empty() =>
            {
                Desired::Present {
                    login: evaluation
                        .login
                        .clone()
                        .ok_or(OperationError::InvalidState)?,
                    display_name: Some(display_name.clone()),
                    aliases: evaluation.aliases.desired.clone(),
                }
            }
            (
                Action::Suspend,
                Eligibility::ConfirmedRemoval,
                Request::Suspend {
                    id,
                    preflight: Some(read),
                },
            ) if evaluation.provider_id == Some(id.as_str()) && *id == read.user.id => {
                previous
                    .ok_or(OperationError::InvalidState)?
                    .check_linked_read(read.observed_at, &read.user, true, now)?;
                Desired::Suspended
            }
            _ => return Err(OperationError::InvalidState),
        };
        let mut row = match previous {
            Some(previous) => {
                let mut row = previous.clone();
                row.set_desired(desired, false)?;
                let read_at = match &request {
                    Request::Create { preflight, .. } => preflight.observed_at,
                    Request::Suspend {
                        preflight: Some(read),
                        ..
                    } => read.observed_at,
                    _ => now,
                };
                let prior_outcome = row.attempts.last().and_then(|a| a.observed_at);
                let safe_suspend =
                    matches!(request, Request::Suspend { .. }) && row.can_repeat_suspension();
                if !safe_suspend
                    && (!row.retry_allowed(read_at) || prior_outcome.is_none_or(|t| read_at < t))
                {
                    return Err(OperationError::InvalidState);
                }
                row
            }
            None => Assignment {
                destination: self.id,
                person: evaluation.person,
                rule: evaluation.rule,
                revision: 1,
                desired,
                removal: None,
                completed_revision: None,
                first_failure_at: None,
                suspension_due_at: None,
                attempts: Vec::new(),
                confirmed: None,
                inactive_observed_at: None,
                change_observed_at: None,
                managed_aliases: BTreeMap::new(),
            },
        };
        row.completed_revision = None;
        row.inactive_observed_at = None;
        row.attempts.push(Attempt {
            correlation_id: Uuid::new_v4(),
            revision: row.revision,
            config_revision: self.revision,
            endpoint: self.endpoint.clone(),
            started_at: now,
            request,
            alias_mappings: evaluation.aliases.desired.clone(),
            outcome: Outcome::Uncertain,
            observed_at: None,
            recovery: None,
        });
        if previous.is_some() {
            row.save(tx)?;
        } else {
            tx.internal_create(vec![record_entry(id, ASSIGNMENT, HISTORY, encode(&row)?)])?;
        }
        Ok(row)
    }

    fn check_aliases(
        &self,
        assignments: &BTreeMap<Uuid, Assignment>,
        id: Uuid,
        login: &str,
        aliases: &BTreeSet<String>,
    ) -> Result<()> {
        let mut unique = BTreeSet::new();
        for alias in aliases {
            policy::validate_alias(&self.policy, alias)
                .map_err(|_| OperationError::InvalidValueState)?;
            if !unique.insert(alias.to_lowercase())
                || alias.eq_ignore_ascii_case(login)
                || assignments
                    .values()
                    .flat_map(Assignment::claims)
                    .any(|(reserved, claim)| {
                        reserved.eq_ignore_ascii_case(alias)
                            && !matches!(claim, Claim::AliasReservation(owner) if owner == id)
                    })
            {
                return Err(OperationError::InvalidState);
            }
        }
        Ok(())
    }

    fn check_claims(
        &self,
        assignments: &BTreeMap<Uuid, Assignment>,
        id: Uuid,
        person: Uuid,
        login: &str,
    ) -> Result<()> {
        let domain = policy::capped_domain(&self.policy, login);
        for (other, row) in assignments {
            if *other == id {
                continue;
            }
            for (reserved, claim) in row.claims() {
                if reserved.to_lowercase() == login.to_lowercase()
                    || (matches!(claim, Claim::Attempt { .. })
                        && row.person == person
                        && domain
                            .zip(policy::capped_domain(&self.policy, reserved))
                            .is_some_and(|(d, r)| d.eq_ignore_ascii_case(r)))
                {
                    return Err(OperationError::InvalidState);
                }
            }
        }
        Ok(())
    }
}
