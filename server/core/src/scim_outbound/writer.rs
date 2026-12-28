//! Reconciles a destination with the directory.
//!
//! Each change is one round of the same steps. Read the provider, then evaluate the committed
//! directory again and persist the intent in one transaction. Check the authority and the intent
//! again, send one request, and record its outcome. The future can be dropped at any point. What
//! was persisted is then enough to continue, and an attempt without an outcome is uncertain.
//!
//! No transaction is open during a request. This never deletes or reactivates a User.
//!
//! [`worker`] decides when to do this, [`quarantine`] isolates a destination that fails, and
//! [`handover`] finds out what earlier writers sent.

use super::{
    activation::{ActivationError, ActivationStore},
    evidence, ConfigError, CreateOutcome, Credential, EmailChanges, EntityTag, NewUser, ProviderId,
    Query, ReadError, ScimClient, TrustedCas, UpdateOutcome,
};
use kanidm_proto::scim_outbound::{CredentialTest, UnlinkedAccount};
use kanidmd_lib::{
    idm::scim_outbound::{
        storage::{
            AddressPolicy, Assignment, Config, Designation, Desired, Evidence, FailureReason,
            Handover, Health, LinkedRead, Outcome, Recovery, Request, User,
        },
        Action, Eligibility, Evaluation, Issue,
    },
    prelude::{
        duration_from_epoch_now, OperationError, QueryServer, QueryServerReadTransaction,
        QueryServerWriteTransaction, Uuid,
    },
    server::scim_outbound::{destinations, Observed, Snapshot},
    time::{sleep, sleep_until},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, PoisonError,
    },
    time::Duration,
};

mod handover;
mod operations;
mod quarantine;
mod worker;

pub use handover::RecoveryReview;
pub use worker::{DestinationMonitor, Monitor};

const PRECONDITION_FAILED: u16 = 412;

/// How long to wait between the lookups and a create. The provider's clock then shows that the new
/// User isn't the older one that the lookups could have missed. The storage requires two seconds,
/// and either time can be a whole second that was rounded.
const CREATE_DELAY: Duration = Duration::from_secs(3);
/// A create can be followed by an update and a suspension, and each can need another read.
const MAX_ROUNDS: usize = 8;
/// How often to try to record an outcome, because losing it can leave an assignment on hold.
const RECORD_ATTEMPTS: usize = 5;
/// Keep each replicated detail list below this budget. These estimates bound the bytes of
/// each encoded item, including CBOR keys and headers.
const DETAIL_BYTES: usize = 64 * 1024;
const HELD_ID_BYTES: usize = 32;
/// The most that a UUID takes in the saved report.
const UUID_BYTES: usize = 18;
const UNLINKED_ACCOUNT_BYTES: usize = 128;

/// Why nothing more was sent to a destination.
#[derive(Debug, PartialEq)]
pub enum Stopped {
    Disabled,
    Paused,
    NoCredential,
    /// The committed designation is missing, or names another server.
    NotDesignated,
    /// This host has no record for the committed designation.
    NotActivated,
    Activation(ActivationError),
    /// The configuration changed during the pass, so its evidence may no longer apply.
    Changed,
    Client(ConfigError),
    /// No connection was established.
    Unreachable,
    /// The provider answers nothing usefully, whatever is asked.
    Unavailable,
    CredentialRejected,
    /// The whole destination failed. Nothing is sent before a check at this time succeeds, in
    /// seconds since the epoch.
    Quarantined(u64),
    /// This designation was drained, so that another server can take over.
    Drained,
    /// The writer never found out what earlier writers sent, so it can't vouch for them.
    RecoveryRequired,
    /// This server is shutting down.
    ShuttingDown,
    Storage(OperationError),
}

impl Stopped {
    fn is_transient(&self) -> bool {
        matches!(
            self,
            Stopped::Changed
                | Stopped::Unreachable
                | Stopped::Unavailable
                | Stopped::CredentialRejected
                | Stopped::Storage(_)
        )
    }
}

impl From<OperationError> for Stopped {
    fn from(error: OperationError) -> Self {
        Stopped::Storage(error)
    }
}

impl From<ActivationError> for Stopped {
    fn from(error: ActivationError) -> Self {
        Stopped::Activation(error)
    }
}

/// Why an assignment needs something other than another request.
#[derive(Debug, PartialEq)]
pub enum Hold {
    Issues(Vec<Issue>),
    /// An earlier request may have been applied, or may still be.
    AttemptOutstanding,
    /// The provider refused this revision with the given status.
    Refused(u16),
    /// The provider refuses requests until this time, in seconds since the epoch.
    RateLimited(u64),
    /// The provider returned no `ETag` for a conditional display name update.
    NoVersion,
    /// The person qualifies again, but reactivating the User could lift an administrator's hold.
    PendingReinstatement,
    /// An earlier writer may already have sent a create. An operator has to complete the recovery
    /// with the `FinishRecovery` operator command.
    RecoveryRequired,
    /// The assignment kept changing.
    Unsettled,
    Storage(OperationError),
}

#[derive(Debug, PartialEq)]
pub enum Status {
    /// The provider matches the directory.
    Settled,
    Held(Hold),
}

/// The result of one pass. It contains no logins or names.
#[derive(Debug, Default)]
pub struct Report {
    /// Only save health for the configuration observed by this pass.
    revision: Option<Uuid>,
    checked: worker::CheckState,
    /// If this is set, some assignments may be missing.
    pub stopped: Option<Stopped>,
    /// Includes possible assignment IDs from inventory held for ownership review.
    /// A key in this report does not imply a local assignment exists.
    pub assignments: BTreeMap<Uuid, Status>,
    /// When the validity of a selected person next changes, since the epoch.
    pub next_change: Option<Duration>,
    /// Every assignment was compared with a complete inventory.
    pub complete: bool,
    /// How many Users carry an assignment's identifier without a link to it.
    pub unresolved: usize,
    unlinked: Option<Vec<UnlinkedAccount>>,
    /// The assignments whose linked User isn't in the inventory.
    missing: BTreeSet<Uuid>,
    /// A read failed without establishing a destination-wide failure.
    pub incomplete_read: bool,
    /// Managed alias mode requires address evidence the provider did not supply.
    pub incomplete_addresses: bool,
    /// Earliest permitted read retry, since the epoch.
    pub read_retry_at: Option<Duration>,
}

impl Report {
    fn observe_inventory(&mut self, snapshot: &Snapshot, inventory: &[User]) {
        self.complete = true;
        let users: BTreeSet<_> = inventory.iter().map(|user| user.id.as_str()).collect();
        self.missing = snapshot
            .assignments
            .iter()
            .filter(|(_, row)| {
                row.link()
                    .is_some_and(|link| !users.contains(link.provider_id))
            })
            .map(|(id, _)| *id)
            .collect();
        let mut remaining = Some(DETAIL_BYTES);
        let mut unlinked = Vec::new();
        for (external_id, user) in snapshot.unresolved(inventory) {
            self.unresolved += 1;
            remaining = remaining
                .and_then(|bytes| bytes.checked_sub(UNLINKED_ACCOUNT_BYTES + user.id.len()));
            if remaining.is_some() {
                unlinked.push(UnlinkedAccount {
                    provider_id: user.id.clone(),
                    external_id,
                    active: user.active,
                });
            }
        }
        if remaining.is_some() {
            unlinked.sort_unstable_by(|a, b| {
                (a.external_id, &a.provider_id).cmp(&(b.external_id, &b.provider_id))
            });
            self.unlinked = Some(unlinked);
        }
    }
}

/// What permits sending to a destination, from when the pass started.
struct Session {
    destination: Uuid,
    revision: Uuid,
    client: ScimClient,
    policy: AddressPolicy,
    operator: Option<operations::Operator>,
    /// Only a refusal which predates the operator request may be retried.
    retry_after: Option<Uuid>,
    purpose: Purpose,
    reads: Mutex<ReadFailures>,
}

#[derive(Clone, Copy, Default)]
struct ReadFailures {
    incomplete: bool,
    incomplete_addresses: bool,
    retry_at: Option<Duration>,
}

impl Session {
    fn read_failed(&self, error: &ReadError) -> Result<(), Stopped> {
        let mut reads = self.reads.lock().unwrap_or_else(PoisonError::into_inner);
        reads.incomplete = true;
        reads.incomplete_addresses |= matches!(error, ReadError::IncompleteAddresses);
        if let ReadError::Status(error) = error {
            if let Some(wait) = error.retry_after {
                let until = duration_from_epoch_now().saturating_add(Duration::from_secs(wait));
                reads.retry_at = Some(reads.retry_at.map_or(until, |saved| saved.max(until)));
            }
        }
        drop(reads);
        check_read(error)
    }

    fn report_reads(&self, report: &mut Report) {
        let reads = self.read_failures();
        report.incomplete_read = reads.incomplete;
        report.incomplete_addresses = reads.incomplete_addresses;
        report.read_retry_at = reads.retry_at;
    }

    fn read_failures(&self) -> ReadFailures {
        *self.reads.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Purpose {
    Reconcile,
    /// A bounded read that finds out whether a quarantine can end.
    Check,
}

/// What a round read about its assignment.
enum Read {
    /// Lookups for an assignment without a User.
    Lookups(Evidence),
    /// The linked User. `at` is when the read started.
    Linked {
        at: u64,
        user: Observed,
        aliases_compatible: bool,
    },
}

enum Step {
    /// The intent for the last attempt of this row is committed, but not sent.
    Send(Box<Assignment>, Box<Observed>),
    Done(Status),
    /// The directory changed since the read.
    Again,
}

pub struct Writer {
    server: QueryServer,
    activation: ActivationStore,
    /// Configured destinations use only their own CA bundle.
    trusted_cas: BTreeMap<Uuid, Vec<u8>>,
    probes: std::sync::Mutex<BTreeMap<Uuid, (Uuid, CredentialTest)>>,
    /// Two passes for one destination would misread each other's requests as uncertain.
    passes: Mutex<BTreeMap<Uuid, Arc<tokio::sync::Mutex<()>>>>,
    shutting_down: AtomicBool,
    monitor: Mutex<Monitor>,
}

fn now_seconds() -> u64 {
    duration_from_epoch_now().as_secs()
}

fn held(hold: Hold) -> Step {
    Step::Done(Status::Held(hold))
}

/// Sleep until reads can't be mistaken for older than an outcome, which was rounded up. If the clock
/// went back further than that, the storage refuses them.
async fn wait_until(time: Option<u64>) {
    for _ in 0..20 {
        if time.is_none_or(|time| now_seconds() >= time) {
            return;
        }
        sleep(Duration::from_millis(100)).await;
    }
}

/// Some errors certainly apply to the whole destination. After others, the evidence is only
/// incomplete.
fn check_read(error: &ReadError) -> Result<(), Stopped> {
    match quarantine::failure(error) {
        Some(FailureReason::CredentialRejected) => Err(Stopped::CredentialRejected),
        Some(FailureReason::Unreachable) => Err(Stopped::Unreachable),
        _ => Ok(()),
    }
}

/// The login of the last attempt, if it is a create that may still have succeeded.
fn uncertain_create(row: &Assignment) -> Option<&str> {
    let last = row.attempts.last()?;
    match (&last.request, &last.outcome) {
        (Request::Create { login, .. }, Outcome::Uncertain | Outcome::Unverified { .. }) => {
            Some(login)
        }
        _ => None,
    }
}

/// Why the storage wouldn't permit another attempt at the current revision.
fn blocked(row: &Assignment, now: u64) -> Option<Hold> {
    let last = row.attempts.last()?;
    match &last.outcome {
        Outcome::Uncertain | Outcome::Unverified { .. } => Some(Hold::AttemptOutstanding),
        Outcome::Rejected {
            retry_at: Some(retry_at),
            ..
        } if now < *retry_at => Some(Hold::RateLimited(*retry_at)),
        Outcome::Rejected { status, .. } if *status != 429 && last.revision == row.revision => {
            Some(Hold::Refused(*status))
        }
        _ => None,
    }
}

impl Writer {
    pub fn new(
        server: QueryServer,
        activation: ActivationStore,
        trusted_cas: BTreeMap<Uuid, Vec<u8>>,
    ) -> Self {
        Writer {
            server,
            activation,
            trusted_cas,
            probes: Default::default(),
            passes: Mutex::default(),
            shutting_down: AtomicBool::new(false),
            monitor: Mutex::default(),
        }
    }

    /// Wait until nothing else sends to the destination from here. Hold this for as long as
    /// anything may be sent, including while its outcome is recorded.
    fn pass_lock(&self, destination: Uuid) -> Arc<tokio::sync::Mutex<()>> {
        self.passes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(destination)
            .or_default()
            .clone()
    }

    async fn lock(&self, destination: Uuid) -> tokio::sync::OwnedMutexGuard<()> {
        self.pass_lock(destination).lock_owned().await
    }

    /// Permit this host to write, for one committed designation.
    ///
    /// The caller must check the operator's authority over the destination and audit this. The
    /// operator must first verify that the previous writer is isolated, because nothing here can
    /// stop it.
    #[cfg(test)]
    pub async fn activate(&self, destination: Uuid, generation: Uuid) -> Result<(), Stopped> {
        self.finish_restore().await?;
        let mut tx = self.server.read().await?;
        let config = Config::read(&mut tx, destination)?;
        let designation = config
            .designation
            .filter(|designation| {
                designation.replica == tx.scim_outbound_replica()
                    && designation.generation == generation
            })
            .ok_or(Stopped::NotDesignated)?;
        self.activation.activate(destination, designation)?;
        info!(%destination, %generation, "Activated outbound SCIM on this host");
        self.server.scim_outbound_wake().notify_one();
        Ok(())
    }

    /// Stop sending. A request that is already in flight can still succeed.
    pub(crate) fn deactivate(&self, destination: Uuid) -> Result<(), Stopped> {
        self.activation.deactivate(destination)?;
        info!(%destination, "Deactivated outbound SCIM on this host");
        Ok(())
    }

    /// Retire all designations of a restored database. Call this when the server starts, so that
    /// later designations aren't retired too.
    ///
    /// The database can also lack Users that were created after its backup. Record that in it, so
    /// that this is known wherever it is replicated.
    pub async fn finish_restore(&self) -> Result<(), Stopped> {
        if self.activation.is_restored()? {
            let mut tx = self.write().await?;
            let mut generations = Vec::new();
            for destination in destinations(&mut tx)? {
                let config = Config::read(&mut tx, destination)?;
                generations.extend(config.designation.map(|found| found.generation));
                let mut health = Health::read(&mut tx, destination)?;
                health.restored = true;
                health.clear_details();
                health.save(&mut tx, destination)?;
            }
            tx.commit()?;
            self.activation.retire(generations)?;
        }
        Ok(())
    }

    /// Whether this host may send to the destination now.
    fn authorise(
        &self,
        replica: Uuid,
        config: &Config,
        health: &Health,
        purpose: Purpose,
    ) -> Result<Designation, Stopped> {
        if self.shutting_down.load(Ordering::Relaxed) {
            return Err(Stopped::ShuttingDown);
        }
        if !config.enabled {
            return Err(Stopped::Disabled);
        }
        if config.paused {
            return Err(Stopped::Paused);
        }
        if !config.configured() {
            return Err(Stopped::NoCredential);
        }
        let designation = self.designation(replica, config)?;
        if health.drained && health.ready == Some(designation.generation) {
            return Err(Stopped::Drained);
        }
        match health.quarantine() {
            Some(quarantine) if purpose != Purpose::Check => {
                Err(Stopped::Quarantined(quarantine.next_check_at))
            }
            _ => Ok(designation),
        }
    }

    /// The committed designation, if it names this server and this host was activated for it.
    fn designation(&self, replica: Uuid, config: &Config) -> Result<Designation, Stopped> {
        let designation = config
            .designation
            .filter(|designation| designation.replica == replica)
            .ok_or(Stopped::NotDesignated)?;
        if self.activation.get(config.id)? != Some(designation) {
            return Err(Stopped::NotActivated);
        }
        Ok(designation)
    }

    /// Every request needs a session, so only a check can be sent during a quarantine.
    async fn open(&self, destination: Uuid, purpose: Purpose) -> Result<Session, Stopped> {
        self.begin(destination, purpose).await?;
        let mut tx = self.server.read().await?;
        let (config, token) = Config::read_with_credential(&mut tx, destination)?;
        let health = Health::read(&mut tx, destination)?;
        self.authorise(tx.scim_outbound_replica(), &config, &health, purpose)?;
        let token = token.ok_or(Stopped::NoCredential)?;
        drop(tx);
        let trusted = match self.trusted_cas.get(&destination) {
            Some(pem) => TrustedCas::Only(pem),
            None => TrustedCas::System,
        };
        let client = Credential::bind(config.endpoint, token.expose())
            .and_then(|credential| ScimClient::new(credential, trusted))
            .map_err(Stopped::Client)?
            .with_email_mode(config.policy.email_mode);
        Ok(Session {
            destination,
            revision: config.revision,
            policy: config.policy,
            client,
            operator: None,
            retry_after: None,
            purpose,
            reads: Mutex::default(),
        })
    }

    /// Check that the session still permits sending. Do this before every request.
    async fn check<'a>(
        &'a self,
        session: &'a Session,
    ) -> Result<QueryServerReadTransaction<'a>, Stopped> {
        let mut tx = match &session.operator {
            Some(operator) => operator.read(&self.server).await?,
            None => self.server.read().await?,
        };
        let config = Config::read(&mut tx, session.destination)?;
        let health = Health::read(&mut tx, session.destination)?;
        self.check_config(session, tx.scim_outbound_replica(), &config, &health)?;
        Ok(tx)
    }

    fn check_config(
        &self,
        session: &Session,
        replica: Uuid,
        config: &Config,
        health: &Health,
    ) -> Result<(), Stopped> {
        self.authorise(replica, config, health, session.purpose)?;
        if config.revision != session.revision {
            return Err(Stopped::Changed);
        }
        Ok(())
    }

    async fn write(&self) -> Result<QueryServerWriteTransaction<'_>, Stopped> {
        let mut tx = self.server.write(duration_from_epoch_now()).await?;
        tx.scim_outbound_status_only();
        Ok(tx)
    }

    /// Operator mutations validate the original session while holding their owning writer.
    /// Background reconciliation retains its existing server authority.
    async fn write_session<'a>(
        &'a self,
        session: &'a Session,
    ) -> Result<QueryServerWriteTransaction<'a>, Stopped> {
        match &session.operator {
            Some(operator) => Ok(operator.write(&self.server).await?),
            None => self.write().await,
        }
    }

    /// Reconcile every assignment of a destination once.
    pub async fn reconcile(&self, destination: Uuid) -> Report {
        let _pass = self.lock(destination).await;
        let mut report = Report::default();
        if let Err(stopped) = self.pass(destination, &mut report).await {
            report.stopped = Some(stopped);
        }
        self.record_health(destination, &report).await;
        if let Ok(mut tx) = self.server.read().await {
            if let Ok(health) = Health::read(&mut tx, destination) {
                report.checked = worker::CheckState::from_health(&health);
            }
        }
        report
    }

    /// Commit all linked removals before a failed read can end the pass.
    /// Repeat after a mutation, since it may have just established a link.
    async fn capture_removals(
        &self,
        session: &Session,
        only: Option<Uuid>,
    ) -> Result<Snapshot, Stopped> {
        let mut tx = self.write_session(session).await?;
        let (snapshot, changed) = Snapshot::read_and_record_removals(
            &mut tx,
            session.destination,
            duration_from_epoch_now(),
            only,
        )?;
        self.check_config(
            session,
            tx.scim_outbound_replica(),
            &snapshot.config,
            &snapshot.health,
        )?;
        if changed {
            tx.commit()?;
        }
        Ok(snapshot)
    }

    async fn pass(&self, destination: Uuid, report: &mut Report) -> Result<(), Stopped> {
        self.record_removals(destination).await?;
        self.end_quarantine(destination).await?;
        let session = self.open(destination, Purpose::Reconcile).await?;
        report.revision = Some(session.revision);
        let result = self.pass_session(&session, report).await;
        session.report_reads(report);
        report.complete &= result.is_ok() && !report.incomplete_read;
        result
    }

    async fn pass_session(&self, session: &Session, report: &mut Report) -> Result<(), Stopped> {
        let destination = session.destination;
        let snapshot = Snapshot::read_at(
            &mut self.check(session).await?,
            destination,
            duration_from_epoch_now(),
        )?;
        let now = snapshot.read_at;
        report.next_change = snapshot.next_validity_change(now);

        // Suspensions come first. They don't need an inventory, so an incomplete one can't stop
        // them.
        let removed = snapshot.evaluate(now, &BTreeMap::new(), None, |all| {
            all.into_iter()
                .filter(|(_, found)| {
                    found.eligibility == Eligibility::ConfirmedRemoval
                        && found.provider_id.is_some()
                })
                .map(|(id, _)| id)
                .collect::<Vec<_>>()
        });
        for id in removed {
            let done = snapshot.assignments.get(&id).is_some_and(|row| {
                row.desired == Desired::Suspended && row.completed_revision == Some(row.revision)
            });
            if !done {
                let status = self.settle(session, id, None).await;
                report.assignments.insert(id, local(status)?);
            }
        }

        // Then find the Users of uncertain creates, because some may need to be suspended.
        let uncertain = snapshot
            .assignments
            .iter()
            .filter(|(_, row)| uncertain_create(row).is_some());
        for (id, row) in uncertain {
            let status = match self.recover(session, row).await {
                Ok(None) => self.settle_removed(session, *id).await,
                Ok(held) => Ok(held),
                Err(stopped) => Err(stopped),
            };
            if let Some(status) = status.map_or_else(|err| local(Err(err)).map(Some), Ok)? {
                report.assignments.insert(*id, status);
            }
        }

        // A destination with only policy holds needs no inventory request unless earlier
        // provider evidence still needs resolving.
        // Recovery and independently confirmed suspensions take priority.
        let snapshot = Snapshot::read_at(
            &mut self.check(session).await?,
            destination,
            duration_from_epoch_now(),
        )?;
        let now = snapshot.read_at;
        let needs_inventory = snapshot.evaluate(now, &BTreeMap::new(), None, |all| {
            // Even with no current assignments an unreplicated link may exist.
            let mut needed = all.is_empty()
                || snapshot.health.unresolved != 0
                || snapshot.health.incomplete_addresses_since().is_some();
            for (id, found) in all {
                let issues: Vec<_> = found
                    .issues
                    .into_iter()
                    .filter(|issue| {
                        matches!(
                            issue,
                            Issue::UnknownScope
                                | Issue::UnapprovedPrimary
                                | Issue::UnapprovedDisplayName
                                | Issue::UnapprovedRouting
                        )
                    })
                    .collect();
                if !issues.is_empty() {
                    report
                        .assignments
                        .entry(id)
                        .or_insert(Status::Held(Hold::Issues(issues)));
                } else if !report.assignments.contains_key(&id) {
                    needed = true;
                }
            }
            needed
        });
        if !needs_inventory {
            return Ok(());
        }
        drop(self.check(session).await?);
        let inventory = session
            .client
            .lookup_checked(Query::All, || async { self.check(session).await.map(drop) })
            .await?;
        if let Err(error) = &inventory.users {
            session.read_failed(error)?;
            if quarantine::failure(error).is_some() {
                // Nothing else can be decided without an inventory, so find out whether the
                // provider answers anything at all.
                self.contact(session).await?;
            }
        }
        let inventory = evidence::users(&session.policy, &inventory);
        self.record_reactivations(session, inventory.as_deref().unwrap_or_default())
            .await?;

        let snapshot = Snapshot::read_at(
            &mut self.check(session).await?,
            destination,
            duration_from_epoch_now(),
        )?;
        let now = snapshot.read_at;
        if let Some(users) = &inventory {
            report.observe_inventory(&snapshot, users);
        }
        let mut found = snapshot.evaluate(now, &BTreeMap::new(), inventory.as_deref(), |all| {
            all.into_iter()
                .map(|(id, found)| (id, found.eligibility, found.action, found.issues))
                .collect::<Vec<_>>()
        });
        found.sort_by_key(|(_, _, action, _)| *action != Action::Suspend);
        let users: BTreeMap<_, _> = inventory
            .iter()
            .flatten()
            .map(|user| (user.id.as_str(), user))
            .collect();
        for (id, eligibility, action, issues) in found {
            let row = snapshot.assignments.get(&id);
            // Read the linked User to confirm externally changed state or addresses, even if it
            // is held.
            let is_changed = row.is_some_and(|row| {
                row.link()
                    .and_then(|link| users.get(link.provider_id))
                    .zip(row.confirmed.as_ref())
                    .is_some_and(|(user, confirmed)| confirmed.is_changed(user))
            });
            if report.assignments.contains_key(&id) {
                // Its approval ended, so nothing else is done.
                if is_changed && action == Action::Hold {
                    local(self.settle(session, id, inventory.as_deref()).await)?;
                }
                continue;
            }
            // Inventory alone cannot resolve an interrupted PATCH or complete
            // a create recovered after redesignation. Read the linked User.
            let intent_matches = row.is_none_or(|row| {
                row.link().is_none()
                    || (row.completed_revision == Some(row.revision)
                        && (row.desired == Desired::Suspended)
                            == (eligibility == Eligibility::ConfirmedRemoval))
            });
            // The inventory alone can't show that a suspended User was deleted. Read it too.
            let is_deleted = eligibility == Eligibility::ConfirmedRemoval
                && issues == [Issue::MissingLinkedUser]
                && row.is_some_and(|row| row.suspension_confirmed(&snapshot.config.endpoint));
            let status = match action {
                Action::NoChange if intent_matches && !is_changed => Status::Settled,
                Action::Hold if !is_changed && !is_deleted => Status::Held(Hold::Issues(issues)),
                Action::PendingReinstatement if !is_changed => {
                    Status::Held(Hold::PendingReinstatement)
                }
                _ => local(self.settle(session, id, inventory.as_deref()).await)?,
            };
            report.assignments.insert(id, status);
        }

        // Losing the last qualifying path before an intent replicates removes
        // the tuple from the local scan. A complete inventory can still reveal
        // a possible assignment ID. Only report it. The provider cannot prove
        // ownership or supply trusted input to any directory or network write.
        for user in inventory.iter().flatten() {
            let Some(id) = user
                .external_id
                .as_deref()
                .and_then(|value| Uuid::parse_str(value).ok())
            else {
                continue;
            };
            if id.get_version() == Some(uuid::Version::Sha1) {
                report.assignments.entry(id).or_insert_with(|| {
                    Status::Held(Hold::Issues(vec![Issue::UnverifiedOwnership]))
                });
            }
        }
        Ok(())
    }

    /// Record every suspension that is due, whether or not it can be sent now. It then stays due
    /// and visible during a quarantine, and after the person's entry is purged.
    async fn record_removals(&self, destination: Uuid) -> Result<(), Stopped> {
        let mut tx = self.write().await?;
        let (snapshot, changed) = Snapshot::read_and_record_removals(
            &mut tx,
            destination,
            duration_from_epoch_now(),
            None,
        )?;
        self.authorise(
            tx.scim_outbound_replica(),
            &snapshot.config,
            &snapshot.health,
            Purpose::Check,
        )?;
        if changed {
            tx.commit()?;
        }
        Ok(())
    }

    /// Record every suspended User that was now seen active, before anything else can fail.
    async fn record_reactivations(&self, session: &Session, users: &[User]) -> Result<(), Stopped> {
        let assignments =
            Config::assignments(&mut self.check(session).await?, session.destination)?;
        if !assignments.values().any(|row| row.is_reactivated(users)) {
            return Ok(());
        }
        let mut tx = self.write_session(session).await?;
        let snapshot = Snapshot::read(&mut tx, session.destination)?;
        self.check_config(
            session,
            tx.scim_outbound_replica(),
            &snapshot.config,
            &snapshot.health,
        )?;
        if snapshot.record_reactivations(&mut tx, users)? {
            tx.commit()?;
        }
        Ok(())
    }

    /// After a create was linked, suspend its User if the person no longer qualifies.
    async fn settle_removed(&self, session: &Session, id: Uuid) -> Result<Option<Status>, Stopped> {
        let snapshot = Snapshot::read_at(
            &mut self.check(session).await?,
            session.destination,
            duration_from_epoch_now(),
        )?;
        let now = snapshot.read_at;
        let removed = snapshot.evaluate(now, &BTreeMap::new(), None, |mut all| {
            all.remove(&id)
                .is_some_and(|found| found.eligibility == Eligibility::ConfirmedRemoval)
        });
        if removed {
            self.settle(session, id, None).await.map(Some)
        } else {
            Ok(None)
        }
    }

    /// Send what an assignment needs until it is settled or held.
    async fn settle(
        &self,
        session: &Session,
        id: Uuid,
        inventory: Option<&[User]>,
    ) -> Result<Status, Stopped> {
        let mut sent_suspension = false;
        for _ in 0..MAX_ROUNDS {
            let snapshot = self.capture_removals(session, Some(id)).await?;
            let now = snapshot.read_at;
            let row = snapshot.assignments.get(&id);
            if let Some(row) = row.filter(|row| uncertain_create(row).is_some()) {
                match self.recover(session, row).await? {
                    Some(status) => return Ok(status),
                    None => continue,
                }
            }
            wait_until(
                row.and_then(|row| row.attempts.last())
                    .and_then(|last| last.observed_at),
            )
            .await;

            let read = if let Some(link) = row.and_then(Assignment::link) {
                self.read_linked(session, id, link.provider_id).await?
            } else {
                let (login, issues) =
                    snapshot.evaluate(now, &BTreeMap::new(), inventory, |mut all| {
                        match all.remove(&id) {
                            Some(found) if found.action == Action::Create => {
                                (found.login, Vec::new())
                            }
                            Some(found) => (None, found.issues),
                            None => (None, Vec::new()),
                        }
                    });
                let Some(login) = login else {
                    return Ok(if issues.is_empty() {
                        Status::Settled
                    } else {
                        Status::Held(Hold::Issues(issues))
                    });
                };
                if snapshot.handover() != Handover::Ready {
                    return Ok(Status::Held(Hold::RecoveryRequired));
                }
                let evidence = self.look_up(session, id, login, inventory, false).await?;
                sleep(CREATE_DELAY).await;
                Read::Lookups(evidence)
            };

            match self
                .prepare(session, id, row, read, inventory, sent_suspension)
                .await?
            {
                Step::Done(status) => return Ok(status),
                Step::Again => {}
                Step::Send(row, observed) => {
                    sent_suspension |= matches!(row.desired, Desired::Suspended);
                    self.send(session, &row, *observed, inventory).await?;
                }
            }
        }
        Ok(Status::Held(Hold::Unsettled))
    }

    async fn read_linked(
        &self,
        session: &Session,
        id: Uuid,
        provider_id: &str,
    ) -> Result<Read, Stopped> {
        drop(self.check(session).await?);
        let at = now_seconds();
        let mut aliases_compatible = true;
        let user = match ProviderId::new(provider_id) {
            Some(provider_id) => match session.client.read(&provider_id).await {
                Ok(Some(found)) => {
                    // The identifier could name another User, such as after the endpoint changed.
                    // Changing that one would suspend somebody else.
                    if found.user.external_id == Some(id.to_string()) {
                        aliases_compatible = found.aliases_compatible;
                        if !aliases_compatible {
                            session.read_failed(&ReadError::IncompleteAddresses)?;
                        }
                        Observed::User(evidence::snapshot(&session.policy, &found))
                    } else {
                        let found = evidence::snapshot(&session.policy, &found);
                        self.record_reactivations(session, &[found]).await?;
                        Observed::Uncertain
                    }
                }
                Ok(None) => Observed::Absent,
                Err(error) => {
                    session.read_failed(&error)?;
                    Observed::Incomplete
                }
            },
            None => Observed::Incomplete,
        };
        Ok(Read::Linked {
            at,
            user,
            aliases_compatible,
        })
    }

    async fn look_up(
        &self,
        session: &Session,
        id: Uuid,
        login: String,
        inventory: Option<&[User]>,
        recovery: bool,
    ) -> Result<Evidence, Stopped> {
        let assignment = id;
        let id = id.to_string();
        let mut lookups = Vec::new();
        for query in [Query::ExternalId(&id), Query::UserName(&login)] {
            {
                let mut tx = self.check(session).await?;
                if !recovery && matches!(query, Query::UserName(_)) {
                    let now = duration_from_epoch_now();
                    let snapshot = Snapshot::read_at(&mut tx, session.destination, now)?;
                    let current = snapshot.evaluate(now, &BTreeMap::new(), inventory, |all| {
                        all.get(&assignment).is_some_and(|found| {
                            found.action == Action::Create && found.login.as_ref() == Some(&login)
                        })
                    });
                    if !current {
                        return Err(Stopped::Changed);
                    }
                }
            }
            let lookup = session
                .client
                .lookup_checked(query, || async { self.check(session).await.map(drop) })
                .await?;
            if lookup.incomplete_addresses {
                session.read_failed(&ReadError::IncompleteAddresses)?;
            }
            if let Err(error) = &lookup.users {
                session.read_failed(error)?;
            }
            lookups.push(lookup);
        }
        match lookups.as_slice() {
            [by_external_id, by_login] => Ok(evidence::evidence(
                &session.policy,
                login.clone(),
                by_external_id,
                by_login,
            )),
            _ => Err(OperationError::InvalidState.into()),
        }
    }

    /// Find out what happened to an uncertain create. Returns nothing once its User is linked.
    async fn recover(
        &self,
        session: &Session,
        row: &Assignment,
    ) -> Result<Option<Status>, Stopped> {
        let id = row.external_id();
        let (Some(last), Some(login)) = (row.attempts.last(), uncertain_create(row)) else {
            return Ok(None);
        };
        wait_until(last.observed_at).await;

        if let Outcome::Unverified { location } = &last.outcome {
            drop(self.check(session).await?);
            let verified = session
                .client
                .verify_created(location, &id.to_string(), login)
                .await;
            match verified {
                Ok(CreateOutcome::Created(created)) => {
                    if !created.aliases_compatible {
                        session.read_failed(&ReadError::IncompleteAddresses)?;
                    }
                    let outcome = Outcome::Confirmed(evidence::snapshot(&session.policy, &created));
                    self.record(row, last.correlation_id, outcome).await?;
                    return Ok(None);
                }
                Ok(_) => {}
                Err(error) => session.read_failed(&error)?,
            }
        }

        // Use the login that was sent, and not what is wanted now.
        let evidence = self
            .look_up(session, id, login.to_string(), None, true)
            .await?;
        let mut tx = self.write_session(session).await?;
        let now = duration_from_epoch_now();
        let snapshot = Snapshot::read_at(&mut tx, session.destination, now)?;
        let replica = tx.scim_outbound_replica();
        self.check_config(session, replica, &snapshot.config, &snapshot.health)?;
        let Some(current) = snapshot.assignments.get(&id).filter(|current| {
            current.attempts.last().map(|last| last.correlation_id) == Some(last.correlation_id)
        }) else {
            return Ok(Some(Status::Held(Hold::Unsettled)));
        };
        let removed = snapshot.evaluate(now, &BTreeMap::new(), None, |mut all| {
            all.remove(&id)
                .is_some_and(|found| found.eligibility == Eligibility::ConfirmedRemoval)
        });
        // Record that a suspension is due, even if the User is never found.
        let current = if removed {
            current.require_suspension(&mut tx, now_seconds())?
        } else {
            current.clone()
        };
        let recovered = current.record_recovery(&mut tx, evidence, now_seconds())?;
        tx.commit()?;
        if recovered.link().is_some() {
            info!(assignment = %id, "Linked the User of an uncertain outbound SCIM create");
            Ok(None)
        } else {
            Ok(Some(Status::Held(Hold::AttemptOutstanding)))
        }
    }

    /// Decide from the committed directory and persist the intent, in one transaction.
    async fn prepare(
        &self,
        session: &Session,
        id: Uuid,
        expected: Option<&Assignment>,
        read: Read,
        inventory: Option<&[User]>,
        sent_suspension: bool,
    ) -> Result<Step, Stopped> {
        let mut tx = self.write_session(session).await?;
        let now = duration_from_epoch_now();
        // A removal since the read is recorded first, so that no suspension is ever without it.
        let (snapshot, removed) =
            Snapshot::read_and_record_removals(&mut tx, session.destination, now, Some(id))?;
        let replica = tx.scim_outbound_replica();
        self.check_config(session, replica, &snapshot.config, &snapshot.health)?;
        let row = snapshot.assignments.get(&id);
        // A retry or outcome committed during the read needs its own fresh evidence. The read can
        // still show that the User is active.
        if removed || row != expected {
            let reactivated = match &read {
                Read::Linked {
                    user: Observed::User(user),
                    ..
                } => snapshot.record_reactivations(&mut tx, std::slice::from_ref(user))?,
                _ => false,
            };
            if removed || reactivated {
                tx.commit()?;
            }
            return Ok(Step::Again);
        }

        let observed = match &read {
            Read::Lookups(evidence) => {
                let lookups = [&evidence.by_external_id, &evidence.by_login];
                if !lookups.iter().all(|lookup| lookup.complete) {
                    Observed::Incomplete
                } else if lookups.iter().all(|lookup| lookup.matches.is_empty()) {
                    Observed::Absent
                } else {
                    Observed::Uncertain
                }
            }
            Read::Linked { user, .. } => match user {
                Observed::User(user) => Observed::User(user.clone()),
                Observed::Absent => Observed::Absent,
                Observed::Incomplete => Observed::Incomplete,
                Observed::Uncertain => Observed::Uncertain,
            },
        };
        let observed = BTreeMap::from([(id, observed)]);
        let operator_retry = row
            .and_then(|r| r.attempts.last())
            .is_some_and(|prior| session.retry_after == Some(prior.correlation_id));
        let step = snapshot.evaluate(now, &observed, inventory, |mut all| {
            match (all.remove(&id), read, row) {
                (None, ..) => Ok(Step::Done(Status::Settled)),
                (Some(found), Read::Lookups(evidence), row)
                    if row.is_none_or(|row| row.link().is_none()) =>
                {
                    if snapshot.handover() != Handover::Ready {
                        return Ok(held(Hold::RecoveryRequired));
                    }
                    prepare_create(
                        &mut tx,
                        &snapshot.config,
                        row,
                        found,
                        evidence,
                        operator_retry,
                    )
                }
                (
                    Some(found),
                    Read::Linked {
                        at,
                        mut user,
                        aliases_compatible,
                    },
                    Some(row),
                ) if row.link().is_some() => {
                    if let Observed::User(user) = &mut user {
                        retain_known_aliases(user, row, aliases_compatible);
                    }
                    // Whatever keeps other changes from being made, this is known.
                    let row = &match &user {
                        Observed::User(user) => snapshot.config.observe_change(
                            &mut tx,
                            row,
                            &found,
                            &LinkedRead {
                                observed_at: at,
                                user: user.clone(),
                            },
                            now.as_secs(),
                        )?,
                        _ => row.clone(),
                    };
                    if !aliases_compatible && found.eligibility == Eligibility::Assigned {
                        return Ok(held(Hold::Issues(vec![Issue::IncompleteProvider])));
                    }
                    if let (true, Eligibility::Assigned, Observed::User(user)) =
                        (aliases_compatible, &found.eligibility, &user)
                    {
                        if snapshot.config.observe_alias_removals(
                            &mut tx,
                            row,
                            at,
                            user,
                            now.as_secs(),
                        )? {
                            // Recompute the planned changes with only the remaining ownership.
                            return Ok(Step::Again);
                        }
                    }
                    prepare_change(
                        &mut tx,
                        &snapshot.config,
                        row,
                        found,
                        at,
                        &user,
                        sent_suspension,
                        operator_retry,
                    )
                }
                _ => Ok(Step::Again),
            }
        })?;
        tx.commit()?;
        Ok(step)
    }

    /// Whether the committed intent still is what the directory wants.
    async fn is_current(
        &self,
        session: &Session,
        row: &Assignment,
        observed: Observed,
        inventory: Option<&[User]>,
    ) -> Result<bool, Stopped> {
        let id = row.external_id();
        let snapshot = Snapshot::read_at(
            &mut self.check(session).await?,
            session.destination,
            duration_from_epoch_now(),
        )?;
        let now = snapshot.read_at;
        let last = row.attempts.last().ok_or(OperationError::InvalidState)?;
        let eligible =
            snapshot.evaluate(now, &BTreeMap::from([(id, observed)]), inventory, |all| {
                let Some(found) = all.get(&id) else {
                    return false;
                };
                match &last.request {
                    Request::Suspend { .. } => found.action == Action::Suspend,
                    Request::Create {
                        login,
                        display_name,
                        aliases,
                        ..
                    } => {
                        found.action == Action::Create
                            && found.login.as_ref() == Some(login)
                            && found.create_display_name() == *display_name
                            && found.aliases.add == *aliases
                            && found.aliases.desired == last.alias_mappings
                    }
                    Request::UpdateDisplayName { display_name, .. } => {
                        found.action == Action::UpdateDisplayName
                            && found.display_name.as_ref() == Some(display_name)
                    }
                    Request::UpdateAliases { add, remove, .. } => {
                        found.action == Action::UpdateAliases
                            && found.aliases.add == *add
                            && found.aliases.remove == *remove
                            && found.aliases.desired == last.alias_mappings
                    }
                }
            });
        let creates = row
            .attempts
            .last()
            .is_some_and(|last| matches!(last.request, Request::Create { .. }));
        Ok(eligible
            && snapshot.assignments.get(&id) == Some(row)
            && (!creates || snapshot.handover() == Handover::Ready))
    }

    /// Send the last attempt of a row once, and record what is known afterwards.
    async fn send(
        &self,
        session: &Session,
        row: &Assignment,
        observed: Observed,
        inventory: Option<&[User]>,
    ) -> Result<(), Stopped> {
        let last = row.attempts.last().ok_or(OperationError::InvalidState)?;
        let correlation_id = last.correlation_id;
        // Let a test commit something between the intent and the request. Once isn't enough, because
        // `join!` changes the order of its branches.
        #[cfg(test)]
        for _ in 0..2 {
            tokio::task::yield_now().await;
        }
        match self.is_current(session, row, observed, inventory).await {
            Ok(true) => {}
            result => {
                self.record(row, correlation_id, Outcome::NotSent).await?;
                return result.map(|_| ());
            }
        }

        info!(assignment = %row.external_id(), %correlation_id, "Sending an outbound SCIM request");
        let outcome = match &last.request {
            Request::Create {
                login,
                display_name,
                aliases,
                ..
            } => {
                let user = NewUser {
                    external_id: row.external_id().to_string(),
                    user_name: login.clone(),
                    display_name: display_name.clone(),
                    emails: aliases.iter().cloned().collect(),
                };
                let outcome = session.client.create(&user, correlation_id).await;
                if matches!(&outcome, CreateOutcome::Created(user) if !user.aliases_compatible) {
                    session.read_failed(&ReadError::IncompleteAddresses)?;
                }
                evidence::created(
                    &session.policy,
                    outcome,
                    evidence::round_up(duration_from_epoch_now()),
                )
            }
            Request::UpdateDisplayName {
                id,
                display_name,
                etag,
            } => match (ProviderId::new(id), EntityTag::new(etag)) {
                (Some(id), Some(etag)) => {
                    let outcome = session
                        .client
                        .set_display_name(&id, Some(&etag), display_name, correlation_id)
                        .await;
                    updated(session, row, outcome)?
                }
                _ => Outcome::NotSent,
            },
            Request::UpdateAliases {
                id,
                etag,
                add,
                remove,
                ..
            } => match (ProviderId::new(id), EntityTag::new(etag)) {
                (Some(id), Some(etag)) => {
                    let changes = EmailChanges {
                        add: add.iter().cloned().collect(),
                        remove: remove.iter().cloned().collect(),
                    };
                    let outcome = session
                        .client
                        .change_emails(&id, &etag, &changes, correlation_id)
                        .await;
                    updated(session, row, outcome)?
                }
                _ => Outcome::NotSent,
            },
            // Any version may be suspended.
            Request::Suspend { id, .. } => match ProviderId::new(id) {
                Some(id) => {
                    let outcome = session.client.suspend(&id, correlation_id).await;
                    updated(session, row, outcome)?
                }
                None => Outcome::NotSent,
            },
        };

        let stopped = match &outcome {
            Outcome::NotSent => Some(Stopped::Unreachable),
            Outcome::Rejected { status, .. } if *status == quarantine::UNAUTHORIZED => {
                Some(Stopped::CredentialRejected)
            }
            _ => None,
        };
        self.record(row, correlation_id, outcome).await?;
        stopped.map_or(Ok(()), Err)
    }

    /// Record the outcome of an attempt, even if this host may no longer send anything.
    async fn record(
        &self,
        row: &Assignment,
        correlation_id: Uuid,
        outcome: Outcome,
    ) -> Result<(), Stopped> {
        let observed_at = evidence::round_up(duration_from_epoch_now());
        let mut result = Ok(());
        for _ in 0..RECORD_ATTEMPTS {
            result = match self.write().await {
                Ok(mut tx) => row
                    .record(&mut tx, correlation_id, observed_at, outcome.clone())
                    .and_then(|next| tx.commit().map(|()| report_suspension(row, &next)))
                    .map_err(Stopped::from),
                Err(stopped) => Err(stopped),
            };
            match &result {
                Ok(()) => return Ok(()),
                // The storage doesn't accept this as the outcome, so it stays uncertain.
                Err(Stopped::Storage(
                    OperationError::InvalidState | OperationError::InvalidValueState,
                )) => break,
                Err(_) => sleep(Duration::from_secs(1)).await,
            }
        }
        error!(assignment = %row.external_id(), %correlation_id, "Failed to record an outbound SCIM outcome");
        result
    }
}

/// A routed response may confirm the User's state while leaving its aliases unknown.
fn retain_known_aliases(user: &mut User, row: &Assignment, aliases_compatible: bool) {
    if !aliases_compatible {
        if let Some(confirmed) = &row.confirmed {
            user.aliases.clone_from(&confirmed.aliases);
        }
    }
}

fn updated(
    session: &Session,
    row: &Assignment,
    outcome: UpdateOutcome,
) -> Result<Outcome, Stopped> {
    let aliases_compatible = match &outcome {
        UpdateOutcome::Confirmed(found) => found.aliases_compatible,
        UpdateOutcome::IncompleteAddresses => false,
        _ => true,
    };
    if !aliases_compatible {
        session.read_failed(&ReadError::IncompleteAddresses)?;
    }
    let mut outcome = evidence::updated(
        &session.policy,
        outcome,
        evidence::round_up(duration_from_epoch_now()),
    );
    if let Outcome::Confirmed(user) = &mut outcome {
        retain_known_aliases(user, row, aliases_compatible);
    }
    Ok(outcome)
}

/// An error in one assignment must not stop the others.
fn local(status: Result<Status, Stopped>) -> Result<Status, Stopped> {
    match status {
        Err(Stopped::Storage(err)) => {
            error!(?err, "Unable to reconcile an outbound SCIM assignment");
            Ok(Status::Held(Hold::Storage(err)))
        }
        status => status,
    }
}

/// Report a suspension that failed, or that finally succeeded.
fn report_suspension(before: &Assignment, after: &Assignment) {
    let assignment = after.external_id();
    let due_since = before.suspension_due_at;
    if before.pending_suspension() && !after.pending_suspension() {
        let failing_since = before.first_failure_at;
        info!(%assignment, due_since, failing_since, "Suspended an outbound SCIM User");
    } else if after.pending_suspension() && after.first_failure_at.is_some() {
        let failing_since = after.first_failure_at;
        error!(%assignment, due_since, failing_since, "Failed to suspend an outbound SCIM User");
    }
}

fn prepare_create(
    tx: &mut QueryServerWriteTransaction,
    config: &Config,
    row: Option<&Assignment>,
    found: Evaluation<'_>,
    evidence: Evidence,
    operator_retry: bool,
) -> Result<Step, OperationError> {
    match found.action {
        Action::Create => {}
        Action::Hold => return Ok(held(Hold::Issues(found.issues))),
        _ => return Ok(Step::Done(Status::Settled)),
    }
    let Some(login) = found.login.clone() else {
        return Err(OperationError::InvalidState);
    };
    if login != evidence.login {
        return Ok(Step::Again);
    }
    let display_name = found.create_display_name();
    let now = now_seconds();
    let row = match row {
        Some(row) => {
            let desired = Desired::Present {
                login: login.clone(),
                display_name: display_name.clone(),
                aliases: found.aliases.desired.clone(),
            };
            let row = row.revise(tx, desired, operator_retry)?;
            if row.recovery(&evidence, true, now) != Recovery::Retry {
                return Ok(held(blocked(&row, now).unwrap_or(Hold::AttemptOutstanding)));
            }
            Some(row)
        }
        None => None,
    };
    let request = Request::Create {
        login,
        display_name,
        aliases: found.aliases.add.clone(),
        preflight: evidence,
    };
    let row = config.prepare(tx, row.as_ref(), &found, request, now)?;
    Ok(Step::Send(Box::new(row), Box::new(Observed::Absent)))
}

fn prepare_change(
    tx: &mut QueryServerWriteTransaction,
    config: &Config,
    row: &Assignment,
    found: Evaluation<'_>,
    read_at: u64,
    user: &Observed,
    sent_suspension: bool,
    operator_retry: bool,
) -> Result<Step, OperationError> {
    let user = match user {
        Observed::User(user) => Some(user),
        _ => None,
    };
    let mut row = row.clone();

    // A read can confirm a display name. Inactivity alone never identifies
    // who suspended the User, so record that observation independently.
    if let (Some(last), Some(user)) = (row.attempts.last(), user) {
        let applied = match &last.request {
            // A subsequent read does not prove who added an alias.
            Request::Create { .. } | Request::Suspend { .. } | Request::UpdateAliases { .. } => {
                false
            }
            Request::UpdateDisplayName { display_name, .. } => {
                user.display_name.as_ref() == Some(display_name)
            }
        };
        if applied && last.outcome == Outcome::Uncertain && row.inactive_observed_at.is_none() {
            let outcome = Outcome::Confirmed(user.clone());
            row = row.record(tx, last.correlation_id, read_at, outcome)?;
        }
    }

    // Persist what is wanted, even if it can't be sent.
    let desired = match (&found.eligibility, &found.action) {
        (Eligibility::ConfirmedRemoval, _) => Some(Desired::Suspended),
        (
            Eligibility::Assigned,
            Action::NoChange | Action::UpdateDisplayName | Action::UpdateAliases,
        ) => found.login.clone().map(|login| Desired::Present {
            login,
            display_name: found.create_display_name(),
            aliases: found.aliases.desired.clone(),
        }),
        _ => None,
    };
    if let Some(desired) = desired {
        // Without a User nothing can be sent again, and what is already confirmed stays so.
        row = row.revise(tx, desired, operator_retry && user.is_some())?;
    }

    if let Some(user) = user.filter(|_| {
        found.eligibility == Eligibility::Assigned
            && found.action == Action::NoChange
            && row.completed_revision != Some(row.revision)
    }) {
        if let Some(hold) = blocked(&row, read_at) {
            return Ok(held(hold));
        }
        config.observe_present(
            tx,
            &row,
            &found,
            LinkedRead {
                observed_at: read_at,
                user: user.clone(),
            },
            now_seconds(),
        )?;
    }

    if let Some(user) = user.filter(|_| {
        found.eligibility == Eligibility::ConfirmedRemoval
            && found.action == Action::NoChange
            && row.pending_suspension()
    }) {
        config.observe_inactive(
            tx,
            &row,
            &found,
            LinkedRead {
                observed_at: read_at,
                user: user.clone(),
            },
            now_seconds(),
        )?;
    }

    let (Some(user), true) = (
        user,
        matches!(
            found.action,
            Action::Suspend | Action::UpdateDisplayName | Action::UpdateAliases
        ),
    ) else {
        return Ok(match found.action {
            Action::PendingReinstatement => held(Hold::PendingReinstatement),
            Action::NoChange => Step::Done(Status::Settled),
            _ => held(Hold::Issues(found.issues)),
        });
    };
    if found.action == Action::UpdateAliases && found.aliases.metadata_only() {
        if matches!(blocked(&row, read_at), Some(Hold::AttemptOutstanding)) {
            return Ok(held(Hold::AttemptOutstanding));
        }
        row.reconcile_alias_ownership(tx, &found, user)?;
        return Ok(Step::Again);
    }
    if let (Action::UpdateDisplayName | Action::UpdateAliases, Some(etag), Some(last)) =
        (&found.action, &user.etag, row.attempts.last())
    {
        // The User changed after it was read, so the same change is a new request for the new
        // version. If a provider refuses its own current version, then this stays refused.
        let stale = matches!(&last.outcome, Outcome::Rejected { status, .. } if *status == PRECONDITION_FAILED)
            && matches!(&last.request, Request::UpdateDisplayName { etag: used, .. } | Request::UpdateAliases { etag: used, .. } if used != etag);
        if stale && last.revision == row.revision {
            row = row.revise(tx, row.desired.clone(), true)?;
        }
    }
    let now = now_seconds();
    // Re-read immediately after a lost response, but leave another PATCH
    // to the next scheduled pass so the worker's backoff still applies.
    let retry = found.action == Action::Suspend && !sent_suspension && row.can_repeat_suspension();
    if !retry {
        if let Some(hold) = blocked(&row, read_at) {
            return Ok(held(hold));
        }
    }

    let id = user.id.clone();
    let request = match (&found.action, found.display_name.as_deref()) {
        (Action::Suspend, _) => Request::Suspend {
            id,
            preflight: Some(LinkedRead {
                observed_at: read_at,
                user: user.clone(),
            }),
        },
        (Action::UpdateAliases, _) => Request::UpdateAliases {
            id,
            etag: match &user.etag {
                Some(tag) => tag.clone(),
                None => return Ok(held(Hold::NoVersion)),
            },
            add: found.aliases.add.clone(),
            remove: found.aliases.remove.clone(),
            before: user.aliases.clone(),
        },
        (Action::UpdateDisplayName, Some(display_name)) => Request::UpdateDisplayName {
            id,
            display_name: display_name.to_string(),
            etag: match &user.etag {
                Some(tag) => tag.clone(),
                None => return Ok(held(Hold::NoVersion)),
            },
        },
        _ => return Err(OperationError::InvalidState),
    };
    let row = config.prepare(tx, Some(&row), &found, request, now)?;
    Ok(Step::Send(
        Box::new(row),
        Box::new(Observed::User(user.clone())),
    ))
}
