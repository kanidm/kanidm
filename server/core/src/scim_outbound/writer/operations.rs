//! Only the writer owning the host-local record performs operator requests.
use super::*;
use kanidm_proto::scim_outbound::{
    CredentialTest, DestinationSummary, LocalActivation, Reply, Status as AdminStatus, WriterBlock,
};
#[cfg(test)]
use kanidmd_lib::prelude::Identity;
use kanidmd_lib::{
    idm::scim_outbound::{
        admin::{Dispatch, MutationResult, Operation},
        assignment_id,
    },
    idm::server::{IdmServer, IdmServerTransaction},
    prelude::ClientAuthInfo,
};
#[cfg(test)]
use std::{future::Future, pin::Pin};

#[cfg(test)]
type IdentityFuture = Pin<Box<dyn Future<Output = Result<Identity, OperationError>> + Send>>;
#[cfg(test)]
type BeforeWriteFuture = Pin<Box<dyn Future<Output = Result<(), OperationError>> + Send>>;

#[cfg(test)]
fn synthetic_identity<'a>(
    tx: &mut impl kanidmd_lib::prelude::QueryServerTransaction<'a>,
    original: Identity,
) -> Result<Identity, OperationError> {
    Ok(
        Identity::from_impersonate_entry_readwrite(tx.internal_search_uuid(original.get_uuid())?)
            .project_with_scope(original.access_scope()),
    )
}

enum Authentication {
    Authenticated {
        idms: Arc<IdmServer>,
        auth: ClientAuthInfo,
    },
    // Trusted synthetic fixtures only. Production always retains the original authentication.
    #[cfg(test)]
    #[allow(dead_code)] // Constructed by the library fixture, rather than core unit tests.
    Synthetic(Box<dyn Fn() -> IdentityFuture + Send + Sync>),
}

pub(super) struct Operator {
    pub(super) request: Dispatch,
    authentication: Authentication,
    #[cfg(test)]
    before_write: Option<Box<dyn Fn() -> BeforeWriteFuture + Send + Sync>>,
}

impl Operator {
    pub(super) async fn read<'a>(
        &'a self,
        _server: &'a QueryServer,
    ) -> Result<QueryServerReadTransaction<'a>, OperationError> {
        let (mut tx, ident) = match &self.authentication {
            Authentication::Authenticated { idms, auth } => {
                let mut tx = idms.proxy_read().await?;
                let ident =
                    tx.validate_client_auth_info_to_ident(auth.clone(), duration_from_epoch_now())?;
                (tx.qs_read, ident)
            }
            #[cfg(test)]
            Authentication::Synthetic(identity) => {
                let original = identity().await?;
                let mut tx = _server.read().await?;
                let ident = synthetic_identity(&mut tx, original)?;
                (tx, ident)
            }
        };
        self.request.check(&mut tx, &ident)?;
        Ok(tx)
    }

    pub(super) async fn write<'a>(
        &'a self,
        _server: &'a QueryServer,
    ) -> Result<QueryServerWriteTransaction<'a>, OperationError> {
        // Explicit phase seam: tests may pause or change state BEFORE acquiring the owning writer.
        #[cfg(test)]
        if let Some(before_write) = &self.before_write {
            before_write().await?;
        }
        let (mut tx, ident) = match &self.authentication {
            Authentication::Authenticated { idms, auth } => {
                let mut tx = idms.proxy_write(duration_from_epoch_now()).await?;
                // Time and the caller's session/scope/group entry must come from AFTER lock acquisition.
                let ident =
                    tx.validate_client_auth_info_to_ident(auth.clone(), duration_from_epoch_now())?;
                // Only outbound status records are modified. Authentication does not mutate proxy
                // caches; these writes cannot set the app/OAuth/client reload flags. As in try_drain,
                // retain the owning QS transaction and roll back the untouched proxy cache guards.
                (tx.qs_write, ident)
            }
            #[cfg(test)]
            Authentication::Synthetic(identity) => {
                let original = identity().await?;
                let mut tx = _server.write(duration_from_epoch_now()).await?;
                let ident = synthetic_identity(&mut tx, original)?;
                (tx, ident)
            }
        };
        self.request.check(&mut tx, &ident)?;
        tx.scim_outbound_status_only();
        Ok(tx)
    }
}

fn blocked(stopped: Stopped) -> Result<Reply, OperationError> {
    Ok(Reply::WriterBlocked(match stopped {
        Stopped::Disabled => WriterBlock::Disabled,
        Stopped::Paused | Stopped::NoCredential => WriterBlock::Paused,
        Stopped::NotActivated => WriterBlock::Inactive,
        Stopped::NotDesignated => WriterBlock::NotDesignated,
        Stopped::CredentialRejected => WriterBlock::CredentialRejected,
        Stopped::Changed => WriterBlock::Changed,
        Stopped::Storage(err) => return Err(err),
        Stopped::Drained | Stopped::RecoveryRequired | Stopped::Quarantined(_) => WriterBlock::Held,
        Stopped::Activation(ActivationError::Retired) => WriterBlock::Retired,
        Stopped::Unavailable
        | Stopped::ShuttingDown
        | Stopped::Activation(_)
        | Stopped::Unreachable
        | Stopped::Client(_) => WriterBlock::Unavailable,
    }))
}

impl Writer {
    /// Fail closed if this host cannot verify its current activation.
    pub(crate) fn local_activation(&self, destination: Uuid) -> Option<Designation> {
        self.activation.get(destination).ok().flatten()
    }

    pub(crate) fn local_status(&self, replica: Uuid, status: &mut AdminStatus) {
        status.local_replica = status.access.designate.then_some(replica);
        status.local_activation =
            self.activation_of(replica, status.destination, status.designation);
        if status.access.credential {
            status.last_credential_test = self.probes.lock().ok().and_then(|tests| {
                tests
                    .get(&status.destination)
                    .filter(|(revision, _)| *revision == status.revision)
                    .map(|(_, test)| *test)
            });
        }
    }

    pub(crate) fn local_summary(&self, replica: Uuid, summary: &mut DestinationSummary) {
        summary.local_activation =
            self.activation_of(replica, summary.destination, summary.designation);
    }

    fn activation_of(
        &self,
        replica: Uuid,
        destination: Uuid,
        designation: Option<Designation>,
    ) -> LocalActivation {
        match designation {
            Some(d) if d.replica == replica => match self.activation.get(destination) {
                Ok(Some(active)) if active == d => LocalActivation::Active,
                Ok(_) => LocalActivation::Inactive,
                Err(_) => LocalActivation::Unavailable,
            },
            _ => LocalActivation::NotDesignated,
        }
    }

    /// Called synchronously while the actor still holds the validated write transaction.
    pub(crate) fn local_change(&self, action: &MutationResult) -> Result<Reply, OperationError> {
        match *action {
            MutationResult::Activate {
                destination,
                designation,
            } => {
                if let Err(err) = self.activation.activate(destination, designation) {
                    return blocked(err.into());
                }
                self.server.scim_outbound_wake().notify_one();
                Ok(Reply::Activated)
            }
            MutationResult::Deactivate {
                destination,
                designation,
            } => {
                match self.activation.get(destination) {
                    Ok(Some(active)) if active == designation => {}
                    Ok(_) => return blocked(Stopped::NotActivated),
                    Err(err) => return blocked(err.into()),
                }
                if let Err(err) = self.deactivate(destination) {
                    return blocked(err);
                }
                Ok(Reply::Deactivated)
            }
            _ => Err(OperationError::InvalidState),
        }
    }

    /// The actor has just validated the caller, designation and revision under this write lock.
    /// Never wait for a pass here. It may itself need the write lock to record an outcome.
    pub(crate) fn try_drain(
        &self,
        destination: Uuid,
        mut tx: QueryServerWriteTransaction,
    ) -> Result<Reply, OperationError> {
        let Ok(_pass) = self.pass_lock(destination).try_lock_owned() else {
            return Ok(Reply::WriterBlocked(WriterBlock::Busy));
        };
        tx.scim_outbound_status_only();
        self.drain_locked(destination, tx)
            .map(|()| Reply::Drained)
            .or_else(blocked)
    }

    pub(crate) async fn dispatch_authenticated(
        &self,
        request: Dispatch,
        idms: Arc<IdmServer>,
        auth: ClientAuthInfo,
    ) -> Result<Reply, OperationError> {
        self.dispatch_operator(Operator {
            request,
            authentication: Authentication::Authenticated { idms, auth },
            #[cfg(test)]
            before_write: None,
        })
        .await
    }

    #[cfg(test)]
    #[allow(dead_code)] // Used when this writer is compiled into the library fixture.
    pub(crate) async fn dispatch<F, Fut>(
        &self,
        request: Dispatch,
        identity: F,
    ) -> Result<Reply, OperationError>
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Identity, OperationError>> + Send + 'static,
    {
        self.dispatch_operator(Operator {
            request,
            authentication: Authentication::Synthetic(Box::new(move || Box::pin(identity()))),
            before_write: None,
        })
        .await
    }

    #[cfg(test)]
    #[allow(dead_code)] // Used when this writer is compiled into the library fixture.
    pub(crate) async fn dispatch_before_write<F, Fut, B, BFut>(
        &self,
        request: Dispatch,
        identity: F,
        before_write: B,
    ) -> Result<Reply, OperationError>
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Identity, OperationError>> + Send + 'static,
        B: Fn() -> BFut + Send + Sync + 'static,
        BFut: Future<Output = Result<(), OperationError>> + Send + 'static,
    {
        self.dispatch_operator(Operator {
            request,
            authentication: Authentication::Synthetic(Box::new(move || Box::pin(identity()))),
            before_write: Some(Box::new(move || Box::pin(before_write()))),
        })
        .await
    }

    #[cfg(test)]
    #[allow(dead_code)] // Used when this writer is compiled into the library fixture.
    pub(crate) async fn dispatch_authenticated_before_write<B, BFut>(
        &self,
        request: Dispatch,
        idms: Arc<IdmServer>,
        auth: ClientAuthInfo,
        before_write: B,
    ) -> Result<Reply, OperationError>
    where
        B: Fn() -> BFut + Send + Sync + 'static,
        BFut: Future<Output = Result<(), OperationError>> + Send + 'static,
    {
        self.dispatch_operator(Operator {
            request,
            authentication: Authentication::Authenticated { idms, auth },
            before_write: Some(Box::new(move || Box::pin(before_write()))),
        })
        .await
    }

    async fn dispatch_operator(&self, operator: Operator) -> Result<Reply, OperationError> {
        let request = operator.request.clone();
        // A manual request must not queue behind a pass using old authority.
        let Ok(_pass) = self.pass_lock(request.destination).try_lock_owned() else {
            return Ok(Reply::WriterBlocked(WriterBlock::Busy));
        };
        let result = self.operate(operator).await;
        if let (Operation::Retry { .. }, Err(stopped)) = (request.operation, &result) {
            self.record_failure(request.destination, request.revision, stopped)
                .await;
        }
        result.or_else(blocked)
    }

    async fn operate(&self, operator: Operator) -> Result<Reply, Stopped> {
        let request = operator.request.clone();
        // Opening a new generation can itself persist a readiness record.
        drop(operator.read(&self.server).await?);
        let mut session = self
            .open(
                request.destination,
                match request.operation {
                    Operation::TestCredential => Purpose::Check,
                    Operation::Retry { .. }
                    | Operation::ReviewRecovery { .. }
                    | Operation::FinishRecovery { .. } => Purpose::Reconcile,
                },
            )
            .await?;
        if session.revision != request.revision {
            return Err(Stopped::Changed);
        }
        session.operator = Some(operator);
        drop(self.check(&session).await?);
        match request.operation {
            Operation::TestCredential => {
                let result = session.client.probe().await;
                // A credential rotation or loss of authority during the probe
                // must not quarantine or clear the replacement configuration.
                let mut tx = self.write_session(&session).await?;
                let config = Config::read(&mut tx, request.destination)?;
                let mut health = Health::read(&mut tx, request.destination)?;
                self.check_config(&session, tx.scim_outbound_replica(), &config, &health)?;
                let changed = match &result {
                    Ok(()) if health.quarantine().is_some() => {
                        health.answered();
                        true
                    }
                    Err(error) => quarantine::failure(error).is_some_and(|reason| {
                        health.fail(reason, &config, now_seconds());
                        true
                    }),
                    _ => false,
                };
                if changed {
                    health.save(&mut tx, request.destination)?;
                    tx.commit()?;
                    self.server.scim_outbound_wake().notify_one();
                }
                if let Ok(mut probes) = self.probes.lock() {
                    let test = CredentialTest {
                        at: now_seconds(),
                        verified: result.is_ok(),
                    };
                    probes.insert(request.destination, (request.revision, test));
                }
                match result {
                    Ok(()) => Ok(Reply::CredentialVerified),
                    Err(err) => {
                        check_read(&err)?;
                        Ok(Reply::WriterBlocked(WriterBlock::Unavailable))
                    }
                }
            }
            Operation::ReviewRecovery { .. } => {
                let (review, _) = self.review_managed(&session).await?;
                Ok(Reply::RecoveryReview(review))
            }
            Operation::FinishRecovery { ref review } => {
                let (current, inventory) = self.review_managed(&session).await?;
                if current.as_ref() != Some(review) {
                    self.record_reactivations(&session, &inventory).await?;
                    return Err(Stopped::Changed);
                }
                let mut tx = self.write_session(&session).await?;
                let mut snapshot = Snapshot::read(&mut tx, request.destination)?;
                self.check_config(
                    &session,
                    tx.scim_outbound_replica(),
                    &snapshot.config,
                    &snapshot.health,
                )?;
                if self
                    .managed_review(&mut tx, &snapshot, &inventory)?
                    .as_ref()
                    != Some(review)
                {
                    if snapshot.record_reactivations(&mut tx, &inventory)? {
                        tx.commit()?;
                    }
                    return Err(Stopped::Changed);
                }
                snapshot.record_reactivations(&mut tx, &inventory)?;
                snapshot.health.begin(review.generation);
                snapshot.health.save(&mut tx, request.destination)?;
                tx.commit()?;
                self.server.scim_outbound_wake().notify_one();
                Ok(Reply::RecoveryFinished)
            }
            Operation::Retry { person, rule } => {
                // Evaluate all claims, but only settle the requested assignment. A
                // suspension must not depend on an inventory being available.
                let id = assignment_id(request.destination, person, rule);
                let snapshot =
                    Snapshot::read(&mut self.check(&session).await?, request.destination)?;
                session.retry_after = snapshot
                    .assignments
                    .get(&id)
                    .filter(|row| {
                        matches!(super::blocked(row, now_seconds()), Some(Hold::Refused(_)))
                    })
                    .and_then(|row| row.attempts.last())
                    .map(|attempt| attempt.correlation_id);
                let eligibility =
                    snapshot.evaluate(snapshot.read_at, &BTreeMap::new(), None, |mut all| {
                        all.remove(&id).map(|found| found.eligibility)
                    });
                let suspended = snapshot
                    .assignments
                    .get(&id)
                    .is_some_and(|row| row.suspension_confirmed(&snapshot.config.endpoint));
                let result = match eligibility {
                    Some(Eligibility::Assigned) => self.settle_with_inventory(&session, id).await,
                    Some(Eligibility::ConfirmedRemoval) => {
                        match self.settle(&session, id, None).await {
                            // Only an inventory can show that a suspended User was deleted.
                            Ok(Status::Held(Hold::Issues(issues)))
                                if suspended && issues == [Issue::MissingLinkedUser] =>
                            {
                                self.settle_with_inventory(&session, id).await
                            }
                            result => result,
                        }
                    }
                    _ => return Ok(Reply::WriterBlocked(WriterBlock::Held)),
                };
                let recorded = if session.read_failures().incomplete_addresses
                    && !matches!(
                        &result,
                        Err(Stopped::CredentialRejected
                            | Stopped::Unreachable
                            | Stopped::Unavailable)
                    ) {
                    self.record_retry_address_failure(&session).await
                } else if result.is_ok() {
                    self.forget_missing(&session).await
                } else {
                    Ok(())
                };
                let status = result?;
                recorded?;
                Ok(match status {
                    Status::Settled => Reply::Reconciled,
                    Status::Held(_) => Reply::WriterBlocked(WriterBlock::Held),
                })
            }
        }
    }

    /// A retry can find another state of a User than the last pass. Only the next one can tell again
    /// which of them are missing.
    async fn forget_missing(&self, session: &Session) -> Result<(), Stopped> {
        let mut tx = self.check(session).await?;
        if Health::read(&mut tx, session.destination)?
            .missing_ids
            .is_none()
        {
            return Ok(());
        }
        drop(tx);
        let mut tx = self.write_session(session).await?;
        let mut health = Health::read(&mut tx, session.destination)?;
        health.missing_ids = None;
        health.save(&mut tx, session.destination)?;
        tx.commit()?;
        Ok(())
    }

    async fn settle_with_inventory(&self, session: &Session, id: Uuid) -> Result<Status, Stopped> {
        let inventory = session
            .client
            .lookup_checked(Query::All, || async { self.check(session).await.map(drop) })
            .await?;
        if let Err(error) = &inventory.users {
            session.read_failed(error)?;
        }
        let inventory = evidence::users(&session.policy, &inventory);
        self.record_reactivations(session, inventory.as_deref().unwrap_or_default())
            .await?;
        self.settle(session, id, inventory.as_deref()).await
    }

    async fn record_retry_address_failure(&self, session: &Session) -> Result<(), Stopped> {
        let mut tx = self.write_session(session).await?;
        let config = Config::read(&mut tx, session.destination)?;
        let saved = Health::read(&mut tx, session.destination)?;
        self.check_config(session, tx.scim_outbound_replica(), &config, &saved)?;

        // A targeted retry has no new destination-wide counts or details, and cannot establish
        // that an existing provider-wide failure has ended.
        if saved
            .failure
            .as_ref()
            .is_some_and(|failure| failure.reason != FailureReason::IncompleteAddresses)
        {
            return Ok(());
        }
        let mut health = saved.clone();
        health.missing_ids = None;
        health.fail(FailureReason::IncompleteAddresses, &config, now_seconds());
        if health.differs(&saved) {
            health.save(&mut tx, session.destination)?;
            tx.commit()?;
        }
        Ok(())
    }
}
