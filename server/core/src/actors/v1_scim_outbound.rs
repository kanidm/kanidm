//! Outbound provisioning uses regular user authentication, never inbound
//! synchronisation tokens. Validate again on apply, in the write transaction.
use super::{QueryServerReadV1, QueryServerWriteV1};
use kanidm_proto::scim_outbound::{Command, Destinations, Mutation, Query, Reply};
use kanidmd_lib::{
    idm::{
        scim_outbound::admin::{self, MutationResult},
        server::IdmServerTransaction,
    },
    prelude::*,
};

impl QueryServerReadV1 {
    #[instrument(level = "info", skip_all, fields(uuid = ?eventid))]
    pub async fn outbound_list(
        &self,
        auth: ClientAuthInfo,
        eventid: Uuid,
    ) -> Result<Destinations, OperationError> {
        let mut tx = self.idms.proxy_read().await?;
        let ident = tx.validate_client_auth_info_to_ident(auth, duration_from_epoch_now())?;
        let mut list = admin::catalog::list(&mut tx.qs_read, &ident)?;
        if let Some(writer) = &self.outbound_writer {
            let replica = tx.qs_read.scim_outbound_replica();
            for summary in &mut list.destinations {
                writer.local_summary(replica, summary);
            }
        }
        Ok(list)
    }

    #[instrument(level = "info", skip_all, fields(uuid = ?eventid))]
    pub async fn outbound_query(
        &self,
        auth: ClientAuthInfo,
        eventid: Uuid,
        destination: Uuid,
        query: Query,
    ) -> Result<Reply, OperationError> {
        let mut tx = self.idms.proxy_read().await?;
        let now = duration_from_epoch_now();
        let ident = tx.validate_client_auth_info_to_ident(auth, now)?;
        let mut reply = admin::query(&mut tx.qs_read, &ident, destination, query, now)?;
        if let (Reply::Status(status), Some(writer)) = (&mut reply, &self.outbound_writer) {
            writer.local_status(tx.qs_read.scim_outbound_replica(), status);
        }
        Ok(reply)
    }
}

impl QueryServerWriteV1 {
    #[instrument(level = "info", skip_all, fields(uuid = ?eventid))]
    pub async fn outbound_mutate(
        &self,
        auth: ClientAuthInfo,
        eventid: Uuid,
        request: Mutation,
    ) -> Result<Reply, OperationError> {
        let destination = request.destination;
        let generation = match &request.command {
            Command::Enable { generation, .. }
            | Command::Activate { generation, .. }
            | Command::Deactivate { generation, .. }
            | Command::Drain { generation, .. }
            | Command::ReviewRecovery { generation, .. } => Some(*generation),
            Command::FinishRecovery { review, .. } => Some(review.generation),
            _ => None,
        };
        let operation = match &request.command {
            Command::Create { .. } => "create",
            Command::RenameDestination { .. } => "rename_destination",
            Command::Apply { .. } => "apply",
            Command::ApplyAllowedDomains { .. } => "apply_allowed_domains",
            Command::Reapprove { .. } => "reapprove",
            Command::Endpoint { .. } => "endpoint",
            Command::Designate { .. } => "designate",
            Command::SetCredential { .. } => "set_credential",
            Command::ClearCredential { .. } => "clear_credential",
            Command::Enable { .. } => "enable",
            Command::Activate { .. } => "activate",
            Command::Deactivate { .. } => "deactivate",
            Command::Drain { .. } => "drain",
            Command::ReviewRecovery { .. } => "review_recovery",
            Command::FinishRecovery { .. } => "finish_recovery",
            Command::Pause { .. } => "pause",
            Command::Resume { .. } => "resume",
            Command::TestCredential { .. } => "test_credential",
            Command::Retry { .. } => "retry",
        };
        enum Outcome {
            Complete(Box<Reply>),
            Dispatch(admin::Dispatch),
        }
        let complete = |reply| Outcome::Complete(Box::new(reply));
        let (actor, outcome) = {
            let mut tx = self.idms.proxy_write(duration_from_epoch_now()).await?;
            let ident =
                tx.validate_client_auth_info_to_ident(auth.clone(), duration_from_epoch_now())?;
            let action = admin::mutate(&mut tx.qs_write, &ident, request, |id| {
                self.outbound_writer.as_ref()?.local_activation(id)
            });
            let outcome = action.and_then(|action| match action {
                MutationResult::Applied {
                    destination,
                    revision,
                } => {
                    tx.commit()?;
                    Ok(complete(Reply::Applied {
                        destination,
                        revision,
                    }))
                }
                MutationResult::Dispatch(request) => Ok(Outcome::Dispatch(request)),
                // Keep the validated transaction through the status-only commit.
                MutationResult::Drain { destination } => match &self.outbound_writer {
                    Some(writer) => writer.try_drain(destination, tx.qs_write).map(complete),
                    None => Ok(complete(Reply::WriterUnavailable)),
                },
                // The write lock serialises local changes with redesignation and refresh.
                local => match &self.outbound_writer {
                    Some(writer) => writer.local_change(&local).map(complete),
                    None => Ok(complete(Reply::WriterUnavailable)),
                },
            });
            (ident.get_uuid(), outcome)
        };
        let result = match (outcome, &self.outbound_writer) {
            (Err(err), _) => Err(err),
            (Ok(Outcome::Complete(reply)), _) => Ok(*reply),
            (Ok(Outcome::Dispatch(_)), None) => Ok(Reply::WriterUnavailable),
            (Ok(Outcome::Dispatch(request)), Some(writer)) => {
                // Retain the original authentication; the writer validates it inside each
                // owning read/write transaction, after acquisition and any wait.
                writer
                    .dispatch_authenticated(request, self.idms.clone(), auth)
                    .await
            }
        };
        match &result {
            Ok(Reply::Applied {
                destination,
                revision,
            }) => {
                security_info!(%actor, %destination, operation, %revision, ?generation, "Outbound SCIM committed");
            }
            Ok(Reply::RecoveryReview(Some(review))) => {
                security_info!(%actor, destination = %review.destination, operation,
                    revision = %review.revision, generation = %review.generation,
                    unresolved = review.unresolved, "Outbound SCIM recovery reviewed");
            }
            Ok(Reply::WriterBlocked(reason)) => {
                security_info!(%actor, ?destination, operation, ?generation, ?reason, "Outbound SCIM blocked")
            }
            Ok(Reply::WriterUnavailable) => {
                security_info!(%actor, ?destination, operation, "Outbound SCIM unavailable")
            }
            Ok(_) => {
                security_info!(%actor, ?destination, operation, ?generation, "Outbound SCIM operation completed")
            }
            Err(_) => {
                security_info!(%actor, ?destination, operation, ?generation, "Outbound SCIM rejected")
            }
        }
        result
    }
}
