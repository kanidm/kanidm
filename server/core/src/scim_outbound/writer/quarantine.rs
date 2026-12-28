//! Isolates a destination that fails as a whole, and finds out when it works again.
//!
//! The quarantine is in the replicated directory, so it also lasts through a restart and a
//! handover. [`Writer::check`] enforces it before every request.

use super::*;

pub(super) const UNAUTHORIZED: u16 = 401;
const FORBIDDEN: u16 = 403;
const REQUEST_TIMEOUT: u16 = 408;

/// Why a read failed, if that can apply to the whole destination.
pub(super) fn failure(error: &ReadError) -> Option<FailureReason> {
    match error {
        ReadError::NotSent => Some(FailureReason::Unreachable),
        ReadError::Interrupted => Some(FailureReason::Unavailable),
        ReadError::Status(error) => match error.status {
            UNAUTHORIZED => Some(FailureReason::CredentialRejected),
            FORBIDDEN | REQUEST_TIMEOUT | 500.. => Some(FailureReason::Unavailable),
            _ => None,
        },
        // The provider processed the request, even if the result can't be used.
        ReadError::Cached
        | ReadError::TooLarge
        | ReadError::Malformed
        | ReadError::FilterIgnored
        | ReadError::Inconsistent
        | ReadError::IncompleteAddresses => None,
    }
}

/// The held assignments whose User the provider no longer has. Only a complete inventory shows that
/// the others still have theirs. This list and that of all held assignments share one budget, so
/// there is none if both don't fit.
fn missing(held: &BTreeSet<Uuid>, report: &Report) -> Option<BTreeSet<Uuid>> {
    if !report.complete {
        return None;
    }
    let missing: BTreeSet<_> = held
        .iter()
        .filter(|id| {
            // It can also be deleted after the inventory was read.
            report.missing.contains(id)
                || matches!(
                    report.assignments.get(id),
                    Some(Status::Held(Hold::Issues(issues)))
                        if issues.contains(&Issue::MissingLinkedUser)
                )
        })
        .copied()
        .collect();
    ((held.len() + missing.len()) * UUID_BYTES <= DETAIL_BYTES).then_some(missing)
}

fn stopped_reason(stopped: &Stopped) -> Option<FailureReason> {
    match stopped {
        Stopped::CredentialRejected => Some(FailureReason::CredentialRejected),
        Stopped::Unreachable => Some(FailureReason::Unreachable),
        Stopped::Unavailable => Some(FailureReason::Unavailable),
        // The provider had no part in this.
        _ => None,
    }
}

impl Writer {
    /// Check the credential and connection with a read, even during a quarantine. This changes
    /// nothing at the provider.
    ///
    /// The caller must check the operator's authority over the credential. If this succeeds then
    /// the next pass can start.
    pub async fn check_destination(&self, destination: Uuid) -> Result<(), Stopped> {
        let _pass = self.lock(destination).await;
        self.check_now(destination).await?;
        self.server.scim_outbound_wake().notify_one();
        Ok(())
    }

    /// Return an error for as long as the destination must stay quarantined.
    pub(super) async fn end_quarantine(&self, destination: Uuid) -> Result<(), Stopped> {
        let mut tx = self.server.read().await?;
        let config = Config::read(&mut tx, destination)?;
        let health = Health::read(&mut tx, destination)?;
        drop(tx);
        match health.quarantine() {
            None => Ok(()),
            Some(quarantine) if quarantine.is_due(&config, now_seconds()) => {
                self.check_now(destination).await
            }
            Some(quarantine) => Err(Stopped::Quarantined(quarantine.next_check_at)),
        }
    }

    async fn check_now(&self, destination: Uuid) -> Result<(), Stopped> {
        let session = self.open(destination, Purpose::Check).await?;
        if let Err(stopped) = self.contact(&session).await {
            self.record_failure(destination, session.revision, &stopped)
                .await;
            return Err(stopped);
        }
        let mut tx = self.write().await?;
        let mut health = Health::read(&mut tx, destination)?;
        let config = Config::read(&mut tx, destination)?;
        self.check_config(&session, tx.scim_outbound_replica(), &config, &health)?;
        if health.quarantine().is_some() {
            info!(%destination, "The outbound SCIM destination answers again");
            health.answered();
            health.save(&mut tx, destination)?;
            tx.commit()?;
        }
        Ok(())
    }

    /// Whether the provider answers anything. A provider can fail to list Users, but still find a
    /// single one. That is enough for a suspension.
    pub(super) async fn contact(&self, session: &Session) -> Result<(), Stopped> {
        let mut tx = self.check(session).await?;
        let linked = Config::assignments(&mut tx, session.destination)?
            .values()
            .find_map(|row| ProviderId::new(row.link()?.provider_id));
        drop(tx);

        // Nothing has this identifier, so the answer is small.
        let id = session.destination.to_string();
        let lookup = session
            .client
            .lookup_checked(Query::ExternalId(&id), || async {
                self.check(session).await.map(drop)
            })
            .await?;
        let Err(error) = lookup.users else {
            return Ok(());
        };
        check_read(&error)?;
        if failure(&error) != Some(FailureReason::Unavailable) {
            return Ok(());
        }
        if let Some(linked) = linked {
            drop(self.check(session).await?);
            match session.client.read(&linked).await {
                Ok(found) => {
                    let found = found.map(|found| evidence::snapshot(&session.policy, &found));
                    return self.record_reactivations(session, found.as_slice()).await;
                }
                Err(error) if failure(&error).is_none() => return Ok(()),
                Err(error) => check_read(&error)?,
            }
        }
        Err(Stopped::Unavailable)
    }

    /// Record the result of a pass, for operators and for a quarantine. The caller must still hold
    /// the destination's lock.
    pub(super) async fn record_health(&self, destination: Uuid, report: &Report) {
        // A failed quarantine check already recorded its own observation.
        let Some(revision) = report.revision else {
            return;
        };
        self.save_health(destination, revision, Ok(report)).await;
    }

    /// The same for a request outside of a pass, if it failed. A success of only one request
    /// doesn't show that everything works.
    pub(super) async fn record_failure(
        &self,
        destination: Uuid,
        revision: Uuid,
        stopped: &Stopped,
    ) {
        if let Some(reason) = stopped_reason(stopped) {
            self.save_health(destination, revision, Err(reason)).await;
        }
    }

    async fn save_health(
        &self,
        destination: Uuid,
        revision: Uuid,
        result: Result<&Report, FailureReason>,
    ) {
        if let Err(err) = self.try_save_health(destination, revision, result).await {
            error!(%destination, ?err, "Failed to record the state of outbound SCIM");
        }
    }

    async fn try_save_health(
        &self,
        destination: Uuid,
        revision: Uuid,
        result: Result<&Report, FailureReason>,
    ) -> Result<(), Stopped> {
        let mut tx = self.write().await?;
        let config = Config::read(&mut tx, destination)?;
        // Observations belong to the session's committed configuration revision.
        if config.revision != revision {
            return Ok(());
        }
        let saved = Health::read(&mut tx, destination)?;
        // Another writer's records are not ours to change.
        self.designation(tx.scim_outbound_replica(), &config)?;

        let mut health = saved.clone();
        let now = now_seconds();
        if let Ok(report) = result {
            // Earlier reads can prove that evidence is incomplete, even if the pass later fails.
            // Only a complete pass can clear the last known unresolved count.
            if report.complete || report.unresolved != 0 {
                health.unresolved = report.unresolved;
            }
            if report.incomplete_addresses {
                health.note_incomplete_addresses(now);
            }
            if report.stopped.is_none() {
                let held = report
                    .assignments
                    .iter()
                    .filter_map(|(id, status)| (*status != Status::Settled).then_some(*id));
                health.held = held.clone().count();
                health.detail_revision = Some(revision);
                health.held_ids = ((!report.incomplete_read || !report.assignments.is_empty())
                    && health.held <= DETAIL_BYTES / HELD_ID_BYTES)
                    .then(|| held.collect());
                health.missing_ids = health
                    .held_ids
                    .as_ref()
                    .and_then(|held| missing(held, report));
                health.unlinked.clone_from(&report.unlinked);
                if report.incomplete_addresses {
                    health.fail(FailureReason::IncompleteAddresses, &config, now);
                } else if let Some(failure) = health.finish(report.complete, now) {
                    let failing_since = failure.first_at;
                    info!(%destination, failing_since, "An outbound SCIM destination recovered");
                }
            }
        }
        let failure_reason = match result {
            Ok(report) => report.stopped.as_ref().and_then(stopped_reason),
            Err(reason) => Some(reason),
        };
        if let Some(reason) = failure_reason {
            if health.fail(reason, &config, now) {
                error!(%destination, ?reason, "Quarantined an outbound SCIM destination");
            }
        }
        if health.differs(&saved) {
            health.save(&mut tx, destination)?;
            tx.commit()?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_users_are_only_reported_if_they_fit() {
        let most = DETAIL_BYTES / HELD_ID_BYTES;
        for (count, expected) in [(0, true), (1, true), (1500, true), (most, false)] {
            let held: BTreeSet<_> = (0..most).map(|_| Uuid::new_v4()).collect();
            let mut report = Report {
                complete: true,
                missing: held.iter().take(count).copied().collect(),
                ..Report::default()
            };
            // A settled assignment isn't held.
            report.missing.insert(Uuid::new_v4());
            let found = missing(&held, &report);
            assert_eq!(found.map(|ids| ids.len()), expected.then_some(count));
        }
    }
}
