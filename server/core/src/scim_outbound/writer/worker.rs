//! Decides when to reconcile each destination. One that is slow or fails doesn't delay the others.

use super::*;
use futures::stream::{FuturesUnordered, StreamExt};
use std::{future::Future, pin::Pin};
use tokio::time::MissedTickBehavior;

/// How long to collect changes before the next pass.
const COALESCE: Duration = Duration::from_secs(2);
const FULL_SCAN: Duration = Duration::from_secs(3600);
const FIRST_RETRY: Duration = Duration::from_secs(30);
const MAX_RETRY: Duration = Duration::from_secs(600);
/// How often to report that the worker runs, even without work.
const HEARTBEAT: Duration = Duration::from_secs(60);
/// How long a shutdown waits for requests in flight. This is longer than the client's timeout, so
/// their outcomes can still be recorded.
const SHUTDOWN: Duration = Duration::from_secs(15);

/// The state of this host's worker, for monitoring. Times are seconds since the epoch. It contains
/// no logins, names or provider responses.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Monitor {
    /// This is at most about a minute old while the worker runs, with or without work.
    pub heartbeat_at: Option<u64>,
    pub destinations: BTreeMap<Uuid, DestinationMonitor>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct DestinationMonitor {
    /// When the pass that currently runs was started.
    pub running_since: Option<u64>,
    pub next_pass_at: u64,
    /// When the last pass finished, whatever its result.
    pub finished_at: Option<u64>,
    /// The last pass ended early because of an error, a quarantine or a missing activation.
    pub stopped: bool,
    pub quarantined: bool,
    pub settled: usize,
    pub held: usize,
    pub unresolved: usize,
}

/// A check clears quarantine while preserving its failure streak. Matching the streak and
/// an equal or later failure count rejects older loads while allowing repeated operator checks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct CheckState {
    failure: Option<(u64, u64, u32)>,
    quarantined: bool,
}

impl CheckState {
    pub(super) fn from_health(health: &Health) -> Self {
        Self {
            failure: health
                .failure
                .as_ref()
                .map(|failure| (failure.first_at, failure.last_at, failure.count)),
            quarantined: health.quarantine().is_some(),
        }
    }
}

/// When to reconcile a destination next.
struct Plan {
    revision: Uuid,
    failures: u32,
    at: Duration,
    /// The whole destination failed, so commits don't cause another pass before `at`.
    blocked: bool,
    checked: CheckState,
    running: bool,
    /// Something was committed during the pass that currently runs.
    again: bool,
    /// So was a new configuration, which could solve a problem.
    changed: bool,
}

enum Finished {
    Load(Result<Vec<(Uuid, Uuid, CheckState)>, Stopped>),
    Pass(Uuid, Report),
}

type Job<'a> = Pin<Box<dyn Future<Output = Finished> + Send + 'a>>;

impl Plan {
    fn new(revision: Uuid, now: Duration) -> Self {
        Plan {
            revision,
            failures: 0,
            at: now,
            blocked: false,
            checked: CheckState::default(),
            running: false,
            again: false,
            changed: false,
        }
    }

    /// Something was committed, or the hourly scan is due.
    fn wake(&mut self, revision: Uuid, checked: CheckState, now: Duration) {
        // A new configuration, such as another credential, could solve the problem.
        let changed = self.revision != revision;
        let same_or_later = match (self.checked.failure, checked.failure) {
            (Some((first, _, seen)), Some((current_first, _, count))) => {
                first == current_first && count >= seen
            }
            _ => false,
        };
        let verified = self.checked.quarantined && !checked.quarantined && same_or_later;
        if changed || verified {
            self.revision = revision;
            self.failures = 0;
            self.blocked = false;
            self.changed = self.running;
        }
        if changed || verified || checked.quarantined {
            self.checked = checked;
        }
        if self.running {
            self.again = true;
        } else if !self.blocked {
            self.at = now;
        }
    }

    fn finish(&mut self, report: &Report, now: Duration) {
        self.running = false;
        self.blocked = false;
        self.checked = report.checked;
        let mut next = now + FULL_SCAN;
        // The person is still valid during the second that they expire.
        if let Some(change) = report.next_change {
            next = next.min(change + Duration::from_secs(1));
        }
        let mut uncertain = report.incomplete_read;
        for status in report.assignments.values() {
            match status {
                Status::Held(Hold::RateLimited(until)) => {
                    next = next.min(Duration::from_secs(*until));
                }
                Status::Held(Hold::AttemptOutstanding | Hold::Unsettled | Hold::Storage(_)) => {
                    uncertain = true;
                }
                _ => {}
            }
        }

        let retry_at = report.read_retry_at.map(|until| until.min(now + FULL_SCAN));
        let deferred = retry_at.is_some_and(|until| until > now);
        let changed = std::mem::take(&mut self.changed);
        let failed = report.stopped.as_ref().is_some_and(Stopped::is_transient);
        if let Some(Stopped::Quarantined(until)) = report.stopped {
            self.blocked = !changed;
            next = Duration::from_secs(until);
        } else if failed || uncertain {
            let delay = FIRST_RETRY
                .saturating_mul(1 << self.failures.min(16))
                .min(MAX_RETRY);
            self.failures = self.failures.saturating_add(1);
            self.blocked = (failed || deferred) && !changed;
            next = next.min(now + delay);
        } else {
            self.failures = 0;
        }
        if let Some(until) = retry_at {
            next = next.max(until);
        }
        if std::mem::take(&mut self.again) && !self.blocked {
            next = now;
        }
        self.at = next.max(now);
    }
}

impl Writer {
    #[cfg(test)]
    #[allow(dead_code)] // Exercised by the library's TLS operation tests.
    pub(crate) fn stop_requests(&self) {
        self.shutting_down.store(true, Ordering::Relaxed);
    }

    pub fn monitor(&self) -> Monitor {
        self.monitor
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn update_monitor(&self, update: impl FnOnce(&mut Monitor)) {
        update(&mut self.monitor.lock().unwrap_or_else(PoisonError::into_inner));
    }

    /// Reconcile all destinations now, after commits, and at least every hour.
    ///
    /// Once `shutdown` is ready, this sends nothing more and waits a short time for requests in
    /// flight. If their outcomes are lost anyway, they are uncertain after a restart.
    pub async fn run(&self, shutdown: impl Future<Output = ()>) {
        self.shutting_down.store(false, Ordering::Relaxed);
        let wake = self.server.scim_outbound_wake();
        let mut heartbeat = tokio::time::interval(HEARTBEAT);
        heartbeat.set_missed_tick_behavior(MissedTickBehavior::Delay);
        tokio::pin!(shutdown);

        let mut jobs: FuturesUnordered<Job<'_>> = FuturesUnordered::new();
        let mut plans: BTreeMap<Uuid, Plan> = BTreeMap::new();
        let mut load_at = Duration::ZERO;
        let mut loading = false;
        loop {
            // Every transaction is part of a job. If this loop waited for one itself, then a job
            // could be the one that has to finish first.
            let now = duration_from_epoch_now();
            if !loading && load_at <= now {
                loading = true;
                load_at = now + FULL_SCAN;
                jobs.push(Box::pin(async {
                    Finished::Load(self.configurations().await)
                }));
            }
            for (destination, plan) in &mut plans {
                if !plan.running && plan.at <= now {
                    plan.running = true;
                    plan.again = false;
                    let destination = *destination;
                    self.update_monitor(|monitor| {
                        monitor
                            .destinations
                            .entry(destination)
                            .or_default()
                            .running_since = Some(now.as_secs());
                    });
                    jobs.push(Box::pin(async move {
                        Finished::Pass(destination, self.reconcile(destination).await)
                    }));
                }
            }
            let next = plans
                .values()
                .filter(|plan| !plan.running)
                .map(|plan| plan.at)
                .chain((!loading).then_some(load_at))
                .min()
                .unwrap_or(now + FULL_SCAN);

            tokio::select! {
                () = &mut shutdown => break,
                Some(finished) = jobs.next(), if !jobs.is_empty() => match finished {
                    Finished::Load(found) => {
                        loading = false;
                        self.loaded(found, &mut plans, &mut load_at);
                    }
                    Finished::Pass(destination, report) => {
                        self.passed(destination, &report, &mut plans);
                    }
                },
                () = wake.notified() => {
                    load_at = load_at.min(duration_from_epoch_now() + COALESCE);
                }
                _ = heartbeat.tick() => self.beat(),
                () = tokio::time::sleep(next.saturating_sub(now)) => {}
            }
        }

        self.shutting_down.store(true, Ordering::Relaxed);
        let finish = async { while jobs.next().await.is_some() {} };
        if tokio::time::timeout(SHUTDOWN, finish).await.is_err() {
            warn!("Stopped outbound SCIM before all of its requests finished");
        }
        self.update_monitor(|monitor| *monitor = Monitor::default());
        info!("Stopped outbound SCIM");
    }

    fn loaded(
        &self,
        found: Result<Vec<(Uuid, Uuid, CheckState)>, Stopped>,
        plans: &mut BTreeMap<Uuid, Plan>,
        load_at: &mut Duration,
    ) {
        let now = duration_from_epoch_now();
        let found = match found {
            Ok(found) => found,
            Err(stopped) => {
                error!(?stopped, "Unable to read outbound SCIM destinations");
                *load_at = (*load_at).min(now + FIRST_RETRY);
                return;
            }
        };
        let known: BTreeSet<_> = found.iter().map(|(id, _, _)| *id).collect();
        plans.retain(|id, plan| plan.running || known.contains(id));
        for (id, revision, checked) in found {
            plans
                .entry(id)
                .or_insert_with(|| Plan::new(revision, now))
                .wake(revision, checked, now);
        }
        self.update_monitor(|monitor| {
            monitor.destinations.retain(|id, _| plans.contains_key(id));
        });
    }

    fn passed(&self, destination: Uuid, report: &Report, plans: &mut BTreeMap<Uuid, Plan>) {
        let now = duration_from_epoch_now();
        let mut next_pass_at = now;
        if let Some(plan) = plans.get_mut(&destination) {
            plan.finish(report, now);
            next_pass_at = plan.at;
        }
        let settled = report
            .assignments
            .values()
            .filter(|status| **status == Status::Settled)
            .count();
        let state = DestinationMonitor {
            running_since: None,
            next_pass_at: next_pass_at.as_secs(),
            finished_at: Some(now.as_secs()),
            stopped: report.stopped.is_some(),
            quarantined: matches!(report.stopped, Some(Stopped::Quarantined(_))),
            settled,
            held: report.assignments.len() - settled,
            unresolved: report.unresolved,
        };
        info!(
            %destination,
            stopped = ?report.stopped,
            settled = state.settled,
            held = state.held,
            unresolved = state.unresolved,
            next_pass_at = state.next_pass_at,
            "Reconciled outbound SCIM"
        );
        self.update_monitor(|monitor| {
            monitor.destinations.insert(destination, state);
        });
    }

    /// Without this, a stopped worker would look the same as one without work.
    fn beat(&self) {
        self.update_monitor(|monitor| {
            monitor.heartbeat_at = Some(now_seconds());
            let count = |matches: fn(&DestinationMonitor) -> bool| {
                let destinations = monitor.destinations.values();
                destinations.filter(|state| matches(state)).count()
            };
            info!(
                destinations = monitor.destinations.len(),
                running = count(|state| state.running_since.is_some()),
                stopped = count(|state| state.stopped),
                quarantined = count(|state| state.quarantined),
                "Outbound SCIM heartbeat"
            );
        });
    }

    async fn configurations(&self) -> Result<Vec<(Uuid, Uuid, CheckState)>, Stopped> {
        self.finish_restore().await?;
        let mut tx = self.server.read().await?;
        let mut found = Vec::new();
        for destination in destinations(&mut tx)? {
            // One damaged destination must not stop the others.
            let configuration = Config::read(&mut tx, destination).and_then(|config| {
                Health::read(&mut tx, destination).map(|health| {
                    (
                        destination,
                        config.revision,
                        CheckState::from_health(&health),
                    )
                })
            });
            match configuration {
                Ok(configuration) => found.push(configuration),
                Err(err) => error!(%destination, ?err, "Invalid outbound SCIM destination"),
            }
        }
        Ok(found)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: Duration = Duration::from_secs(10_000);

    fn stopped(stopped: Stopped) -> Report {
        Report {
            stopped: Some(stopped),
            ..Report::default()
        }
    }

    #[test]
    fn failures_wait_longer_until_the_configuration_changes() {
        let revision = Uuid::new_v4();
        let mut plan = Plan::new(revision, NOW);
        for delay in [30, 60, 120, 240, 480, 600, 600] {
            plan.finish(&stopped(Stopped::Unreachable), NOW);
            assert_eq!(plan.at, NOW + Duration::from_secs(delay));
            // A commit doesn't shorten this.
            plan.wake(revision, CheckState::default(), NOW);
            assert_eq!(plan.at, NOW + Duration::from_secs(delay));
        }
        plan.wake(Uuid::new_v4(), CheckState::default(), NOW);
        assert_eq!(plan.at, NOW);

        plan.finish(&stopped(Stopped::Quarantined(10_500)), NOW);
        plan.wake(plan.revision, plan.checked, NOW);
        assert_eq!(plan.at, Duration::from_secs(10_500));

        // Nothing is wrong with the destination, so an activation can continue at once.
        plan.finish(&stopped(Stopped::NotActivated), NOW);
        assert_eq!(plan.at, NOW + FULL_SCAN);
        plan.wake(plan.revision, plan.checked, NOW);
        assert_eq!(plan.at, NOW);
    }

    #[test]
    fn changes_during_a_pass_cause_another_one() {
        let revision = Uuid::new_v4();
        let mut plan = Plan::new(revision, NOW);
        plan.running = true;
        plan.wake(revision, CheckState::default(), NOW);
        plan.finish(&Report::default(), NOW);
        assert_eq!(plan.at, NOW);
        plan.finish(&Report::default(), NOW);
        assert_eq!(plan.at, NOW + FULL_SCAN);

        // After a failure, only a new configuration is a reason not to wait.
        for (next, delay) in [(revision, FIRST_RETRY), (Uuid::new_v4(), Duration::ZERO)] {
            plan.running = true;
            plan.wake(next, CheckState::default(), NOW);
            plan.finish(&stopped(Stopped::Unreachable), NOW);
            assert_eq!(plan.at, NOW + delay);
        }

        plan.finish(
            &Report {
                next_change: Some(NOW + Duration::from_secs(5)),
                ..Report::default()
            },
            NOW,
        );
        assert_eq!(plan.at, NOW + Duration::from_secs(6));
    }

    #[test]
    fn incomplete_reads_back_off_but_permit_commits_without_a_provider_deadline() {
        let revision = Uuid::new_v4();
        let mut plan = Plan::new(revision, NOW);
        let mut report = Report {
            incomplete_read: true,
            ..Report::default()
        };
        plan.finish(&report, NOW);
        assert_eq!(plan.at, NOW + FIRST_RETRY);
        plan.wake(revision, CheckState::default(), NOW);
        assert_eq!(plan.at, NOW);
        report.read_retry_at = Some(NOW + Duration::from_secs(120));
        plan.finish(&report, NOW);
        assert_eq!(plan.at, NOW + Duration::from_secs(120));
        plan.wake(revision, CheckState::default(), NOW);
        assert_eq!(plan.at, NOW + Duration::from_secs(120));
        report.read_retry_at = Some(NOW + Duration::from_secs(604_800));
        plan.finish(&report, NOW);
        assert_eq!(plan.at, NOW + FULL_SCAN);
        plan.wake(revision, CheckState::default(), NOW);
        assert_eq!(plan.at, NOW + FULL_SCAN);
        plan.finish(&Report::default(), NOW);
        assert_eq!(plan.failures, 0);
        assert_eq!(plan.at, NOW + FULL_SCAN);
    }

    #[test]
    fn only_verified_quarantine_clear_unblocks_same_revision() {
        let revision = Uuid::new_v4();
        let mut plan = Plan::new(revision, NOW);
        let report = Report {
            checked: CheckState {
                failure: Some((1, 2, 3)),
                quarantined: true,
            },
            ..stopped(Stopped::CredentialRejected)
        };
        plan.finish(&report, NOW);
        plan.wake(revision, report.checked, NOW);
        assert_eq!(plan.at, NOW + FIRST_RETRY);
        assert!(plan.blocked);
        // An older load cannot be mistaken for the check that cleared this failure.
        plan.wake(revision, CheckState::default(), NOW);
        assert_eq!(plan.at, NOW + FIRST_RETRY);
        plan.wake(
            revision,
            CheckState {
                failure: Some((1, 1, 2)),
                quarantined: false,
            },
            NOW,
        );
        assert_eq!(plan.at, NOW + FIRST_RETRY);
        plan.wake(
            revision,
            CheckState {
                failure: Some((2, 5, 4)),
                quarantined: false,
            },
            NOW,
        );
        assert_eq!(plan.at, NOW + FIRST_RETRY);
        plan.wake(
            revision,
            CheckState {
                failure: Some((1, 5, 4)),
                quarantined: false,
            },
            NOW,
        );
        assert_eq!(plan.at, NOW);
        assert!(!plan.blocked);

        // The first successful check preserves the failure count as well.
        let mut first_check = Plan::new(revision, NOW);
        first_check.finish(&report, NOW);
        first_check.wake(
            revision,
            CheckState {
                quarantined: false,
                ..report.checked
            },
            NOW,
        );
        assert_eq!(first_check.at, NOW);
        assert!(!first_check.blocked);
    }

    #[test]
    fn read_retry_after_is_preserved_as_a_deadline() {
        let credential = Credential::bind(
            url::Url::parse("https://localhost/scim/v2").unwrap(),
            "synthetic-token",
        )
        .unwrap();
        let session = Session {
            destination: Uuid::new_v4(),
            revision: Uuid::new_v4(),
            client: ScimClient::new(credential, TrustedCas::System).unwrap(),
            policy: AddressPolicy::default(),
            operator: None,
            retry_after: None,
            purpose: Purpose::Reconcile,
            reads: Mutex::default(),
        };
        let before = duration_from_epoch_now();
        session
            .read_failed(&ReadError::Status(super::super::super::ErrorResponse {
                status: 429,
                scim_type: None,
                retry_after: Some(120),
            }))
            .unwrap();
        let mut report = Report::default();
        session.report_reads(&mut report);
        assert!(report.incomplete_read);
        assert!(report.read_retry_at.unwrap() >= before + Duration::from_secs(120));
        // A later read with a shorter delay cannot shorten an earlier provider deadline.
        session
            .read_failed(&ReadError::Status(super::super::super::ErrorResponse {
                status: 503,
                scim_type: None,
                retry_after: Some(1),
            }))
            .unwrap();
        let saved = report.read_retry_at;
        session.report_reads(&mut report);
        assert_eq!(report.read_retry_at, saved);
    }
}
