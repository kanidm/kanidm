//! What the writer knows about a whole destination. Only the designated writer changes this, so it
//! is separate from the configuration, which administrators change on any replica.
use super::*;
pub use kanidm_proto::scim_outbound::FailureReason;
use kanidm_proto::scim_outbound::UnlinkedAccount;
use std::fmt;

/// How many failures in a row quarantine a destination. A rejected credential does so at once.
const QUARANTINE_AFTER: u32 = 3;
const FIRST_CHECK: u64 = 60;
const MAX_CHECK: u64 = 3600;
/// How often to save that nothing changed, in seconds. Every save is replicated.
const SEEN_INTERVAL: u64 = 300;

#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Health {
    /// The writer generation that may create Users. Any other one must first find out what its
    /// predecessors sent.
    pub ready: Option<Uuid>,
    /// `ready` stopped, and never sends again. A replica that has this also has everything that
    /// was recorded before it, because replication keeps the order of one server's changes.
    pub drained: bool,
    /// The database was restored. It may lack requests that were sent after its backup.
    pub restored: bool,
    /// When the writer last finished a pass, whatever its result. Times are Unix seconds.
    pub seen_at: Option<u64>,
    /// When a pass last compared every assignment with the provider.
    pub completed_at: Option<u64>,
    /// Assignments that need something other than another request.
    pub held: usize,
    /// Users at the provider with an assignment's identifier, but without a link to it.
    pub unresolved: usize,
    /// Configuration observed by the report that produced the detail lists.
    #[serde(default)]
    pub detail_revision: Option<Uuid>,
    /// Exact held assignments from that report, when available.
    #[serde(default)]
    pub held_ids: Option<BTreeSet<Uuid>>,
    /// Those of `held_ids` that are linked to a User which the provider no longer has. Only a pass
    /// with a complete inventory shows that. Unknown without one, after a retry or recovery, if there
    /// are too many, or if an earlier version wrote the report.
    #[serde(default)]
    pub missing_ids: Option<BTreeSet<Uuid>>,
    /// Exact unlinked provider Users from its inventory, when available.
    #[serde(default)]
    pub unlinked: Option<Vec<UnlinkedAccount>>,
    pub failure: Option<Failure>,
    /// A newer failure can replace the current diagnostic without resolving this evidence.
    #[serde(default)]
    pub(crate) incomplete_addresses_since: Option<u64>,
}

impl fmt::Debug for Health {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Health")
            .field("ready", &self.ready)
            .field("drained", &self.drained)
            .field("restored", &self.restored)
            .field("seen_at", &self.seen_at)
            .field("completed_at", &self.completed_at)
            .field("held", &self.held)
            .field("unresolved", &self.unresolved)
            .field("detail_revision", &self.detail_revision)
            .field("failure", &self.failure)
            .field(
                "incomplete_addresses_since",
                &self.incomplete_addresses_since,
            )
            .finish_non_exhaustive()
    }
}

/// An observation of failing requests or incomplete address evidence.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Failure {
    pub reason: FailureReason,
    pub first_at: u64,
    pub last_at: u64,
    pub count: u32,
    checks: u32,
    pub quarantine: Option<Quarantine>,
}

/// Nothing is sent except for a single read, when it is due or after the configuration changed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Quarantine {
    pub since: u64,
    pub next_check_at: u64,
    revision: Uuid,
}

/// Whether a writer knows everything that earlier writers could have sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Handover {
    Ready,
    /// The records prove it, but `ready` doesn't say so yet.
    Proven,
    /// An earlier writer may have sent something that this database doesn't show.
    Required,
    /// This generation was drained, so it needs a new designation.
    Drained,
}

impl Quarantine {
    pub fn is_due(&self, config: &Config, now: u64) -> bool {
        now >= self.next_check_at || self.revision != config.revision
    }
}

impl Health {
    pub fn read<'a>(tx: &mut impl QueryServerTransaction<'a>, destination: Uuid) -> Result<Self> {
        check_schema(tx)?;
        let entry = tx.internal_search_uuid(destination)?;
        if entry.get_ava_set(Attribute::from(HEALTH)).is_none() {
            return Ok(Self::default());
        }
        decode(&entry, DESTINATION, HEALTH)
    }

    pub fn save(&self, tx: &mut QueryServerWriteTransaction, destination: Uuid) -> Result<()> {
        tx.internal_modify_uuid(
            destination,
            &ModifyList::new_set(HEALTH.into(), ValueSetPrivateBinary::new(encode(self)?)),
        )
    }

    pub fn quarantine(&self) -> Option<&Quarantine> {
        self.failure.as_ref()?.quarantine.as_ref()
    }

    pub fn incomplete_addresses_since(&self) -> Option<u64> {
        self.incomplete_addresses_since.or_else(|| {
            self.incomplete_address_failure()
                .map(|failure| failure.first_at)
        })
    }

    /// Remember incomplete evidence even when another failure explains why the writer stopped.
    pub fn note_incomplete_addresses(&mut self, now: u64) {
        self.incomplete_addresses_since = Some(self.incomplete_addresses_since().unwrap_or(now));
    }

    pub fn clear_details(&mut self) {
        self.detail_revision = None;
        self.held_ids = None;
        self.missing_ids = None;
        self.unlinked = None;
    }

    /// Whether the designated writer may create Users. `history` is whether the destination has
    /// any assignments.
    ///
    /// This can't see a designation that never replicated to this server.
    pub fn handover(&self, config: &Config, history: bool) -> Handover {
        let Some(current) = config.designation else {
            return Handover::Required;
        };
        if self.restored {
            return Handover::Required;
        }
        if self.ready == Some(current.generation) {
            return if self.drained {
                Handover::Drained
            } else {
                Handover::Ready
            };
        }
        for earlier in config.predecessors.iter().rev() {
            // This server has its own records, even if the requests are still in flight.
            let local = earlier.replica == current.replica;
            if self.ready == Some(earlier.generation) {
                return if local || self.drained {
                    Handover::Proven
                } else {
                    Handover::Required
                };
            }
            if !local {
                return Handover::Required;
            }
        }
        if self.ready.is_none() && !history {
            Handover::Proven
        } else {
            Handover::Required
        }
    }

    /// Let a generation create Users. If this ends a recovery, that found the state of all Users
    /// again, so the report about missing ones is outdated.
    pub fn begin(&mut self, generation: Uuid) {
        self.missing_ids = None;
        self.ready = Some(generation);
        self.drained = false;
        self.restored = false;
    }

    /// Record that the whole destination failed. Returns whether this started a quarantine.
    pub fn fail(&mut self, reason: FailureReason, config: &Config, now: u64) -> bool {
        self.seen_at = Some(now);
        if reason == FailureReason::IncompleteAddresses {
            self.record_incomplete_addresses(now);
            return false;
        }
        self.clear_details();
        if self.incomplete_address_failure().is_some() {
            self.note_incomplete_addresses(now);
            self.failure = None;
        }
        let failure = self.failure.get_or_insert(Failure {
            reason,
            first_at: now,
            last_at: now,
            count: 0,
            checks: 0,
            quarantine: None,
        });
        failure.reason = reason;
        failure.last_at = now;
        failure.count = failure.count.saturating_add(1);
        if reason != FailureReason::CredentialRejected && failure.count < QUARANTINE_AFTER {
            return false;
        }
        let delay = FIRST_CHECK
            .saturating_mul(1 << failure.checks.min(16))
            .min(MAX_CHECK);
        failure.checks = failure.checks.saturating_add(1);
        let since = failure.quarantine.as_ref().map(|found| found.since);
        failure.quarantine = Some(Quarantine {
            since: since.unwrap_or(now),
            next_check_at: now.saturating_add(delay),
            revision: config.revision,
        });
        since.is_none()
    }

    fn incomplete_address_failure(&self) -> Option<&Failure> {
        self.failure
            .as_ref()
            .filter(|failure| failure.reason == FailureReason::IncompleteAddresses)
    }

    fn record_incomplete_addresses(&mut self, now: u64) {
        // Address evidence can be incomplete for many passes while the provider still answers
        // requests, including independently verified suspensions.
        self.note_incomplete_addresses(now);
        let first_at = self.incomplete_addresses_since.unwrap_or(now);
        match &mut self.failure {
            Some(failure) if failure.reason == FailureReason::IncompleteAddresses => {
                if now >= failure.last_at.saturating_add(SEEN_INTERVAL) {
                    failure.last_at = now;
                    failure.count = failure.count.saturating_add(1);
                }
            }
            failure => {
                *failure = Some(Failure {
                    reason: FailureReason::IncompleteAddresses,
                    first_at,
                    last_at: now,
                    count: 1,
                    checks: 0,
                    quarantine: None,
                });
            }
        }
    }

    /// The provider answered a check. The failure itself remains until a pass succeeds, and the
    /// next one quarantines the destination again.
    pub fn answered(&mut self) {
        if let Some(failure) = &mut self.failure {
            failure.quarantine = None;
        }
    }

    /// A pass reached its end. Returns the failure that this resolved.
    pub fn finish(&mut self, complete: bool, now: u64) -> Option<Failure> {
        self.seen_at = Some(now);
        if complete {
            self.completed_at = Some(now);
            self.incomplete_addresses_since = None;
        } else if self.incomplete_address_failure().is_some() {
            return None;
        }
        self.failure.take()
    }

    /// Whether this is worth saving. Otherwise only the times changed, a short while after they
    /// were last saved.
    pub fn differs(&self, saved: &Self) -> bool {
        let same = Health {
            seen_at: saved.seen_at,
            completed_at: saved.completed_at,
            ..self.clone()
        } == *saved;
        !same
            || saved.seen_at.is_none_or(|seen| {
                self.seen_at
                    .is_some_and(|now| now >= seen.saturating_add(SEEN_INTERVAL))
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: Uuid = uuid!("20b251c4-f496-4b05-9429-71296e73ce0a");
    const B: Uuid = uuid!("20b251c4-f496-4b05-9429-71296e73ce0b");

    fn on(replica: Uuid) -> Designation {
        Designation {
            replica,
            generation: Uuid::new_v4(),
        }
    }

    /// The last designation is the current one.
    fn config(designations: &[Designation]) -> Config {
        let (current, earlier) = designations.split_last().unwrap();
        Config {
            id: Uuid::new_v4(),
            revision: Uuid::new_v4(),
            name: None,
            endpoint: Url::parse("https://provider.example.org").unwrap(),
            policy: AddressPolicy::default(),
            rules: BTreeMap::new(),
            approvals: BTreeMap::new(),
            paused: false,
            designation: Some(*current),
            predecessors: earlier.to_vec(),
            enabled: true,
            credential_revision: None,
            loss_threshold: 0,
        }
    }

    fn ready(designation: Designation, drained: bool) -> Health {
        Health {
            ready: Some(designation.generation),
            drained,
            ..Health::default()
        }
    }

    #[test]
    fn only_complete_records_permit_a_handover() {
        use Handover::*;
        let (first, again, other, last) = (on(A), on(A), on(B), on(A));
        let new = Health::default();
        for (designations, health, history, expected) in [
            // Nobody was a writer before.
            (vec![first], new.clone(), false, Proven),
            (vec![first], new.clone(), true, Required),
            (vec![first], ready(first, false), true, Ready),
            (vec![first], ready(first, true), true, Drained),
            // The same server has its own records.
            (vec![first, again], new.clone(), false, Proven),
            (vec![first, again], ready(first, false), true, Proven),
            // Another server doesn't, unless the first one was drained.
            (vec![first, other], new.clone(), false, Required),
            (vec![first, other], ready(first, false), true, Required),
            (vec![first, other], ready(first, true), true, Proven),
            (
                vec![first, again, other],
                ready(first, true),
                true,
                Required,
            ),
            // The other server may have been active after the first one was drained.
            (vec![first, other, last], ready(first, true), true, Required),
            (vec![first, other, last], ready(other, true), true, Proven),
            (
                vec![first, other, last],
                ready(other, false),
                true,
                Required,
            ),
            // Nothing explains this state.
            (vec![first], ready(other, true), true, Required),
        ] {
            let found = health.handover(&config(&designations), history);
            assert_eq!(found, expected, "{designations:?} {health:?}");
            // A restored database proves nothing.
            let restored = Health {
                restored: true,
                ..health
            };
            assert_eq!(restored.handover(&config(&designations), history), Required);
        }
    }

    #[test]
    fn quarantine_is_checked_less_often_until_it_ends() {
        let config = config(&[on(A)]);
        let mut health = Health::default();
        assert!(!health.fail(FailureReason::Unreachable, &config, 100));
        assert!(!health.fail(FailureReason::Unavailable, &config, 110));
        assert!(health.quarantine().is_none());
        assert!(health.fail(FailureReason::Unreachable, &config, 120));
        for delay in [60, 120, 240, 480, 960, 1920, 3600, 3600] {
            let quarantine = health.quarantine().unwrap();
            assert_eq!(quarantine.since, 120);
            let last_at = health.failure.as_ref().unwrap().last_at;
            assert_eq!(quarantine.next_check_at, last_at + delay);
            assert!(!quarantine.is_due(&config, last_at + delay - 1));
            assert!(quarantine.is_due(&config, last_at + delay));
            assert!(!health.fail(FailureReason::Unreachable, &config, last_at + delay));
        }
        let changed = Config {
            revision: Uuid::new_v4(),
            ..config.clone()
        };
        assert!(health.quarantine().unwrap().is_due(&changed, 0));

        health.answered();
        assert!(health.quarantine().is_none());
        assert_eq!(health.failure.as_ref().unwrap().first_at, 100);
        assert_eq!(health.finish(false, 50_000).unwrap().first_at, 100);
        assert_eq!((health.completed_at, health.failure), (None, None));

        let mut health = Health::default();
        assert!(health.fail(FailureReason::CredentialRejected, &config, 100));
    }

    #[test]
    fn unchanged_health_is_rarely_saved() {
        let mut saved = Health::default();
        saved.finish(true, 1000);
        let mut health = saved.clone();
        health.finish(true, 1299);
        assert!(!health.differs(&saved));
        health.finish(true, 1300);
        assert!(health.differs(&saved));
        let mut health = saved.clone();
        health.held = 1;
        assert!(health.differs(&saved));
        assert!(saved.differs(&Health::default()));
    }

    #[test]
    fn incomplete_addresses_do_not_quarantine_and_need_a_complete_pass_to_clear() {
        let config = config(&[on(A)]);
        let mut health = Health::default();
        health.finish(true, 900);
        let reason = FailureReason::IncompleteAddresses;
        assert!(!health.fail(reason, &config, 1000));
        let saved = health.clone();
        for now in [1030, 1090, 1210, 1299] {
            assert!(!health.fail(reason, &config, now));
            assert!(!health.differs(&saved));
        }
        assert!(!health.fail(reason, &config, 1300));
        assert!(health.differs(&saved));
        assert_eq!(health.failure.as_ref().unwrap().first_at, 1000);
        assert!(health.quarantine().is_none());
        assert_eq!(health.finish(false, 1310), None);
        assert_eq!(health.completed_at, Some(900));
        assert_eq!(health.finish(true, 1320).unwrap().reason, reason);
        assert_eq!(health.completed_at, Some(1320));
        assert!(health.failure.is_none());

        assert!(!health.fail(reason, &config, 1350));
        assert!(!health.fail(reason, &config, 1650));
        assert!(!health.fail(reason, &config, 1950));
        // A record written by an earlier server has the active diagnostic only.
        health.incomplete_addresses_since = None;
        assert!(!health.fail(FailureReason::Unavailable, &config, 1960));
        let failure = health.failure.as_ref().unwrap();
        assert_eq!((failure.count, failure.first_at), (1, 1960));
        assert!(health.quarantine().is_none());
        assert_eq!(health.incomplete_addresses_since(), Some(1350));
    }

    #[test]
    fn earlier_health_records_have_unknown_details() {
        let earlier = serde_json::json!({
            "ready": null,
            "drained": false,
            "restored": false,
            "seen_at": 100,
            "completed_at": 100,
            "held": 2,
            "unresolved": 1,
            "failure": null,
        });
        let bytes = encode(&earlier).unwrap();
        let (version, health): (u8, Health) = serde_cbor::from_slice(&bytes).unwrap();
        assert_eq!(version, FORMAT);
        assert_eq!((health.held, health.unresolved), (2, 1));
        assert_eq!(health.detail_revision, None);
        assert_eq!(health.held_ids, None);
        assert_eq!(health.missing_ids, None);
        assert_eq!(health.unlinked, None);
    }

    #[test]
    fn an_earlier_version_reads_a_report_of_missing_users() {
        /// The report before `missing_ids`.
        #[derive(Deserialize)]
        struct Earlier {
            held: usize,
            held_ids: Option<BTreeSet<Uuid>>,
            failure: Option<Failure>,
        }
        let ids = BTreeSet::from([Uuid::new_v4()]);
        let health = Health {
            held: 1,
            held_ids: Some(ids.clone()),
            missing_ids: Some(ids.clone()),
            ..Health::default()
        };
        let bytes = encode(&health).unwrap();
        let (version, earlier): (u8, Earlier) = serde_cbor::from_slice(&bytes).unwrap();
        assert_eq!((version, earlier.held), (FORMAT, 1));
        assert_eq!((earlier.held_ids, earlier.failure), (Some(ids), None));

        // The writer counts on this for its budget.
        let many: BTreeSet<_> = (0..3_000).map(|_| Uuid::new_v4()).collect();
        assert!(encode(&many).unwrap().len() <= 3_000 * 18);
    }
}
