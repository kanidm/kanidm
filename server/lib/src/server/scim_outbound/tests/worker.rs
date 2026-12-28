//! Quarantine, planned handover, status and the background task.

use super::*;
use exporter::Monitor;
use fixture::Outage;
use kanidm_proto::scim_outbound::{FailureReason, Reply, UnlinkedAccount, WriterBlock};

const OTHER_DEST: Uuid = uuid!("20b251c4-f496-4b05-9429-71296e73ce06");

impl Lab {
    pub(super) async fn health(&self) -> Health {
        let mut tx = self.server.read().await.unwrap();
        Health::read(&mut tx, DEST).unwrap()
    }

    async fn stopped(&self) -> Option<Stopped> {
        self.writer.reconcile(DEST).await.stopped
    }

    /// Install the same credential again, as if it were a new one.
    async fn rotate(&self) {
        let mut tx = write(&self.server).await;
        let token = self.proxy.credential().expose().to_string();
        change(&mut tx, Change::Credential(Some(token)));
        tx.commit().unwrap();
    }

    /// End Sam's only path to Consulting, without changing the configuration.
    async fn leave_consulting(&self) {
        self.modify(CONTRACTORS, m_purge(Attribute::Member)).await;
    }

    async fn assert_quarantined(&self) {
        let requests = self.proxy.events().len();
        assert!(matches!(
            self.stopped().await,
            Some(Stopped::Quarantined(_))
        ));
        assert_eq!(self.proxy.events().len(), requests);
    }
}

#[qs_test]
async fn rejected_credential_is_quarantined_until_it_works(server: &QueryServer) {
    let mut lab = Lab::start(server, Behaviour::default()).await;
    lab.pass().await;
    let completed_at = lab.health().await.completed_at;
    assert!(completed_at.is_some());
    let token = lab.fixture.replace_token("another-token");
    assert_eq!(lab.stopped().await, Some(Stopped::CredentialRejected));
    let first_at = lab.health().await.failure.unwrap().first_at;

    // Sam leaves during the quarantine. The suspension can't be sent, but it is recorded.
    lab.leave_consulting().await;
    for _ in 0..2 {
        lab.assert_quarantined().await;
        // A restart changes nothing.
        lab.restart();
    }
    let row = lab.row(CONSULTING_ID).await;
    assert!(is_pending(&row));
    let due_at = row.unwrap().suspension_due_at;
    assert!(due_at.is_some());

    // A new credential is checked at once, with a single request. This one is wrong too.
    let requests = lab.proxy.events().len();
    lab.rotate().await;
    assert_eq!(lab.stopped().await, Some(Stopped::CredentialRejected));
    assert_eq!(lab.proxy.events().len(), requests + 1);
    lab.assert_quarantined().await;
    let health = lab.health().await;
    assert_eq!(health.failure.unwrap().first_at, first_at);
    assert_eq!(health.completed_at, completed_at);
    assert_eq!(
        lab.row(CONSULTING_ID).await.unwrap().suspension_due_at,
        due_at
    );
    assert_eq!(lab.forwarded("PATCH"), 0);

    lab.fixture.replace_token(&token);
    lab.assert_quarantined().await;
    let requests = lab.proxy.events().len();
    lab.rotate().await;
    let statuses = lab.pass().await;
    assert_eq!(statuses.get(&CONSULTING_ID), Some(&Status::Settled));
    let row = lab.row(CONSULTING_ID).await;
    assert_eq!(active(&row), Some(false));
    assert_eq!(row.unwrap().suspension_due_at, None);
    assert_eq!(lab.health().await.failure, None);
    // The suspension came right after the check, and before the inventory.
    let methods: Vec<_> = lab.proxy.events()[requests..]
        .iter()
        .filter_map(|event| event.method.clone())
        .collect();
    assert_eq!(methods[..3], ["GET", "GET", "PATCH"]);
}

/// An outage has to persist before it is a quarantine. The first time of the failure stays the
/// same until a whole pass succeeds.
#[qs_test]
async fn persistent_outage_is_quarantined(server: &QueryServer) {
    let lab = Lab::start(server, Behaviour::default()).await;
    lab.pass().await;
    let outage = |outage| {
        lab.fixture
            .set_behaviour(|behaviour| behaviour.outage = outage)
    };
    outage(Outage::Everything);
    for count in 1..=3 {
        assert_eq!(lab.stopped().await, Some(Stopped::Unavailable));
        let health = lab.health().await;
        assert_eq!(health.failure.as_ref().unwrap().count, count);
        assert_eq!(health.quarantine().is_some(), count == 3);
    }
    lab.assert_quarantined().await;
    let first_at = lab.health().await.failure.unwrap().first_at;

    // An operator's check ends the quarantine, but not the failure.
    assert_eq!(
        lab.writer.check_destination(DEST).await,
        Err(Stopped::Unavailable)
    );
    lab.assert_quarantined().await;
    outage(Outage::None);
    assert_eq!(lab.writer.check_destination(DEST).await, Ok(()));
    let health = lab.health().await;
    assert!(health.quarantine().is_none());
    assert_eq!(health.failure.unwrap().first_at, first_at);

    // It fails again at once, so it is quarantined at once.
    outage(Outage::Everything);
    assert_eq!(lab.stopped().await, Some(Stopped::Unavailable));
    lab.assert_quarantined().await;
    assert_eq!(lab.health().await.failure.unwrap().first_at, first_at);

    outage(Outage::None);
    lab.writer.check_destination(DEST).await.unwrap();
    assert_eq!(lab.stopped().await, None);
    assert_eq!(lab.health().await.failure, None);
}

/// The provider can't list Users, but it still accepts a suspension. That isn't a quarantine.
#[qs_test]
async fn failing_lists_do_not_stop_suspensions(server: &QueryServer) {
    let lab = Lab::start(server, Behaviour::default()).await;
    lab.pass().await;
    let completed_at = lab.health().await.completed_at;
    lab.fixture
        .set_behaviour(|behaviour| behaviour.outage = Outage::Lists);
    for _ in 0..4 {
        assert_eq!(lab.stopped().await, None);
    }
    lab.leave_consulting().await;
    let statuses = lab.pass().await;
    assert_eq!(statuses.get(&CONSULTING_ID), Some(&Status::Settled));
    assert!(matches!(
        statuses.get(&STAFF_ID),
        Some(Status::Held(Hold::Issues(_)))
    ));
    assert_eq!(lab.forwarded("PATCH"), 1);
    let health = lab.health().await;
    assert_eq!(health.failure, None);
    assert_eq!((health.held, health.completed_at), (1, completed_at));
    assert_eq!(health.held_ids, Some(BTreeSet::from([STAFF_ID])));
    assert_eq!(health.unlinked, None);
}

#[qs_test]
async fn incomplete_managed_addresses_are_reported_and_do_not_stop_suspensions(
    server: &QueryServer,
) {
    let lab = Lab::start(server, Behaviour::default()).await;
    lab.pass().await;
    let completed = lab.health().await.completed_at;
    let staff = provider_id(&lab.row(STAFF_ID).await);
    let consulting = provider_id(&lab.row(CONSULTING_ID).await);
    lab.fixture
        .set_local_primary_email(&staff, "different@example.org");
    for _ in 0..4 {
        let report = lab.writer.reconcile(DEST).await;
        assert_eq!(report.stopped, None);
        assert!(report.incomplete_read && report.incomplete_addresses);
        let health = lab.health().await;
        assert_eq!(
            health.failure.as_ref().map(|failure| failure.reason),
            Some(FailureReason::IncompleteAddresses)
        );
        assert!(health.quarantine().is_none());
        assert_eq!(health.completed_at, completed);
        assert_eq!(health.unlinked, None);
    }
    assert_eq!(lab.forwarded("PATCH"), 0);
    assert_eq!(lab.writer.check_destination(DEST).await, Ok(()));

    // The linked read must report the same problem even if the inventory fails for another reason.
    lab.fixture
        .set_local_primary_email(&consulting, "different@consulting.example.org");
    lab.fixture
        .set_behaviour(|behaviour| behaviour.list_fault = Some(ListFault::Malformed));
    lab.leave_consulting().await;
    let report = lab.writer.reconcile(DEST).await;
    assert!(report.incomplete_addresses);
    assert_eq!(
        report.assignments.get(&CONSULTING_ID),
        Some(&Status::Settled)
    );
    assert_eq!(active(&lab.row(CONSULTING_ID).await), Some(false));
    assert_eq!(lab.forwarded("PATCH"), 1);
    assert_eq!(
        lab.health().await.held_ids,
        Some(BTreeSet::from([STAFF_ID]))
    );

    lab.fixture
        .set_local_primary_email(&staff, "sam@example.org");
    lab.fixture
        .set_local_primary_email(&consulting, "sam@consulting.example.org");
    let report = lab.writer.reconcile(DEST).await;
    assert!(report.incomplete_read);
    assert!(!report.incomplete_addresses);
    assert!(lab.health().await.failure.is_some());
    lab.fixture
        .set_behaviour(|behaviour| behaviour.list_fault = None);
    let report = lab.writer.reconcile(DEST).await;
    assert!(report.complete);
    assert!(!report.incomplete_read);
    assert!(lab.health().await.failure.is_none());
}

#[qs_test]
async fn mutation_representations_without_managed_addresses_are_diagnosed(server: &QueryServer) {
    let lab = Lab::start(
        server,
        Behaviour {
            omit_change_emails: true,
            ..Behaviour::default()
        },
    )
    .await;
    lab.only_staff().await;
    let report = lab.writer.reconcile(DEST).await;
    assert_eq!(report.stopped, None);
    assert!(report.incomplete_addresses);
    assert_eq!(lab.forwarded("POST"), 1);
    let row = lab.row(STAFF_ID).await.unwrap();
    assert!(row.link().is_some());
    assert!(row.managed_aliases.is_empty());
    assert_eq!(
        lab.health().await.failure.unwrap().reason,
        FailureReason::IncompleteAddresses
    );

    let report = lab.writer.reconcile(DEST).await;
    assert!(report.complete);
    assert_eq!(report.assignments[&STAFF_ID], Status::Settled);
    assert!(lab.health().await.failure.is_none());

    set_staff_alias(server, "staff@consulting.example.org").await;
    let report = lab.writer.reconcile(DEST).await;
    assert_eq!(report.stopped, None);
    assert!(report.incomplete_addresses);
    assert_eq!(lab.forwarded("PATCH"), 1);
    let row = lab.row(STAFF_ID).await.unwrap();
    assert_eq!(row.attempts.last().unwrap().outcome, Outcome::Uncertain);
    assert!(row.managed_aliases.is_empty());
    assert_eq!(
        lab.health().await.failure.unwrap().reason,
        FailureReason::IncompleteAddresses
    );
    let report = lab.writer.reconcile(DEST).await;
    assert!(report.complete);
    assert_eq!(report.assignments[&STAFF_ID], issue(Issue::UnmanagedAlias));
    assert_eq!(lab.row(STAFF_ID).await.unwrap(), row);
    assert!(lab.health().await.failure.is_none());
    assert_eq!(lab.forwarded("PATCH"), 1);

    lab.leave_staff().await;
    assert_eq!(lab.pass().await[&STAFF_ID], Status::Settled);
    let suspended = lab.row(STAFF_ID).await;
    assert_eq!(active(&suspended), Some(false));
    assert!(suspended.unwrap().managed_aliases.is_empty());
    assert_eq!(lab.forwarded("PATCH"), 2);
}

#[qs_test]
async fn incomplete_create_reply_does_not_establish_alias_ownership(server: &QueryServer) {
    let lab = Lab::start(
        server,
        Behaviour {
            omit_change_emails: true,
            ..Behaviour::default()
        },
    )
    .await;
    lab.only_staff().await;
    let alias = "staff@consulting.example.org";
    set_staff_alias(server, alias).await;

    let report = lab.writer.reconcile(DEST).await;
    assert_eq!(report.stopped, None);
    assert!(report.incomplete_addresses);
    assert_eq!(
        lab.health().await.failure.unwrap().reason,
        FailureReason::IncompleteAddresses
    );
    let row = lab.row(STAFF_ID).await;
    assert!(row.as_ref().unwrap().managed_aliases.is_empty());
    let id = provider_id(&row);
    let observer =
        client::ScimClient::new(lab.fixture.credential(), Some(&lab.ca.certificate_path()));
    assert!(observer
        .get(&id)
        .await
        .user
        .unwrap()
        .aliases
        .contains(alias));

    let report = lab.writer.reconcile(DEST).await;
    assert!(report.complete);
    assert_eq!(report.assignments[&STAFF_ID], issue(Issue::UnmanagedAlias));
    let row = lab.row(STAFF_ID).await.unwrap();
    assert!(row.managed_aliases.is_empty());
    assert_eq!(row.link().unwrap().provider_id, id);
    assert_eq!((lab.forwarded("POST"), lab.forwarded("PATCH")), (1, 0));
}

const REMOVED_ALIAS: &str = "staff@consulting.example.org";
const UNMANAGED_ALIAS: &str = "local@example.org";

async fn remove_alias_with_incomplete_reply(server: &QueryServer) -> (Lab, String) {
    let lab = Lab::start(server, Behaviour::default()).await;
    lab.only_staff().await;
    set_staff_alias(server, REMOVED_ALIAS).await;
    assert_eq!(lab.pass().await[&STAFF_ID], Status::Settled);
    let row = lab.row(STAFF_ID).await;
    assert_eq!(
        row.as_ref().unwrap().managed_aliases[&STAFF_GROUP],
        REMOVED_ALIAS
    );
    assert_eq!(lab.forwarded("PATCH"), 0);
    let id = provider_id(&row);
    lab.fixture.add_local_alias(&id, UNMANAGED_ALIAS);
    lab.modify(STAFF_GROUP, m_purge(Attribute::Member)).await;
    lab.fixture
        .set_behaviour(|behaviour| behaviour.omit_change_emails = true);
    (lab, id)
}

async fn assert_alias_removal_completed(lab: &Lab, id: &str) {
    let row = lab.row(STAFF_ID).await.unwrap();
    assert!(row.managed_aliases.is_empty());
    assert_eq!(row.completed_revision, Some(row.revision));
    assert!(matches!(
        &row.attempts.last().unwrap().request,
        Request::UpdateAliases { add, remove, .. }
            if add.is_empty() && remove == &BTreeSet::from([REMOVED_ALIAS.into()])
    ));
    assert_eq!(lab.forwarded("PATCH"), 1);
    let observer =
        client::ScimClient::new(lab.fixture.credential(), Some(&lab.ca.certificate_path()));
    let remote = observer.get(id).await.user.unwrap();
    assert_eq!(remote.active, Some(true));
    assert_eq!(remote.aliases, BTreeSet::from([UNMANAGED_ALIAS.into()]));
}

#[qs_test]
async fn complete_read_settles_remove_only_alias_update_without_repeating_it(server: &QueryServer) {
    let (lab, id) = remove_alias_with_incomplete_reply(server).await;
    let report = lab.writer.reconcile(DEST).await;
    assert_eq!(report.stopped, None);
    assert_eq!(report.assignments[&STAFF_ID], Status::Settled);
    assert!(report.incomplete_addresses);
    assert_eq!(
        lab.health().await.failure.unwrap().reason,
        FailureReason::IncompleteAddresses
    );

    let report = lab.writer.reconcile(DEST).await;
    assert!(report.complete);
    assert_eq!(report.assignments[&STAFF_ID], Status::Settled);
    assert_alias_removal_completed(&lab, &id).await;
}

#[qs_test]
async fn operator_retry_settles_remove_only_alias_update_and_records_diagnostic(
    server: &QueryServer,
) {
    let (lab, id) = remove_alias_with_incomplete_reply(server).await;
    let actor = lab.operator().await;
    let revision = lab.status(&actor).await.revision;
    assert!(matches!(
        lab.administer(
            &actor,
            Command::Retry {
                revision,
                person: SAM,
                rule: STAFF,
            },
        )
        .await,
        Ok(Reply::Reconciled)
    ));
    let failure = lab.status(&actor).await.health.failure.unwrap();
    assert_eq!(failure.reason, FailureReason::IncompleteAddresses);
    assert_eq!(failure.quarantined_until, None);
    assert_alias_removal_completed(&lab, &id).await;

    assert_eq!(lab.pass().await[&STAFF_ID], Status::Settled);
    assert!(lab.health().await.failure.is_none());
    assert_eq!(lab.forwarded("PATCH"), 1);
}

#[qs_test]
async fn operator_retry_reports_incomplete_addresses_without_changing_aggregate_health(
    server: &QueryServer,
) {
    let lab = Lab::start(server, Behaviour::default()).await;
    lab.only_staff().await;
    let orphan = assignment_id(DEST, Uuid::new_v4(), STAFF);
    lab.fixture
        .add_local_user("orphan@example.org", Some(&orphan.to_string()));
    lab.pass().await;
    let before = lab.health().await;
    assert_eq!((before.held, before.unresolved), (1, 1));

    set_staff_alias(server, "staff@consulting.example.org").await;
    lab.fixture
        .set_behaviour(|behaviour| behaviour.omit_change_emails = true);
    let actor = lab.operator().await;
    let revision = lab.status(&actor).await.revision;
    let retry = || Command::Retry {
        revision,
        person: SAM,
        rule: STAFF,
    };
    let readonly = actor.project_with_scope(AccessScope::ReadOnly);
    assert!(matches!(
        lab.administer(&readonly, retry()).await,
        Err(OperationError::AccessDenied)
    ));
    assert!(lab.health().await.failure.is_none());
    assert_eq!(lab.forwarded("PATCH"), 0);

    assert!(matches!(
        lab.administer(&actor, retry()).await,
        Ok(Reply::WriterBlocked(WriterBlock::Held))
    ));
    assert_eq!(lab.forwarded("PATCH"), 1);
    let status = lab.status(&actor).await;
    let failure = status.health.failure.unwrap();
    assert_eq!(failure.reason, FailureReason::IncompleteAddresses);
    assert_eq!(failure.quarantined_until, None);
    let after = lab.health().await;
    assert_eq!(
        (after.held, after.unresolved),
        (before.held, before.unresolved)
    );
    assert_eq!(after.completed_at, before.completed_at);
    assert_eq!(after.detail_revision, before.detail_revision);
    assert_eq!(after.held_ids, before.held_ids);
    assert_eq!(
        (before.missing_ids, after.missing_ids),
        (Some([].into()), None)
    );
    assert_eq!(after.unlinked, before.unlinked);

    lab.fixture
        .set_behaviour(|behaviour| behaviour.outage = Outage::Everything);
    assert_eq!(lab.stopped().await, Some(Stopped::Unavailable));
    let outage = lab.health().await.failure.unwrap();
    lab.fixture
        .set_behaviour(|behaviour| behaviour.outage = Outage::None);
    let staff = provider_id(&lab.row(STAFF_ID).await);
    lab.fixture
        .set_local_primary_email(&staff, "different@example.org");
    assert!(matches!(
        lab.administer(&actor, retry()).await,
        Ok(Reply::WriterBlocked(WriterBlock::Held))
    ));
    assert_eq!(lab.health().await.failure, Some(outage));
    assert_eq!(lab.forwarded("PATCH"), 1);
}

#[qs_test]
async fn health_details_preserve_all_unlinked_accounts_and_exact_held_ids(server: &QueryServer) {
    let lab = Lab::start(server, Behaviour::default()).await;
    lab.only_staff().await;
    let report = lab.writer.reconcile(DEST).await;
    assert!(report.complete);
    let health = lab.health().await;
    let mut tx = server.read().await.unwrap();
    let revision = Config::read(&mut tx, DEST).unwrap().revision;
    drop(tx);
    assert_eq!(health.detail_revision, Some(revision));
    assert_eq!(health.held_ids, Some(BTreeSet::new()));
    assert_eq!(health.unlinked, Some(Vec::new()));

    let external_id = assignment_id(DEST, Uuid::new_v4(), STAFF);
    let external = external_id.to_string();
    let first = lab
        .fixture
        .add_local_user("first@example.org", Some(&external));
    let second = lab
        .fixture
        .add_local_user("second@example.org", Some(&external));
    assert!(lab.row(external_id).await.is_none());
    let report = lab.writer.reconcile(DEST).await;
    assert!(report.complete);
    assert_eq!(
        report.assignments.get(&external_id),
        Some(&issue(Issue::UnverifiedOwnership))
    );
    let health = lab.health().await;
    assert_eq!((health.held, health.unresolved), (1, 2));
    assert_eq!(health.held_ids, Some(BTreeSet::from([external_id])));
    let mut expected = [first.clone(), second].map(|provider_id| UnlinkedAccount {
        provider_id,
        external_id,
        active: Some(true),
    });
    expected.sort_unstable_by(|a, b| a.provider_id.cmp(&b.provider_id));
    assert_eq!(health.unlinked.as_deref(), Some(expected.as_slice()));

    lab.fixture.hold(&first);
    assert!(lab.writer.reconcile(DEST).await.complete);
    let changed = lab.health().await;
    assert_eq!(changed.unresolved, health.unresolved);
    assert_eq!(
        changed
            .unlinked
            .as_ref()
            .unwrap()
            .iter()
            .find(|user| user.provider_id == first)
            .unwrap()
            .active,
        Some(false)
    );

    // A large list is omitted as a whole, while the writer still reports its actual count.
    for n in 0..512 {
        lab.fixture
            .add_local_user(&format!("synthetic-{n}@example.org"), Some(&external));
    }
    assert!(lab.writer.reconcile(DEST).await.complete);
    let health = lab.health().await;
    assert_eq!(health.unresolved, 514);
    assert_eq!(health.unlinked, None);
    assert_eq!(health.held_ids, Some(BTreeSet::from([external_id])));
}

/// Sam is removed and purged before the provider accepts the suspension.
#[qs_test]
async fn suspension_stays_due_after_a_purge(server: &QueryServer) {
    let lab = Lab::start(server, Behaviour::default()).await;
    lab.pass().await;
    let token = lab.fixture.replace_token("another-token");
    lab.stopped().await;
    let mut tx = write(server).await;
    tx.internal_delete_uuid(SAM).unwrap();
    tx.commit().unwrap();
    lab.assert_quarantined().await;

    let now = duration_from_epoch_now();
    for age in [2, 4] {
        let mut tx = server
            .write(now + Duration::from_secs(CHANGELOG_MAX_AGE * age))
            .await
            .unwrap();
        tx.purge_recycled().unwrap();
        tx.purge_tombstones().unwrap();
        tx.commit().unwrap();
    }
    let mut tx = server.read().await.unwrap();
    assert!(tx.internal_search_all_uuid(SAM).is_err());
    drop(tx);

    lab.fixture.replace_token(&token);
    lab.rotate().await;
    lab.pass().await;
    for id in [STAFF_ID, CONSULTING_ID] {
        let row = lab.row(id).await;
        assert_eq!(active(&row), Some(false));
        assert!(!is_pending(&row));
    }
    assert_eq!(lab.forwarded("PATCH"), 2);
}

/// An administrator suspends the User first, so nothing is left to do.
#[qs_test]
async fn suspension_by_an_administrator_is_not_overdue(server: &QueryServer) {
    let lab = Lab::start(server, Behaviour::default()).await;
    lab.pass().await;
    let id = provider_id(&lab.row(CONSULTING_ID).await);
    lab.fixture.hold(&id);
    lab.leave_consulting().await;
    assert_eq!(lab.pass().await.get(&CONSULTING_ID), Some(&Status::Settled));
    let row = lab.row(CONSULTING_ID).await;
    assert!(!is_pending(&row));
    assert_eq!(active(&row), Some(false));
    assert_eq!(lab.forwarded("PATCH"), 0);
}

#[qs_test]
async fn drained_writer_needs_a_new_designation(server: &QueryServer) {
    let lab = Lab::start_inactive(server, Behaviour::default()).await;
    let generation = lab.designate().await;
    assert_eq!(
        lab.writer.drain(DEST).await,
        Err(Stopped::NotActivated),
        "Only the active host can vouch for what it sent"
    );
    lab.writer.activate(DEST, generation).await.unwrap();
    enable_if_disabled(server, &lab.writer, DEST).await;
    lab.only_staff().await;

    // This waits for the request in flight, whose outcome is then part of the records.
    lab.proxy.inject(Fault::LoseResponse);
    let hold = lab.clock.hold();
    let (report, drained) = tokio::join!(lab.writer.reconcile(DEST), async {
        lab.requests(1).await;
        let mut drain = std::pin::pin!(lab.writer.drain(DEST));
        assert!(futures::poll!(&mut drain).is_pending());
        drop(hold);
        drain.await
    });
    assert_eq!(report.assignments.get(&STAFF_ID), Some(&Status::Settled));
    assert_eq!(drained, Ok(()));

    assert_silent(&lab, Stopped::NotActivated).await;
    assert_eq!(
        lab.writer.activate(DEST, generation).await,
        Err(Stopped::Activation(ActivationError::Retired))
    );
    assert_silent(&lab, Stopped::NotActivated).await;

    lab.designate_and_activate().await;
    assert_eq!(lab.pass().await.get(&STAFF_ID), Some(&Status::Settled));
    lab.modify(CONTRACTORS, m_pres(Attribute::Member, &Value::ReferN(SAM)))
        .await;
    assert_eq!(lab.pass().await.get(&CONSULTING_ID), Some(&Status::Settled));
    assert_eq!(lab.forwarded("POST"), 2);
}

/// Another server's progress must not wake this one, or two servers could wake each other forever.
#[qs_pair_test(domain_level = DOMAIN_LEVEL_1_14)]
async fn replicated_progress_does_not_wake(server_a: &QueryServer, server_b: &QueryServer) {
    let refresh = server_a
        .read()
        .await
        .unwrap()
        .supplier_provide_refresh()
        .unwrap();
    let mut tx = write(server_b).await;
    tx.consumer_apply_refresh(refresh).unwrap();
    tx.commit().unwrap();
    let mut tx = write(server_a).await;
    let endpoint = "https://provider.example.org/scim".parse().unwrap();
    Config::create(&mut tx, DEST, endpoint, AddressPolicy::default()).unwrap();
    tx.commit().unwrap();

    let wake = server_b.scim_outbound_wake();
    let replicate = || async {
        let mut tx = write(server_b).await;
        let state = tx.consumer_get_state().unwrap();
        let changes = server_a
            .read()
            .await
            .unwrap()
            .supplier_provide_changes(state)
            .unwrap();
        tx.consumer_apply_changes(changes).unwrap();
        tx.commit().unwrap();
        tokio::time::timeout(Duration::from_millis(50), wake.notified())
            .await
            .is_ok()
    };
    assert!(replicate().await);

    let mut tx = write(server_a).await;
    let health = Health {
        seen_at: Some(1),
        ..Health::default()
    };
    health.save(&mut tx, DEST).unwrap();
    tx.commit().unwrap();
    assert!(!replicate().await);
    let mut tx = server_b.read().await.unwrap();
    assert_eq!(Health::read(&mut tx, DEST).unwrap(), health);
    drop(tx);

    let mut tx = write(server_a).await;
    change(&mut tx, Change::Designate(Uuid::new_v4()));
    tx.commit().unwrap();
    assert!(replicate().await);
}

/// One destination never answers. The other one continues, and a shutdown waits for the outcome.
#[qs_test]
async fn slow_destination_does_not_delay_another(server: &QueryServer) {
    let lab = Lab::start(server, Behaviour::default()).await;
    lab.only_staff().await;
    lab.pass().await;

    let behaviour = Behaviour {
        domains: vec!["example.org".into()],
        emails_are_aliases: true,
        ..Behaviour::default()
    };
    let slow = Fixture::start(&lab.ca, behaviour).await;
    let ca = lab.ca.certificate_path();
    let slow_proxy = FaultProxy::start(&lab.ca, slow.credential(), Some(&ca)).await;
    let mut tx = write(server).await;
    let credential = slow_proxy.credential();
    let endpoint = credential.endpoint().clone();
    Config::create(&mut tx, OTHER_DEST, endpoint, AddressPolicy::default()).unwrap();
    let staff = rule([Source::Person(SAM)], "@example.org");
    apply_destination_rule(&mut tx, OTHER_DEST, STAFF, staff);
    let config = Config::read(&mut tx, OTHER_DEST).unwrap();
    let token = credential.expose().to_string();
    let config = config
        .change(&mut tx, Change::Credential(Some(token)))
        .unwrap();
    let replica = tx.scim_outbound_replica();
    let config = config.change(&mut tx, Change::Designate(replica)).unwrap();
    tx.commit().unwrap();

    let background = Arc::new(writer_for(server, &lab.ca, [DEST, OTHER_DEST]));
    let generation = config.designation.unwrap().generation;
    background.activate(OTHER_DEST, generation).await.unwrap();
    enable_if_disabled(server, &background, OTHER_DEST).await;
    slow_proxy.inject(Fault::StallResponse);
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let worker = background.clone();
    let task = tokio::spawn(async move {
        worker
            .run(async move {
                let _ = stopped.await;
            })
            .await
    });
    tokio::time::timeout(Duration::from_secs(10), slow_proxy.stalled())
        .await
        .unwrap();

    lab.modify(
        SAM,
        Modify::Set(Attribute::DisplayName, ValueSetUtf8::new("Sam L".into())),
    )
    .await;
    // The client gives up on the slow one after ten seconds.
    lab.wait_for(Duration::from_secs(8), async || lab.forwarded("PATCH") > 0)
        .await;
    let monitor = background.monitor();
    assert!(monitor.heartbeat_at.is_some());
    assert!(monitor.destinations[&OTHER_DEST].running_since.is_some());
    assert!(monitor.destinations[&DEST].finished_at.is_some());

    stop.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(15), task)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(background.monitor(), Monitor::default());
    let mut tx = server.read().await.unwrap();
    let rows = Config::assignments(&mut tx, OTHER_DEST).unwrap();
    drop(tx);
    let attempt = rows.values().next().unwrap().attempts.last().unwrap();
    assert_eq!(attempt.outcome, Outcome::Uncertain);
    // The outcome was recorded, so this wasn't cut off.
    assert!(attempt.observed_at.is_some());

    let report = writer_for(server, &lab.ca, [OTHER_DEST])
        .reconcile(OTHER_DEST)
        .await;
    assert_eq!(report.stopped, None);
    assert!(report
        .assignments
        .values()
        .all(|status| *status == Status::Settled));
    assert_eq!(slow_proxy.forwarded_creates().len(), 1);
}

#[qs_test]
async fn incomplete_linked_read_retains_due_suspension_for_retry(server: &QueryServer) {
    let lab = Lab::start(server, Behaviour::default()).await;
    lab.pass().await;
    lab.leave_consulting().await;
    lab.fixture
        .set_behaviour(|behaviour| behaviour.fail_reads = true);
    let report = lab.writer.reconcile(DEST).await;
    assert_eq!(report.stopped, None);
    assert!(report.incomplete_read);
    assert!(is_pending(&lab.row(CONSULTING_ID).await));
    assert_eq!(lab.forwarded("PATCH"), 0);
    lab.fixture
        .set_behaviour(|behaviour| behaviour.fail_reads = false);
    assert_eq!(lab.pass().await.get(&CONSULTING_ID), Some(&Status::Settled));
    assert_eq!(active(&lab.row(CONSULTING_ID).await), Some(false));
    assert!(!is_pending(&lab.row(CONSULTING_ID).await));
}

#[qs_test]
async fn incomplete_inventory_requests_retry_but_policy_holds_do_not(server: &QueryServer) {
    let lab = Lab::start(server, Behaviour::default()).await;
    lab.pass().await;
    lab.fixture
        .set_behaviour(|behaviour| behaviour.list_fault = Some(ListFault::ShortAfter(1)));
    let report = lab.writer.reconcile(DEST).await;
    assert_eq!(report.stopped, None);
    assert!(report.incomplete_read);
    assert!(!report.complete);
    lab.fixture
        .set_behaviour(|behaviour| behaviour.list_fault = None);
    let report = lab.writer.reconcile(DEST).await;
    assert!(!report.incomplete_read);
    assert!(report.complete);
    lab.modify(
        ADMIN,
        Modify::Set(
            Attribute::AccountExpire,
            ValueSetDateTime::new(OffsetDateTime::UNIX_EPOCH),
        ),
    )
    .await;
    let requests = lab.proxy.events().len();
    let report = lab.writer.reconcile(DEST).await;
    assert_eq!(report.stopped, None);
    assert!(!report.incomplete_read);
    assert!(!report.complete);
    assert_eq!(lab.proxy.events().len(), requests);
    assert!(
        matches!(report.assignments.get(&STAFF_ID), Some(Status::Held(Hold::Issues(issues))) if issues.contains(&Issue::UnknownScope))
    );
}

#[qs_test]
async fn verified_quarantine_clear_wakes_the_waiting_worker(server: &QueryServer) {
    let lab = Lab::start(server, Behaviour::default()).await;
    lab.pass().await;
    let token = lab.fixture.replace_token("rejected-for-test");
    assert_eq!(lab.stopped().await, Some(Stopped::CredentialRejected));
    lab.leave_consulting().await;
    let writer = Arc::new(writer(&lab.server, &lab.ca));
    let (stop, shutdown) = tokio::sync::oneshot::channel();
    let running = writer.clone();
    let task = tokio::spawn(async move {
        running
            .run(async {
                let _ = shutdown.await;
            })
            .await
    });
    tokio::time::timeout(Duration::from_secs(10), async {
        while !writer
            .monitor()
            .destinations
            .get(&DEST)
            .is_some_and(|state| state.quarantined)
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    let next = writer.monitor().destinations[&DEST].next_pass_at;
    lab.server.scim_outbound_wake().notify_one();
    // The worker reads the configuration again after a short delay, but still waits.
    tokio::time::sleep(Duration::from_millis(100)).await;
    lab.clock.advance(Duration::from_secs(3));
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(writer.monitor().destinations[&DEST].next_pass_at, next);
    assert_eq!(lab.forwarded("PATCH"), 0);
    let failed_before = lab.health().await.failure.unwrap();
    assert_eq!(
        writer.check_destination(DEST).await,
        Err(Stopped::CredentialRejected)
    );
    let failed_after = lab.health().await.failure.unwrap();
    assert_eq!(failed_after.first_at, failed_before.first_at);
    assert!(failed_after.count > failed_before.count);
    assert_eq!(writer.monitor().destinations[&DEST].next_pass_at, next);
    lab.fixture.replace_token(&token);
    writer.check_destination(DEST).await.unwrap();
    lab.wait_for(Duration::from_secs(15), async || {
        active(&lab.row(CONSULTING_ID).await) == Some(false)
    })
    .await;
    // The check woke the worker, which would otherwise have waited until then.
    assert!(duration_from_epoch_now().as_secs() < next);
    stop.send(()).unwrap();
    task.await.unwrap();
    assert_eq!(lab.forwarded("PATCH"), 1);
}

#[qs_test]
async fn snapshot_uses_passed_clock_and_schedules_approver_validity(server: &QueryServer) {
    let lab = Lab::start(server, Behaviour::default()).await;
    lab.pass().await;
    let now = Duration::from_secs(2_000_000_000);
    for (id, start, end) in [(ADMIN, 5, 20), (SAM, 10, 30)] {
        lab.modify(
            id,
            Modify::Set(
                Attribute::AccountValidFrom,
                ValueSetDateTime::new(
                    OffsetDateTime::UNIX_EPOCH + now + Duration::from_secs(start),
                ),
            ),
        )
        .await;
        lab.modify(
            id,
            Modify::Set(
                Attribute::AccountExpire,
                ValueSetDateTime::new(OffsetDateTime::UNIX_EPOCH + now + Duration::from_secs(end)),
            ),
        )
        .await;
    }
    let mut tx = server.read().await.unwrap();
    let snapshot = Snapshot::read_at(&mut tx, DEST, now).unwrap();
    assert_eq!(
        snapshot.next_validity_change(now),
        Some(now + Duration::from_secs(5))
    );
    let at = now + Duration::from_secs(11);
    let snapshot = Snapshot::read_at(&mut tx, DEST, at).unwrap();
    assert_eq!(
        snapshot.next_validity_change(at),
        Some(now + Duration::from_secs(20))
    );
    assert_eq!(
        snapshot.evaluate(at, &BTreeMap::new(), None, |mut all| all
            .remove(&STAFF_ID)
            .unwrap()
            .eligibility),
        Eligibility::Assigned
    );
    drop(tx);
    let mut tx = write(server).await;
    let at = now + Duration::from_secs(11);
    let (snapshot, changed) = Snapshot::read_and_record_removals(&mut tx, DEST, at, None).unwrap();
    assert!(!changed);
    snapshot.evaluate(at, &BTreeMap::new(), None, |all| {
        assert_eq!(all[&STAFF_ID].eligibility, Eligibility::Assigned);
    });
    let at = now + Duration::from_secs(21);
    let (snapshot, changed) = Snapshot::read_and_record_removals(&mut tx, DEST, at, None).unwrap();
    assert!(!changed);
    snapshot.evaluate(at, &BTreeMap::new(), None, |all| {
        assert_eq!(all[&STAFF_ID].eligibility, Eligibility::Unknown);
        assert!(all[&STAFF_ID].issues.contains(&Issue::UnknownScope));
    });
    assert_eq!(
        snapshot.next_validity_change(at),
        Some(now + Duration::from_secs(30))
    );
}

#[qs_test]
async fn failed_pre_suspension_read_retries_when_due_without_another_commit(server: &QueryServer) {
    let lab = Lab::start(server, Behaviour::default()).await;
    lab.pass().await;
    lab.leave_consulting().await;
    // Consume the already committed removal wake before measuring timer-only recovery.
    lab.server.scim_outbound_wake().notified().await;
    lab.fixture
        .set_behaviour(|behaviour| behaviour.fail_reads = true);
    let writer = Arc::new(writer(&lab.server, &lab.ca));
    let (stop, shutdown) = tokio::sync::oneshot::channel();
    let running = writer.clone();
    let task = tokio::spawn(async move {
        running
            .run(async {
                let _ = shutdown.await;
            })
            .await;
    });
    tokio::time::timeout(Duration::from_secs(15), async {
        while !writer
            .monitor()
            .destinations
            .get(&DEST)
            .is_some_and(|state| state.finished_at.is_some())
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    let state = writer.monitor().destinations[&DEST].clone();
    assert!(!state.stopped);
    assert_eq!(state.next_pass_at - state.finished_at.unwrap(), 30);
    assert_eq!(lab.forwarded("PATCH"), 0);
    assert!(is_pending(&lab.row(CONSULTING_ID).await));
    // Restoring the synthetic provider sends no directory commit or worker notification.
    lab.fixture
        .set_behaviour(|behaviour| behaviour.fail_reads = false);
    // Nothing happens before the retry is due.
    let due = Duration::from_secs(state.next_pass_at);
    let before = due - Duration::from_secs(10) - duration_from_epoch_now();
    lab.clock.advance(before);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(writer.monitor().destinations[&DEST], state);
    assert!(is_pending(&lab.row(CONSULTING_ID).await));
    lab.clock.advance(Duration::from_secs(11));
    tokio::time::timeout(Duration::from_secs(15), async {
        while active(&lab.row(CONSULTING_ID).await) != Some(false) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    stop.send(()).unwrap();
    task.await.unwrap();
    assert_eq!(lab.forwarded("PATCH"), 1);
}

#[qs_test]
async fn one_failed_user_read_does_not_delay_another_persons_removal(server: &QueryServer) {
    const ROBIN: Uuid = uuid!("a2b6cc4a-4259-4699-8439-49928631cdd1");
    let lab = Lab::start(server, Behaviour::default()).await;
    let mut tx = write(server).await;
    tx.internal_create(vec![crate::server::access::scim_outbound::person(
        ROBIN, "robin",
    )])
    .unwrap();
    tx.internal_modify_uuid(
        STAFF_GROUP,
        &ModifyList::new_list(vec![m_pres(Attribute::Member, &Value::ReferN(ROBIN))]),
    )
    .unwrap();
    tx.commit().unwrap();
    lab.pass().await;
    let robin = assignment_id(DEST, ROBIN, STAFF);
    let failed = provider_id(&lab.row(CONSULTING_ID).await);
    lab.leave_consulting().await;
    lab.server.scim_outbound_wake().notified().await;
    lab.fixture
        .set_behaviour(|behaviour| behaviour.failed_read_id = Some(failed));
    let writer = Arc::new(writer(&lab.server, &lab.ca));
    let (stop, shutdown) = tokio::sync::oneshot::channel();
    let running = writer.clone();
    let task = tokio::spawn(async move {
        running
            .run(async {
                let _ = shutdown.await;
            })
            .await;
    });
    tokio::time::timeout(Duration::from_secs(15), async {
        while !writer
            .monitor()
            .destinations
            .get(&DEST)
            .is_some_and(|state| state.finished_at.is_some())
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    assert!(is_pending(&lab.row(CONSULTING_ID).await));
    assert_eq!(active(&lab.row(robin).await), Some(true));
    let retry = writer.monitor().destinations[&DEST].next_pass_at;
    let revision = Config::read(&mut server.read().await.unwrap(), DEST)
        .unwrap()
        .revision;
    lab.modify(
        STAFF_GROUP,
        m_remove(Attribute::Member, &PartialValue::Refer(ROBIN)),
    )
    .await;
    lab.wait_for(Duration::from_secs(10), async || {
        active(&lab.row(robin).await) == Some(false)
    })
    .await;
    // The commit woke the worker, before the retry for the other person.
    assert!(duration_from_epoch_now().as_secs() < retry);
    assert_eq!(
        Config::read(&mut server.read().await.unwrap(), DEST)
            .unwrap()
            .revision,
        revision
    );
    assert!(is_pending(&lab.row(CONSULTING_ID).await));
    stop.send(()).unwrap();
    task.await.unwrap();
    assert_eq!(lab.forwarded("PATCH"), 1);
}
