//! Removal must survive unresolved writes and only follow the assignment's own User.
use super::fixture::Outage;
use super::*;
use kanidm_proto::scim_outbound::{HeldAccounts, HeldReason, WriterBlock};

#[qs_test]
async fn uncertain_alias_update_does_not_block_observed_removal(server: &QueryServer) {
    let mut lab = Lab::start(server, Behaviour::default()).await;
    lab.only_staff().await;
    assert_eq!(lab.pass().await[&STAFF_ID], Status::Settled);
    let original = lab.row(STAFF_ID).await.unwrap();
    let id = original.link().unwrap().provider_id.to_owned();
    set_staff_alias(server, "staff@example.org").await;
    lab.proxy.inject(Fault::LoseUpdateResponse);
    let held = Status::Held(Hold::Issues(vec![Issue::UnmanagedAlias]));
    assert_eq!(lab.pass().await[&STAFF_ID], held);
    let uncertain = lab.row(STAFF_ID).await.unwrap();
    assert!(matches!(
        uncertain.attempts[1].request,
        Request::UpdateAliases { .. }
    ));
    assert_eq!(uncertain.attempts[1].outcome, Outcome::Uncertain);
    assert!(uncertain.managed_aliases.is_empty());

    // Repeating the alias mutation remains unsafe, including after restart.
    lab.restart();
    assert_eq!(lab.pass().await[&STAFF_ID], held);
    assert_eq!(lab.row(STAFF_ID).await.unwrap(), uncertain);
    assert_eq!(lab.forwarded("PATCH"), 1);

    // A real directory removal permits only active=false on the linked ID.
    let mut tx = write(server).await;
    tx.internal_delete_uuid(SAM).unwrap();
    tx.commit().unwrap();
    lab.restart();
    assert_eq!(lab.pass().await[&STAFF_ID], Status::Settled);
    let done = lab.row(STAFF_ID).await.unwrap();
    assert_eq!(done.link().unwrap().provider_id, id);
    assert!(done.attempts.starts_with(&uncertain.attempts));
    assert!(
        matches!(&done.attempts[2].request, Request::Suspend { id: target, .. } if target == &id)
    );
    assert_eq!(done.confirmed.as_ref().unwrap().active, Some(false));
    assert_eq!(done.completed_revision, Some(done.revision));
    assert_eq!((lab.forwarded("POST"), lab.forwarded("PATCH")), (1, 2));
    assert_eq!(lab.count(STAFF_ID), 1);
}

async fn recover_after_purge(server: &QueryServer, delayed: bool) {
    let mut lab = Lab::start(server, Behaviour::default()).await;
    lab.only_staff().await;
    if delayed {
        lab.proxy.inject(Fault::DelayRequest);
        assert_eq!(lab.pass().await[&STAFF_ID], OUTSTANDING);
    } else {
        lab.proxy.inject(Fault::StallResponse);
        tokio::select! {
            report = lab.writer.reconcile(DEST) => panic!("The pass wasn't interrupted: {report:?}"),
            () = lab.proxy.stalled() => {}
        }
        assert_eq!(lab.count(STAFF_ID), 1);
    }
    let original = lab.row(STAFF_ID).await.unwrap();
    assert!(original.link().is_none());
    let mut tx = write(server).await;
    tx.internal_delete_uuid(SAM).unwrap();
    let (snapshot, changed) =
        Snapshot::read_and_record_removals(&mut tx, DEST, duration_from_epoch_now(), None).unwrap();
    assert!(snapshot.assignments[&STAFF_ID].link().is_none());
    tx.commit().unwrap();
    purge_sam(server).await;
    lab.restart();
    if delayed {
        assert_eq!(
            lab.proxy.release_delayed().await,
            hyper::StatusCode::CREATED
        );
    }
    let created = lab.proxy.forwarded_creates();
    let id = created[0].resource_id.as_deref().unwrap();
    assert_eq!(lab.pass().await[&STAFF_ID], Status::Settled);
    assert!(changed);
    let done = lab.row(STAFF_ID).await.unwrap();
    assert_eq!(done.link().unwrap().provider_id, id);
    assert!(done.confirmed_removal());
    assert!(!done.pending_suspension());
    assert_eq!(done.confirmed.as_ref().unwrap().active, Some(false));
    assert!(done.attempts[0].recovery.is_some());
    assert_eq!(
        done.attempts[0].correlation_id,
        original.attempts[0].correlation_id
    );
    assert_eq!(done.attempts.len(), 2);
    lab.restart();
    assert_eq!(lab.pass().await[&STAFF_ID], Status::Settled);
    assert_eq!(lab.row(STAFF_ID).await.unwrap(), done);
    assert_eq!((lab.forwarded("POST"), lab.forwarded("PATCH")), (1, 1));
    assert_eq!(lab.count(STAFF_ID), 1);
}

#[qs_test]
async fn late_create_recovers_after_observed_removal_and_purge(server: &QueryServer) {
    recover_after_purge(server, true).await;
}

#[qs_test]
async fn lost_response_recovers_original_user_after_removal_and_purge(server: &QueryServer) {
    recover_after_purge(server, false).await;
}

#[qs_test]
async fn requalification_clears_unlinked_create_removal_before_recovery(server: &QueryServer) {
    let mut lab = Lab::start(server, Behaviour::default()).await;
    lab.only_staff().await;
    lab.proxy.inject(Fault::DelayRequest);
    assert_eq!(lab.pass().await[&STAFF_ID], OUTSTANDING);
    let mut tx = write(server).await;
    tx.internal_delete_uuid(SAM).unwrap();
    let (_, changed) =
        Snapshot::read_and_record_removals(&mut tx, DEST, duration_from_epoch_now(), None).unwrap();
    assert!(changed);
    tx.commit().unwrap();
    let mut tx = write(server).await;
    tx.internal_revive_uuid(SAM).unwrap();
    let (_, changed) =
        Snapshot::read_and_record_removals(&mut tx, DEST, duration_from_epoch_now(), None).unwrap();
    assert!(changed);
    tx.commit().unwrap();
    lab.restart();
    assert_eq!(
        lab.proxy.release_delayed().await,
        hyper::StatusCode::CREATED
    );
    assert_eq!(lab.pass().await[&STAFF_ID], Status::Settled);
    let linked = lab.row(STAFF_ID).await.unwrap();
    assert!(!linked.confirmed_removal());
    assert_eq!(linked.confirmed.as_ref().unwrap().active, Some(true));

    // If the later removal was never observed, purge alone supplies no proof.
    let mut tx = write(server).await;
    tx.internal_delete_uuid(SAM).unwrap();
    tx.commit().unwrap();
    purge_sam(server).await;
    lab.restart();
    assert_eq!(
        lab.pass().await[&STAFF_ID],
        Status::Held(Hold::Issues(vec![Issue::UnknownPerson]))
    );
    assert_eq!(lab.row(STAFF_ID).await.unwrap(), linked);
    assert_eq!((lab.forwarded("POST"), lab.forwarded("PATCH")), (1, 0));
}

async fn details(lab: &Lab) -> kanidm_proto::scim_outbound::Details {
    let actor = lab.operator().await;
    let mut tx = lab.server.read().await.unwrap();
    let now = duration_from_epoch_now();
    let Ok(Reply::Details(Some(details))) =
        admin::query(&mut tx, &actor, DEST, Query::Details, now)
    else {
        panic!("Expected details");
    };
    details
}

/// Suspend Sam's only User because Sam left the group.
async fn suspended(server: &QueryServer) -> (Lab, Assignment) {
    let lab = Lab::start(server, Behaviour::default()).await;
    lab.only_staff().await;
    lab.pass().await;
    lab.leave_staff().await;
    assert_eq!(lab.pass().await[&STAFF_ID], Status::Settled);
    let row = lab.row(STAFF_ID).await.unwrap();
    assert!(row.confirmed_removal() && row.is_suspended() && !row.pending_suspension());
    (lab, row)
}

/// Sam leaves, the User is suspended, Sam's entry is deleted, then an administrator deletes the
/// User at the provider. Earlier versions held this forever.
#[qs_test]
async fn deleted_user_of_a_confirmed_suspension_is_settled(server: &QueryServer) {
    let (mut lab, done) = suspended(server).await;
    let mut tx = write(server).await;
    tx.internal_delete_uuid(SAM).unwrap();
    // What an earlier version saved about the same assignment.
    let mut health = Health::read(&mut tx, DEST).unwrap();
    health.held = 1;
    health.held_ids = Some([STAFF_ID].into());
    health.save(&mut tx, DEST).unwrap();
    tx.commit().unwrap();
    // The operator can't read a recycled person, so nothing says whose account is held.
    let listed = |hidden| HeldAccounts::Listed {
        accounts: Vec::new(),
        hidden,
    };
    assert_eq!(details(&lab).await.held, listed(1));
    lab.fixture.remove(&STAFF_ID.to_string());

    // The same evidence settles it after a restart, and once nothing is left of Sam's entry.
    for purged in [false, true] {
        if purged {
            purge_sam(server).await;
        }
        lab.restart();
        assert_eq!(lab.pass().await[&STAFF_ID], Status::Settled);
        let health = Health::read(&mut server.read().await.unwrap(), DEST).unwrap();
        assert_eq!((health.held, health.unresolved), (0, 0));
        assert_eq!(details(&lab).await.held, listed(0));
        // The link, the attempts and the reserved login all remain.
        assert_eq!(lab.row(STAFF_ID).await.as_ref(), Some(&done));
    }
    assert_eq!((lab.forwarded("POST"), lab.forwarded("PATCH")), (1, 1));
}

/// Absence can't confirm a suspension, no matter what happens to Sam's entry later.
#[qs_test]
async fn deletion_before_a_confirmed_suspension_stays_held(server: &QueryServer) {
    let mut lab = Lab::start(server, Behaviour::default()).await;
    lab.only_staff().await;
    lab.pass().await;
    lab.fixture.remove(&STAFF_ID.to_string());
    lab.leave_staff().await;
    // Sam can also leave during a pass, after it looked for suspensions.
    let snapshot = Snapshot::read(&mut server.read().await.unwrap(), DEST).unwrap();
    snapshot.evaluate(snapshot.read_at, &BTreeMap::new(), Some(&[]), |all| {
        assert_eq!(all[&STAFF_ID].eligibility, Eligibility::ConfirmedRemoval);
        assert_eq!(all[&STAFF_ID].issues, [Issue::MissingLinkedUser]);
    });
    assert_eq!(lab.pass().await[&STAFF_ID], issue(Issue::MissingLinkedUser));
    let mut tx = write(server).await;
    tx.internal_delete_uuid(SAM).unwrap();
    tx.commit().unwrap();
    purge_sam(server).await;
    lab.restart();
    assert_eq!(lab.pass().await[&STAFF_ID], issue(Issue::MissingLinkedUser));
    assert!(is_pending(&lab.row(STAFF_ID).await));
    assert_eq!((lab.forwarded("POST"), lab.forwarded("PATCH")), (1, 0));
}

/// Every pass decides again, so a settled deletion never hides what the provider shows later.
#[qs_test]
async fn settled_deletion_follows_the_provider(server: &QueryServer) {
    let (lab, done) = suspended(server).await;
    let id = done.link().unwrap().provider_id.to_owned();
    let external_id = STAFF_ID.to_string();

    // The inventory omits the User, who is active again.
    lab.fixture.reactivate(&id);
    lab.fixture.hide(&id, 1);
    assert_eq!(lab.pass().await[&STAFF_ID], Status::Settled);
    assert_eq!(active(&lab.row(STAFF_ID).await), Some(false));
    assert_eq!(lab.forwarded("PATCH"), 2);

    // The provider ID now names somebody else.
    lab.fixture.rename(&id, "someone@example.org", None);
    let reused = issue(Issue::UnverifiedOwnership);
    assert_eq!(lab.pass().await[&STAFF_ID], reused);
    lab.fixture
        .rename(&id, "sam@example.org", Some(&external_id));

    // Another User has the assignment's identifier, so Sam may still have an account.
    lab.fixture.remove(&external_id);
    for spelling in [external_id.clone(), external_id.to_uppercase()] {
        lab.fixture
            .add_local_user("other@example.org", Some(&spelling));
        assert_eq!(lab.pass().await[&STAFF_ID], issue(Issue::MissingLinkedUser));
        lab.fixture.remove(&spelling);
        assert_eq!(lab.pass().await[&STAFF_ID], Status::Settled);
    }

    // An incomplete inventory doesn't show that anyone is absent.
    lab.fixture
        .set_behaviour(|behaviour| behaviour.list_fault = Some(ListFault::Malformed));
    assert_eq!(
        lab.pass().await[&STAFF_ID],
        issue(Issue::IncompleteProvider)
    );
    lab.fixture
        .set_behaviour(|behaviour| behaviour.list_fault = None);

    // An unrelated account may use the address.
    lab.fixture.add_local_user("sam@example.org", None);
    assert_eq!(lab.pass().await[&STAFF_ID], Status::Settled);
    assert_eq!((lab.forwarded("POST"), lab.forwarded("PATCH")), (1, 2));
}

/// Fail to read this User, but still list it.
fn fail_read(lab: &Lab, id: Option<&str>) {
    lab.fixture
        .set_behaviour(|behaviour| behaviour.failed_read_id = id.map(str::to_owned));
}

/// The inventory shows that the User is active again, but reading the User fails. The deletion that
/// follows is then not that of a suspended User.
#[qs_test]
async fn reactivation_in_an_inventory_makes_the_suspension_due(server: &QueryServer) {
    let (mut lab, done) = suspended(server).await;
    let id = done.link().unwrap().provider_id.to_owned();
    for is_deleted in [false, true] {
        lab.fixture.reactivate(&id);
        fail_read(&lab, Some(&id));
        let incomplete = issue(Issue::IncompleteProvider);
        assert_eq!(lab.pass().await[&STAFF_ID], incomplete);
        assert!(is_pending(&lab.row(STAFF_ID).await));
        fail_read(&lab, None);
        if !is_deleted {
            assert_eq!(lab.pass().await[&STAFF_ID], Status::Settled);
            assert!(!is_pending(&lab.row(STAFF_ID).await));
        }
    }
    lab.fixture.remove(&STAFF_ID.to_string());
    lab.restart();
    for _ in 0..2 {
        assert_eq!(lab.pass().await[&STAFF_ID], issue(Issue::MissingLinkedUser));
    }
    assert_eq!((lab.forwarded("POST"), lab.forwarded("PATCH")), (1, 2));
}

/// The same while Sam qualifies again, so there is no removal that could be due.
#[qs_test]
async fn reactivation_of_a_qualified_person_is_kept_for_the_next_removal(server: &QueryServer) {
    let (lab, done) = suspended(server).await;
    let id = done.link().unwrap().provider_id.to_owned();
    lab.modify(STAFF_GROUP, m_pres(Attribute::Member, &Value::ReferN(SAM)))
        .await;
    let held = Status::Held(Hold::PendingReinstatement);
    assert_eq!(lab.pass().await[&STAFF_ID], held);
    lab.fixture.reactivate(&id);
    fail_read(&lab, Some(&id));
    lab.pass().await;
    lab.modify(STAFF_GROUP, m_purge(Attribute::Member)).await;
    lab.fixture.remove(&STAFF_ID.to_string());
    assert_eq!(lab.pass().await[&STAFF_ID], issue(Issue::MissingLinkedUser));
}

/// Another spelling of the externalId holds the User, but it still is the same one.
#[qs_test]
async fn reactivation_counts_with_another_spelling(server: &QueryServer) {
    let (lab, done) = suspended(server).await;
    let id = done.link().unwrap().provider_id.to_owned();
    let spelling = STAFF_ID.to_string().to_uppercase();
    lab.fixture.reactivate(&id);
    lab.fixture.rename(&id, "sam@example.org", Some(&spelling));
    let held = issue(Issue::UnverifiedOwnership);
    assert_eq!(lab.pass().await[&STAFF_ID], held);
    lab.fixture.remove(&spelling);
    assert_eq!(lab.pass().await[&STAFF_ID], issue(Issue::MissingLinkedUser));
}

/// Without a list, one User is read to find out whether the provider answers.
#[qs_test]
async fn reactivation_during_an_outage_is_recorded(server: &QueryServer) {
    let (lab, done) = suspended(server).await;
    lab.fixture.reactivate(done.link().unwrap().provider_id);
    lab.fixture
        .set_behaviour(|behaviour| behaviour.outage = Outage::Lists);
    lab.pass().await;
    assert!(is_pending(&lab.row(STAFF_ID).await));
    lab.fixture.remove(&STAFF_ID.to_string());
    lab.fixture
        .set_behaviour(|behaviour| behaviour.outage = Outage::None);
    assert_eq!(lab.pass().await[&STAFF_ID], issue(Issue::MissingLinkedUser));
}

/// Sam's entry is revived and qualifies again. Only an administrator can decide what replaces the
/// deleted User.
#[qs_test]
async fn settled_deletion_is_held_again_for_a_revived_person(server: &QueryServer) {
    let (mut lab, _) = suspended(server).await;
    let mut tx = write(server).await;
    tx.internal_delete_uuid(SAM).unwrap();
    tx.commit().unwrap();
    lab.fixture.remove(&STAFF_ID.to_string());
    assert_eq!(lab.pass().await[&STAFF_ID], Status::Settled);

    let mut tx = write(server).await;
    tx.internal_revive_uuid(SAM).unwrap();
    tx.commit().unwrap();
    assert_eq!(lab.pass().await[&STAFF_ID], Status::Settled);
    lab.modify(STAFF_GROUP, m_pres(Attribute::Member, &Value::ReferN(SAM)))
        .await;
    for _ in 0..2 {
        lab.restart();
        assert_eq!(lab.pass().await[&STAFF_ID], issue(Issue::MissingLinkedUser));
        // The saved User is suspended, but there is none that somebody could turn back on.
        let expected = HeldReason {
            issues: vec![Issue::MissingLinkedUser],
            ..HeldReason::default()
        };
        assert_eq!(reason(&lab).await, expected);
    }
    lab.modify(STAFF_GROUP, m_purge(Attribute::Member)).await;
    assert_eq!(lab.pass().await[&STAFF_ID], Status::Settled);
    assert_eq!((lab.forwarded("POST"), lab.forwarded("PATCH")), (1, 1));
}

/// The only reason in the details, for Sam, who qualifies again while the User is suspended.
async fn reason(lab: &Lab) -> HeldReason {
    let HeldAccounts::Listed { accounts, hidden } = details(lab).await.held else {
        panic!("Expected a list");
    };
    assert_eq!((accounts.len(), hidden), (1, 0));
    assert_eq!(accounts[0].person, Some(SAM));
    accounts[0].reason.clone().unwrap()
}

async fn suspended_and_qualified(server: &QueryServer) -> Lab {
    let (lab, _) = suspended(server).await;
    lab.modify(STAFF_GROUP, m_pres(Attribute::Member, &Value::ReferN(SAM)))
        .await;
    let held = Status::Held(Hold::PendingReinstatement);
    assert_eq!(lab.pass().await[&STAFF_ID], held);
    assert!(reason(&lab).await.pending_reinstatement);
    lab
}

/// Without a list of all Users, nothing shows that the suspended one still exists.
#[qs_test]
async fn an_incomplete_inventory_does_not_show_that_a_user_exists(server: &QueryServer) {
    let lab = suspended_and_qualified(server).await;
    lab.fixture.remove(&STAFF_ID.to_string());
    lab.fixture
        .set_behaviour(|behaviour| behaviour.list_fault = Some(ListFault::Malformed));
    assert!(lab.writer.reconcile(DEST).await.incomplete_read);
    let health = lab.health().await;
    assert_eq!(health.held_ids, Some([STAFF_ID].into()));
    assert_eq!(health.missing_ids, None);
    assert_eq!(reason(&lab).await, HeldReason::default());
}

/// The retry finds out that the User is gone, so what the last pass knew doesn't count any more.
#[qs_test]
async fn a_retry_replaces_what_was_known_about_the_user(server: &QueryServer) {
    let lab = suspended_and_qualified(server).await;
    lab.fixture.remove(&STAFF_ID.to_string());
    let actor = lab.operator().await;
    let retry = Command::Retry {
        revision: lab.status(&actor).await.revision,
        person: SAM,
        rule: STAFF,
    };
    assert!(matches!(
        lab.administer(&actor, retry).await,
        Ok(Reply::WriterBlocked(WriterBlock::Held))
    ));
    assert_eq!(lab.health().await.missing_ids, None);
    assert_eq!(reason(&lab).await, HeldReason::default());
    assert_eq!(lab.pass().await[&STAFF_ID], issue(Issue::MissingLinkedUser));
    assert_eq!(reason(&lab).await.issues, [Issue::MissingLinkedUser]);
}

/// The backup shows the suspension, but not what the writer saw afterwards.
#[qs_test]
async fn restored_suspension_needs_recovery_before_a_deletion_is_settled(server: &QueryServer) {
    use kanidm_proto::backup::BackupCompression;
    let (mut lab, done) = suspended(server).await;
    let mut backup = Vec::new();
    let mut tx = server.read().await.unwrap();
    tx.get_be_txn()
        .backup(&mut backup, BackupCompression::NoCompression)
        .unwrap();
    drop(tx);
    lab.fixture.remove(&STAFF_ID.to_string());
    restore_backup(&mut lab, &backup).await;
    lab.designate_and_activate().await;
    assert_eq!(lab.pass().await[&STAFF_ID], issue(Issue::MissingLinkedUser));
    assert_eq!(lab.health().await.missing_ids, Some([STAFF_ID].into()));
    let review = lab.writer.review_recovery(DEST).await.unwrap().unwrap();
    lab.writer.finish_recovery(DEST, &review).await.unwrap();
    assert_eq!(lab.health().await.missing_ids, None);
    assert_eq!(lab.pass().await[&STAFF_ID], Status::Settled);
    assert_eq!(lab.row(STAFF_ID).await, Some(done));
}

/// Sam leaves while a profile update is prepared, and the process stops during the suspension.
#[qs_test]
async fn suspension_is_never_sent_without_its_removal(server: &QueryServer) {
    let lab = Lab::start(server, Behaviour::default()).await;
    lab.only_staff().await;
    lab.pass().await;
    let name = ValueSetUtf8::new("Sam L".into());
    lab.modify(SAM, Modify::Set(Attribute::DisplayName, name))
        .await;
    lab.proxy.inject(Fault::StallUpdateResponse);
    let id = provider_id(&lab.row(STAFF_ID).await);
    let reads = || {
        let events = lab.proxy.events();
        let linked = |event: &&proxy::Event| event.resource_id.as_deref() == Some(id.as_str());
        events.iter().filter(linked).count()
    };
    let before = reads();
    let leave = async {
        // The linked User was read, but nothing is decided yet.
        while reads() == before {
            tokio::task::yield_now().await;
        }
        let mut tx = write(server).await;
        tx.internal_delete_uuid(SAM).unwrap();
        tx.commit().unwrap();
        lab.proxy.stalled().await;
    };
    tokio::select! {
        // Look for the read first, so that the writer can't have used its response before.
        biased;
        () = leave => {}
        report = lab.writer.reconcile(DEST) => panic!("Expected interruption: {report:?}"),
    }
    let row = lab.row(STAFF_ID).await.unwrap();
    assert_eq!(row.attempts.len(), 2);
    assert!(matches!(row.attempts[1].request, Request::Suspend { .. }));
    assert!(row.confirmed_removal());
}
