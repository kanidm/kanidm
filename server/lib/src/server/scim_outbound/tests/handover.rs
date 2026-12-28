//! Manual handover between two real backends. The only messages between replicas
//! are supplier refreshes and incremental batches. The provider's observations
//! and the proxy's knowledge of a delayed request never enter either writer.
use super::*;
use crate::repl::proto::ConsumerState;

async fn refresh(from: &QueryServer, to: &QueryServer) {
    let data = from
        .read()
        .await
        .unwrap()
        .supplier_provide_refresh()
        .unwrap();
    let mut tx = write(to).await;
    let old = tx.scim_outbound_replica();
    tx.consumer_apply_refresh(data).unwrap();
    tx.commit().unwrap();
    let mut permissions = write(to).await;
    grant(&mut permissions, READ, WRITE);
    permissions.commit().unwrap();
    let tx = to.read().await.unwrap();
    assert_ne!(tx.scim_outbound_replica(), old);
    assert_eq!(tx.get_domain_version(), DOMAIN_LEVEL_1_14);
}

async fn increment(from: &QueryServer, to: &QueryServer) {
    let mut tx = write(to).await;
    let data = from
        .read()
        .await
        .unwrap()
        .supplier_provide_changes(tx.consumer_get_state().unwrap())
        .unwrap();
    assert!(matches!(
        tx.consumer_apply_changes(data),
        Ok(ConsumerState::Ok)
    ));
    tx.commit().unwrap();
}

async fn row(server: &QueryServer) -> Option<Assignment> {
    let mut tx = server.read().await.unwrap();
    Config::assignments(&mut tx, DEST)
        .unwrap()
        .remove(&STAFF_ID)
}

#[derive(Clone, Copy, PartialEq)]
enum History {
    Intent,
    Neither,
}

#[derive(Clone, Copy, PartialEq)]
enum Delivery {
    BeforeTakeover,
    AfterLookup,
}

#[derive(Clone, Copy, PartialEq)]
enum Membership {
    Retained,
    Removed,
}

async fn handover(
    a: &QueryServer,
    b: &QueryServer,
    history: History,
    delivery: Delivery,
    membership: Membership,
) {
    let lab = Lab::start(a, Behaviour::default()).await;
    lab.only_staff().await;
    let dir = tempfile::tempdir().unwrap();
    let store = ActivationStore::for_database(&dir.path().join("kanidm.db"));
    let invalidate = store.clone();
    let b = &b.clone().with_scim_outbound_invalidation(Arc::new(move || {
        invalidate
            .invalidate()
            .map_err(|_| OperationError::InvalidState)
    }));
    refresh(a, b).await;
    let replacement = Writer::new(
        b.clone(),
        store.clone(),
        BTreeMap::from([(DEST, std::fs::read(lab.ca.certificate_path()).unwrap())]),
    );
    let previous = lab.activation().get(DEST).unwrap().unwrap();
    assert_eq!(store.get(DEST), Ok(None));
    assert_eq!(
        replacement.reconcile(DEST).await.stopped,
        Some(Stopped::NotDesignated)
    );
    assert!(lab.proxy.events().is_empty());

    // The proxy holds A's POST, so we can cut replication after intent but
    // before confirmation. In the other case B has only the initial refresh.
    lab.proxy.inject(Fault::DelayRequest);
    assert_eq!(lab.pass().await.get(&STAFF_ID), Some(&OUTSTANDING));
    assert_eq!(lab.count(STAFF_ID), 0);
    if history == History::Intent {
        increment(a, b).await;
        let pending = row(b).await.unwrap();
        assert_eq!(Some(&pending), lab.row(STAFF_ID).await.as_ref());
        assert!(pending.link().is_none());
        assert_eq!(pending.claims().next().unwrap().0, "sam@example.org");
    } else {
        assert!(row(b).await.is_none());
    }
    if delivery == Delivery::BeforeTakeover {
        assert_eq!(
            lab.proxy.release_delayed().await,
            hyper::StatusCode::CREATED
        );
        assert_eq!(lab.pass().await.get(&STAFF_ID), Some(&Status::Settled));
        assert!(lab.row(STAFF_ID).await.unwrap().link().is_some());
        assert_eq!(lab.count(STAFF_ID), 1);
    }

    lab.writer.deactivate(DEST).unwrap();
    assert_silent(&lab, Stopped::NotActivated).await;
    let requests = lab.proxy.events().len();
    let mut tx = write(b).await;
    if membership == Membership::Removed {
        apply_rule(
            &mut tx,
            STAFF,
            rule([Source::Group(STAFF_GROUP)], "@example.org"),
        );
        tx.internal_modify_uuid(STAFF_GROUP, &ModifyList::new_purge(Attribute::Member))
            .unwrap();
    }
    let replica = tx.scim_outbound_replica();
    assert_ne!(previous.replica, replica);
    let next = change(&mut tx, Change::Designate(replica))
        .designation
        .unwrap();
    tx.commit().unwrap();
    assert_ne!(previous.generation, next.generation);
    assert_eq!(
        replacement.activate(DEST, previous.generation).await,
        Err(Stopped::NotDesignated)
    );
    assert_eq!(
        replacement.reconcile(DEST).await.stopped,
        Some(Stopped::NotActivated)
    );
    assert_eq!(lab.proxy.events().len(), requests);
    replacement.activate(DEST, next.generation).await.unwrap();

    let removed = membership == Membership::Removed;
    if delivery == Delivery::AfterLookup {
        let report = replacement.reconcile(DEST).await;
        assert!(lab.proxy.events().len() > requests);
        assert_eq!(
            lab.forwarded("POST"),
            0,
            "B must not race A's outstanding create"
        );
        assert_eq!(lab.forwarded("PATCH"), 0);
        if history == History::Intent {
            assert_eq!(report.assignments.get(&STAFF_ID), Some(&OUTSTANDING));
            assert_eq!(is_pending(&row(b).await), removed);
        } else {
            assert!(row(b).await.is_none());
        }
        assert_eq!(
            lab.proxy.release_delayed().await,
            hyper::StatusCode::CREATED
        );
    }
    let report = replacement.reconcile(DEST).await;
    assert!(lab.proxy.events().len() > requests);
    assert_eq!(report.stopped, None);
    let creates = lab.proxy.forwarded_creates();
    assert_eq!(creates.len(), 1);
    let original = creates[0].resource_id.as_deref().unwrap();
    let observer =
        client::ScimClient::new(lab.fixture.credential(), Some(&lab.ca.certificate_path()));
    let result = observer
        .lookup(client::Query::ExternalId(&STAFF_ID.to_string()), 10)
        .await;
    assert!(result.complete);
    assert_eq!(result.matches.len(), 1);
    assert_eq!(result.matches[0].id, original);
    assert_eq!(result.matches[0].external_id, Some(STAFF_ID.to_string()));
    assert_eq!(
        result.matches[0].active,
        Some(!removed || history == History::Neither)
    );
    assert_eq!(lab.forwarded("DELETE"), 0);
    if history == History::Neither {
        assert!(row(b).await.is_none());
        assert_eq!(lab.forwarded("PATCH"), 0);
        assert!(
            matches!(report.assignments.get(&STAFF_ID),
                Some(Status::Held(Hold::Issues(issues))) if issues.contains(&Issue::UnverifiedOwnership)
            ),
            "Missing ownership warning: {report:?}"
        );
    } else {
        assert_eq!(report.assignments.get(&STAFF_ID), Some(&Status::Settled));
        let recovered = row(b).await.unwrap();
        assert_eq!(recovered.link().unwrap().provider_id, original);
        assert_eq!(
            recovered
                .claims()
                .map(|(login, _)| login)
                .collect::<Vec<_>>(),
            ["sam@example.org"]
        );
        assert_eq!(recovered.completed_revision, Some(recovered.revision));
        assert_eq!(recovered.first_failure_at, None);
        assert_eq!(recovered.desired == Desired::Suspended, removed);
        assert_eq!(lab.forwarded("PATCH"), usize::from(removed));
    }

    // Reconnect only after fencing A. Let B receive the old writer's last
    // observations, then return the new designation and outcomes to A.
    assert_silent(&lab, Stopped::NotActivated).await;
    increment(a, b).await;
    increment(b, a).await;
    assert_silent(&lab, Stopped::NotDesignated).await;
    assert_eq!(
        lab.writer.activate(DEST, previous.generation).await,
        Err(Stopped::NotDesignated)
    );
    let report = replacement.reconcile(DEST).await;
    assert_eq!(report.stopped, None);
    assert_eq!(report.assignments.get(&STAFF_ID), Some(&Status::Settled));
    increment(b, a).await;
    let settled = row(b).await.unwrap();
    assert_eq!(settled.link().unwrap().provider_id, original);
    assert_eq!(settled.completed_revision, Some(settled.revision));
    assert_eq!(settled.first_failure_at, None);
    assert_eq!(settled.desired == Desired::Suspended, removed);
    assert_eq!(lab.row(STAFF_ID).await, Some(settled));
    assert_eq!((lab.forwarded("POST"), lab.count(STAFF_ID)), (1, 1));
    assert_eq!(lab.forwarded("PATCH"), usize::from(removed));

    // An edit on the former writer must still reach the active one. Only
    // B may patch the User, and a removed User must remain suspended.
    lab.modify(
        SAM,
        Modify::Set(
            Attribute::DisplayName,
            ValueSetUtf8::new("Sam Rejoined".into()),
        ),
    )
    .await;
    assert_silent(&lab, Stopped::NotDesignated).await;
    increment(a, b).await;
    let report = replacement.reconcile(DEST).await;
    assert_eq!(report.stopped, None);
    assert_eq!(report.assignments.get(&STAFF_ID), Some(&Status::Settled));
    assert_eq!(lab.forwarded("PATCH"), 1);
    assert_eq!(lab.forwarded("POST"), 1);
    assert_eq!(lab.forwarded("DELETE"), 0);
    let result = observer
        .lookup(client::Query::ExternalId(&STAFF_ID.to_string()), 10)
        .await;
    assert!(result.complete);
    assert_eq!(result.matches.len(), 1);
    assert_eq!(result.matches[0].id, original);
    assert_eq!(result.matches[0].active, Some(!removed));
    let expected_name = if removed { "Sam Lee" } else { "Sam Rejoined" };
    assert_eq!(
        result.matches[0].display_name.as_deref(),
        Some(expected_name)
    );
    increment(b, a).await;
    assert_silent(&lab, Stopped::NotDesignated).await;
    let settled = row(b).await.unwrap();
    assert_eq!(settled.completed_revision, Some(settled.revision));
    assert_eq!(lab.row(STAFF_ID).await, Some(settled.clone()));

    // Full refresh on the active host must retain the entire linked row,
    // including history, reservation and completion, but invalidate activation.
    assert_eq!(store.get(DEST), Ok(Some(next)));
    refresh(a, b).await;
    assert_eq!(store.get(DEST), Ok(None));
    assert_eq!(row(b).await, Some(settled));
    let requests = lab.proxy.events().len();
    assert_eq!(
        replacement.reconcile(DEST).await.stopped,
        Some(Stopped::NotDesignated)
    );
    assert_eq!(lab.proxy.events().len(), requests);
}

#[qs_pair_test(domain_level = DOMAIN_LEVEL_1_14)]
async fn intent_retained(a: &QueryServer, b: &QueryServer) {
    handover(
        a,
        b,
        History::Intent,
        Delivery::BeforeTakeover,
        Membership::Retained,
    )
    .await;
}

#[qs_pair_test(domain_level = DOMAIN_LEVEL_1_14)]
async fn intent_removed(a: &QueryServer, b: &QueryServer) {
    handover(
        a,
        b,
        History::Intent,
        Delivery::BeforeTakeover,
        Membership::Removed,
    )
    .await;
}

#[qs_pair_test(domain_level = DOMAIN_LEVEL_1_14)]
async fn delayed_intent_retained(a: &QueryServer, b: &QueryServer) {
    handover(
        a,
        b,
        History::Intent,
        Delivery::AfterLookup,
        Membership::Retained,
    )
    .await;
}

#[qs_pair_test(domain_level = DOMAIN_LEVEL_1_14)]
async fn delayed_intent_removed(a: &QueryServer, b: &QueryServer) {
    handover(
        a,
        b,
        History::Intent,
        Delivery::AfterLookup,
        Membership::Removed,
    )
    .await;
}

#[qs_pair_test(domain_level = DOMAIN_LEVEL_1_14)]
async fn neither_retained(a: &QueryServer, b: &QueryServer) {
    handover(
        a,
        b,
        History::Neither,
        Delivery::BeforeTakeover,
        Membership::Retained,
    )
    .await;
}

#[qs_pair_test(domain_level = DOMAIN_LEVEL_1_14)]
async fn neither_removed(a: &QueryServer, b: &QueryServer) {
    handover(
        a,
        b,
        History::Neither,
        Delivery::BeforeTakeover,
        Membership::Removed,
    )
    .await;
}

#[qs_pair_test(domain_level = DOMAIN_LEVEL_1_14)]
async fn delayed_neither_removed(a: &QueryServer, b: &QueryServer) {
    handover(
        a,
        b,
        History::Neither,
        Delivery::AfterLookup,
        Membership::Removed,
    )
    .await;
}

#[qs_pair_test(domain_level = DOMAIN_LEVEL_1_14)]
async fn delayed_neither_retained(a: &QueryServer, b: &QueryServer) {
    handover(
        a,
        b,
        History::Neither,
        Delivery::AfterLookup,
        Membership::Retained,
    )
    .await;
}

async fn assert_replicated(server: &QueryServer, expected: &Snapshot) {
    let actual = Snapshot::read(&mut server.read().await.unwrap(), DEST).unwrap();
    assert_eq!(actual.config, expected.config);
    assert_eq!(actual.health, expected.health);
    assert_eq!(actual.assignments, expected.assignments);
}

/// A lost the response to one suspension and never sent the other. After purge,
/// B has only the replicated removal evidence and its own reads of the linked Users.
/// Rebuild B after purge, then return its results to A incrementally before a full rebuild.
#[qs_pair_test(domain_level = DOMAIN_LEVEL_1_14)]
async fn interrupted_suspensions_survive_purge_and_handover(a: &QueryServer, b: &QueryServer) {
    use super::host_restore::observe;
    use kanidm_proto::scim_outbound::{LocalActivation, Reply};

    let mut lab = Lab::start(a, Behaviour::default()).await;
    refresh(a, b).await;
    lab.pass().await;
    let mut tx = write(a).await;
    tx.internal_delete_uuid(SAM).unwrap();
    tx.commit().unwrap();
    lab.proxy.inject(Fault::StallUpdateResponse);
    tokio::select! {
        report = lab.writer.reconcile(DEST) => panic!("Expected interruption: {report:?}"),
        () = lab.proxy.stalled() => {}
    }
    let lost = lab
        .proxy
        .events()
        .into_iter()
        .find(|event| event.phase == proxy::Phase::ResponseLost)
        .unwrap();
    assert_eq!(lab.forwarded("PATCH"), 1);
    lab.writer.deactivate(DEST).unwrap();
    let pending = Snapshot::read(&mut a.read().await.unwrap(), DEST).unwrap();
    assert_eq!(pending.assignments.len(), 2);
    for row in pending.assignments.values() {
        assert!(row.pending_suspension() && row.confirmed_removal());
        assert!(row.suspension_due_at.is_some());
        assert_eq!(row.confirmed.as_ref().unwrap().active, Some(true));
    }
    increment(a, b).await;
    assert_replicated(b, &pending).await;

    // Replace B's entire database, including the recycled person it saw above.
    purge_sam(a).await;
    refresh(a, b).await;
    assert!(matches!(
        b.read().await.unwrap().internal_search_all_uuid(SAM),
        Err(OperationError::NoMatchingEntries)
    ));
    assert_replicated(b, &pending).await;

    let former = lab.writer;
    let dir = tempfile::tempdir().unwrap();
    lab.server = b.clone();
    lab.writer = Writer::new(
        b.clone(),
        ActivationStore::for_database(&dir.path().join("kanidm.db")),
        BTreeMap::from([(DEST, std::fs::read(lab.ca.certificate_path()).unwrap())]),
    );
    let operator = lab.operator().await;
    let status = lab.status(&operator).await;
    assert_eq!(status.pending_suspensions, 2);
    assert_eq!(
        status.health.suspension_due_since,
        pending
            .assignments
            .values()
            .filter_map(|row| row.suspension_due_at)
            .min()
    );
    assert_eq!(status.local_activation, LocalActivation::NotDesignated);
    assert_eq!(status.designation, pending.config.designation);
    let (attempts, ()) = observe(false, async {
        assert_silent(&lab, Stopped::NotDesignated).await;
        lab.administer(
            &operator,
            Command::Designate {
                revision: status.revision,
                replica: status.local_replica.unwrap(),
            },
        )
        .await
        .unwrap();
        let status = lab.status(&operator).await;
        assert!(status.health.recovery_required);
        assert_silent(&lab, Stopped::NotActivated).await;
        assert!(matches!(
            lab.administer(
                &operator,
                Command::Activate {
                    revision: status.revision,
                    generation: status.designation.unwrap().generation,
                    previous_writer_isolated: true,
                }
            )
            .await,
            Ok(Reply::Activated)
        ));
    })
    .await;
    assert_eq!(attempts, 0);

    // An incomplete linked read cannot settle either removal or justify a retry.
    lab.fixture.set_behaviour(|b| b.fail_reads = true);
    let held = lab.pass().await;
    for id in [STAFF_ID, CONSULTING_ID] {
        assert_eq!(held[&id], issue(Issue::IncompleteProvider));
        assert_eq!(lab.row(id).await.as_ref(), pending.assignments.get(&id));
    }
    assert_eq!(lab.forwarded("PATCH"), 1);
    lab.fixture.set_behaviour(|b| b.fail_reads = false);
    let statuses = lab.pass().await;
    let settled = Snapshot::read(&mut b.read().await.unwrap(), DEST).unwrap();
    let observer =
        client::ScimClient::new(lab.fixture.credential(), Some(&lab.ca.certificate_path()));
    for (id, before) in &pending.assignments {
        assert_eq!(statuses[id], Status::Settled);
        let after = &settled.assignments[id];
        assert_eq!(after.completed_revision, Some(before.revision));
        assert_eq!(after.suspension_due_at, None);
        assert!(after.attempts.starts_with(&before.attempts));
        assert_eq!(after.attempts.len(), 2);
        let suspension = &after.attempts[1];
        if Some(suspension.correlation_id) == lost.correlation_id {
            assert_eq!(before.attempts.len(), 2);
            assert_eq!(suspension.outcome, Outcome::Uncertain);
            assert!(after.inactive_observed_at.is_some());
        } else {
            assert_eq!(before.attempts.len(), 1);
            assert!(matches!(suspension.outcome, Outcome::Confirmed(_)));
            assert!(after.inactive_observed_at.is_none());
        }
        let link = before.link().unwrap();
        assert_eq!(after.link().unwrap().provider_id, link.provider_id);
        assert!(after.claims().any(|(login, claim)| login == link.confirmed_login
            && matches!(claim, Claim::Attempt { assignment, person: SAM } if assignment == *id)));
        let result = observer
            .lookup(client::Query::ExternalId(&id.to_string()), 10)
            .await;
        assert!(result.complete);
        assert_eq!(result.matches.len(), 1);
        assert_eq!(result.matches[0].id, link.provider_id);
        assert_eq!(result.matches[0].active, Some(false));
    }
    let status = lab.status(&operator).await;
    assert_eq!(status.pending_suspensions, 0);
    assert!(status.health.recovery_required);
    assert_eq!(status.health.suspension_due_since, None);

    // B may lack what A saw last, so it only settles their deletion after the recovery.
    for id in [STAFF_ID, CONSULTING_ID] {
        lab.fixture.remove(&id.to_string());
    }
    for status in lab.pass().await.values() {
        assert_eq!(*status, issue(Issue::MissingLinkedUser));
    }
    let review = lab.writer.review_recovery(DEST).await.unwrap().unwrap();
    lab.writer.finish_recovery(DEST, &review).await.unwrap();
    let statuses = lab.pass().await;
    let deleted = Snapshot::read(&mut b.read().await.unwrap(), DEST).unwrap();
    assert!(statuses.values().all(|status| *status == Status::Settled));
    assert_eq!(statuses.len(), 2);
    assert_eq!(deleted.assignments, settled.assignments);
    let settled = deleted;

    // Verify the reverse incremental batch before a rebuild can replace the changelog.
    increment(b, a).await;
    assert_replicated(a, &settled).await;
    assert!(a.verify().await.is_empty());

    // Rebuild the former writer from the replacement after the retention window.
    refresh(b, a).await;
    assert_replicated(a, &settled).await;
    let (attempts, report) = observe(false, former.reconcile(DEST)).await;
    assert_eq!(report.stopped, Some(Stopped::NotDesignated));
    assert_eq!(attempts, 0);
    assert_eq!((lab.forwarded("POST"), lab.forwarded("PATCH")), (2, 2));
    assert_eq!(lab.forwarded("DELETE"), 0);
}

/// Provider-supplied identifiers can flag a possible lost removal. They
/// cannot create a local record or authorize a suspension.
#[qs_test(domain_level = DOMAIN_LEVEL_1_14)]
async fn unmatched_inventory_is_report_only(server: &QueryServer) {
    let lab = Lab::start(server, Behaviour::default()).await;
    lab.only_staff().await;
    lab.leave_staff().await;
    for (name, external_id) in [
        ("one@example.org", Some(STAFF_ID.to_string())),
        ("two@example.org", Some(STAFF_ID.to_string())),
        ("local@example.org", None),
        ("other@example.org", Some(Uuid::new_v4().to_string())),
        (
            "opaque@example.org",
            Some("untrusted provider value".to_string()),
        ),
    ] {
        lab.fixture.add_local_user(name, external_id.as_deref());
    }
    let report = lab.pass().await;
    assert_eq!(
        report,
        BTreeMap::from([(
            STAFF_ID,
            Status::Held(Hold::Issues(vec![Issue::UnverifiedOwnership]))
        )])
    );
    assert!(Config::assignments(&mut server.read().await.unwrap(), DEST)
        .unwrap()
        .is_empty());
    assert_eq!(lab.count(STAFF_ID), 2);
    assert!(lab
        .proxy
        .events()
        .iter()
        .all(|event| event.method.as_deref() == Some("GET")));
}

/// Both replication entry points enforce the release bounds before changing the replica.
#[qs_pair_test(domain_level = DOMAIN_LEVEL_1_14)]
async fn replication_limits(a: &QueryServer, b: &QueryServer) {
    refresh(a, b).await;
    let mut tx = write(a).await;
    tx.internal_create(vec![group(STAFF_GROUP, "staff_access", UUID_ADMIN)])
        .unwrap();
    tx.commit().unwrap();

    let mut tx = write(b).await;
    let cursor = tx.consumer_get_state().unwrap();
    let replica = tx.scim_outbound_replica();
    let mut supplier = a.read().await.unwrap();
    let changes = supplier
        .supplier_provide_changes(tx.consumer_get_state().unwrap())
        .unwrap();
    let mut incremental_payload = serde_json::to_value(&changes).unwrap();
    let mut refresh_payload =
        serde_json::to_value(supplier.supplier_provide_refresh().unwrap()).unwrap();
    for level in [DOMAIN_LEVEL_1_13, DOMAIN_TGT_NEXT_LEVEL] {
        incremental_payload["v1"]["domain_version"] = level.into();
        refresh_payload["v1"]["domain_version"] = level.into();
        let invalid_changes = serde_json::from_value(incremental_payload.clone()).unwrap();
        let invalid_refresh = serde_json::from_value(refresh_payload.clone()).unwrap();
        assert!(matches!(
            tx.consumer_apply_changes(invalid_changes),
            Err(OperationError::ReplDomainLevelUnsatisfiable)
        ));
        assert_eq!(
            tx.consumer_apply_refresh(invalid_refresh),
            Err(OperationError::ReplDomainLevelUnsatisfiable)
        );
        assert_eq!(tx.consumer_get_state().unwrap(), cursor);
        assert_eq!(tx.scim_outbound_replica(), replica);
        assert!(!tx.internal_exists_uuid(STAFF_GROUP).unwrap());
    }
    assert!(matches!(
        tx.consumer_apply_changes(changes),
        Ok(ConsumerState::Ok)
    ));
    assert!(tx.internal_exists_uuid(STAFF_GROUP).unwrap());
    tx.commit().unwrap();
}

/// The first PATCH landed. The interrupted process never recorded its outcome.
/// A matching inventory cannot by itself settle that intent.
#[qs_test(domain_level = DOMAIN_LEVEL_1_14)]
async fn interrupted_display_update_resumes_from_a_linked_read(server: &QueryServer) {
    let mut lab = Lab::start(server, Behaviour::default()).await;
    lab.only_staff().await;
    assert_eq!(lab.pass().await.get(&STAFF_ID), Some(&Status::Settled));
    let rename = |name: &str| Modify::Set(Attribute::DisplayName, ValueSetUtf8::new(name.into()));
    lab.modify(SAM, rename("Sam Two")).await;
    lab.proxy.inject(Fault::StallUpdateResponse);
    tokio::select! {
        report = lab.writer.reconcile(DEST) => panic!("Expected interruption: {report:?}"),
        () = lab.proxy.stalled() => {}
    }
    let pending = row(server).await.unwrap();
    assert_eq!(pending.completed_revision, None);
    assert_eq!(pending.attempts.last().unwrap().outcome, Outcome::Uncertain);
    assert_eq!(lab.forwarded("PATCH"), 1);
    lab.restart();
    lab.fixture.set_behaviour(|b| b.fail_reads = true);
    assert!(
        matches!(lab.pass().await.get(&STAFF_ID), Some(Status::Held(Hold::Issues(issues))) if issues.contains(&Issue::IncompleteProvider))
    );
    assert_eq!(row(server).await.as_ref(), Some(&pending));

    lab.fixture.set_behaviour(|b| b.fail_reads = false);
    assert_eq!(lab.pass().await.get(&STAFF_ID), Some(&Status::Settled));
    let recovered = row(server).await.unwrap();
    assert_eq!(recovered.completed_revision, Some(pending.revision));
    assert_eq!(recovered.attempts.len(), pending.attempts.len());
    assert!(matches!(
        recovered.attempts.last().unwrap().outcome,
        Outcome::Confirmed(_)
    ));
    assert_eq!(lab.forwarded("PATCH"), 1);

    lab.modify(SAM, rename("Sam Three")).await;
    assert_eq!(lab.pass().await.get(&STAFF_ID), Some(&Status::Settled));
    let done = row(server).await.unwrap();
    assert_eq!(
        done.confirmed.unwrap().display_name.as_deref(),
        Some("Sam Three")
    );
    assert_eq!(done.completed_revision, Some(done.revision));
    assert_eq!((lab.forwarded("POST"), lab.forwarded("PATCH")), (1, 2));
}
