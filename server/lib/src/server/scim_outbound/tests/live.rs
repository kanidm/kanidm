//! Opt-in writer tests. Use only disposable instances. The Stalwart cases need two test domains.
//! The independent client counts actual Users. The writer only sees its own requests.
use super::*;
use std::{env, path::PathBuf, time::Duration};

async fn observe(direct: &client::ScimClient, id: Uuid) -> Vec<client::ObservedUser> {
    let result = direct
        .lookup(client::Query::ExternalId(&id.to_string()), 10)
        .await;
    assert!(result.complete);
    result.matches
}

async fn live_directory() -> (QueryServer, TestCa, client::ScimClient, FaultProxy) {
    let server = crate::testkit::setup_test(Default::default()).await;
    let mut tx = write(&server).await;
    install_schema(&mut tx);
    let ca = TestCa::from_server(&mut tx);
    tx.commit().unwrap();

    let endpoint = env::var("SCIM_LIVE_ENDPOINT").unwrap().parse().unwrap();
    let token = std::fs::read_to_string(env::var_os("SCIM_LIVE_TOKEN_FILE").unwrap()).unwrap();
    let upstream = client::Credential::bind(endpoint, token.trim().to_string());
    let pem = env::var_os("SCIM_LIVE_CA_FILE").map(PathBuf::from);
    let direct = client::ScimClient::new(upstream.clone(), pem.as_deref());
    let proxy = FaultProxy::start(&ca, upstream, pem.as_deref()).await;
    (server, ca, direct, proxy)
}

/// Isolate the first create. Each case can enable Consulting later.
async fn activate_staff(server: &QueryServer, ca: &TestCa) -> Writer {
    let mut tx = write(server).await;
    tx.internal_modify_uuid(CONTRACTORS, &ModifyList::new_purge(Attribute::Member))
        .unwrap();
    let replica = tx.scim_outbound_replica();
    let config = change(&mut tx, Change::Designate(replica));
    tx.commit().unwrap();
    let first = writer(server, ca);
    first
        .activate(DEST, config.designation.unwrap().generation)
        .await
        .unwrap();
    enable_if_disabled(server, &first, DEST).await;
    first
}

#[tokio::test]
#[ignore = "creates synthetic Users on a disposable generic SCIM provider"]
async fn live_generic_writer() {
    tokio::time::timeout(Duration::from_secs(120), generic_users())
        .await
        .unwrap();
}

async fn generic_users() {
    let (server, ca, direct, proxy) = live_directory().await;
    let sam = Uuid::new_v4();
    let name = format!("sam{}", &sam.simple().to_string()[..16]);
    let staff = assignment_id(DEST, sam, STAFF);
    let consulting = assignment_id(DEST, sam, CONSULTING);
    configure(
        &server,
        &proxy.credential(),
        sam,
        &name,
        AddressPolicy::default(),
        ["", "@example.org"],
    )
    .await;
    let writer = activate_staff(&server, &ca).await;
    let first = writer.reconcile(DEST).await;
    assert_eq!(first.stopped, None);
    assert_eq!(first.assignments.get(&staff), Some(&Status::Settled));
    let users = observe(&direct, staff).await;
    let [original] = users.as_slice() else {
        panic!("Expected one Staff User")
    };
    assert_eq!(original.user_name, name);
    assert_eq!(original.active, Some(true));
    assert_eq!(original.display_name.as_deref(), Some("Sam Lee"));
    assert!(original.aliases.is_empty());

    // Someone else gives Staff a work contact. It is also Consulting's future login.
    let contact = format!("{name}@example.org");
    let reply = direct
        .patch(
            &original.id,
            None,
            serde_json::json!([
                {"op": "add", "path": "emails", "value": [{"type": "work", "value": contact}]}
            ]),
        )
        .await;
    assert!(reply.status.is_success());
    let mut tx = write(&server).await;
    tx.internal_modify_uuid(
        CONTRACTORS,
        &ModifyList::new_list(vec![m_pres(Attribute::Member, &Value::ReferN(sam))]),
    )
    .unwrap();
    tx.internal_modify_uuid(
        sam,
        &ModifyList::new_set(
            Attribute::DisplayName,
            ValueSetUtf8::new("Samantha Lee".into()),
        ),
    )
    .unwrap();
    apply_rule(&mut tx, STAFF, rule([Source::Group(STAFF_GROUP)], ""));
    tx.commit().unwrap();

    let settled = |report: Report| {
        assert_eq!(report.stopped, None);
        for id in [staff, consulting] {
            assert_eq!(report.assignments.get(&id), Some(&Status::Settled));
        }
    };
    settled(writer.reconcile(DEST).await);
    let updated = observe(&direct, staff).await;
    assert_eq!(updated.len(), 1);
    assert_eq!(updated[0].id, original.id);
    assert_eq!(updated[0].display_name.as_deref(), Some("Samantha Lee"));
    assert_eq!(updated[0].active, Some(true));
    assert_eq!(updated[0].aliases, BTreeSet::from([contact.clone()]));
    let other = observe(&direct, consulting).await;
    assert_eq!(other.len(), 1);
    assert_ne!(other[0].id, original.id);
    assert_eq!(other[0].user_name, contact);
    assert_eq!(other[0].active, Some(true));

    let mut tx = write(&server).await;
    tx.internal_modify_uuid(STAFF_GROUP, &ModifyList::new_purge(Attribute::Member))
        .unwrap();
    tx.commit().unwrap();
    settled(writer.reconcile(DEST).await);
    let suspended = observe(&direct, staff).await;
    assert_eq!(suspended.len(), 1);
    assert_eq!(suspended[0].id, original.id);
    assert_eq!(suspended[0].user_name, name);
    assert_eq!(suspended[0].active, Some(false));
    assert_eq!(suspended[0].aliases, updated[0].aliases);
    assert_eq!(observe(&direct, consulting).await, other);
    assert_eq!(proxy.forwarded_creates().len(), 2);

    let mut tx = server.read().await.unwrap();
    let rows = Config::assignments(&mut tx, DEST).unwrap();
    let row = &rows[&staff];
    assert_eq!(row.completed_revision, Some(row.revision));
    assert!(row.managed_aliases.is_empty());
    let [create, display, suspend] = row.attempts.as_slice() else {
        panic!("Expected only a create, display change and suspension for Staff")
    };
    assert!(
        matches!(&create.request, Request::Create { login, aliases, .. }
        if login == &name && aliases.is_empty())
    );
    assert!(
        matches!(&display.request, Request::UpdateDisplayName { id, display_name, .. }
        if id == &original.id && display_name == "Samantha Lee")
    );
    assert!(
        matches!(&suspend.request, Request::Suspend { id, preflight: Some(_) }
        if id == &original.id)
    );
    for attempt in &row.attempts {
        assert!(matches!(&attempt.outcome, Outcome::Confirmed(user)
            if user.id == original.id && user.aliases.is_empty()));
    }
    drop(tx);
    server.clear_cache().await.unwrap();
    assert!(server.verify().await.is_empty());
}

#[tokio::test]
#[ignore = "creates synthetic Users on a disposable SCIM provider"]
async fn live_writer_recovery() {
    for fault in [
        Fault::LoseResponse,
        Fault::StallResponse,
        Fault::DelayRequest,
        Fault::LoseRequest,
        Fault::RefuseConnection,
    ] {
        tokio::time::timeout(Duration::from_secs(120), run_case(fault))
            .await
            .unwrap();
    }
}

async fn run_case(fault: Fault) {
    eprintln!("Testing writer with {fault:?}");
    let (server, ca, direct, proxy) = live_directory().await;
    let staff = env::var("SCIM_LIVE_STAFF_SUFFIX").unwrap();
    let consulting = env::var("SCIM_LIVE_CONSULTING_SUFFIX").unwrap();
    let sam = Uuid::new_v4();
    let name = format!("sam{}", &sam.simple().to_string()[..16]);
    let id = assignment_id(DEST, sam, STAFF);
    let second_id = assignment_id(DEST, sam, CONSULTING);
    let domains =
        [staff.as_str(), consulting.as_str()].map(|suffix| suffix.strip_prefix('@').unwrap());
    let policy = AddressPolicy {
        one_per_person_per_domain: true,
        ..routing_policy(&domains)
    };
    configure(
        &server,
        &proxy.credential(),
        sam,
        &name,
        policy,
        [&staff, &consulting],
    )
    .await;
    let first = activate_staff(&server, &ca).await;
    assert!(observe(&direct, id).await.is_empty());
    match fault {
        Fault::RefuseConnection => {
            let (report, ()) = tokio::join!(first.reconcile(DEST), async {
                proxy.login_lookup().await;
                proxy.inject(fault);
            });
            assert_eq!(report.stopped, Some(Stopped::Unreachable));
            let mut tx = server.read().await.unwrap();
            let rows = Config::assignments(&mut tx, DEST).unwrap();
            assert_eq!(rows[&id].attempts[0].outcome, Outcome::NotSent);
            drop(tx);
            assert!(observe(&direct, id).await.is_empty());
        }
        Fault::StallResponse => {
            proxy.inject(fault);
            tokio::select! {
                report = first.reconcile(DEST) => panic!("Expected interrupted pass: {report:?}"),
                () = proxy.stalled() => {}
            }
        }
        _ => {
            proxy.inject(fault);
            let report = first.reconcile(DEST).await;
            assert_eq!(report.stopped, None);
            if fault == Fault::LoseResponse {
                assert_eq!(report.assignments.get(&id), Some(&Status::Settled));
            } else {
                assert_eq!(report.assignments.get(&id), Some(&OUTSTANDING));
                assert!(observe(&direct, id).await.is_empty());
                if fault == Fault::DelayRequest {
                    assert_eq!(proxy.release_delayed().await, hyper::StatusCode::CREATED);
                }
            }
        }
    }
    drop(first);
    let resumed = writer(&server, &ca);
    let report = resumed.reconcile(DEST).await;
    assert_eq!(report.stopped, None);
    if fault == Fault::LoseRequest {
        assert_eq!(report.assignments.get(&id), Some(&OUTSTANDING));
        assert!(proxy.forwarded_creates().is_empty());
        assert!(observe(&direct, id).await.is_empty());
        return;
    }
    assert_eq!(report.assignments.get(&id), Some(&Status::Settled));
    let users = observe(&direct, id).await;
    let [original] = users.as_slice() else {
        panic!("Expected exactly one User")
    };
    assert_eq!(original.user_name, format!("{name}{staff}"));
    assert_eq!(original.active, Some(true));
    let creates = proxy.forwarded_creates();
    assert_eq!(creates.len(), 1);
    assert_eq!(creates[0].resource_id.as_ref(), Some(&original.id));
    let mut tx = server.read().await.unwrap();
    let rows = Config::assignments(&mut tx, DEST).unwrap();
    assert_eq!(rows[&id].link().unwrap().provider_id, original.id);
    drop(tx);

    if fault == Fault::LoseResponse {
        let mut tx = write(&server).await;
        tx.internal_modify_uuid(
            CONTRACTORS,
            &ModifyList::new_list(vec![m_pres(Attribute::Member, &Value::ReferN(sam))]),
        )
        .unwrap();
        tx.internal_modify_uuid(
            sam,
            &ModifyList::new_set(
                Attribute::DisplayName,
                ValueSetUtf8::new("Samantha Lee".into()),
            ),
        )
        .unwrap();
        let mut staff_rule = rule([Source::Group(STAFF_GROUP)], &staff);
        let alias = format!("{name}-managed{consulting}");
        staff_rule.aliases.insert(
            STAFF_GROUP,
            kanidm_proto::scim_outbound::AliasConfig {
                value: Mapping::Fixed(alias.clone()),
                required: true,
                sources: None,
            },
        );
        apply_rule(&mut tx, STAFF, staff_rule.clone());
        tx.commit().unwrap();
        // Other cases can leave unlinked synthetic Users in this disposable inventory.
        let settled = |report: Report| {
            assert_eq!(report.stopped, None);
            for assigned in [id, second_id] {
                assert_eq!(report.assignments.get(&assigned), Some(&Status::Settled));
            }
        };
        settled(resumed.reconcile(DEST).await);
        let updated = observe(&direct, id).await;
        assert_eq!(updated.len(), 1);
        assert_eq!(updated[0].display_name.as_deref(), Some("Samantha Lee"));
        assert_eq!(updated[0].active, Some(true));
        assert!(updated[0].aliases.contains(&alias));

        // An administrator adds another address before the writer removes its own.
        let local = format!("{name}-local{staff}");
        let reply = direct
            .patch(
                &original.id,
                None,
                serde_json::json!([
                    {"op": "add", "path": "emails", "value": [{"value": local}]}
                ]),
            )
            .await;
        assert!(reply.status.is_success());
        let mut tx = write(&server).await;
        staff_rule.aliases.clear();
        apply_rule(&mut tx, STAFF, staff_rule);
        tx.commit().unwrap();
        settled(resumed.reconcile(DEST).await);
        let changed = observe(&direct, id).await;
        assert_eq!(changed.len(), 1);
        assert_eq!(changed[0].aliases, BTreeSet::from([local]));

        let mut tx = write(&server).await;
        tx.internal_modify_uuid(STAFF_GROUP, &ModifyList::new_purge(Attribute::Member))
            .unwrap();
        tx.commit().unwrap();
        settled(resumed.reconcile(DEST).await);
        let suspended = observe(&direct, id).await;
        assert_eq!(suspended.len(), 1);
        assert_eq!(suspended[0].id, original.id);
        assert_eq!(suspended[0].active, Some(false));
        let other = observe(&direct, second_id).await;
        assert_eq!(other.len(), 1);
        assert_eq!(other[0].active, Some(true));
        assert_ne!(other[0].id, original.id);
        assert_eq!(proxy.forwarded_creates().len(), 2);
    }
    server.clear_cache().await.unwrap();
    assert!(server.verify().await.is_empty());
}
