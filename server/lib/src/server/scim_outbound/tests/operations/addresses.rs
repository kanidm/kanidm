//! Provider administration outside the writer. Only the writer uses the fault proxy.
//! Read both Users independently by ID since login lookups miss aliases.

use super::allowed_domains::{preview_domains, with_extra_domain};
use super::*;
use client::{ObservedUser, ScimClient};
use kanidm_proto::scim_outbound::AllowedDomainsChange;
use serde_json::json;

const LOGIN: &str = "sam@example.org";
const RENAMED: &str = "renamed@example.org";

fn direct(lab: &Lab) -> ScimClient {
    ScimClient::new(lab.fixture.credential(), Some(&lab.ca.certificate_path()))
}

async fn edit(client: &ScimClient, id: &str, operations: serde_json::Value) -> ObservedUser {
    let version = client.get(id).await.etag.unwrap();
    let reply = client.patch(id, Some(&version), operations).await;
    assert_eq!(reply.status, hyper::StatusCode::OK);
    client.get(id).await.user.unwrap()
}

#[derive(Clone, Copy)]
enum Reuse {
    Alias,
    Login,
    Contact,
}

async fn reassign(
    lab: &Lab,
    client: &ScimClient,
    id: &str,
    reuse: Reuse,
) -> (ObservedUser, Status) {
    // Model the observed sequence of an administrator renaming a suspended User
    // and a second User claiming the released address through SCIM.
    lab.fixture.hold(id);
    lab.fixture.rename(id, RENAMED, Some(&STAFF_ID.to_string()));
    let other = lab
        .fixture
        .add_local_user("other@consulting.example.org", None);
    let change = match reuse {
        Reuse::Alias | Reuse::Contact => {
            json!([{"op": "add", "path": "emails", "value": [{"value": LOGIN}]}])
        }
        Reuse::Login => json!([{"op": "replace", "path": "userName", "value": LOGIN}]),
    };
    let owner = edit(client, &other, change).await;
    assert_eq!(owner.id, other);
    assert_eq!(owner.active, Some(true));
    match reuse {
        Reuse::Alias | Reuse::Contact => assert!(owner.aliases.contains(LOGIN)),
        Reuse::Login => assert_eq!(owner.user_name, LOGIN),
    }
    let issues = match reuse {
        Reuse::Alias => vec![Issue::AliasConflict, Issue::DisputedLogin],
        Reuse::Login => vec![Issue::LoginConflict, Issue::DisputedLogin],
        // A generic provider's contact email is not a routing claim.
        Reuse::Contact => vec![Issue::DisputedLogin],
    };
    let disputed = Status::Held(Hold::Issues(issues));
    assert_eq!(lab.pass().await[&STAFF_ID], disputed);
    (owner, disputed)
}

async fn former_primary(server: &QueryServer, reuse: Reuse) {
    let mut lab = Lab::start(server, Behaviour::default()).await;
    lab.only_staff().await;
    assert_eq!(lab.pass().await[&STAFF_ID], Status::Settled);
    let id = provider_id(&lab.row(STAFF_ID).await);
    let client = direct(&lab);

    let (owner, disputed) = reassign(&lab, &client, &id, reuse).await;

    // Even with the original account reactivated externally, hold a real display change.
    lab.fixture.reactivate(&id);
    lab.modify(
        SAM,
        Modify::Set(
            Attribute::DisplayName,
            ValueSetUtf8::new("Samantha Lee".into()),
        ),
    )
    .await;
    lab.restart();
    assert_eq!(lab.pass().await[&STAFF_ID], disputed);
    assert_eq!(lab.forwarded("PATCH"), 0);
    let original = client.get(&id).await.user.unwrap();
    assert_eq!(original.active, Some(true));
    assert_eq!(original.user_name, RENAMED);

    lab.leave_staff().await;
    assert_eq!(lab.pass().await[&STAFF_ID], Status::Settled);
    let row = lab.row(STAFF_ID).await;
    assert_eq!(provider_id(&row), id);
    assert_eq!(login(&row), Some(LOGIN));
    assert_eq!(active(&row), Some(false));
    assert!(!is_pending(&row));

    // Requalification cannot adopt either the changed login or the new owner.
    lab.modify(STAFF_GROUP, m_pres(Attribute::Member, &Value::ReferN(SAM)))
        .await;
    assert_eq!(lab.pass().await[&STAFF_ID], disputed);
    let requalified = lab.row(STAFF_ID).await;
    assert_eq!(provider_id(&requalified), id);
    assert_eq!(login(&requalified), Some(LOGIN));
    assert_eq!((lab.forwarded("POST"), lab.forwarded("PATCH")), (1, 1));
    let suspended = client.get(&id).await.user.unwrap();
    assert_ne!(suspended.version, original.version);
    assert_eq!(
        suspended,
        ObservedUser {
            active: Some(false),
            version: suspended.version.clone(),
            ..original
        }
    );
    assert_eq!(client.get(&owner.id).await.user.unwrap(), owner);
}

#[qs_test]
async fn former_primary_reused_as_alias(server: &QueryServer) {
    former_primary(server, Reuse::Alias).await;
}

#[qs_test]
async fn former_primary_reused_as_login(server: &QueryServer) {
    former_primary(server, Reuse::Login).await;
}

async fn already_suspended(mut lab: Lab, reuse: Reuse) {
    lab.only_staff().await;
    assert_eq!(lab.pass().await[&STAFF_ID], Status::Settled);
    let before = lab.row(STAFF_ID).await.unwrap();
    let id = before.link().unwrap().provider_id;
    let client = direct(&lab);
    let (owner, disputed) = reassign(&lab, &client, id, reuse).await;
    let original = client.get(id).await.user.unwrap();
    assert_eq!(original.active, Some(false));
    assert_eq!(original.user_name, RENAMED);

    // A read of the original User settles inactivity without attributing the
    // administrator's hold to a writer attempt or accepting a new login.
    lab.leave_staff().await;
    assert_eq!(lab.pass().await[&STAFF_ID], Status::Settled);
    let done = lab.row(STAFF_ID).await.unwrap();
    assert_eq!(done.attempts, before.attempts);
    assert_eq!(done.desired, Desired::Suspended);
    assert_eq!(done.completed_revision, Some(done.revision));
    assert!(done.inactive_observed_at.is_some());
    assert!(done.suspension_due_at.is_none());
    assert_eq!(done.link().unwrap().provider_id, id);
    assert_eq!(done.link().unwrap().confirmed_login, LOGIN);
    let observed = done.confirmed.as_ref().unwrap();
    assert_eq!(observed.login, RENAMED);
    assert_eq!(observed.active, Some(false));
    lab.restart();
    assert_eq!(lab.pass().await[&STAFF_ID], Status::Settled);
    assert_eq!(lab.row(STAFF_ID).await.unwrap(), done);

    // The operator can distinguish a completed removal from a safe address.
    let actor = lab.operator().await;
    let mut tx = lab.server.read().await.unwrap();
    let Reply::Explanation(Some(rows)) = admin::query(
        &mut tx,
        &actor,
        DEST,
        Query::Explain { person: SAM },
        duration_from_epoch_now(),
    )
    .unwrap() else {
        panic!("Expected an assignment explanation")
    };
    drop(tx);
    let staff = rows.iter().find(|r| r.assignment == STAFF_ID).unwrap();
    assert_eq!(staff.eligibility, Eligibility::ConfirmedRemoval);
    assert_eq!(staff.action, kanidm_proto::scim_outbound::Action::NoChange);
    assert_eq!(staff.issues, [Issue::DisputedLogin]);
    assert!(!staff.outstanding);
    assert_eq!(staff.observed_at, done.inactive_observed_at);

    lab.modify(STAFF_GROUP, m_pres(Attribute::Member, &Value::ReferN(SAM)))
        .await;
    assert_eq!(lab.pass().await[&STAFF_ID], disputed);
    assert_eq!((lab.forwarded("POST"), lab.forwarded("PATCH")), (1, 0));
    assert_eq!(client.get(id).await.user.unwrap(), original);
    assert_eq!(client.get(&owner.id).await.user.unwrap(), owner);
}

#[qs_test]
async fn suspended_former_primary_reused_as_alias(server: &QueryServer) {
    already_suspended(Lab::start(server, Behaviour::default()).await, Reuse::Alias).await;
}

#[qs_test]
async fn suspended_former_primary_reused_as_login(server: &QueryServer) {
    already_suspended(Lab::start(server, Behaviour::default()).await, Reuse::Login).await;
}

#[qs_test]
async fn suspended_former_primary_is_only_a_contact_on_a_generic_provider(server: &QueryServer) {
    let lab = Lab::configured(
        server,
        Behaviour::default(),
        AddressPolicy::default(),
        ["@example.org", "@consulting.example.org"],
    )
    .await;
    lab.designate_and_activate().await;
    already_suspended(lab, Reuse::Contact).await;
}

#[qs_test]
async fn incompatible_routing_primary_holds_updates_but_allows_suspension(server: &QueryServer) {
    let lab = Lab::start(server, Behaviour::default()).await;
    lab.only_staff().await;
    let alias = "alternate@example.org";
    set_staff_alias(server, alias).await;
    assert_eq!(lab.pass().await[&STAFF_ID], Status::Settled);
    let staff_id = provider_id(&lab.row(STAFF_ID).await);
    let different_address = "different@example.org";
    lab.fixture
        .set_local_primary_email(&staff_id, different_address);
    let client = direct(&lab);
    let before = client.get(&staff_id).await;
    let expected_emails = json!([
        {"value": different_address, "primary": true},
        {"value": alias}
    ]);
    assert_eq!(before.body["emails"], expected_emails);
    let before = before.user.unwrap();
    assert_eq!(before.active, Some(true));
    assert_eq!(before.user_name, LOGIN);

    lab.modify(
        SAM,
        Modify::Set(Attribute::DisplayName, ValueSetUtf8::new("Sam L".into())),
    )
    .await;
    let statuses = lab.pass().await;
    assert!(matches!(
        &statuses[&STAFF_ID],
        Status::Held(Hold::Issues(issues)) if issues.contains(&Issue::IncompleteProvider)
    ));
    assert_eq!(lab.forwarded("PATCH"), 0);
    assert_eq!(client.get(&staff_id).await.user.unwrap(), before);

    lab.leave_staff().await;
    assert_eq!(lab.pass().await[&STAFF_ID], Status::Settled);
    let staff = lab.row(STAFF_ID).await;
    assert_eq!(provider_id(&staff), staff_id);
    assert_eq!(active(&staff), Some(false));
    assert!(!is_pending(&staff));
    assert!(staff.unwrap().confirmed.unwrap().aliases.contains(alias));
    let after = client.get(&staff_id).await;
    assert_eq!(after.body["emails"], expected_emails);
    let after = after.user.unwrap();
    assert_eq!(after.user_name, before.user_name);
    assert_eq!(after.display_name, before.display_name);
    assert_eq!(after.active, Some(false));
    assert_eq!((lab.forwarded("POST"), lab.forwarded("PATCH")), (1, 1));
}

#[qs_test]
async fn former_primary_cannot_recover_an_uncertain_create(server: &QueryServer) {
    let mut lab = Lab::start(server, Behaviour::default()).await;
    lab.only_staff().await;
    lab.proxy.inject(Fault::StallResponse);
    tokio::select! {
        report = lab.writer.reconcile(DEST) => panic!("Expected interrupted create: {report:?}"),
        () = lab.proxy.stalled() => {}
    }
    // Only the proxy saw which User was created. The two lookups now point to
    // different Users. Neither can be linked, even when suspension is due.
    let id = lab.proxy.forwarded_creates()[0]
        .resource_id
        .clone()
        .unwrap();
    lab.fixture
        .rename(&id, RENAMED, Some(&STAFF_ID.to_string()));
    let other = lab.fixture.add_local_user(LOGIN, None);
    let client = direct(&lab);
    let original = client.get(&id).await.user.unwrap();
    let owner = client.get(&other).await.user.unwrap();
    lab.restart();
    assert_eq!(lab.pass().await[&STAFF_ID], OUTSTANDING);
    lab.leave_staff().await;
    assert_eq!(lab.pass().await[&STAFF_ID], OUTSTANDING);
    let row = lab.row(STAFF_ID).await.unwrap();
    assert!(row.link().is_none());
    assert!(row.pending_suspension());
    assert_eq!((lab.forwarded("POST"), lab.forwarded("PATCH")), (1, 0));
    assert_eq!(client.get(&id).await.user.unwrap(), original);
    assert_eq!(client.get(&other).await.user.unwrap(), owner);
}

/// A replacement can even have matching login and externalId. The missing
/// opaque ID must leave a visible, pending suspension after a restart.
#[qs_test]
async fn former_primary_on_a_replacement_user_does_not_transfer_the_link(server: &QueryServer) {
    let mut lab = Lab::start(server, Behaviour::default()).await;
    lab.only_staff().await;
    assert_eq!(lab.pass().await[&STAFF_ID], Status::Settled);
    let id = provider_id(&lab.row(STAFF_ID).await);
    let external = STAFF_ID.to_string();
    lab.fixture.remove(&external);
    let other = lab.fixture.add_local_user(LOGIN, Some(&external));
    assert_ne!(id, other);
    let client = direct(&lab);
    let replacement = client.get(&other).await.user.unwrap();

    lab.leave_staff().await;
    lab.restart();
    assert_eq!(lab.pass().await[&STAFF_ID], issue(Issue::MissingLinkedUser));
    let row = lab.row(STAFF_ID).await;
    assert_eq!(provider_id(&row), id);
    assert!(is_pending(&row));
    assert_eq!((lab.forwarded("POST"), lab.forwarded("PATCH")), (1, 0));
    assert_eq!(client.get(&other).await.user.unwrap(), replacement);
}

#[qs_test]
async fn managed_alias_drift_waits_for_the_address_to_be_free(server: &QueryServer) {
    let mut lab = Lab::start(server, Behaviour::default()).await;
    lab.only_staff().await;
    let alias = "staff@consulting.example.org";
    set_staff_alias(server, alias).await;
    assert_eq!(lab.pass().await[&STAFF_ID], Status::Settled);
    let id = provider_id(&lab.row(STAFF_ID).await);
    let client = direct(&lab);
    let remove = json!([{"op": "remove", "path": format!(r#"emails[value eq "{alias}"]"#)}]);
    lab.fixture.add_local_alias(&id, "local@example.org");
    let changed = edit(&client, &id, remove.clone()).await;
    let other = lab
        .fixture
        .add_local_user("other@consulting.example.org", None);
    let owner = edit(
        &client,
        &other,
        json!([{"op": "add", "path": "emails", "value": [{"value": alias}]}]),
    )
    .await;
    lab.restart();
    assert_eq!(lab.pass().await[&STAFF_ID], issue(Issue::AliasConflict));
    assert_eq!(lab.forwarded("PATCH"), 0);
    assert_eq!(client.get(&id).await.user.unwrap(), changed);
    assert_eq!(client.get(&other).await.user.unwrap(), owner);

    let released = edit(&client, &other, remove).await;
    // Reconcile once, then check that the restored route needs no further write.
    for _ in 0..2 {
        assert_eq!(lab.pass().await[&STAFF_ID], Status::Settled);
        assert_eq!((lab.forwarded("POST"), lab.forwarded("PATCH")), (1, 1));
    }
    assert_eq!(
        client.get(&id).await.user.unwrap().aliases,
        BTreeSet::from(["local@example.org".into(), alias.into()])
    );
    assert_eq!(client.get(&other).await.user.unwrap(), released);
    assert_eq!(
        lab.row(STAFF_ID).await.unwrap().managed_aliases[&STAFF_GROUP],
        alias
    );
}

#[qs_test]
async fn provider_alias_drift_blocks_allowed_domain_removal(server: &QueryServer) {
    let domains = ["example.org", "consulting.example.org", "alias.example.org"];
    let lab = Lab::configured(
        server,
        Behaviour {
            domains: domains.map(str::to_owned).into(),
            emails_are_aliases: true,
            ..Behaviour::default()
        },
        routing_policy(&domains),
        ["@example.org", "@consulting.example.org"],
    )
    .await;
    lab.only_staff().await;
    lab.designate_and_activate().await;
    assert_eq!(lab.pass().await[&STAFF_ID], Status::Settled);
    let before = lab.row(STAFF_ID).await;
    let id = provider_id(&before);
    let before = before.unwrap();
    let actor = lab.operator().await;
    let revision = lab.revision().await;
    let preview = async |revision| {
        let change = AllowedDomainsChange {
            revision,
            allowed_domains: domains[..2].iter().map(|domain| (*domain).into()).collect(),
        };
        let mut tx = server.read().await.unwrap();
        let reply = admin::query(
            &mut tx,
            &actor,
            DEST,
            Query::PreviewAllowedDomains(change),
            duration_from_epoch_now(),
        )
        .unwrap();
        let Reply::AllowedDomainsPreview(review) = reply else {
            panic!("Expected an allowed domains review, got {reply:?}");
        };
        review
    };

    let original = preview(revision).await;
    assert!(original.blocked_removals.is_empty());
    let alias = "external@alias.example.org";
    lab.fixture.add_local_alias(&id, alias);
    assert_eq!(lab.pass().await[&STAFF_ID], Status::Settled);
    let observed = lab.row(STAFF_ID).await.unwrap();
    assert!(observed.confirmed.unwrap().aliases.contains(alias));
    assert_eq!(observed.managed_aliases, before.managed_aliases);
    assert_eq!(observed.attempts, before.attempts);
    assert_eq!(observed.completed_revision, before.completed_revision);
    assert_eq!(
        preview(revision).await.blocked_removals,
        BTreeMap::from([(domains[2].into(), BTreeSet::new())])
    );
    assert!(matches!(
        lab.administer(&actor, Command::ApplyAllowedDomains { review: original })
            .await,
        Err(OperationError::InvalidState)
    ));
    assert_eq!(lab.revision().await, revision);

    lab.leave_staff().await;
    lab.proxy.inject(Fault::LoseUpdateResponse);
    assert_eq!(lab.pass().await[&STAFF_ID], Status::Settled);
    let inactive = lab.row(STAFF_ID).await.unwrap();
    assert!(inactive.inactive_observed_at.is_some());
    assert_eq!(
        inactive.attempts.last().unwrap().outcome,
        Outcome::Uncertain
    );
    let revision = lab.revision().await;
    assert_eq!(
        preview(revision).await.blocked_removals,
        BTreeMap::from([(domains[2].into(), BTreeSet::new())])
    );

    let provider = direct(&lab);
    let remove = json!([{"op": "remove", "path": format!(r#"emails[value eq "{alias}"]"#)}]);
    assert!(!edit(&provider, &id, remove).await.aliases.contains(alias));
    assert_eq!(lab.pass().await[&STAFF_ID], Status::Settled);
    let current = lab.row(STAFF_ID).await.unwrap();
    assert!(!current.confirmed.unwrap().aliases.contains(alias));
    assert_eq!(current.attempts, inactive.attempts);
    assert!(preview(revision).await.blocked_removals.is_empty());

    lab.modify(STAFF_GROUP, m_pres(Attribute::Member, &Value::ReferN(SAM)))
        .await;
    lab.fixture.reactivate(&id);
    assert!(lab.writer.reconcile(DEST).await.complete);
    let reinstated = lab.row(STAFF_ID).await.unwrap();
    assert!(reinstated.inactive_observed_at.is_none());
    assert_eq!(reinstated.attempts, inactive.attempts);
    let review = preview(revision).await;
    assert!(review.blocked_removals.is_empty());
    assert!(matches!(
        lab.administer(&actor, Command::ApplyAllowedDomains { review })
            .await,
        Ok(Reply::Applied {
            destination: DEST,
            ..
        })
    ));
    assert_eq!((lab.forwarded("POST"), lab.forwarded("PATCH")), (1, 1));
}

#[qs_test]
async fn allowed_domain_removal_uses_current_addresses_if_suspension_was_not_settled(
    server: &QueryServer,
) {
    let lab = with_extra_domain(server).await;
    assert_eq!(lab.pass().await[&STAFF_ID], Status::Settled);
    let id = provider_id(&lab.row(STAFF_ID).await);
    let alias = "external@new.example.org";
    lab.fixture.add_local_alias(&id, alias);
    assert_eq!(lab.pass().await[&STAFF_ID], Status::Settled);
    lab.leave_staff().await;
    lab.proxy.inject(Fault::StallUpdateResponse);
    tokio::select! {
        report = lab.writer.reconcile(DEST) => panic!("Expected interruption: {report:?}"),
        () = lab.proxy.stalled() => {}
    }

    lab.modify(STAFF_GROUP, m_pres(Attribute::Member, &Value::ReferN(SAM)))
        .await;
    let held = Status::Held(Hold::PendingReinstatement);
    assert_eq!(lab.pass().await[&STAFF_ID], held);
    let row = lab.row(STAFF_ID).await.unwrap();
    assert!(row.pending_suspension());
    assert!(!row.confirmed_removal());
    assert!(row.inactive_observed_at.is_none());

    let domains = ["example.org", "consulting.example.org"];
    let revision = lab.revision().await;
    let actor = lab.operator().await;
    let preview = || preview_domains(&lab, &actor, revision, &domains);
    assert_eq!(
        preview().await.unwrap().blocked_removals,
        BTreeMap::from([("new.example.org".into(), BTreeSet::new())])
    );
    let edit_request = json!([{"op": "remove", "path": format!(r#"emails[value eq "{alias}"]"#)}]);
    assert!(!edit(&direct(&lab), &id, edit_request)
        .await
        .aliases
        .contains(alias));
    assert_eq!(lab.pass().await[&STAFF_ID], held);
    let observed = lab.row(STAFF_ID).await.unwrap();
    assert!(!observed.confirmed.unwrap().aliases.contains(alias));
    assert_eq!(observed.attempts, row.attempts);
    assert!(preview().await.unwrap().blocked_removals.is_empty());
}
