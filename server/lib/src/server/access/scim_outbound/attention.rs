//! Who a destination's held accounts belong to and why, for viewers who see everybody, somebody or
//! nobody of them.
use super::{
    operations::{confirm_create, prepare_create},
    *,
};
use crate::{
    idm::scim_outbound::storage::{Assignment, LinkedRead, Outcome},
    server::scim_outbound::{Snapshot, CORRELATIONS},
};
use kanidm_proto::scim_outbound::{
    Details, FailedAttempt, HeldAccount, HeldAccounts, HeldReason, Issue, UnlinkedAccount,
};

const HIDDEN: Uuid = uuid!("5b0cf7ae-7ee6-4f0b-9a2e-5e1b6d3f7a10");

fn details(
    tx: &mut QueryServerWriteTransaction,
    viewer: &Identity,
    destination: Uuid,
) -> Option<Details> {
    let now = tx.get_curtime();
    // Locking the session only withdraws writes, so it must not change what is shown.
    let [unlocked, locked] = [AccessScope::ReadWrite, AccessScope::ReadOnly].map(|scope| {
        let viewer = viewer.project_with_scope(scope);
        match query(tx, &viewer, destination, Query::Details, now).unwrap() {
            Reply::Details(details) => details,
            _ => unreachable!(),
        }
    });
    assert_eq!(
        unlocked.as_ref().map(|details| &details.held),
        locked.as_ref().map(|details| &details.held)
    );
    unlocked
}

fn listed(
    tx: &mut QueryServerWriteTransaction,
    viewer: &Identity,
    destination: Uuid,
) -> (Vec<HeldAccount>, usize) {
    match details(tx, viewer, destination).unwrap().held {
        HeldAccounts::Listed { accounts, hidden } => (accounts, hidden),
        other => unreachable!("{other:?}"),
    }
}

fn report(tx: &mut QueryServerWriteTransaction, config: &Config, held: &[Uuid]) -> Health {
    let health = Health {
        detail_revision: Some(config.revision),
        held: held.len(),
        held_ids: Some(held.iter().copied().collect()),
        missing_ids: Some([].into()),
        ..Health::default()
    };
    health.save(tx, config.id).unwrap();
    health
}

fn refuse(tx: &mut QueryServerWriteTransaction, config: &Config, person: Uuid, status: u16) {
    let row = prepare_create(tx, config, person, STAFF);
    row.record(
        tx,
        row.attempts.last().unwrap().correlation_id,
        12,
        Outcome::Rejected {
            status,
            scim_type: Some("synthetic-provider-text".into()),
            retry_at: None,
        },
    )
    .unwrap();
}

/// Everybody can be seen except for these people.
fn hide(tx: &mut QueryServerWriteTransaction, people: &[Uuid], read: &str) {
    let hidden = people
        .iter()
        .map(|id| f_eq(Attribute::Uuid, PartialValue::Uuid(*id)))
        .collect();
    tx.accesscontrols
        .update_search(vec![AccessControlSearch::from_raw(
            "view some",
            Uuid::new_v4(),
            ADMINS,
            filter_valid!(f_andnot(f_or(hidden))),
            read,
        )])
        .unwrap();
}

/// A rule for a group with Sam, Robin and somebody whom a test can hide.
fn staffed(tx: &mut QueryServerWriteTransaction) -> (Identity, Config) {
    let (actor, config) = setup(tx);
    tx.internal_create(vec![person(HIDDEN, "hidden_person")])
        .unwrap();
    for member in [ROBIN, HIDDEN] {
        tx.internal_modify_uuid(
            GROUP,
            &ModifyList::new_append(Attribute::Member, Value::ReferN(member)),
        )
        .unwrap();
    }
    let proposal = edit(&config, &[(STAFF, rule(&[Source::Group(GROUP)]))]);
    let config = apply(tx, &actor, config.id, proposal, None).unwrap();
    (actor, config)
}

/// The access controls that a server starts with, for a personal account and `idm_admin`.
#[qs_test(domain_level = DOMAIN_LEVEL_1_13)]
async fn default_administrators_see_who_is_held(server: &QueryServer) {
    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    tx.internal_create(vec![
        person(ADMIN, "operator"),
        person(SAM, "sam"),
        person(ROBIN, "robin"),
        entry_init!(
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Name, Value::new_iname("staff_access")),
            (Attribute::Uuid, Value::Uuid(GROUP)),
            (Attribute::Member, Value::ReferN(SAM)),
            (Attribute::Member, Value::ReferN(ADMIN))
        ),
    ])
    .unwrap();
    tx.internal_apply_domain_migration(DOMAIN_LEVEL_1_14)
        .unwrap();
    for (group, member) in [
        (UUID_IDM_SCIM_ADMINS, ADMIN),
        (UUID_IDM_PEOPLE_ADMINS, ADMIN),
        (UUID_IDM_GROUP_ADMINS, ADMIN),
        (UUID_IDM_SCIM_ADMINS, UUID_IDM_ADMINS),
    ] {
        tx.internal_modify_uuid(
            group,
            &ModifyList::new_append(Attribute::Member, Value::ReferN(member)),
        )
        .unwrap();
    }
    tx.commit().unwrap();

    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    let viewers = [ADMIN, UUID_IDM_ADMIN]
        .map(|id| Identity::from_impersonate_entry_readwrite(tx.internal_search_uuid(id).unwrap()));
    let actor = &viewers[0];
    let MutationResult::Applied { destination, .. } = mutate(
        &mut tx,
        actor,
        Mutation {
            destination: None,
            command: Command::Create {
                name: None,
                endpoint: Url::parse("https://provider.example.org/scim/v2").unwrap(),
                policy: AddressPolicy::default(),
            },
        },
    )
    .unwrap() else {
        unreachable!()
    };
    let config = Config::read(&mut tx, destination).unwrap();
    let proposal = edit(&config, &[(STAFF, rule(&[Source::Group(GROUP)]))]);
    let config = apply(&mut tx, actor, destination, proposal, None).unwrap();
    refuse(&mut tx, &config, SAM, 409);

    let id = |person| assignment_id(destination, person, STAFF);
    let nobody = id(Uuid::new_v4());
    // Robin has never been a member, but the application has an account for that. The viewer has
    // high privilege, which hides nothing from other administrators.
    let mut health = report(&mut tx, &config, &[id(SAM), id(ADMIN), id(ROBIN), nobody]);
    health.unresolved = 2;
    health.unlinked = Some(
        [id(ROBIN), nobody]
            .map(|external_id| UnlinkedAccount {
                provider_id: format!("fixture-{external_id}"),
                external_id,
                active: Some(true),
            })
            .into(),
    );
    health.save(&mut tx, destination).unwrap();
    let account = |person, reason| HeldAccount {
        assignment: Some(id(person)),
        person: Some(person),
        rule: Some(STAFF),
        reason: Some(reason),
    };
    let mut refused = account(
        SAM,
        HeldReason {
            failed_attempt: Some(FailedAttempt::Refused(409)),
            ..HeldReason::default()
        },
    );
    let mut expected = vec![
        refused.clone(),
        account(ADMIN, HeldReason::default()),
        account(
            ROBIN,
            HeldReason {
                issues: vec![Issue::UnverifiedOwnership],
                ..HeldReason::default()
            },
        ),
        HeldAccount {
            assignment: None,
            person: None,
            rule: None,
            reason: None,
        },
    ];
    expected.sort_by_key(|account| (account.assignment.is_none(), account.assignment));
    for viewer in &viewers {
        assert_eq!(listed(&mut tx, viewer, destination), (expected.clone(), 0));
    }

    // Someone in the recycle bin still has an outstanding record. That hides nobody else.
    refuse(&mut tx, &config, ADMIN, 400);
    tx.internal_delete_uuid(ADMIN).unwrap();
    report(&mut tx, &config, &[id(SAM), id(ADMIN)]);
    // The same person approved the rule, so nobody qualifies for certain until that is repeated.
    refused.reason.as_mut().unwrap().issues = vec![Issue::UnknownScope];
    let shown = details(&mut tx, &viewers[1], destination).unwrap();
    assert_eq!(shown.outstanding, None);
    assert_eq!(
        shown.held,
        HeldAccounts::Listed {
            accounts: vec![refused],
            hidden: 1
        }
    );
}

#[qs_test]
async fn hidden_people_are_only_counted(server: &QueryServer) {
    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    let (actor, config) = staffed(&mut tx);
    let id = |person| assignment_id(config.id, person, STAFF);
    refuse(&mut tx, &config, SAM, 409);
    report(&mut tx, &config, &[id(SAM), id(ROBIN), id(HIDDEN)]);
    let (accounts, hidden) = listed(&mut tx, &actor, config.id);
    assert_eq!((accounts.len(), hidden), (3, 0));

    hide(&mut tx, &[HIDDEN], READ);
    let shown = details(&mut tx, &actor, config.id).unwrap();
    let HeldAccounts::Listed { accounts, hidden } = &shown.held else {
        unreachable!()
    };
    assert_eq!((accounts.len(), *hidden), (2, 1));
    // The provider's own text stays out too.
    let reply = serde_json::to_string(&shown).unwrap();
    assert!(reply.contains(&SAM.to_string()));
    for secret in [
        &HIDDEN.to_string(),
        &id(HIDDEN).to_string(),
        "hidden_person",
        "synthetic-provider-text",
    ] {
        assert!(!reply.contains(secret), "{secret}");
    }

    // A request for the hidden person is an outstanding record with claims.
    grant(&mut tx, READ, WRITE);
    refuse(&mut tx, &config, HIDDEN, 409);
    hide(&mut tx, &[HIDDEN], READ);
    let shown = details(&mut tx, &actor, config.id).unwrap();
    assert_eq!(shown.outstanding, None);
    let HeldAccounts::Listed { accounts, hidden } = &shown.held else {
        unreachable!()
    };
    assert_eq!((accounts.len(), *hidden), (2, 1));
    // Whether those claims collide with somebody's must not show.
    assert!(accounts.iter().all(|account| account.reason.is_none()));
    let reply = serde_json::to_string(&shown).unwrap();
    assert!(!reply.contains(&HIDDEN.to_string()) && !reply.contains(&id(HIDDEN).to_string()));

    hide(&mut tx, &[SAM, ROBIN, HIDDEN], READ);
    assert_eq!(listed(&mut tx, &actor, config.id), (vec![], 3));
}

#[qs_test]
async fn reasons_need_everything_that_they_disclose(server: &QueryServer) {
    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    let (actor, config) = staffed(&mut tx);
    let mut shared = rule(&[Source::Group(GROUP)]);
    shared.primary = Mapping::Fixed("shared".into());
    let proposal = edit(&config, &[(STAFF, shared)]);
    let review = preview(&mut tx, &actor, config.id, &proposal);
    let config = apply(&mut tx, &actor, config.id, proposal, Some(review)).unwrap();
    let id = |person| assignment_id(config.id, person, STAFF);
    let reason = |accounts: &[HeldAccount], person| {
        let account = accounts.iter().find(|row| row.person == Some(person));
        account.unwrap().reason.clone()
    };

    // Everybody's login is the same, so nobody can have it.
    report(&mut tx, &config, &[id(SAM), id(HIDDEN)]);
    let (accounts, _) = listed(&mut tx, &actor, config.id);
    assert_eq!(
        reason(&accounts, SAM).unwrap().issues,
        [Issue::LoginConflict]
    );
    // The login of a hidden person doesn't show, not even as a conflict.
    hide(&mut tx, &[HIDDEN], READ);
    let (accounts, hidden) = listed(&mut tx, &actor, config.id);
    assert_eq!(hidden, 1);
    assert_eq!(reason(&accounts, SAM), Some(HeldReason::default()));

    // Whoever sees which groups Sam is in may know that Sam has an account, but not why it waits.
    hide(&mut tx, &[HIDDEN], &READ.replace("displayname", ""));
    let expected = HeldAccount {
        assignment: Some(id(SAM)),
        person: Some(SAM),
        rule: Some(STAFF),
        reason: None,
    };
    assert_eq!(listed(&mut tx, &actor, config.id), (vec![expected], 1));
    // Without that, even being in the list would tell that Sam is in the only group with a rule.
    for hidden in ["memberof", "account_expire", "account_valid_from"] {
        hide(&mut tx, &[HIDDEN], &READ.replace(hidden, ""));
        assert_eq!(listed(&mut tx, &actor, config.id), (vec![], 2), "{hidden}");
    }
}

/// A row with a link, whose claims no longer count because the person is gone.
fn link_and_delete(tx: &mut QueryServerWriteTransaction, config: &Config, id: Uuid) -> Assignment {
    let pending = prepare_create(tx, config, id, STAFF);
    let row = confirm_create(tx, &pending);
    tx.internal_delete_uuid(id).unwrap();
    row
}

/// A User with Sam's identifier can still be the one that is linked to somebody else.
#[qs_test]
async fn a_reason_never_uses_a_user_of_somebody_hidden(server: &QueryServer) {
    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    let (actor, config) = staffed(&mut tx);
    let sam = assignment_id(config.id, SAM, STAFF);
    let row = link_and_delete(&mut tx, &config, HIDDEN);
    let mut health = report(&mut tx, &config, &[sam]);
    health.unresolved = 1;
    for (provider_id, is_visible) in [
        ("fixture-other".to_string(), true),
        (row.link().unwrap().provider_id.to_string(), false),
    ] {
        health.unlinked = Some(vec![UnlinkedAccount {
            provider_id,
            external_id: sam,
            active: Some(true),
        }]);
        health.save(&mut tx, config.id).unwrap();
        let shown = details(&mut tx, &actor, config.id).unwrap();
        assert_eq!(shown.unresolved.is_some(), is_visible);
        let HeldAccounts::Listed { accounts, hidden } = shown.held else {
            unreachable!()
        };
        assert_eq!((accounts.len(), hidden), (1, 0));
        let issues = &accounts[0].reason.as_ref().unwrap().issues;
        assert_eq!(
            issues.contains(&Issue::UnverifiedOwnership),
            is_visible,
            "{issues:?}"
        );
    }
}

/// Somebody who knows the old UUID could match the ID of an account that nobody has now.
#[qs_test]
async fn accounts_of_nobody_only_have_an_id_after_a_confirmed_removal(server: &QueryServer) {
    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    let (actor, config) = staffed(&mut tx);
    let ids = [SAM, ROBIN].map(|person| assignment_id(config.id, person, STAFF));
    let pending = prepare_create(&mut tx, &config, SAM, STAFF);
    confirm_create(&mut tx, &pending);
    prepare_create(&mut tx, &config, ROBIN, STAFF);
    tx.internal_modify_uuid(
        GROUP,
        &ModifyList::new_remove(Attribute::Member, PartialValue::Refer(SAM)),
    )
    .unwrap();
    let now = tx.get_curtime();
    let recorded =
        Snapshot::read_and_record_removals(&mut tx, config.id, now, Some(ids[0])).unwrap();
    assert!(recorded.1);
    for person in [SAM, ROBIN] {
        tx.internal_delete_uuid(person).unwrap();
    }
    let unknown = assignment_id(config.id, Uuid::new_v4(), STAFF);
    report(&mut tx, &config, &[ids[0], ids[1], unknown]);
    // While they are in the recycle bin, they are somebody whom the viewer can't see.
    let nobody = |assignment| HeldAccount {
        assignment,
        person: None,
        rule: None,
        reason: None,
    };
    assert_eq!(listed(&mut tx, &actor, config.id), (vec![nobody(None)], 2));
    tx.commit().unwrap();
    for age in [2, 4] {
        let now = duration_from_epoch_now() + Duration::from_secs(age * CHANGELOG_MAX_AGE);
        let mut tx = server.write(now).await.unwrap();
        tx.purge_recycled().unwrap();
        tx.purge_tombstones().unwrap();
        tx.commit().unwrap();
    }
    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    grant(&mut tx, READ, WRITE);
    assert!(matches!(
        tx.internal_search_all_uuid(SAM),
        Err(OperationError::NoMatchingEntries)
    ));
    assert_eq!(
        listed(&mut tx, &actor, config.id),
        (vec![nobody(Some(ids[0])), nobody(None), nobody(None)], 0)
    );
}

/// The records only have the last state of a User, so they can't tell that it is gone.
#[qs_test]
async fn only_an_existing_account_waits_for_its_reinstatement(server: &QueryServer) {
    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    let (actor, config) = staffed(&mut tx);
    let id = assignment_id(config.id, SAM, STAFF);
    let pending = prepare_create(&mut tx, &config, SAM, STAFF);
    let row = confirm_create(&mut tx, &pending);
    let mut user = row.confirmed.clone().unwrap();
    user.active = Some(false);
    let read = LinkedRead {
        observed_at: 20,
        user,
    };
    let now = tx.get_curtime();
    let snapshot = Snapshot::read_at(&mut tx, config.id, now).unwrap();
    snapshot.evaluate(now, &BTreeMap::new(), Some(&[]), |all| {
        config
            .observe_change(&mut tx, &row, &all[&id], &read, 21)
            .unwrap()
    });
    let mut health = report(&mut tx, &config, &[id]);
    for (missing, pending_reinstatement, issues) in [
        (Some([].into()), true, vec![]),
        (Some([id].into()), false, vec![Issue::MissingLinkedUser]),
        // A report of an earlier version doesn't tell.
        (None, false, vec![]),
    ] {
        health.missing_ids = missing;
        health.save(&mut tx, config.id).unwrap();
        let (accounts, _) = listed(&mut tx, &actor, config.id);
        assert_eq!(
            accounts[0].reason,
            Some(HeldReason {
                issues,
                pending_reinstatement,
                failed_attempt: None,
            })
        );
    }
}

/// A page asks for this every minute, so it must not search the directory for nothing.
#[qs_test]
async fn the_directory_is_only_searched_for_what_can_be_shown(server: &QueryServer) {
    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    let (actor, config) = staffed(&mut tx);
    let unknown = || assignment_id(config.id, Uuid::new_v4(), STAFF);
    let user = UnlinkedAccount {
        provider_id: "fixture".into(),
        external_id: unknown(),
        active: None,
    };
    let searches = |tx: &mut QueryServerWriteTransaction, viewer: &Identity, health: &Health| {
        health.save(tx, config.id).unwrap();
        let before = CORRELATIONS.get();
        let now = tx.get_curtime();
        query(tx, viewer, config.id, Query::Details, now).unwrap();
        CORRELATIONS.get() - before
    };
    let useful = report(&mut tx, &config, &[unknown()]);
    assert_eq!(searches(&mut tx, &actor, &useful), 1);
    for discarded in [
        Health {
            detail_revision: Some(Uuid::new_v4()),
            ..useful.clone()
        },
        Health {
            held: 2,
            ..useful.clone()
        },
        // The people of the group are known already.
        Health {
            held_ids: Some([assignment_id(config.id, SAM, STAFF)].into()),
            ..useful.clone()
        },
    ] {
        assert_eq!(searches(&mut tx, &actor, &discarded), 0);
    }

    let mut unlinked = Health {
        unresolved: 1,
        unlinked: Some(vec![user]),
        ..report(&mut tx, &config, &[])
    };
    assert_eq!(searches(&mut tx, &actor, &unlinked), 1);
    // A locked session can't see that section.
    let locked = actor.project_with_scope(AccessScope::ReadOnly);
    assert_eq!(searches(&mut tx, &locked, &unlinked), 0);
    unlinked.unresolved = 2;
    assert_eq!(searches(&mut tx, &actor, &unlinked), 0);
}

/// Everybody is looked up in one search, which must decide as a lookup of each by itself.
#[qs_test]
async fn one_search_for_everybody_grants_the_same_access(server: &QueryServer) {
    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    let (actor, _) = staffed(&mut tx);
    let recycled = Uuid::new_v4();
    tx.internal_create(vec![person(recycled, "recycled")])
        .unwrap();
    tx.internal_delete_uuid(recycled).unwrap();
    let people = BTreeSet::from([ADMIN, SAM, ROBIN, HIDDEN, GROUP, recycled, Uuid::new_v4()]);
    let nobody =
        Identity::from_impersonate_entry_readwrite(tx.internal_search_uuid(ROBIN).unwrap());
    let locked = actor.project_with_scope(AccessScope::ReadOnly);
    for (read, expected) in [
        (READ, 3),
        (&READ.replace("memberof", ""), 3),
        ("class", 0),
        ("uuid", 0),
    ] {
        hide(&mut tx, &[HIDDEN], read);
        for (viewer, expected) in [(&actor, expected), (&locked, expected), (&nobody, 0)] {
            let together = people_access(&mut tx, viewer, &people).unwrap();
            let single: BTreeMap<_, _> = people
                .iter()
                .filter_map(|id| {
                    let access = source_access(&mut tx, viewer, Source::Person(*id)).ok()?;
                    Some((*id, access))
                })
                .collect();
            assert_eq!(together, single);
            assert_eq!(together.len(), expected, "{read}");
        }
    }
}

#[qs_test]
async fn missing_lists_say_why(server: &QueryServer) {
    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    let (actor, config) = staffed(&mut tx);
    let held = assignment_id(config.id, SAM, STAFF);
    let mut health = report(&mut tx, &config, &[held]);
    assert_eq!(listed(&mut tx, &actor, config.id).0.len(), 1);

    let expect = |tx: &mut QueryServerWriteTransaction, health: &Health, expected| {
        health.save(tx, config.id).unwrap();
        assert_eq!(details(tx, &actor, config.id).unwrap().held, expected);
    };
    for revision in [None, Some(Uuid::new_v4())] {
        health.detail_revision = revision;
        expect(&mut tx, &health, HeldAccounts::NotReported);
    }
    health.detail_revision = Some(config.revision);
    health.held = 2;
    expect(&mut tx, &health, HeldAccounts::NotReported);
    health.held = 12_000;
    health.held_ids = None;
    expect(&mut tx, &health, HeldAccounts::TooMany);
    report(&mut tx, &config, &[]);
    assert_eq!(listed(&mut tx, &actor, config.id), (vec![], 0));

    // Neither the rules nor what they use may be hidden.
    report(&mut tx, &config, &[held]);
    hide(&mut tx, &[GROUP], READ);
    assert_eq!(details(&mut tx, &actor, config.id), None);
    grant(&mut tx, &READ.replace("scimoutboundrules", ""), WRITE);
    assert_eq!(details(&mut tx, &actor, config.id), None);
}

/// A rule can only be repaired after its group was deleted. That says nothing about the people.
#[qs_test]
async fn a_deleted_source_only_withholds_reasons(server: &QueryServer) {
    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    let (actor, config) = staffed(&mut tx);
    refuse(&mut tx, &config, SAM, 409);
    report(&mut tx, &config, &[assignment_id(config.id, SAM, STAFF)]);
    tx.internal_delete_uuid(GROUP).unwrap();
    let now = tx.get_curtime();
    let Reply::Details(Some(shown)) =
        query(&mut tx, &actor, config.id, Query::Details, now).unwrap()
    else {
        unreachable!()
    };
    assert_eq!(shown.outstanding, None);
    let HeldAccounts::Listed { accounts, hidden } = shown.held else {
        unreachable!()
    };
    assert_eq!(hidden, 0);
    assert_eq!(accounts.len(), 1);
    assert_eq!(
        (accounts[0].person, &accounts[0].reason),
        (Some(SAM), &None)
    );
}

/// More than the writer records now, so that a later limit is covered too.
#[qs_test]
async fn many_held_accounts_stay_affordable(server: &QueryServer) {
    const COUNT: usize = 5_000;
    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    let (actor, config) = setup(&mut tx);
    let people: Vec<_> = (0..COUNT).map(|_| Uuid::new_v4()).collect();
    tx.internal_create(
        people
            .iter()
            .enumerate()
            .map(|(index, id)| person(*id, &format!("person{index}")))
            .collect(),
    )
    .unwrap();
    tx.internal_modify_uuid(
        GROUP,
        &ModifyList::new_list(
            people
                .iter()
                .map(|id| Modify::Present(Attribute::Member, Value::ReferN(*id)))
                .collect(),
        ),
    )
    .unwrap();
    let proposal = edit(&config, &[(STAFF, rule(&[Source::Group(GROUP)]))]);
    let review = preview(&mut tx, &actor, config.id, &proposal);
    let config = apply(&mut tx, &actor, config.id, proposal, Some(review)).unwrap();
    let held: Vec<_> = people
        .iter()
        .map(|id| assignment_id(config.id, *id, STAFF))
        .collect();
    report(&mut tx, &config, &held);
    hide(&mut tx, &people[..10], READ);

    let now = tx.get_curtime();
    let start = std::time::Instant::now();
    let reply = query(&mut tx, &actor, config.id, Query::Details, now).unwrap();
    let elapsed = start.elapsed();
    let size = serde_json::to_vec(&reply).unwrap().len();
    println!("{COUNT} held accounts: {elapsed:?}, {size} bytes");
    let Reply::Details(Some(Details {
        held: HeldAccounts::Listed { accounts, hidden },
        ..
    })) = reply
    else {
        unreachable!()
    };
    assert_eq!((accounts.len(), hidden), (COUNT - 10, 10));
    assert!(accounts.iter().all(|account| account.reason.is_some()));
    assert!(size < COUNT * 300);
}
