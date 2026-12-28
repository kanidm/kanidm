use super::*;
use crate::{
    idm::scim_outbound::{
        admin::{self, catalog},
        storage::{Assignment, Change, Evidence, Lookup, Outcome, Request, User},
        Action, Issue,
    },
    server::scim_outbound::Snapshot,
};
use kanidm_proto::scim_outbound::{
    DestinationSummary, Details, Explanation, FailedAttempt, HeldAccount, HeldAccounts, HeldReason,
    LocalActivation, PendingSuspension, UnlinkedAccount,
};

fn create_named(tx: &mut QueryServerWriteTransaction, actor: &Identity, name: &str) -> Config {
    let MutationResult::Applied {
        destination,
        revision,
    } = mutate(
        tx,
        actor,
        Mutation {
            destination: None,
            command: Command::Create {
                name: Some(name.into()),
                endpoint: Url::parse("https://named-provider.example.org/scim").unwrap(),
                policy: AddressPolicy::default(),
            },
        },
    )
    .unwrap()
    else {
        unreachable!()
    };
    let config = Config::read(tx, destination).unwrap();
    assert_eq!(config.name.as_deref(), Some(name));
    assert_eq!(config.revision, revision);
    config
}

pub(super) fn prepare_create(
    tx: &mut QueryServerWriteTransaction,
    config: &Config,
    person: Uuid,
    rule: Uuid,
) -> Assignment {
    let id = assignment_id(config.id, person, rule);
    let now = tx.get_curtime();
    Snapshot::read_at(tx, config.id, now).unwrap().evaluate(
        now,
        &BTreeMap::new(),
        Some(&[]),
        |mut rows| {
            let row = rows.remove(&id).unwrap();
            assert_eq!(row.action, Action::Create);
            let login = row.login.clone().unwrap();
            let lookup = Lookup {
                complete: true,
                provider_time: Some(100),
                matches: vec![],
            };
            let request = Request::Create {
                login: login.clone(),
                display_name: row.create_display_name(),
                aliases: row.aliases.add.clone(),
                preflight: Evidence {
                    observed_at: 10,
                    login,
                    by_external_id: lookup.clone(),
                    by_login: lookup,
                },
            };
            config.prepare(tx, None, &row, request, 11).unwrap()
        },
    )
}

pub(super) fn confirm_create(
    tx: &mut QueryServerWriteTransaction,
    pending: &Assignment,
) -> Assignment {
    let attempt = pending.attempts.last().unwrap();
    let Request::Create {
        login,
        display_name,
        aliases,
        ..
    } = &attempt.request
    else {
        unreachable!()
    };
    let user = User {
        id: format!("fixture-{}", pending.external_id()),
        external_id: Some(pending.external_id().to_string()),
        login: login.clone(),
        display_name: display_name.clone(),
        active: Some(true),
        aliases: aliases.clone(),
        created: Some(101),
        version: None,
        etag: None,
    };
    pending
        .record(tx, attempt.correlation_id, 12, Outcome::Confirmed(user))
        .unwrap()
}

#[qs_test]
async fn names_are_revision_bound_and_renaming_keeps_the_destination_active(server: &QueryServer) {
    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    let (actor, _) = setup(&mut tx);
    let config = create_named(&mut tx, &actor, "Original destination");
    let id = config.id;
    let config = apply(
        &mut tx,
        &actor,
        id,
        edit(&config, &[(STAFF, rule(&[Source::Person(SAM)]))]),
        None,
    )
    .unwrap();
    let replica = tx.scim_outbound_replica();
    let config = config
        .change(&mut tx, Change::Credential(Some("fixture-token".into())))
        .unwrap()
        .change(&mut tx, Change::Designate(replica))
        .unwrap();
    let designation = config.designation.unwrap();
    admin::mutate(
        &mut tx,
        &actor,
        Mutation {
            destination: Some(id),
            command: Command::Enable {
                revision: config.revision,
                generation: designation.generation,
            },
        },
        |_| Some(designation),
    )
    .unwrap();
    let active = Config::read(&mut tx, id).unwrap();
    assert!(active.enabled);
    let mut health = Health::default();
    health.begin(designation.generation);
    health.save(&mut tx, id).unwrap();
    let pending = prepare_create(&mut tx, &active, SAM, STAFF);
    let rename = |revision, name: &str| Mutation {
        destination: Some(id),
        command: Command::RenameDestination {
            revision,
            name: name.into(),
        },
    };
    assert!(matches!(
        mutate(&mut tx, &actor, rename(config.revision, "Stale")),
        Err(OperationError::InvalidState)
    ));
    assert!(matches!(
        mutate(&mut tx, &actor, rename(active.revision, "Invalid\nname")),
        Err(OperationError::InvalidValueState)
    ));
    let readonly = actor.project_with_scope(AccessScope::ReadOnly);
    assert!(matches!(
        mutate(&mut tx, &readonly, rename(active.revision, "Denied")),
        Err(OperationError::AccessDenied)
    ));
    grant(&mut tx, READ, "scimoutboundrules scimoutboundassign");
    assert!(matches!(
        mutate(&mut tx, &actor, rename(active.revision, "Denied")),
        Err(OperationError::AccessDenied)
    ));
    assert_eq!(Config::read(&mut tx, id).unwrap(), active);

    grant(&mut tx, READ, "scimoutboundconfigure");
    let MutationResult::Applied { revision, .. } = mutate(
        &mut tx,
        &actor,
        rename(active.revision, "Renamed destination"),
    )
    .unwrap() else {
        unreachable!()
    };
    assert_ne!(revision, active.revision);
    let (renamed, token) = Config::read_with_credential(&mut tx, id).unwrap();
    let mut expected = active;
    expected.revision = revision;
    expected.name = Some("Renamed destination".into());
    assert_eq!(renamed, expected);
    assert_eq!(token.unwrap().expose(), "fixture-token");
    assert_eq!(Health::read(&mut tx, id).unwrap(), health);
    assert_eq!(
        Config::assignments(&mut tx, id).unwrap(),
        [(pending.external_id(), pending)].into()
    );
    let now = tx.get_curtime();
    let Reply::Status(status) = query(&mut tx, &actor, id, Query::Status, now).unwrap() else {
        unreachable!()
    };
    assert_eq!(status.name.as_deref(), renamed.name.as_deref());
    mutate(&mut tx, &actor, rename(revision, "")).unwrap();
    assert_eq!(Config::read(&mut tx, id).unwrap().name, None);
}

#[qs_test]
async fn catalog_is_scoped_to_each_destination_status(server: &QueryServer) {
    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    let (actor, unnamed) = setup(&mut tx);
    let named = create_named(&mut tx, &actor, "Visible destination");
    let hidden = create_named(&mut tx, &actor, "Destination without status access");
    assert_eq!(
        catalog::list(&mut tx, &actor).unwrap().destinations.len(),
        3
    );
    let unprivileged =
        Identity::from_impersonate_entry_readwrite(tx.internal_search_uuid(SAM).unwrap());
    assert!(catalog::list(&mut tx, &unprivileged)
        .unwrap()
        .destinations
        .is_empty());
    tx.accesscontrols
        .update_search(vec![
            AccessControlSearch::from_raw(
                "named destination status",
                Uuid::new_v4(),
                ADMINS,
                filter_valid!(f_eq(Attribute::Uuid, PartialValue::Uuid(named.id))),
                "scimoutboundstatus",
            ),
            AccessControlSearch::from_raw(
                "named destination uuid",
                Uuid::new_v4(),
                ADMINS,
                filter_valid!(f_eq(Attribute::Uuid, PartialValue::Uuid(named.id))),
                "uuid",
            ),
            AccessControlSearch::from_raw(
                "unnamed destination without uuid",
                Uuid::new_v4(),
                ADMINS,
                filter_valid!(f_eq(Attribute::Uuid, PartialValue::Uuid(unnamed.id))),
                "scimoutboundstatus",
            ),
            AccessControlSearch::from_raw(
                "hidden destination uuid only",
                Uuid::new_v4(),
                ADMINS,
                filter_valid!(f_eq(Attribute::Uuid, PartialValue::Uuid(hidden.id))),
                "uuid",
            ),
        ])
        .unwrap();
    // In the indexed search path, three class matches exceed this caller's result limit.
    let limited = Identity::new(
        actor.origin.clone(),
        crate::server::identity::Source::Internal,
        actor.get_session_id(),
        AccessScope::ReadOnly,
        Limits {
            search_max_results: 2,
            ..Limits::default()
        },
        None,
    );
    assert!(catalog::access(&mut tx, &limited).view);
    // Everybody who can see the status sees the address, also in a session that can't change it.
    for actor in [&actor, &limited] {
        assert_eq!(
            catalog::list(&mut tx, actor).unwrap().destinations,
            vec![DestinationSummary {
                destination: named.id,
                name: named.name.clone(),
                revision: named.revision,
                enabled: false,
                paused: false,
                endpoint: named.endpoint.clone(),
                designation: None,
                local_activation: LocalActivation::Unavailable,
                health: Default::default(),
            }]
        );
    }
    // The right to see the status is enough. It doesn't allow changing the address.
    tx.accesscontrols.update_modify(vec![]).unwrap();
    let listed = catalog::list(&mut tx, &actor).unwrap().destinations;
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].endpoint, named.endpoint);
    let now = duration_from_epoch_now();
    let Reply::Status(status) = query(&mut tx, &actor, named.id, Query::Status, now).unwrap()
    else {
        unreachable!()
    };
    assert_eq!(status.endpoint, named.endpoint);
    assert!(!status.access.endpoint);
    let change = Mutation {
        destination: Some(named.id),
        command: Command::Endpoint {
            revision: named.revision,
            endpoint: Url::parse("https://other.example.org/scim").unwrap(),
        },
    };
    assert!(matches!(
        mutate(&mut tx, &actor, change),
        Err(OperationError::AccessDenied)
    ));
    assert_eq!(Config::read(&mut tx, named.id).unwrap(), named);
    // Without that right, there is no address either.
    for hidden in [unnamed.id, hidden.id] {
        assert!(query(&mut tx, &actor, hidden, Query::Status, now).is_err());
    }
    assert!(matches!(
        catalog::list(&mut tx, &actor.project_with_scope(AccessScope::Synchronise)),
        Err(OperationError::AccessDenied)
    ));
}

#[qs_test]
async fn enable_preview_uses_saved_candidates_and_excludes_linked_accounts(server: &QueryServer) {
    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    let (actor, config) = setup(&mut tx);
    let id = config.id;
    let config = apply(
        &mut tx,
        &actor,
        id,
        edit(
            &config,
            &[(STAFF, rule(&[Source::Person(SAM), Source::Group(GROUP)]))],
        ),
        None,
    )
    .unwrap();
    let pending = prepare_create(&mut tx, &config, SAM, STAFF);
    let linked = confirm_create(&mut tx, &pending);
    tx.internal_modify_uuid(
        GROUP,
        &ModifyList::new_append(Attribute::Member, Value::ReferN(ROBIN)),
    )
    .unwrap();
    let mut consulting = rule(&[Source::Person(ADMIN)]);
    consulting.primary = Mapping::Fixed("sam".into());
    let config = apply(
        &mut tx,
        &actor,
        id,
        edit(&config, &[(CONSULTING, consulting)]),
        None,
    )
    .unwrap();
    let now = tx.get_curtime();
    let Reply::EnablePreview(Some(enable_preview)) =
        query(&mut tx, &actor, id, Query::PreviewEnable, now).unwrap()
    else {
        unreachable!()
    };
    assert_eq!(enable_preview.revision, config.revision);
    let accounts = enable_preview
        .accounts
        .iter()
        .map(|row| ((row.person, row.rule), row))
        .collect::<BTreeMap<_, _>>();
    assert_eq!(enable_preview.accounts.len(), 2);
    let group = accounts[&(ROBIN, STAFF)];
    assert_eq!(group.assignment, assignment_id(id, ROBIN, STAFF));
    assert!(group.issues.is_empty());
    let direct = accounts[&(ADMIN, CONSULTING)];
    assert_eq!(direct.assignment, assignment_id(id, ADMIN, CONSULTING));
    assert!(direct.issues.contains(&Issue::ReservedLogin));

    let readonly = actor.project_with_scope(AccessScope::ReadOnly);
    assert!(matches!(
        query(&mut tx, &readonly, id, Query::PreviewEnable, now),
        Ok(Reply::EnablePreview(None))
    ));
    tx.accesscontrols
        .update_search(vec![AccessControlSearch::from_raw(
            "hide a group member, preserve source visibility",
            Uuid::new_v4(),
            ADMINS,
            filter_valid!(f_andnot(f_eq(Attribute::Uuid, PartialValue::Uuid(ROBIN)))),
            READ,
        )])
        .unwrap();
    assert!(matches!(
        query(&mut tx, &actor, id, Query::PreviewEnable, now),
        Ok(Reply::EnablePreview(None))
    ));
    assert_eq!(Config::read(&mut tx, id).unwrap(), config);

    // All inputs are readable again, but the saved group approval has lost its effect.
    grant(&mut tx, READ, &WRITE.replace("scimoutboundgroup", ""));
    let Reply::Status(status) = query(&mut tx, &actor, id, Query::Status, now).unwrap() else {
        unreachable!()
    };
    assert!(status.access.enable);
    assert!(matches!(
        query(&mut tx, &actor, id, Query::PreviewEnable, now),
        Ok(Reply::EnablePreview(None))
    ));

    grant(&mut tx, READ, WRITE);
    tx.internal_modify_uuid(
        GROUP,
        &ModifyList::new_purge_and_set(Attribute::Member, Value::ReferN(ROBIN)),
    )
    .unwrap();
    let replace = edit(&config, &[(STAFF, rule(&[Source::Group(GROUP)]))]);
    let review = preview(&mut tx, &actor, id, &replace);
    apply(&mut tx, &actor, id, replace, Some(review)).unwrap();
    let Reply::EnablePreview(Some(visible)) =
        query(&mut tx, &actor, id, Query::PreviewEnable, now).unwrap()
    else {
        unreachable!()
    };
    assert!(visible
        .accounts
        .iter()
        .any(|row| { row.person == ADMIN && row.issues.contains(&Issue::ReservedLogin) }));
    tx.accesscontrols
        .update_search(vec![AccessControlSearch::from_raw(
            "hide former linked account holder",
            Uuid::new_v4(),
            ADMINS,
            filter_valid!(f_andnot(f_eq(Attribute::Uuid, PartialValue::Uuid(SAM)))),
            READ,
        )])
        .unwrap();
    assert!(matches!(
        query(&mut tx, &actor, id, Query::PreviewEnable, now),
        Ok(Reply::EnablePreview(None))
    ));
    assert_eq!(
        Config::assignments(&mut tx, id).unwrap(),
        [(linked.external_id(), linked)].into()
    );
}

#[qs_test]
async fn enable_preview_keeps_rejected_login_reservations_after_person_purge(server: &QueryServer) {
    let now = duration_from_epoch_now();
    let mut tx = server.write(now).await.unwrap();
    let (actor, config) = setup(&mut tx);
    let id = config.id;
    let config = apply(
        &mut tx,
        &actor,
        id,
        edit(&config, &[(STAFF, rule(&[Source::Group(GROUP)]))]),
        None,
    )
    .unwrap();
    let pending = prepare_create(&mut tx, &config, SAM, STAFF);
    let rejected = pending
        .record(
            &mut tx,
            pending.attempts.last().unwrap().correlation_id,
            12,
            Outcome::Rejected {
                status: 409,
                scim_type: None,
                retry_at: None,
            },
        )
        .unwrap();
    tx.internal_modify_uuid(GROUP, &ModifyList::new_purge(Attribute::Member))
        .unwrap();
    let consulting = RuleConfig {
        primary: Mapping::Fixed("sam".into()),
        ..rule(&[Source::Person(ROBIN)])
    };
    let config = apply(
        &mut tx,
        &actor,
        id,
        edit(&config, &[(CONSULTING, consulting)]),
        None,
    )
    .unwrap();
    // A rejected request reserves the login too, although nobody is linked to it.
    let explain = |tx: &mut QueryServerWriteTransaction, person, now| {
        let Reply::Explanation(rows) =
            query(tx, &actor, id, Query::Explain { person }, now).unwrap()
        else {
            unreachable!()
        };
        rows
    };
    let is_reserved = |rows: Vec<Explanation>| {
        rows.iter()
            .any(|row| row.rule == CONSULTING && row.issues.contains(&Issue::ReservedLogin))
    };
    assert!(is_reserved(explain(&mut tx, ROBIN, now).unwrap()));
    tx.accesscontrols
        .update_search(vec![AccessControlSearch::from_raw(
            "hide a live former claimant",
            Uuid::new_v4(),
            ADMINS,
            filter_valid!(f_andnot(f_eq(Attribute::Uuid, PartialValue::Uuid(SAM)))),
            READ,
        )])
        .unwrap();
    // Any answer could disclose the claim of the hidden person.
    assert!(explain(&mut tx, ROBIN, now).is_none());
    assert!(matches!(
        query(&mut tx, &actor, id, Query::PreviewEnable, now),
        Ok(Reply::EnablePreview(None))
    ));

    tx.internal_delete_uuid(SAM).unwrap();
    tx.commit().unwrap();
    let mut tx = server
        .write(now + Duration::from_secs(CHANGELOG_MAX_AGE * 2))
        .await
        .unwrap();
    assert_eq!(tx.purge_recycled().unwrap(), 1);
    tx.commit().unwrap();
    let now = now + Duration::from_secs(CHANGELOG_MAX_AGE * 4);
    let mut tx = server.write(now).await.unwrap();
    tx.purge_tombstones().unwrap();
    assert!(matches!(
        tx.internal_search_all_uuid(SAM),
        Err(OperationError::NoMatchingEntries)
    ));

    let Reply::EnablePreview(Some(preview)) =
        query(&mut tx, &actor, id, Query::PreviewEnable, now).unwrap()
    else {
        unreachable!()
    };
    assert_eq!(preview.revision, config.revision);
    let [account] = preview.accounts.as_slice() else {
        unreachable!()
    };
    assert_eq!(account.assignment, assignment_id(id, ROBIN, CONSULTING));
    assert_eq!(account.person, ROBIN);
    assert_eq!(account.rule, CONSULTING);
    assert_eq!(account.issues, vec![Issue::ReservedLogin]);
    assert!(is_reserved(explain(&mut tx, ROBIN, now).unwrap()));
    assert_eq!(
        Config::assignments(&mut tx, id).unwrap(),
        [(rejected.external_id(), rejected)].into()
    );
}

#[qs_test]
async fn enable_preview_requires_visibility_of_each_applicable_mapping(server: &QueryServer) {
    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    let (actor, config) = setup(&mut tx);
    let id = config.id;
    let display_from_name = RuleConfig {
        display_mapping: Some(Mapping::LowercaseName {
            suffix: String::new(),
        }),
        ..rule(&[Source::Person(ROBIN)])
    };
    let proposal = edit(
        &config,
        &[
            (STAFF, display_from_name),
            (CONSULTING, rule(&[Source::Person(SAM)])),
        ],
    );
    apply(&mut tx, &actor, id, proposal, None).unwrap();

    let hide_display = |tx: &mut QueryServerWriteTransaction, person| {
        tx.accesscontrols
            .update_search(vec![
                AccessControlSearch::from_raw(
                    "full visibility outside one person",
                    Uuid::new_v4(),
                    ADMINS,
                    filter_valid!(f_andnot(f_eq(Attribute::Uuid, PartialValue::Uuid(person)))),
                    READ,
                ),
                AccessControlSearch::from_raw(
                    "hide the person's display name",
                    Uuid::new_v4(),
                    ADMINS,
                    filter_valid!(f_eq(Attribute::Uuid, PartialValue::Uuid(person))),
                    &READ.replace("displayname", ""),
                ),
            ])
            .unwrap();
    };
    let now = tx.get_curtime();
    hide_display(&mut tx, ROBIN);
    let Reply::EnablePreview(Some(visible)) =
        query(&mut tx, &actor, id, Query::PreviewEnable, now).unwrap()
    else {
        unreachable!()
    };
    assert_eq!(visible.accounts.len(), 2);
    assert!(visible
        .accounts
        .iter()
        .all(|account| account.issues.is_empty()));

    hide_display(&mut tx, SAM);
    assert!(matches!(
        query(&mut tx, &actor, id, Query::PreviewEnable, now),
        Ok(Reply::EnablePreview(None))
    ));
}

#[qs_test]
async fn assignment_details_match_status_and_redact_protected_inputs(server: &QueryServer) {
    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    let (actor, config) = setup(&mut tx);
    let id = config.id;
    let config = apply(
        &mut tx,
        &actor,
        id,
        edit(
            &config,
            &[
                (STAFF, rule(&[Source::Group(GROUP)])),
                (CONSULTING, rule(&[Source::Person(ROBIN)])),
            ],
        ),
        None,
    )
    .unwrap();
    let uncertain = prepare_create(&mut tx, &config, SAM, STAFF).external_id();
    let pending = prepare_create(&mut tx, &config, ROBIN, CONSULTING);
    let linked = confirm_create(&mut tx, &pending);
    let remove = edit(&config, &[(CONSULTING, rule(&[]))]);
    let review = preview(&mut tx, &actor, id, &remove);
    let config = apply(&mut tx, &actor, id, remove, Some(review)).unwrap();
    let due_since = 30;
    let awaiting_suspension = linked
        .require_suspension(&mut tx, due_since)
        .unwrap()
        .external_id();
    tx.internal_modify_uuid(
        GROUP,
        &ModifyList::new_append(Attribute::Member, Value::ReferN(ADMIN)),
    )
    .unwrap();
    let candidate = assignment_id(id, ADMIN, STAFF);
    let unknown = assignment_id(id, Uuid::new_v4(), STAFF);
    let unlinked = UnlinkedAccount {
        provider_id: "synthetic-unlinked-user".into(),
        external_id: assignment_id(id, Uuid::new_v4(), CONSULTING),
        active: Some(false),
    };
    let mut health = Health {
        detail_revision: Some(config.revision),
        held: 3,
        held_ids: Some([uncertain, candidate, unknown].into()),
        missing_ids: Some([].into()),
        unresolved: 1,
        unlinked: Some(vec![unlinked.clone()]),
        ..Health::default()
    };
    health.save(&mut tx, id).unwrap();

    let now = tx.get_curtime();
    let details = |tx: &mut QueryServerWriteTransaction| {
        let Reply::Details(Some(details)) = query(tx, &actor, id, Query::Details, now).unwrap()
        else {
            unreachable!()
        };
        details
    };
    let shown = details(&mut tx);
    assert_eq!(shown.revision, config.revision);
    // The list counts only the assignments of each destination.
    let Reply::Status(status) = query(&mut tx, &actor, id, Query::Status, now).unwrap() else {
        unreachable!()
    };
    assert_eq!(status.health.suspension_due_since, Some(due_since));
    let listed = catalog::list(&mut tx, &actor).unwrap().destinations;
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].health, status.health);
    assert_eq!(
        shown
            .outstanding
            .iter()
            .flatten()
            .map(|row| (row.assignment, (row.person, row.rule)))
            .collect::<BTreeMap<_, _>>(),
        [
            (uncertain, (SAM, STAFF)),
            (awaiting_suspension, (ROBIN, CONSULTING)),
        ]
        .into()
    );
    assert_eq!(
        shown.pending_suspensions,
        Some(vec![PendingSuspension {
            assignment: awaiting_suspension,
            person: ROBIN,
            rule: CONSULTING,
            due_since: Some(due_since),
        }])
    );
    let reason = |failed_attempt| {
        Some(HeldReason {
            failed_attempt,
            ..HeldReason::default()
        })
    };
    let mut sam = HeldAccount {
        assignment: Some(uncertain),
        person: Some(SAM),
        rule: Some(STAFF),
        reason: reason(Some(FailedAttempt::Unknown)),
    };
    let admin = HeldAccount {
        assignment: Some(candidate),
        person: Some(ADMIN),
        rule: Some(STAFF),
        reason: reason(None),
    };
    let nobody = HeldAccount {
        assignment: None,
        person: None,
        rule: None,
        reason: None,
    };
    let listed = |mut accounts: Vec<HeldAccount>, hidden| {
        accounts.sort_by_key(|account| (account.assignment.is_none(), account.assignment));
        HeldAccounts::Listed { accounts, hidden }
    };
    assert_eq!(
        shown.held,
        listed(vec![sam.clone(), admin, nobody.clone()], 0)
    );
    assert_eq!(shown.unresolved, Some(vec![unlinked.clone()]));
    let Reply::Status(status) = query(&mut tx, &actor, id, Query::Status, now).unwrap() else {
        unreachable!()
    };
    assert_eq!(
        status.outstanding,
        shown.outstanding.as_ref().unwrap().len()
    );
    // Robin keeps the account until it is suspended. Sam's isn't confirmed.
    assert_eq!(status.active_people, 1);
    assert_eq!(
        status.active_accounts,
        Some([(STAFF, 0), (CONSULTING, 1)].into())
    );
    assert_eq!(status.pending_suspensions, 1);
    assert_eq!(status.health.suspension_due_since, Some(due_since));
    assert_eq!(status.health.held, 3);
    assert_eq!(status.health.unresolved, 1);

    let mut visible_history = Details {
        held: listed(vec![sam.clone(), nobody], 1),
        unresolved: None,
        ..shown
    };

    // Status and saved selectors remain visible even when one group member is hidden.
    tx.accesscontrols
        .update_search(vec![AccessControlSearch::from_raw(
            "hide held candidate",
            Uuid::new_v4(),
            ADMINS,
            filter_valid!(f_andnot(f_eq(Attribute::Uuid, PartialValue::Uuid(ADMIN)))),
            READ,
        )])
        .unwrap();
    health.unlinked = Some(vec![UnlinkedAccount {
        external_id: candidate,
        ..unlinked
    }]);
    health.save(&mut tx, id).unwrap();
    assert_eq!(details(&mut tx), visible_history);

    // Only those who configure the destination see an account of nobody in the directory.
    tx.accesscontrols
        .update_modify(vec![AccessControlModify::from_raw(
            "edit rules",
            Uuid::new_v4(),
            ADMINS,
            filter_valid!(f_pres(Attribute::Uuid)),
            "scimoutboundrules",
            "scimoutboundrules",
            "",
            "",
        )])
        .unwrap();
    // The approver of the rule is the same person, who can't approve it any more.
    sam.reason.as_mut().unwrap().issues = vec![Issue::UnknownScope];
    visible_history.held = listed(vec![sam], 2);
    assert_eq!(details(&mut tx), visible_history);
    grant(&mut tx, READ, WRITE);
    health.detail_revision = Some(Uuid::new_v4());
    health.save(&mut tx, id).unwrap();
    visible_history.held = HeldAccounts::NotReported;
    assert_eq!(details(&mut tx), visible_history);

    grant(&mut tx, &READ.replace("displayname", ""), WRITE);
    assert_eq!(
        details(&mut tx),
        Details {
            outstanding: None,
            pending_suspensions: None,
            ..visible_history
        }
    );
    grant(&mut tx, "uuid class scimoutboundstatus", "");
    assert!(matches!(
        query(&mut tx, &actor, id, Query::Details, now),
        Ok(Reply::Details(None))
    ));
    let Reply::Status(redacted) = query(&mut tx, &actor, id, Query::Status, now).unwrap() else {
        unreachable!()
    };
    assert_eq!(redacted.outstanding, status.outstanding);
    assert_eq!(redacted.pending_suspensions, status.pending_suspensions);
    assert_eq!(redacted.health.held, status.health.held);
    assert_eq!(redacted.health.unresolved, status.health.unresolved);
}
