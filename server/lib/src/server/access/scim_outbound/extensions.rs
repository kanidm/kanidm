use super::*;
use crate::{
    idm::scim_outbound::{
        storage::{Evidence, Lookup, Outcome, Request, User},
        Action, Evaluation, Issue,
    },
    server::scim_outbound::Snapshot,
};
use kanidm_proto::scim_outbound::AliasConfig;
use std::collections::BTreeSet;

const FIELDS: &str = "ext_firstname ext_lastname";
const FULL_ADDRESS: &str = "samlee.smith@example.org";
const TEMPLATE: &str =
    "{ext_firstname|remove_whitespace|lowercase}.{ext_lastname|remove_whitespace|lowercase}@example.org";

async fn publisher(server: &QueryServer) -> QueryServer {
    let origin = Url::parse("repl://publisher.example.org").unwrap();
    let server = server
        .clone()
        .with_schema_manifest_publisher(Some(origin.clone()), &origin);
    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    let manifest = r#"{
        "formatVersion":1,"revision":1,"personAttributes":[
            {"name":"ext_firstname","syntax":"string"},
            {"name":"ext_lastname","syntax":"string"}
        ]
    }"#;
    let manifest = crate::schema::manifest::DomainSchemaManifest::normalise_edit(manifest).unwrap();
    tx.internal_modify_uuid(
        UUID_DOMAIN_INFO,
        &ModifyList::new_purge_and_set(
            Attribute::DomainSchemaManifest,
            Value::new_utf8s(&manifest),
        ),
    )
    .unwrap();
    tx.commit().unwrap();
    server
}

fn names(tx: &mut QueryServerWriteTransaction) -> (Identity, Config) {
    let (actor, config) = setup(tx);
    tx.internal_modify_uuid(
        SAM,
        &ModifyList::new_list(vec![
            m_purge(Attribute::Name),
            m_pres(Attribute::Name, &Value::new_iname("slee")),
            m_pres("ext_firstname".into(), &Value::new_utf8s("Sam Lee")),
            m_pres("ext_lastname".into(), &Value::new_utf8s("Smith")),
        ]),
    )
    .unwrap();
    (actor, config)
}

fn check<'a>(
    tx: &mut impl QueryServerTransaction<'a>,
    id: Uuid,
    users: &[User],
    verify: impl FnOnce(Evaluation<'_>),
) {
    Snapshot::read(tx, id).unwrap().evaluate(
        duration_from_epoch_now(),
        &BTreeMap::new(),
        Some(users),
        |rows| {
            assert_eq!(rows.len(), 1);
            verify(rows.into_values().next().unwrap())
        },
    )
}

fn mail_destination(tx: &mut QueryServerWriteTransaction) -> Config {
    Config::create(
        tx,
        Uuid::new_v4(),
        Url::parse("https://mail.example.org/scim").unwrap(),
        managed_alias_policy(&["example.org"]),
    )
    .unwrap()
}

fn confirm_create(
    tx: &mut QueryServerWriteTransaction,
    config: &Config,
    expected_login: &str,
    expected_aliases: &[&str],
) -> [User; 1] {
    let snapshot = Snapshot::read(tx, config.id).unwrap();
    snapshot.evaluate(tx.get_curtime(), &BTreeMap::new(), Some(&[]), |rows| {
        let (assignment, row) = rows.into_iter().next().unwrap();
        assert_eq!(row.action, Action::Create);
        assert_eq!(row.login.as_deref(), Some(expected_login));
        assert_eq!(
            row.aliases.add,
            expected_aliases
                .iter()
                .map(|value| value.to_string())
                .collect::<BTreeSet<_>>()
        );
        let lookup = Lookup {
            complete: true,
            provider_time: Some(100),
            matches: vec![],
        };
        let login = row.login.clone().unwrap();
        let request = Request::Create {
            login: login.clone(),
            display_name: row.display_name.clone(),
            aliases: row.aliases.add.clone(),
            preflight: Evidence {
                observed_at: 10,
                login: login.clone(),
                by_external_id: lookup.clone(),
                by_login: lookup,
            },
        };
        let pending = config.prepare(tx, None, &row, request, 11).unwrap();
        let remote = User {
            id: "mailbox".into(),
            external_id: Some(assignment.to_string()),
            login,
            display_name: row.display_name,
            active: Some(true),
            aliases: row
                .aliases
                .add
                .into_iter()
                .chain(["local@example.org".into()])
                .collect(),
            created: Some(101),
            version: Some("1".into()),
            etag: Some("\"1\"".into()),
        };
        pending
            .record(
                tx,
                pending.attempts.last().unwrap().correlation_id,
                12,
                Outcome::Confirmed(remote.clone()),
            )
            .unwrap();
        [remote]
    })
}

#[qs_test(domain_level = DOMAIN_LEVEL_1_13)]
async fn published_names_set_primary_only_at_creation(server: &QueryServer) {
    let server = publisher(server).await;
    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    let (actor, _) = names(&mut tx);
    let config = mail_destination(&mut tx);
    let id = config.id;
    let mut staff = rule(&[Source::Group(GROUP)]);
    staff.primary = Mapping::Template(TEMPLATE.into());
    grant(&mut tx, &format!("{READ} {FIELDS}"), WRITE);
    let config = apply(&mut tx, &actor, id, edit(&config, &[(STAFF, staff)]), None).unwrap();
    tx.commit().unwrap();

    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    tx.internal_modify_uuid(SAM, &ModifyList::new_purge("ext_lastname".into()))
        .unwrap();
    check(&mut tx, id, &[], |row| {
        assert_eq!(row.action, Action::Hold);
        assert_eq!(row.issues, [Issue::MissingExtension]);
        assert!(row.login.is_none());
    });
    tx.internal_modify_uuid(
        SAM,
        &ModifyList::new_append("ext_lastname".into(), Value::new_utf8s("Smith")),
    )
    .unwrap();
    // A matching address alone cannot establish ownership, even on a suspended User.
    let occupied = User {
        id: "someone-else".into(),
        external_id: None,
        login: "SamLee.Smith@example.org".into(),
        display_name: None,
        active: Some(false),
        aliases: Default::default(),
        created: None,
        version: None,
        etag: None,
    };
    check(&mut tx, id, &[occupied], |row| {
        assert_eq!(row.action, Action::Hold);
        assert!(row.issues.contains(&Issue::LoginConflict));
        assert!(row.provider_id.is_none());
    });
    let remote = confirm_create(&mut tx, &config, FULL_ADDRESS, &[]);
    tx.commit().unwrap();

    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    tx.internal_modify_uuid(
        SAM,
        &ModifyList::new_purge_and_set("ext_lastname".into(), Value::new_utf8s("Jones")),
    )
    .unwrap();
    check(&mut tx, id, &remote, |row| {
        assert_eq!(row.action, Action::NoChange);
        assert_eq!(row.provider_id, Some("mailbox"));
        assert_eq!(row.login.as_deref(), Some(FULL_ADDRESS));
        assert_eq!(
            row.primary_difference.as_deref(),
            Some("samlee.jones@example.org")
        );
        assert!(!row.aliases.changed());
    });
}

#[qs_test(domain_level = DOMAIN_LEVEL_1_13)]
async fn published_alias_missing_inputs_and_suspension(server: &QueryServer) {
    let server = publisher(server).await;
    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    let (actor, _) = names(&mut tx);
    let config = mail_destination(&mut tx);
    let id = config.id;
    let mut staff = rule(&[Source::Person(SAM)]);
    staff.primary = Mapping::Template("{name|lowercase}@example.org".into());
    staff.aliases.insert(
        CONSULTING,
        AliasConfig {
            value: Mapping::Template(TEMPLATE.into()),
            required: false,
            sources: None,
        },
    );
    let rights = format!("{READ} {FIELDS}");
    grant(&mut tx, &rights, WRITE);
    let config = apply(
        &mut tx,
        &actor,
        id,
        edit(&config, &[(STAFF, staff.clone())]),
        None,
    )
    .unwrap();
    tx.commit().unwrap();

    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    tx.internal_modify_uuid(SAM, &ModifyList::new_purge("ext_lastname".into()))
        .unwrap();
    check(&mut tx, id, &[], |row| {
        assert_eq!(row.action, Action::Create);
        assert_eq!(row.warnings, [Issue::MissingOptionalAlias]);
        assert!(row.aliases.add.is_empty());
    });
    tx.internal_modify_uuid(
        SAM,
        &ModifyList::new_append("ext_lastname".into(), Value::new_utf8s("Smith")),
    )
    .unwrap();
    let remote = confirm_create(&mut tx, &config, "slee@example.org", &[FULL_ADDRESS]);
    tx.internal_modify_uuid(SAM, &ModifyList::new_purge("ext_lastname".into()))
        .unwrap();
    check(&mut tx, id, &remote, |row| {
        assert_eq!(row.action, Action::NoChange);
        assert_eq!(row.warnings, [Issue::MissingOptionalAlias]);
        assert_eq!(
            row.aliases.desired,
            BTreeMap::from([(CONSULTING, FULL_ADDRESS.into())])
        );
        assert!(!row.aliases.changed());
    });
    staff.aliases.get_mut(&CONSULTING).unwrap().required = true;
    let config = apply(&mut tx, &actor, id, edit(&config, &[(STAFF, staff)]), None).unwrap();
    check(&mut tx, id, &remote, |row| {
        assert_eq!(row.action, Action::Hold);
        assert_eq!(row.issues, [Issue::MissingRequiredAlias]);
        assert!(!row.aliases.changed());
    });
    grant(&mut tx, READ, WRITE);
    check(&mut tx, id, &remote, |row| {
        assert_eq!(row.action, Action::Hold);
        assert_eq!(row.issues, [Issue::UnapprovedRouting]);
        assert!(!row.aliases.changed());
    });
    tx.internal_modify_uuid(
        SAM,
        &ModifyList::new_set(
            Attribute::AccountExpire,
            ValueSetDateTime::new(time::OffsetDateTime::UNIX_EPOCH),
        ),
    )
    .unwrap();
    check(&mut tx, id, &remote, |row| {
        assert_eq!(row.action, Action::Suspend)
    });
    assert_eq!(Config::read(&mut tx, id).unwrap(), config);
}

// Independently scope visibility on the person and field use on a destination.
fn fields(tx: &mut QueryServerWriteTransaction, destination: Uuid, person: &str, target: &str) {
    tx.accesscontrols
        .update_search(vec![
            AccessControlSearch::from_raw(
                "view",
                Uuid::new_v4(),
                ADMINS,
                filter_valid!(f_pres(Attribute::Uuid)),
                READ,
            ),
            AccessControlSearch::from_raw(
                "person",
                Uuid::new_v4(),
                ADMINS,
                filter_valid!(f_eq(Attribute::Uuid, PartialValue::Uuid(SAM))),
                person,
            ),
            AccessControlSearch::from_raw(
                "use",
                Uuid::new_v4(),
                ADMINS,
                filter_valid!(f_eq(Attribute::Uuid, PartialValue::Uuid(destination))),
                target,
            ),
        ])
        .unwrap();
}

#[qs_test(domain_level = DOMAIN_LEVEL_1_13)]
async fn destination_person_and_editor_policy(server: &QueryServer) {
    let server = publisher(server).await;
    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    let (actor, config) = names(&mut tx);
    let id = config.id;
    let mut staff = rule(&[Source::Person(SAM)]);
    staff.primary = Mapping::Template("{ext_firstname|remove_whitespace|lowercase}".into());
    staff.display_mapping = Some(Mapping::Template("{ext_lastname}".into()));
    let proposal = edit(&config, &[(STAFF, staff.clone())]);
    fields(&mut tx, id, FIELDS, FIELDS);
    let review = preview(&mut tx, &actor, id, &proposal);

    for (destination, person, allowed) in [
        (Uuid::new_v4(), FIELDS, FIELDS),
        (id, "ext_lastname", FIELDS),
        (id, FIELDS, "ext_firstname"),
    ] {
        fields(&mut tx, destination, person, allowed);
        assert_eq!(
            apply(&mut tx, &actor, id, proposal.clone(), Some(review.clone())),
            Err(OperationError::AccessDenied)
        );
        assert_eq!(Config::read(&mut tx, id).unwrap(), config);
    }
    for right in ["scimoutboundrouting", "scimoutbounddisplay"] {
        grant(
            &mut tx,
            &format!("{READ} {FIELDS}"),
            &WRITE.replace(right, ""),
        );
        assert_eq!(
            apply(&mut tx, &actor, id, proposal.clone(), None),
            Err(OperationError::AccessDenied)
        );
        assert_eq!(Config::read(&mut tx, id).unwrap(), config);
    }
    grant(&mut tx, READ, WRITE);
    fields(&mut tx, id, FIELDS, FIELDS);
    let config = apply(&mut tx, &actor, id, proposal, Some(review)).unwrap();
    check(&mut tx, id, &[], |row| {
        assert_eq!(row.action, Action::Create);
        assert_eq!(row.login.as_deref(), Some("samlee"));
        assert_eq!(row.display_name.as_deref(), Some("Smith"));
    });
    for (person, target, issue) in [
        ("ext_lastname", FIELDS, Issue::UnapprovedPrimary),
        (FIELDS, "ext_firstname", Issue::UnapprovedDisplayName),
    ] {
        fields(&mut tx, id, person, target);
        assert!(matches!(
            query(
                &mut tx,
                &actor,
                id,
                Query::Explain { person: SAM },
                duration_from_epoch_now()
            ),
            Ok(Reply::Explanation(None))
        ));
        check(&mut tx, id, &[], |row| {
            assert_eq!(row.action, Action::Hold);
            assert_eq!(row.issues, [issue]);
        });
    }
    fields(&mut tx, id, FIELDS, FIELDS);
    // A self-editable field can still be disclosed for display, never routing.
    tx.accesscontrols
        .update_modify(vec![
            AccessControlModify::from_raw(
                "edit",
                Uuid::new_v4(),
                ADMINS,
                filter_valid!(f_pres(Attribute::Uuid)),
                WRITE,
                WRITE,
                "",
                "",
            ),
            AccessControlModify::from_raw(
                "self",
                Uuid::new_v4(),
                GROUP,
                filter_valid!(f_eq(Attribute::Uuid, PartialValue::Uuid(SAM))),
                FIELDS,
                "",
                "",
                "",
            ),
        ])
        .unwrap();
    check(&mut tx, id, &[], |row| {
        assert_eq!(row.action, Action::Hold);
        assert_eq!(row.issues, [Issue::UnapprovedPrimary]);
        assert_eq!(row.display_name.as_deref(), Some("Smith"));
    });
    staff.primary = Mapping::Template("{ext_lastname}".into());
    assert_eq!(
        apply(&mut tx, &actor, id, edit(&config, &[(STAFF, staff)]), None),
        Err(OperationError::AccessDenied)
    );
    assert_eq!(Config::read(&mut tx, id).unwrap(), config);

    grant(&mut tx, &format!("{READ} {FIELDS}"), WRITE);
    tx.internal_modify_uuid(SAM, &ModifyList::new_purge("ext_lastname".into()))
        .unwrap();
    check(&mut tx, id, &[], |row| {
        assert_eq!(row.action, Action::Hold);
        assert_eq!(row.issues, [Issue::MissingExtension]);
    });
}

#[qs_test(domain_level = DOMAIN_LEVEL_1_13)]
async fn reject_unpublished_and_inconsistent_fields(server: &QueryServer) {
    use crate::schema::SchemaTransaction;
    let server = publisher(server).await;
    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    let (actor, config) = names(&mut tx);
    let id = config.id;
    grant(&mut tx, &format!("{READ} {FIELDS} ext_unknown"), WRITE);
    let proposal = |value: &str| {
        let mut staff = rule(&[]);
        staff.display_mapping = Some(Mapping::Template(value.into()));
        edit(&config, &[(STAFF, staff)])
    };
    for invalid in [
        "{ext_unknown}",
        "{ext_Lastname}",
        "{ext_}",
        "{primary_credential}",
        "{ext_lastname|eval}",
    ] {
        assert_eq!(
            apply(&mut tx, &actor, id, proposal(invalid), None),
            Err(OperationError::InvalidValueState)
        );
        assert_eq!(Config::read(&mut tx, id).unwrap(), config);
    }

    let mut staff = rule(&[Source::Person(SAM)]);
    staff.primary = Mapping::Template("{ext_lastname}".into());
    let config = apply(
        &mut tx,
        &actor,
        id,
        edit(&config, &[(CONSULTING, staff)]),
        None,
    )
    .unwrap();
    let original: Vec<_> = tx.schema.get_attributes().values().cloned().collect();
    for case in 0..3 {
        let attrs = original.iter().cloned().map(|mut field| {
            if field.name.as_str() == "ext_lastname" {
                match case {
                    0 => field.multivalue = true,
                    1 => field.uuid = Uuid::new_v4(),
                    _ => field.syntax = SyntaxType::Utf8StringInsensitive,
                }
            }
            field
        });
        tx.schema.update_attributes(attrs).unwrap();
        check(&mut tx, id, &[], |row| {
            assert_eq!(row.action, Action::Hold);
            assert_eq!(row.issues, [Issue::UnapprovedPrimary]);
            assert!(row.login.is_none());
        });
        let mut stale = proposal("{ext_lastname}");
        stale.revision = config.revision;
        assert_eq!(
            apply(&mut tx, &actor, id, stale, None),
            Err(OperationError::InvalidValueState)
        );
        assert_eq!(Config::read(&mut tx, id).unwrap(), config);
    }
}

#[qs_test(domain_level = DOMAIN_LEVEL_1_13)]
async fn retired_alias_cleanup_survives_unpublished_mapping(server: &QueryServer) {
    let server = publisher(server).await;
    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    let (actor, _) = setup(&mut tx);
    grant(&mut tx, &format!("{READ} {FIELDS}"), WRITE);
    let config = mail_destination(&mut tx);
    let mut staff = rule(&[Source::Person(SAM)]);
    staff.primary = Mapping::LowercaseName {
        suffix: "@example.org".into(),
    };
    staff.aliases.insert(
        CONSULTING,
        AliasConfig {
            value: Mapping::Template("{ext_lastname|lowercase}@example.org".into()),
            required: false,
            sources: Some([Source::Group(GROUP)].into()),
        },
    );
    let config = apply(
        &mut tx,
        &actor,
        config.id,
        edit(&config, &[(STAFF, staff)]),
        None,
    )
    .unwrap();
    tx.internal_delete_uuid(GROUP).unwrap();
    let retirement = edit(
        &config,
        &[(
            STAFF,
            RuleConfig {
                retired: true,
                ..config.rules[&STAFF].clone()
            },
        )],
    );
    let review = preview(&mut tx, &actor, config.id, &retirement);
    let config = apply(&mut tx, &actor, config.id, retirement, Some(review)).unwrap();
    // Publication binds the manifest field to its installed schema identity.
    // Model identity inconsistency as in the existing negative publication
    // tests. Public manifest edits cannot remove installed fields.
    use crate::schema::SchemaTransaction;
    let fields = tx
        .schema
        .get_attributes()
        .values()
        .cloned()
        .map(|mut field| {
            if field.name.as_str() == "ext_lastname" {
                field.uuid = Uuid::new_v4();
            }
            field
        })
        .collect::<Vec<_>>();
    tx.schema.update_attributes(fields.into_iter()).unwrap();
    assert!(!tx
        .domain_schema_manifest()
        .unwrap()
        .unwrap()
        .person_strings(&tx.schema)
        .contains(&Attribute::from("ext_lastname")));
    let mut cleanup = config.rules[&STAFF].clone();
    cleanup.aliases.get_mut(&CONSULTING).unwrap().sources = Some(Default::default());
    let state = serde_cbor::to_vec(&Config::read(&mut tx, config.id).unwrap()).unwrap();
    for right in [
        "scimoutboundrouting",
        "scimoutboundgroup",
        "scimoutboundrules",
    ] {
        grant(
            &mut tx,
            &format!("{READ} {FIELDS}"),
            &WRITE.replace(right, ""),
        );
        assert_eq!(
            apply(
                &mut tx,
                &actor,
                config.id,
                edit(&config, &[(STAFF, cleanup.clone())]),
                None
            ),
            Err(OperationError::AccessDenied)
        );
        assert_eq!(
            serde_cbor::to_vec(&Config::read(&mut tx, config.id).unwrap()).unwrap(),
            state
        );
    }
    grant(&mut tx, &format!("{READ} ext_firstname"), WRITE);
    assert_eq!(
        apply(
            &mut tx,
            &actor,
            config.id,
            edit(&config, &[(STAFF, cleanup.clone())]),
            None
        ),
        Err(OperationError::AccessDenied)
    );
    assert_eq!(
        serde_cbor::to_vec(&Config::read(&mut tx, config.id).unwrap()).unwrap(),
        state
    );
    grant(&mut tx, &format!("{READ} {FIELDS}"), WRITE);
    let repaired = apply(
        &mut tx,
        &actor,
        config.id,
        edit(&config, &[(STAFF, cleanup.clone())]),
        None,
    )
    .unwrap();
    assert_eq!(repaired.rules[&STAFF], cleanup);
    assert!(repaired.rules[&STAFF].retired);
    assert!(Config::assignments(&mut tx, config.id).unwrap().is_empty());
}
