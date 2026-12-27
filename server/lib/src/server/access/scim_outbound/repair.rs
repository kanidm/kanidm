use super::*;
use crate::idm::scim_outbound::{
    storage::{Evidence, Lookup, Outcome, Request, User},
    Action, Issue,
};
use crate::server::scim_outbound::Snapshot;
use kanidm_proto::scim_outbound::AliasConfig;

fn status(
    tx: &mut QueryServerWriteTransaction,
    actor: &Identity,
    id: Uuid,
) -> Box<kanidm_proto::scim_outbound::Status> {
    let now = tx.get_curtime();
    let Reply::Status(status) = query(tx, actor, id, Query::Status, now).unwrap() else {
        unreachable!()
    };
    status
}

fn saved(tx: &mut QueryServerWriteTransaction, id: Uuid) -> Vec<u8> {
    serde_cbor::to_vec(&(
        Config::read(tx, id).unwrap(),
        Config::assignments(tx, id).unwrap(),
    ))
    .unwrap()
}

#[qs_test]
async fn deleted_sources_offer_repair_without_approving_unknown_additions(server: &QueryServer) {
    let now = duration_from_epoch_now();
    let mut tx = server.write(now).await.unwrap();
    let (actor, config) = setup(&mut tx);
    let config = apply(
        &mut tx,
        &actor,
        config.id,
        edit(
            &config,
            &[
                (STAFF, rule(&[Source::Person(SAM)])),
                (CONSULTING, rule(&[Source::Group(GROUP)])),
            ],
        ),
        None,
    )
    .unwrap();
    tx.internal_delete_uuid(SAM).unwrap();
    tx.internal_delete_uuid(GROUP).unwrap();
    let mut retired = config.rules[&CONSULTING].clone();
    retired.retired = true;
    let removal = edit(&config, &[(STAFF, rule(&[])), (CONSULTING, retired)]);
    // Preview the same saved repair while recycled, tombstoned and purged.
    for stage in 0..3 {
        let state = saved(&mut tx, config.id);
        let shown = status(&mut tx, &actor, config.id);
        assert!(!shown.access.enable);
        assert!(
            shown.rules.is_some()
                && shown.access.assign
                && shown.access.rules
                && shown.access.group
        );
        assert!(preview(&mut tx, &actor, config.id, &removal)
            .losses
            .is_empty());
        // Status exposes safe repair, not authority to renew a deleted source.
        for rule in [STAFF, CONSULTING] {
            assert!(matches!(
                mutate(
                    &mut tx,
                    &actor,
                    Mutation {
                        destination: Some(config.id),
                        command: Command::Reapprove {
                            revision: config.revision,
                            rule
                        },
                    }
                ),
                Err(OperationError::AccessDenied)
            ));
            assert_eq!(saved(&mut tx, config.id), state);
        }
        for right in [
            "scimoutboundassign",
            "scimoutboundgroup",
            "scimoutboundrules",
        ] {
            grant(&mut tx, READ, &WRITE.replace(right, ""));
            assert_eq!(
                apply(&mut tx, &actor, config.id, removal.clone(), None),
                Err(OperationError::AccessDenied)
            );
            assert_eq!(saved(&mut tx, config.id), state);
        }
        grant(&mut tx, READ, WRITE);
        for source in [
            Source::Person(SAM),
            Source::Group(GROUP),
            Source::Person(Uuid::new_v4()),
        ] {
            let addition = edit(&config, &[(Uuid::new_v4(), rule(&[source]))]);
            assert_eq!(
                apply(&mut tx, &actor, config.id, addition, None),
                Err(OperationError::AccessDenied)
            );
            assert_eq!(saved(&mut tx, config.id), state);
        }
        let mut retain_dead = config.rules[&STAFF].clone();
        retain_dead.display_ownership = kanidm_proto::scim_outbound::DisplayOwnership::ReportOnly;
        assert_eq!(
            apply(
                &mut tx,
                &actor,
                config.id,
                edit(&config, &[(STAFF, retain_dead)]),
                None
            ),
            Err(OperationError::AccessDenied)
        );
        assert_eq!(saved(&mut tx, config.id), state);
        if stage == 2 {
            break;
        }
        tx.commit().unwrap();
        tx = server
            .write(now + Duration::from_secs(CHANGELOG_MAX_AGE * 2 * (stage + 1)))
            .await
            .unwrap();
        if stage == 0 {
            assert_eq!(tx.purge_recycled().unwrap(), 2);
        } else {
            tx.purge_tombstones().unwrap();
        }
    }
    let repaired = apply(&mut tx, &actor, config.id, removal, None).unwrap();
    assert!(repaired.rules[&STAFF].sources.is_empty());
    assert!(repaired.rules[&CONSULTING].retired);
    assert!(Config::assignments(&mut tx, config.id).unwrap().is_empty());
    let mut cleanup = repaired.rules[&CONSULTING].clone();
    cleanup.sources.clear();
    let repaired = apply(
        &mut tx,
        &actor,
        config.id,
        edit(&repaired, &[(CONSULTING, cleanup)]),
        None,
    )
    .unwrap();
    assert!(repaired.rules[&CONSULTING].retired && repaired.rules[&CONSULTING].sources.is_empty());
    let shown = status(&mut tx, &actor, config.id);
    assert!(shown.access.retry && shown.access.enable);
    // Retirement and cleanup preserve the enable/recovery proof boundary. With
    // the saved stale selectors removed, normal current-rule review succeeds.
    let replica = tx.scim_outbound_replica();
    mutate(
        &mut tx,
        &actor,
        Mutation {
            destination: Some(config.id),
            command: Command::Designate {
                revision: repaired.revision,
                replica,
            },
        },
    )
    .unwrap();
    let repaired = Config::read(&mut tx, config.id).unwrap();
    assert!(matches!(
        mutate(
            &mut tx,
            &actor,
            Mutation {
                destination: Some(config.id),
                command: Command::ReviewRecovery {
                    revision: repaired.revision,
                    generation: repaired.designation.unwrap().generation
                }
            }
        ),
        Ok(MutationResult::Dispatch(_))
    ));
}

#[qs_test]
async fn hidden_live_sources_remain_denied_but_configure_can_pause(server: &QueryServer) {
    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    let (actor, config) = setup(&mut tx);
    let config = apply(
        &mut tx,
        &actor,
        config.id,
        edit(
            &config,
            &[(STAFF, rule(&[Source::Person(SAM), Source::Group(GROUP)]))],
        ),
        None,
    )
    .unwrap();
    let config = config
        .change(
            &mut tx,
            crate::idm::scim_outbound::storage::Change::Credential(Some("fixture-token".into())),
        )
        .unwrap();
    let replica = tx.scim_outbound_replica();
    let config = config
        .change(
            &mut tx,
            crate::idm::scim_outbound::storage::Change::Designate(replica),
        )
        .unwrap();
    let designation = config.designation.unwrap();
    crate::idm::scim_outbound::admin::mutate(
        &mut tx,
        &actor,
        Mutation {
            destination: Some(config.id),
            command: Command::Enable {
                revision: config.revision,
                generation: designation.generation,
            },
        },
        |_| Some(designation),
    )
    .unwrap();
    let config = Config::read(&mut tx, config.id).unwrap();
    assert!(config.enabled);
    let state = saved(&mut tx, config.id);
    tx.accesscontrols
        .update_search(vec![AccessControlSearch::from_raw(
            "hide sources",
            Uuid::new_v4(),
            ADMINS,
            filter_valid!(f_andnot(f_or(vec![
                f_eq(Attribute::Uuid, PartialValue::Uuid(SAM)),
                f_eq(Attribute::Uuid, PartialValue::Uuid(GROUP)),
            ]))),
            READ,
        )])
        .unwrap();
    let shown = status(&mut tx, &actor, config.id);
    assert!(shown.rules.is_none() && shown.access.configure && !shown.access.enable);
    for next in [
        rule(&[]),
        RuleConfig {
            retired: true,
            ..config.rules[&STAFF].clone()
        },
    ] {
        assert_eq!(
            apply(
                &mut tx,
                &actor,
                config.id,
                edit(&config, &[(STAFF, next)]),
                None
            ),
            Err(OperationError::AccessDenied)
        );
        assert_eq!(saved(&mut tx, config.id), state);
    }
    for command in [
        Command::Reapprove {
            revision: config.revision,
            rule: STAFF,
        },
        Command::ReviewRecovery {
            revision: config.revision,
            generation: Uuid::new_v4(),
        },
        Command::Enable {
            revision: config.revision,
            generation: Uuid::new_v4(),
        },
    ] {
        assert!(matches!(
            mutate(
                &mut tx,
                &actor,
                Mutation {
                    destination: Some(config.id),
                    command
                }
            ),
            Err(OperationError::AccessDenied)
        ));
        assert_eq!(saved(&mut tx, config.id), state);
    }
    mutate(
        &mut tx,
        &actor,
        Mutation {
            destination: Some(config.id),
            command: Command::Pause {
                revision: config.revision,
            },
        },
    )
    .unwrap();
    assert!(Config::read(&mut tx, config.id).unwrap().paused);
}

fn mail_config(tx: &mut QueryServerWriteTransaction) -> Config {
    Config::create(
        tx,
        Uuid::new_v4(),
        Url::parse("https://mail.example.org/scim").unwrap(),
        managed_alias_policy(&["example.org"]),
    )
    .unwrap()
}

fn mail_rule() -> RuleConfig {
    let mut rule = rule(&[Source::Person(ROBIN)]);
    rule.primary = Mapping::LowercaseName {
        suffix: "@example.org".into(),
    };
    rule.aliases.insert(
        CONSULTING,
        AliasConfig {
            value: Mapping::Fixed("alias@example.org".into()),
            required: false,
            sources: Some([Source::Person(SAM), Source::Group(GROUP)].into()),
        },
    );
    rule
}

#[qs_test]
async fn deleted_alias_selectors_can_be_removed_or_retired(server: &QueryServer) {
    let now = duration_from_epoch_now();
    let mut tx = server.write(now).await.unwrap();
    let (actor, _) = setup(&mut tx);
    let config = mail_config(&mut tx);
    let config = apply(
        &mut tx,
        &actor,
        config.id,
        edit(&config, &[(STAFF, mail_rule())]),
        None,
    )
    .unwrap();
    tx.internal_delete_uuid(SAM).unwrap();
    tx.internal_delete_uuid(GROUP).unwrap();
    let mut repaired = config.rules[&STAFF].clone();
    repaired.aliases.get_mut(&CONSULTING).unwrap().sources = Some(Default::default());
    let removal = edit(&config, &[(STAFF, repaired)]);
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
    for stage in 0..3 {
        let state = saved(&mut tx, config.id);
        assert!(status(&mut tx, &actor, config.id).rules.is_some());
        assert!(preview(&mut tx, &actor, config.id, &removal)
            .losses
            .is_empty());
        assert_eq!(
            preview(&mut tx, &actor, config.id, &retirement)
                .losses
                .len(),
            1
        );
        for right in [
            "scimoutboundassign",
            "scimoutboundgroup",
            "scimoutboundrules",
            "scimoutboundrouting",
        ] {
            grant(&mut tx, READ, &WRITE.replace(right, ""));
            assert_eq!(
                apply(&mut tx, &actor, config.id, removal.clone(), None),
                Err(OperationError::AccessDenied)
            );
            assert_eq!(saved(&mut tx, config.id), state);
        }
        grant(&mut tx, READ, WRITE);
        assert!(matches!(
            mutate(
                &mut tx,
                &actor,
                Mutation {
                    destination: Some(config.id),
                    command: Command::ReviewRecovery {
                        revision: config.revision,
                        generation: Uuid::new_v4()
                    }
                }
            ),
            Err(OperationError::AccessDenied)
        ));
        if stage == 2 {
            break;
        }
        tx.commit().unwrap();
        tx = server
            .write(now + Duration::from_secs(CHANGELOG_MAX_AGE * 2 * (stage + 1)))
            .await
            .unwrap();
        if stage == 0 {
            assert_eq!(tx.purge_recycled().unwrap(), 2);
        } else {
            tx.purge_tombstones().unwrap();
        }
    }
    apply(&mut tx, &actor, config.id, removal, None).unwrap();
}

/// A client removes one person, group or address at a time.
#[qs_test]
async fn several_deleted_sources_of_a_live_rule_can_be_removed_one_by_one(server: &QueryServer) {
    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    let (actor, _) = setup(&mut tx);
    let config = mail_config(&mut tx);
    let mut staff = mail_rule();
    staff.sources = [Source::Person(SAM), Source::Group(GROUP)].into();
    let mut config = apply(
        &mut tx,
        &actor,
        config.id,
        edit(&config, &[(STAFF, staff)]),
        None,
    )
    .unwrap();
    tx.internal_delete_uuid(SAM).unwrap();
    tx.internal_delete_uuid(GROUP).unwrap();

    // Anything else would mean something new for a source that can come back.
    let state = saved(&mut tx, config.id);
    let old = config.rules[&STAFF].clone();
    let without_sam = RuleConfig {
        sources: [Source::Group(GROUP)].into(),
        ..old.clone()
    };
    let mut other_address = without_sam.clone();
    other_address.aliases.get_mut(&CONSULTING).unwrap().value =
        Mapping::Fixed("other@example.org".into());
    let mut for_everybody = without_sam.clone();
    for_everybody.aliases.get_mut(&CONSULTING).unwrap().sources = None;
    for denied in [
        RuleConfig {
            name: Some("Other".into()),
            ..without_sam.clone()
        },
        RuleConfig {
            primary: Mapping::LowercaseName {
                suffix: ".staff@example.org".into(),
            },
            ..without_sam.clone()
        },
        RuleConfig {
            sources: [Source::Group(GROUP), Source::Person(ROBIN)].into(),
            ..old
        },
        other_address,
        for_everybody,
    ] {
        assert_eq!(
            apply(
                &mut tx,
                &actor,
                config.id,
                edit(&config, &[(STAFF, denied)]),
                None
            ),
            Err(OperationError::AccessDenied)
        );
        assert_eq!(saved(&mut tx, config.id), state);
    }

    let mut without_address = without_sam.clone();
    without_address.aliases.clear();
    let mut empty = without_address.clone();
    empty.sources.clear();
    for next in [without_sam, without_address, empty] {
        let removal = edit(&config, &[(STAFF, next.clone())]);
        config = apply(&mut tx, &actor, config.id, removal, None).unwrap();
        assert_eq!(config.rules[&STAFF], next);
    }
}

fn confirm_user(tx: &mut QueryServerWriteTransaction, config: &Config) -> User {
    let now = tx.get_curtime();
    Snapshot::read_at(tx, config.id, now).unwrap().evaluate(
        now,
        &BTreeMap::new(),
        Some(&[]),
        |rows| {
            let row = rows.into_values().next().unwrap();
            assert_eq!(row.action, Action::Create);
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
            let user = User {
                id: "original-mailbox".into(),
                external_id: Some(pending.external_id().to_string()),
                login,
                display_name: row.display_name,
                active: Some(true),
                aliases: row.aliases.add,
                created: Some(101),
                version: Some("1".into()),
                etag: Some("\"1\"".into()),
            };
            pending
                .record(
                    tx,
                    pending.attempts.last().unwrap().correlation_id,
                    12,
                    Outcome::Confirmed(user.clone()),
                )
                .unwrap();
            user
        },
    )
}

#[qs_test]
async fn explicit_reapproval_preserves_qualifying_paths_and_linked_identity(server: &QueryServer) {
    let now = duration_from_epoch_now();
    let mut tx = server.write(now).await.unwrap();
    let (actor, _) = setup(&mut tx);
    tx.internal_modify_uuid(
        ADMINS,
        &ModifyList::new_append(Attribute::Member, Value::ReferN(ROBIN)),
    )
    .unwrap();
    let successor =
        Identity::from_impersonate_entry_readwrite(tx.internal_search_uuid(ROBIN).unwrap());
    let config = mail_config(&mut tx);
    let mut rule = mail_rule();
    rule.sources = [Source::Person(SAM), Source::Group(GROUP)].into();
    let config = apply(
        &mut tx,
        &actor,
        config.id,
        edit(&config, &[(STAFF, rule)]),
        None,
    )
    .unwrap();
    let remote = confirm_user(&mut tx, &config);
    let assignments =
        serde_cbor::to_vec(&Config::assignments(&mut tx, config.id).unwrap()).unwrap();
    tx.internal_modify_uuid(
        ADMIN,
        &ModifyList::new_set(
            Attribute::AccountExpire,
            ValueSetDateTime::new(time::OffsetDateTime::UNIX_EPOCH),
        ),
    )
    .unwrap();
    let check = |tx: &mut QueryServerWriteTransaction| {
        Snapshot::read_at(tx, config.id, now).unwrap().evaluate(
            now,
            &BTreeMap::new(),
            Some(std::slice::from_ref(&remote)),
            |rows| {
                let row = rows.into_values().next().unwrap();
                (
                    row.action,
                    row.eligibility,
                    row.paths,
                    row.provider_id.map(str::to_owned),
                    row.issues,
                )
            },
        )
    };
    let expired = check(&mut tx);
    assert_eq!(expired.0, Action::Hold);
    assert!(expired.4.contains(&Issue::UnknownScope));
    assert_eq!(expired.3.as_deref(), Some("original-mailbox"));
    // Preserving a rule never renews it implicitly.
    assert_eq!(
        apply(
            &mut tx,
            &successor,
            config.id,
            edit(&config, &[(STAFF, config.rules[&STAFF].clone())]),
            None
        ),
        Err(OperationError::InvalidState)
    );
    let state = saved(&mut tx, config.id);
    for right in [
        "scimoutboundrules",
        "scimoutboundassign",
        "scimoutboundgroup",
        "scimoutboundrouting",
        "scimoutbounddisplay",
    ] {
        grant(&mut tx, READ, &WRITE.replace(right, ""));
        assert!(matches!(
            mutate(
                &mut tx,
                &successor,
                Mutation {
                    destination: Some(config.id),
                    command: Command::Reapprove {
                        revision: config.revision,
                        rule: STAFF
                    }
                }
            ),
            Err(OperationError::AccessDenied)
        ));
        assert_eq!(saved(&mut tx, config.id), state);
    }
    grant(&mut tx, &READ.replace("displayname", ""), WRITE);
    assert!(matches!(
        mutate(
            &mut tx,
            &successor,
            Mutation {
                destination: Some(config.id),
                command: Command::Reapprove {
                    revision: config.revision,
                    rule: STAFF
                }
            }
        ),
        Err(OperationError::AccessDenied)
    ));
    assert_eq!(saved(&mut tx, config.id), state);
    grant(&mut tx, READ, WRITE);
    for (identity, revision) in [
        (
            &successor.project_with_scope(AccessScope::ReadOnly),
            config.revision,
        ),
        (&successor, Uuid::new_v4()),
    ] {
        assert!(mutate(
            &mut tx,
            identity,
            Mutation {
                destination: Some(config.id),
                command: Command::Reapprove {
                    revision,
                    rule: STAFF
                }
            }
        )
        .is_err());
        assert_eq!(saved(&mut tx, config.id), state);
    }
    mutate(
        &mut tx,
        &successor,
        Mutation {
            destination: Some(config.id),
            command: Command::Reapprove {
                revision: config.revision,
                rule: STAFF,
            },
        },
    )
    .unwrap();
    let renewed = Config::read(&mut tx, config.id).unwrap();
    assert_ne!(renewed.revision, config.revision);
    assert_eq!(renewed.rules, config.rules);
    assert_eq!(
        serde_cbor::to_vec(&Config::assignments(&mut tx, config.id).unwrap()).unwrap(),
        assignments
    );
    let current = check(&mut tx);
    assert_eq!(current.0, Action::NoChange);
    assert_eq!(current.1, crate::idm::scim_outbound::Eligibility::Assigned);
    assert_eq!(
        current.2,
        [Source::Person(SAM), Source::Group(GROUP)].into()
    );
    assert_eq!(current.3.as_deref(), Some("original-mailbox"));
    assert!(current.4.is_empty());
}

#[qs_test]
async fn retired_cleanup_preserves_mappings_and_never_bypasses_hidden_live_sources(
    server: &QueryServer,
) {
    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    let (actor, config) = setup(&mut tx);
    let config = apply(
        &mut tx,
        &actor,
        config.id,
        edit(&config, &[(STAFF, rule(&[Source::Person(SAM)]))]),
        None,
    )
    .unwrap();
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
    let state = saved(&mut tx, config.id);
    let mut cleanup = config.rules[&STAFF].clone();
    cleanup.sources.clear();
    for invalid in [
        RuleConfig {
            retired: false,
            ..cleanup.clone()
        },
        RuleConfig {
            display_ownership: kanidm_proto::scim_outbound::DisplayOwnership::ReportOnly,
            ..cleanup.clone()
        },
        RuleConfig {
            sources: [Source::Person(ROBIN)].into(),
            ..cleanup.clone()
        },
    ] {
        assert_eq!(
            apply(
                &mut tx,
                &actor,
                config.id,
                edit(&config, &[(STAFF, invalid)]),
                None
            ),
            Err(OperationError::InvalidState)
        );
        assert_eq!(saved(&mut tx, config.id), state);
    }
    tx.accesscontrols
        .update_search(vec![AccessControlSearch::from_raw(
            "hide retired source",
            Uuid::new_v4(),
            ADMINS,
            filter_valid!(f_andnot(f_eq(Attribute::Uuid, PartialValue::Uuid(SAM)))),
            READ,
        )])
        .unwrap();
    assert!(status(&mut tx, &actor, config.id).rules.is_none());
    assert_eq!(
        apply(
            &mut tx,
            &actor,
            config.id,
            edit(&config, &[(STAFF, cleanup)]),
            None
        ),
        Err(OperationError::AccessDenied)
    );
    assert_eq!(saved(&mut tx, config.id), state);
}

#[qs_test]
async fn rules_only_operator_can_retire_visible_live_sources(server: &QueryServer) {
    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    let (actor, _) = setup(&mut tx);
    let config = mail_config(&mut tx);
    let mut staff = mail_rule();
    staff.sources = [Source::Person(SAM), Source::Group(GROUP)].into();
    let config = apply(
        &mut tx,
        &actor,
        config.id,
        edit(&config, &[(STAFF, staff)]),
        None,
    )
    .unwrap();
    grant(&mut tx, READ, "scimoutboundrules");
    let state = saved(&mut tx, config.id);
    let shown = status(&mut tx, &actor, config.id);
    assert!(!shown.access.configure && !shown.access.enable);
    let mut removal = config.rules[&STAFF].clone();
    removal.sources.clear();
    assert_eq!(
        apply(
            &mut tx,
            &actor,
            config.id,
            edit(&config, &[(STAFF, removal)]),
            None
        ),
        Err(OperationError::AccessDenied)
    );
    assert_eq!(saved(&mut tx, config.id), state);

    let mut retired = config.rules[&STAFF].clone();
    retired.retired = true;
    let proposal = edit(&config, &[(STAFF, retired)]);
    let review = preview(&mut tx, &actor, config.id, &proposal);
    let retired = apply(&mut tx, &actor, config.id, proposal, Some(review)).unwrap();
    assert!(retired.rules[&STAFF].retired);
    assert_eq!(retired.rules[&STAFF].sources, config.rules[&STAFF].sources);
    assert_eq!(retired.rules[&STAFF].aliases, config.rules[&STAFF].aliases);
}
