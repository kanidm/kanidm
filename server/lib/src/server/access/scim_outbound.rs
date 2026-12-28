//! Exercise the real effective permission resolver against the K2 draft schema.
use super::profiles::{
    AccessControlCreate, AccessControlDelete, AccessControlModify, AccessControlSearch,
};
use crate::{
    idm::scim_outbound::{
        admin::{
            mutate_without_writer as mutate, people_access, query, source_access, MutationResult,
        },
        assignment_id,
        storage::{
            tests::{install, managed_alias_policy},
            AddressPolicy, Config, Health, Mapping, RuleConfig,
        },
        Source,
    },
    prelude::*,
};
use kanidm_proto::scim_outbound::{
    AliasConfig, AssignmentRef, Command, EmailMode, Failure, FailureReason, Mutation, Proposal,
    Query, Reply, Review, UsernameFormat,
};
use std::collections::{BTreeMap, BTreeSet};

pub(in crate::server) const ADMIN: Uuid = uuid!("d0a2c7c4-6847-4b42-81ea-2dcc1db6b291");
pub(crate) const ADMINS: Uuid = uuid!("ff00ba02-e336-4c73-b046-2de4014e5f23");
const SAM: Uuid = uuid!("4ad544d0-46bb-4a62-82cb-1bc68bb9c27d");
const ROBIN: Uuid = uuid!("0cca62ad-3689-4599-bcef-9fb9173ee4ed");
const GROUP: Uuid = uuid!("98bfa900-bc5e-46ee-b64d-ed3e6caaa4aa");
const STAFF: Uuid = uuid!("67c8ce9e-3668-4a84-9f9e-7164b0c877db");
const CONSULTING: Uuid = uuid!("aeeb55b3-9dee-4222-8103-1acaf381a4fd");
pub(crate) const READ: &str = "uuid class name displayname memberof account_expire account_valid_from scimoutboundstatus scimoutboundrules scimoutboundassign scimoutboundgroup";
pub(crate) const WRITE: &str = "scimoutboundconfigure scimoutbounddesignate scimoutboundmanagecredential scimoutboundrules scimoutboundassign scimoutboundretry scimoutboundgroup scimoutboundrouting scimoutbounddisplay";

pub(crate) fn grant(tx: &mut QueryServerWriteTransaction, read: &str, write: &str) {
    let all = filter_valid!(f_pres(Attribute::Uuid));
    tx.accesscontrols
        .update_search(vec![AccessControlSearch::from_raw(
            "view",
            Uuid::new_v4(),
            ADMINS,
            all.clone(),
            read,
        )])
        .unwrap();
    tx.accesscontrols
        .update_modify(vec![AccessControlModify::from_raw(
            "edit",
            Uuid::new_v4(),
            ADMINS,
            all.clone(),
            write,
            write,
            "",
            "",
        )])
        .unwrap();
    tx.accesscontrols
        .update_create(vec![AccessControlCreate::from_raw(
            "create",
            Uuid::new_v4(),
            ADMINS,
            all.clone(),
            "object scimoutbounddestination",
            "uuid class scimoutboundconfig",
        )])
        .unwrap();
    tx.accesscontrols
        .update_delete(vec![AccessControlDelete::from_raw(
            "delete",
            Uuid::new_v4(),
            ADMINS,
            all,
        )])
        .unwrap();
}

pub(in crate::server) fn person(id: Uuid, name: &str) -> EntryInitNew {
    entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (Attribute::Class, EntryClass::Account.to_value()),
        (Attribute::Class, EntryClass::Person.to_value()),
        (Attribute::Uuid, Value::Uuid(id)),
        (Attribute::Name, Value::new_iname(name)),
        (Attribute::DisplayName, Value::new_utf8s(name))
    )
}

fn setup(tx: &mut QueryServerWriteTransaction) -> (Identity, Config) {
    install(tx);
    tx.internal_create(vec![
        person(ADMIN, "operator"),
        person(SAM, "sam"),
        person(ROBIN, "robin"),
        entry_init!(
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Name, Value::new_iname("operators")),
            (Attribute::Uuid, Value::Uuid(ADMINS)),
            (Attribute::Member, Value::ReferN(ADMIN))
        ),
        entry_init!(
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Name, Value::new_iname("staff_access")),
            (Attribute::Uuid, Value::Uuid(GROUP)),
            (Attribute::Member, Value::ReferN(SAM))
        ),
    ])
    .unwrap();
    grant(tx, READ, WRITE);
    let ident = Identity::from_impersonate_entry_readwrite(tx.internal_search_uuid(ADMIN).unwrap());
    let MutationResult::Applied { destination, .. } = mutate(
        tx,
        &ident,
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
    (ident, Config::read(tx, destination).unwrap())
}

fn rule(sources: &[Source]) -> RuleConfig {
    RuleConfig {
        name: None,
        sources: sources.iter().copied().collect(),
        primary: Mapping::LowercaseName {
            suffix: "".to_string(),
        },
        display_name: true,
        display_mapping: None,
        display_ownership: Default::default(),
        aliases: Default::default(),
        retired: false,
    }
}

fn edit(config: &Config, rules: &[(Uuid, RuleConfig)]) -> Proposal {
    Proposal {
        revision: config.revision,
        rules: rules.iter().cloned().collect(),
        loss_threshold: None,
    }
}

fn apply(
    tx: &mut QueryServerWriteTransaction,
    ident: &Identity,
    id: Uuid,
    proposal: Proposal,
    confirmation: Option<Review>,
) -> Result<Config, OperationError> {
    mutate(
        tx,
        ident,
        Mutation {
            destination: Some(id),
            command: Command::Apply {
                proposal,
                confirmation,
            },
        },
    )?;
    Config::read(tx, id)
}

fn preview(
    tx: &mut QueryServerWriteTransaction,
    ident: &Identity,
    id: Uuid,
    proposal: &Proposal,
) -> Review {
    let Reply::Impact {
        review,
        confirmation_required,
    } = query(
        tx,
        ident,
        id,
        Query::Preview(proposal.clone()),
        duration_from_epoch_now(),
    )
    .unwrap()
    else {
        unreachable!()
    };
    assert_eq!(review.requires_confirmation(), confirmation_required);
    review
}

#[qs_test]
async fn bulk_final_path_and_previous_threshold(server: &QueryServer) {
    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    let (actor, config) = setup(&mut tx);
    let initial = edit(
        &config,
        &[
            (STAFF, rule(&[Source::Person(SAM), Source::Group(GROUP)])),
            (CONSULTING, rule(&[Source::Person(SAM)])),
        ],
    );
    let config = apply(&mut tx, &actor, config.id, initial, None).unwrap();
    let overlap = edit(&config, &[(STAFF, rule(&[Source::Group(GROUP)]))]);
    let unchanged_scope = preview(&mut tx, &actor, config.id, &overlap);
    assert!(unchanged_scope.losses.is_empty());
    assert!(unchanged_scope.additions.is_empty());
    let mut proposal = edit(
        &config,
        &[
            (STAFF, rule(&[])),
            (CONSULTING, rule(&[Source::Person(ROBIN)])),
        ],
    );
    proposal.loss_threshold = Some(2);
    let review = preview(&mut tx, &actor, config.id, &proposal);
    assert_eq!(review.losses.len(), 2);
    assert_eq!(
        review.additions,
        [AssignmentRef {
            assignment: assignment_id(config.id, ROBIN, CONSULTING),
            person: ROBIN,
            rule: CONSULTING,
        }]
        .into()
    );
    assert_eq!(review.previous_threshold, 0);
    assert!(review.requires_confirmation());
    assert!(apply(&mut tx, &actor, config.id, proposal.clone(), None).is_err());
    assert_eq!(Config::read(&mut tx, config.id).unwrap(), config);
    let config = apply(&mut tx, &actor, config.id, proposal, Some(review)).unwrap();
    let both = edit(&config, &[(STAFF, rule(&[Source::Person(SAM)]))]);
    let additions_only = preview(&mut tx, &actor, config.id, &both);
    assert_eq!(additions_only.additions.len(), 1);
    assert!(additions_only.losses.is_empty());
    assert!(!additions_only.requires_confirmation());
    let config = apply(&mut tx, &actor, config.id, both, None).unwrap();
    let remove = edit(&config, &[(STAFF, rule(&[])), (CONSULTING, rule(&[]))]);
    let review = preview(&mut tx, &actor, config.id, &remove);
    assert_eq!(review.losses.len(), 2);
    assert_eq!(review.previous_threshold, 2);
    assert!(!review.requires_confirmation());
    let config = apply(&mut tx, &actor, config.id, remove, None).unwrap();
    tx.commit().unwrap();
    let mut read = server.read().await.unwrap();
    assert_eq!(Config::read(&mut read, config.id).unwrap(), config);
}

#[qs_test]
async fn changed_membership_same_count_and_lost_authority(server: &QueryServer) {
    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    let (actor, config) = setup(&mut tx);
    let initial = edit(&config, &[(STAFF, rule(&[Source::Group(GROUP)]))]);
    let config = apply(&mut tx, &actor, config.id, initial, None).unwrap();
    let proposal = edit(&config, &[(STAFF, rule(&[]))]);
    let first = preview(&mut tx, &actor, config.id, &proposal);
    tx.commit().unwrap();
    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    tx.internal_modify_uuid(
        GROUP,
        &ModifyList::new_purge_and_set(Attribute::Member, Value::ReferN(ROBIN)),
    )
    .unwrap();
    tx.commit().unwrap();
    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    let second = preview(&mut tx, &actor, config.id, &proposal);
    assert_eq!(first.losses.len(), 1);
    assert_eq!(second.losses.len(), 1);
    assert_ne!(first, second);
    assert!(apply(&mut tx, &actor, config.id, proposal.clone(), Some(first)).is_err());
    let mut stale = second.clone();
    stale.actor = ROBIN;
    assert!(apply(&mut tx, &actor, config.id, proposal.clone(), Some(stale)).is_err());
    grant(&mut tx, READ, "scimoutboundassign");
    assert_eq!(
        apply(&mut tx, &actor, config.id, proposal, Some(second)),
        Err(OperationError::AccessDenied)
    );
    assert_eq!(Config::read(&mut tx, config.id).unwrap(), config);
}

#[qs_test]
async fn delegated_assignment_source_and_mapping_authority(server: &QueryServer) {
    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    let (actor, config) = setup(&mut tx);
    let initial = edit(&config, &[(STAFF, rule(&[]))]);
    let config = apply(&mut tx, &actor, config.id, initial, None).unwrap();
    grant(&mut tx, READ, "scimoutboundassign");
    let direct = edit(&config, &[(STAFF, rule(&[Source::Person(SAM)]))]);
    let config = apply(&mut tx, &actor, config.id, direct, None).unwrap();
    let mut renamed = config.rules[&STAFF].clone();
    renamed.name = Some("Staff accounts".into());
    let rename = edit(&config, &[(STAFF, renamed)]);
    assert_eq!(
        apply(&mut tx, &actor, config.id, rename.clone(), None),
        Err(OperationError::AccessDenied)
    );
    assert_eq!(Config::read(&mut tx, config.id).unwrap(), config);
    let group = edit(
        &config,
        &[(STAFF, rule(&[Source::Person(SAM), Source::Group(GROUP)]))],
    );
    assert_eq!(
        apply(&mut tx, &actor, config.id, group.clone(), None),
        Err(OperationError::AccessDenied)
    );
    let mut template = rule(&[Source::Person(SAM)]);
    template.primary = Mapping::Fixed("other".into());
    let template = edit(&config, &[(STAFF, template)]);
    assert_eq!(
        apply(&mut tx, &actor, config.id, template.clone(), None),
        Err(OperationError::AccessDenied)
    );
    grant(&mut tx, &READ.replace("scimoutboundgroup", ""), WRITE);
    assert_eq!(
        apply(&mut tx, &actor, config.id, group, None),
        Err(OperationError::AccessDenied)
    );
    grant(&mut tx, READ, &WRITE.replace("scimoutboundrouting", ""));
    assert_eq!(
        apply(&mut tx, &actor, config.id, template, None),
        Err(OperationError::AccessDenied)
    );
    assert_eq!(Config::read(&mut tx, config.id).unwrap(), config);
    grant(&mut tx, READ, "scimoutboundrules");
    let renamed = apply(&mut tx, &actor, config.id, rename, None).unwrap();
    assert_eq!(
        renamed.rules[&STAFF].name.as_deref(),
        Some("Staff accounts")
    );
}

#[qs_test]
async fn status_secrets_retry_and_filtered_explanation(server: &QueryServer) {
    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    let (actor, config) = setup(&mut tx);
    let initial = edit(&config, &[(STAFF, rule(&[Source::Person(SAM)]))]);
    let config = apply(&mut tx, &actor, config.id, initial, None).unwrap();
    let command = |command| Mutation {
        destination: Some(config.id),
        command,
    };
    let set = || {
        command(Command::SetCredential {
            revision: config.revision,
            token: "synthetic-secret".into(),
        })
    };
    let readonly = actor.project_with_scope(AccessScope::ReadOnly);
    assert!(matches!(
        mutate(&mut tx, &readonly, set()),
        Err(OperationError::AccessDenied)
    ));
    assert_eq!(Config::read(&mut tx, config.id).unwrap(), config);
    mutate(&mut tx, &actor, set()).unwrap();
    assert!(matches!(
        mutate(&mut tx, &actor, set()),
        Err(OperationError::InvalidState)
    ));
    let current = Config::read(&mut tx, config.id).unwrap();
    let revision = current.revision;
    let retry = || {
        command(Command::Retry {
            revision,
            person: SAM,
            rule: STAFF,
        })
    };
    let test = || command(Command::TestCredential { revision });
    let now = duration_from_epoch_now();
    let explain = Query::Explain { person: SAM };
    let Reply::Explanation(Some(rows)) = query(&mut tx, &actor, config.id, explain, now).unwrap()
    else {
        unreachable!()
    };
    assert_eq!(rows.len(), 1);
    assert_eq!(rows.first().unwrap().paths.len(), 1);
    assert!(matches!(
        mutate(&mut tx, &actor, retry()),
        Ok(MutationResult::Dispatch(_))
    ));
    assert!(matches!(
        mutate(&mut tx, &actor, test()),
        Ok(MutationResult::Dispatch(_))
    ));
    let mut health = Health::default();
    assert!(health.fail(FailureReason::CredentialRejected, &current, 100));
    health.save(&mut tx, config.id).unwrap();
    grant(&mut tx, &READ.replace("displayname", ""), "");
    let status = query(&mut tx, &actor, config.id, Query::Status, now).unwrap();
    assert!(!serde_json::to_string(&status)
        .unwrap()
        .contains("synthetic-secret"));
    let Reply::Status(status) = status else {
        unreachable!()
    };
    assert!(status.configured && !status.enabled && !status.access.retry);
    // Status access is enough to see where the accounts are sent, and that this fails.
    assert_eq!(status.endpoint, current.endpoint);
    assert!(!status.access.endpoint);
    assert_eq!(status.health.seen_at, Some(100));
    assert_eq!(
        status.health.failure,
        Some(Failure {
            reason: FailureReason::CredentialRejected,
            since: 100,
            quarantined_until: Some(160),
        })
    );
    // Nobody is designated, so there is nothing to recover or drain.
    assert!(!status.health.recovery_required && !status.health.drained);
    assert!(matches!(
        query(
            &mut tx,
            &actor,
            config.id,
            Query::Explain { person: SAM },
            now
        ),
        Ok(Reply::Explanation(None))
    ));
    assert!(matches!(
        mutate(&mut tx, &actor, retry()),
        Err(OperationError::AccessDenied)
    ));
    assert!(matches!(
        mutate(&mut tx, &actor, test()),
        Err(OperationError::AccessDenied)
    ));
    assert!(matches!(
        mutate(
            &mut tx,
            &actor,
            command(Command::ClearCredential { revision })
        ),
        Err(OperationError::AccessDenied)
    ));
    assert_eq!(Config::read(&mut tx, config.id).unwrap(), current);
    assert!(Config::assignments(&mut tx, config.id).unwrap().is_empty());
}

#[qs_test]
async fn raw_and_batch_writes_cannot_replace_configuration(server: &QueryServer) {
    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    let (ident, config) = setup(&mut tx);
    grant(&mut tx, READ, "scimoutboundconfig");
    let entry = entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (
            Attribute::Class,
            Value::new_iutf8n("scimoutbounddestination")
        ),
        (Attribute::Uuid, Value::Uuid(Uuid::new_v4())),
        (
            Attribute::from("scimoutboundconfig"),
            Value::PrivateBinary(vec![0])
        )
    );
    assert_eq!(
        tx.create(&CreateEvent::new_impersonate_identity(
            ident.clone(),
            vec![entry]
        )),
        Err(OperationError::AccessDenied)
    );
    let filter = filter!(f_eq(Attribute::Uuid, PartialValue::Uuid(config.id)));
    let changes = || {
        ModifyList::new_purge_and_set("scimoutboundconfig".into(), Value::PrivateBinary(vec![0]))
    };
    let modify = ModifyEvent::new_impersonate_identity(ident.clone(), filter.clone(), changes());
    assert_eq!(tx.modify(&modify), Err(OperationError::AccessDenied));
    let batch = BatchModifyEvent {
        ident: ident.clone(),
        modset: BTreeMap::from([(config.id, changes().into_valid())]),
    };
    assert_eq!(tx.batch_modify(&batch), Err(OperationError::AccessDenied));
    assert_eq!(
        tx.delete(&DeleteEvent::new_impersonate_identity(ident, filter)),
        Err(OperationError::AccessDenied)
    );
    assert_eq!(Config::read(&mut tx, config.id).unwrap(), config);
}

#[qs_test]
async fn endpoint_change_requires_all_revoked_rights(server: &QueryServer) {
    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    let (actor, config) = setup(&mut tx);
    let command = |command| Mutation {
        destination: Some(config.id),
        command,
    };
    let MutationResult::Applied { revision, .. } = mutate(
        &mut tx,
        &actor,
        command(Command::Designate {
            revision: config.revision,
            replica: Uuid::new_v4(),
        }),
    )
    .unwrap() else {
        unreachable!()
    };
    let MutationResult::Applied { revision, .. } = mutate(
        &mut tx,
        &actor,
        command(Command::SetCredential {
            revision,
            token: "synthetic-only".into(),
        }),
    )
    .unwrap() else {
        unreachable!()
    };
    let current = Config::read(&mut tx, config.id).unwrap();
    let endpoint = || {
        command(Command::Endpoint {
            revision,
            endpoint: Url::parse("https://other.example.org/v2").unwrap(),
        })
    };
    for right in [
        "scimoutboundmanagecredential",
        "scimoutbounddesignate",
        "scimoutboundconfigure",
    ] {
        grant(&mut tx, READ, &WRITE.replace(right, ""));
        assert!(matches!(
            mutate(&mut tx, &actor, endpoint()),
            Err(OperationError::AccessDenied)
        ));
        assert_eq!(Config::read(&mut tx, config.id).unwrap(), current);
    }
    grant(&mut tx, READ, WRITE);
    mutate(&mut tx, &actor, endpoint()).unwrap();
    let current = Config::read(&mut tx, config.id).unwrap();
    assert!(!current.configured() && !current.enabled && current.designation.is_none());
}

/// Exercise the persisted profiles, without the test-only grants or schema.
#[qs_test(domain_level = DOMAIN_LEVEL_1_13)]
async fn scim_outbound_migrated_access(server: &QueryServer) {
    use crate::migration_data::scim_outbound::{CONFIG, CREDENTIAL, HISTORY};

    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    tx.internal_create(vec![person(SAM, "sam")]).unwrap();
    tx.internal_apply_domain_migration(DOMAIN_LEVEL_1_14)
        .unwrap();
    tx.commit().unwrap();

    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    let admin =
        Identity::from_impersonate_entry_readwrite(tx.internal_search_uuid(UUID_ADMIN).unwrap());
    let sam = Identity::from_impersonate_entry_readwrite(tx.internal_search_uuid(SAM).unwrap());
    let create = || Mutation {
        destination: None,
        command: Command::Create {
            name: None,
            endpoint: Url::parse("https://provider.example.org/scim/v2").unwrap(),
            policy: AddressPolicy::default(),
        },
    };
    assert!(matches!(
        mutate(&mut tx, &sam, create()),
        Err(OperationError::AccessDenied)
    ));
    let MutationResult::Applied {
        destination,
        revision,
    } = mutate(&mut tx, &admin, create()).unwrap()
    else {
        unreachable!()
    };
    let credential = || Mutation {
        destination: Some(destination),
        command: Command::SetCredential {
            revision,
            token: "synthetic-only".into(),
        },
    };
    assert!(matches!(
        mutate(
            &mut tx,
            &admin.project_with_scope(AccessScope::ReadOnly),
            credential()
        ),
        Err(OperationError::AccessDenied)
    ));
    assert!(matches!(
        mutate(&mut tx, &sam, credential()),
        Err(OperationError::NoMatchingEntries | OperationError::AccessDenied)
    ));
    let initial = Config::read(&mut tx, destination).unwrap();
    assert_eq!(initial.revision, revision);
    assert!(!initial.enabled && !initial.configured());
    mutate(&mut tx, &admin, credential()).unwrap();
    tx.commit().unwrap();

    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    let now = duration_from_epoch_now();
    assert!(query(&mut tx, &sam, destination, Query::Status, now).is_err());
    let Reply::Status(status) = query(&mut tx, &admin, destination, Query::Status, now).unwrap()
    else {
        unreachable!()
    };
    assert!(status.configured && !status.enabled && status.access.credential);
    assert!(!serde_json::to_string(&status)
        .unwrap()
        .contains("synthetic-only"));
    let filter = filter!(f_eq(Attribute::Uuid, PartialValue::Uuid(destination)));
    let raw = tx
        .search_ext(&SearchEvent::new_impersonate_identity(
            admin.clone(),
            filter,
        ))
        .unwrap();
    assert_eq!(raw.len(), 1);
    for attr in [CONFIG, CREDENTIAL, HISTORY].map(Attribute::from) {
        assert!(raw.first().unwrap().get_ava_set(&attr).is_none());
        let filter = filter!(f_pres(attr));
        assert!(tx
            .search_ext(&SearchEvent::new_impersonate_identity(
                admin.clone(),
                filter
            ))
            .unwrap()
            .is_empty());
    }

    let config = Config::read(&mut tx, destination).unwrap();
    let proposal = edit(&config, &[(STAFF, rule(&[Source::Person(SAM)]))]);
    // System administration alone does not grant access to Sam's attributes.
    assert_eq!(
        apply(&mut tx, &admin, destination, proposal.clone(), None),
        Err(OperationError::AccessDenied)
    );
    assert_eq!(Config::read(&mut tx, destination).unwrap(), config);
    tx.internal_modify_uuid(
        UUID_IDM_SERVICE_DESK,
        &ModifyList::new_append(Attribute::Member, Value::ReferN(UUID_ADMIN)),
    )
    .unwrap();
    tx.commit().unwrap();

    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    let admin =
        Identity::from_impersonate_entry_readwrite(tx.internal_search_uuid(UUID_ADMIN).unwrap());
    let updated = apply(&mut tx, &admin, destination, proposal, None).unwrap();
    assert_eq!(updated.rules.len(), 1);
    assert!(!updated.enabled);
    tx.commit().unwrap();
}

#[qs_test]
async fn revalidate_distinct_assignment_and_mapping_approvers(server: &QueryServer) {
    use crate::idm::scim_outbound::{Action, Issue};
    use crate::server::scim_outbound::Snapshot;

    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    let (actor, config) = setup(&mut tx);
    let id = config.id;
    let config = apply(
        &mut tx,
        &actor,
        id,
        edit(&config, &[(STAFF, rule(&[]))]),
        None,
    )
    .unwrap();
    tx.internal_modify_uuid(
        ADMINS,
        &ModifyList::new_purge_and_set(Attribute::Member, Value::ReferN(ROBIN)),
    )
    .unwrap();
    grant(&mut tx, READ, "scimoutboundassign");
    let delegate =
        Identity::from_impersonate_entry_readwrite(tx.internal_search_uuid(ROBIN).unwrap());
    let config = apply(
        &mut tx,
        &delegate,
        id,
        edit(&config, &[(STAFF, rule(&[Source::Person(SAM)]))]),
        None,
    )
    .unwrap();
    let check = |tx: &mut QueryServerWriteTransaction| {
        Snapshot::read(tx, id).unwrap().evaluate(
            duration_from_epoch_now(),
            &BTreeMap::new(),
            Some(&[]),
            |all| {
                let result = all.into_values().next().unwrap();
                (result.action, result.issues)
            },
        )
    };
    // Robin can assign Sam, but cannot approve a mapping by preserving it.
    assert_eq!(
        check(&mut tx),
        (
            Action::Hold,
            vec![Issue::UnapprovedPrimary, Issue::UnapprovedDisplayName]
        )
    );
    grant(&mut tx, READ, WRITE);
    tx.internal_modify_uuid(
        ADMINS,
        &ModifyList::new_list(vec![m_pres(Attribute::Member, &Value::ReferN(ADMIN))]),
    )
    .unwrap();
    assert_eq!(check(&mut tx), (Action::Create, vec![]));
    tx.internal_modify_uuid(
        ROBIN,
        &ModifyList::new_set(
            Attribute::AccountExpire,
            ValueSetDateTime::new(time::OffsetDateTime::UNIX_EPOCH),
        ),
    )
    .unwrap();
    assert_eq!(check(&mut tx), (Action::Hold, vec![Issue::UnknownScope]));
    tx.internal_modify_uuid(ROBIN, &ModifyList::new_purge(Attribute::AccountExpire))
        .unwrap();
    assert_eq!(check(&mut tx), (Action::Create, vec![]));
    tx.internal_modify_uuid(
        ADMINS,
        &ModifyList::new_purge_and_set(Attribute::Member, Value::ReferN(ADMIN)),
    )
    .unwrap();
    assert_eq!(check(&mut tx), (Action::Hold, vec![Issue::UnknownScope]));
    assert_eq!(Config::read(&mut tx, id).unwrap(), config);
}

#[qs_test]
async fn destination_creation_validates_independent_address_capabilities(server: &QueryServer) {
    use crate::migration_data::scim_outbound::DESTINATION;

    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    let (actor, initial) = setup(&mut tx);
    let unprivileged =
        Identity::from_impersonate_entry_readwrite(tx.internal_search_uuid(SAM).unwrap());
    let create = |policy| Mutation {
        destination: None,
        command: Command::Create {
            name: None,
            endpoint: Url::parse("https://provider.example.org/scim/v2").unwrap(),
            policy,
        },
    };
    let class = filter!(f_eq(Attribute::Class, PartialValue::new_iutf8(DESTINATION)));
    let email = AddressPolicy {
        username_format: UsernameFormat::Email,
        ..AddressPolicy::default()
    };
    let routed = AddressPolicy {
        one_per_person_per_domain: false,
        ..managed_alias_policy(&["example.org"])
    };
    assert!(matches!(
        mutate(&mut tx, &unprivileged, create(routed.clone())),
        Err(OperationError::AccessDenied)
    ));
    for invalid in [
        AddressPolicy {
            allowed_domains: ["example.org".into()].into(),
            ..AddressPolicy::default()
        },
        AddressPolicy {
            one_per_person_per_domain: true,
            ..AddressPolicy::default()
        },
        AddressPolicy {
            username_format: UsernameFormat::Unrestricted,
            ..routed.clone()
        },
        AddressPolicy {
            email_mode: EmailMode::ManagedAliases,
            ..email.clone()
        },
        AddressPolicy {
            allowed_domains: ["*.example.org".into()].into(),
            ..routed.clone()
        },
        AddressPolicy {
            allowed_domains: ["example..org".into()].into(),
            ..email.clone()
        },
    ] {
        assert!(matches!(
            mutate(&mut tx, &actor, create(invalid)),
            Err(OperationError::InvalidValueState)
        ));
    }
    assert_eq!(tx.internal_search(class).unwrap().len(), 1);
    assert_eq!(Config::read(&mut tx, initial.id).unwrap(), initial);

    for policy in [
        AddressPolicy {
            allowed_domains: ["example.org".into()].into(),
            one_per_person_per_domain: true,
            ..email.clone()
        },
        email,
        routed,
    ] {
        let MutationResult::Applied {
            destination,
            revision,
        } = mutate(&mut tx, &actor, create(policy.clone())).unwrap()
        else {
            unreachable!()
        };
        let config = Config::read(&mut tx, destination).unwrap();
        assert_eq!(config.revision, revision);
        assert_eq!(config.policy, policy);
        assert!(!config.enabled && !config.configured() && config.rules.is_empty());
        let Reply::Status(status) = query(
            &mut tx,
            &actor,
            destination,
            Query::Status,
            duration_from_epoch_now(),
        )
        .unwrap() else {
            unreachable!()
        };
        assert_eq!(status.policy, Some(policy));
    }
}

#[qs_test]
async fn alias_source_permissions_and_template_validation_are_atomic(server: &QueryServer) {
    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    let (actor, _) = setup(&mut tx);
    let policy = AddressPolicy {
        one_per_person_per_domain: false,
        ..managed_alias_policy(&["example.org"])
    };
    let contact_config = Config::create(
        &mut tx,
        Uuid::new_v4(),
        Url::parse("https://contacts.example.org/scim").unwrap(),
        AddressPolicy {
            email_mode: EmailMode::Contacts,
            ..policy.clone()
        },
    )
    .unwrap();
    let MutationResult::Applied { destination, .. } = mutate(
        &mut tx,
        &actor,
        Mutation {
            destination: None,
            command: Command::Create {
                name: None,
                endpoint: Url::parse("https://mail.example.org/scim").unwrap(),
                policy,
            },
        },
    )
    .unwrap() else {
        unreachable!()
    };
    let config = Config::read(&mut tx, destination).unwrap();
    let proposal = |config: &Config, template: &str| {
        let mut staff = rule(&[Source::Person(SAM)]);
        staff.primary = Mapping::Template("{name|lowercase}@example.org".into());
        staff.aliases.insert(
            CONSULTING,
            AliasConfig {
                value: Mapping::Template(template.into()),
                required: false,
                sources: Some([Source::Group(GROUP)].into()),
            },
        );
        edit(config, &[(STAFF, staff)])
    };
    assert_eq!(
        apply(
            &mut tx,
            &actor,
            contact_config.id,
            proposal(&contact_config, "alias@example.org"),
            None
        ),
        Err(OperationError::InvalidValueState)
    );
    assert_eq!(
        Config::read(&mut tx, contact_config.id).unwrap(),
        contact_config
    );
    for invalid in [
        "{mail}@example.org",
        "{name|script}@example.org",
        "{name@elsewhere.org",
        "other@forbidden.org",
    ] {
        assert_eq!(
            apply(
                &mut tx,
                &actor,
                destination,
                proposal(&config, invalid),
                None
            ),
            Err(OperationError::InvalidValueState)
        );
        assert_eq!(Config::read(&mut tx, destination).unwrap(), config);
    }
    for right in ["scimoutboundrouting", "scimoutboundgroup"] {
        grant(&mut tx, READ, &WRITE.replace(right, ""));
        assert_eq!(
            apply(
                &mut tx,
                &actor,
                destination,
                proposal(&config, "alias@example.org"),
                None
            ),
            Err(OperationError::AccessDenied)
        );
        assert_eq!(Config::read(&mut tx, destination).unwrap(), config);
    }
    // A person with modification rights over the field used in a delivery
    // address cannot supply that address, even with routing approval.
    grant(&mut tx, READ, &format!("{WRITE} name"));
    let self_edit = proposal(&config, "{name|lowercase}.user@example.org");
    let mut staff = self_edit.rules[&STAFF].clone();
    staff.sources = [Source::Person(ADMIN)].into();
    staff.aliases.get_mut(&CONSULTING).unwrap().sources = None;
    let self_edit = edit(&config, &[(STAFF, staff)]);
    assert_eq!(
        apply(&mut tx, &actor, destination, self_edit, None),
        Err(OperationError::AccessDenied)
    );
    assert_eq!(Config::read(&mut tx, destination).unwrap(), config);
    grant(&mut tx, READ, WRITE);
    let saved = apply(
        &mut tx,
        &actor,
        destination,
        proposal(&config, "alias@example.org"),
        None,
    )
    .unwrap();
    assert_eq!(saved.rules[&STAFF].aliases.len(), 1);
    assert!(Config::assignments(&mut tx, destination)
        .unwrap()
        .is_empty());
}

mod attention;
mod extensions;
mod operations;
mod repair;
