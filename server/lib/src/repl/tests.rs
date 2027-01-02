use crate::{
    be::{Backend, BackendConfig, BackendTransaction},
    credential::Credential,
    idm::{
        application::GenerateApplicationPasswordEvent,
        event::LdapApplicationAuthEvent,
        server::{IdmServer, IdmServerTransaction},
        serviceaccount::{DestroyApiTokenEvent, GenerateApiTokenEvent},
    },
    prelude::*,
    repl::{
        entry::State,
        proto::{ConsumerState, ReplIncrementalContext, ReplRefreshContext},
        ruv::{RangeDiffStatus, ReplicationUpdateVector, ReplicationUpdateVectorTransaction},
    },
    schema::{Schema, SchemaTransaction},
    value::{ApiToken, ApiTokenScope, AuthType, IndexType, Session, SessionState},
    valueset::{OAuth2AccountConsent, OAuth2Approval},
};
use compact_jwt::JwsCompact;
use crypto_glue::{traits::DecodePem, x509::Certificate};
use kanidm_lib_crypto::CryptoPolicy;
use kanidm_proto::backup::BackupCompression;
use kanidm_proto::internal::{Filter as ProtoFilter, FsType};
use kanidm_proto::scim_v1::client::ScimEntryPutGeneric;
use std::collections::{BTreeMap, BTreeSet};
use time::OffsetDateTime;

fn repl_initialise(
    from: &mut QueryServerReadTransaction<'_>,
    to: &mut QueryServerWriteTransaction<'_>,
) -> Result<(), OperationError> {
    // First, build the refresh context.
    let refresh_context = from.supplier_provide_refresh()?;

    // Apply it to the server
    to.consumer_apply_refresh(refresh_context)?;

    // Need same d_uuid
    assert_eq!(from.get_domain_uuid(), to.get_domain_uuid());

    // Ruvs are the same now
    let a_ruv_range = from
        .get_be_txn()
        .get_ruv()
        .current_ruv_range()
        .expect("Failed to get RUV range A");
    let b_ruv_range = to
        .get_be_txn()
        .get_ruv()
        .current_ruv_range()
        .expect("Failed to get RUV range B");

    trace!(?a_ruv_range);
    trace!(?b_ruv_range);
    assert_eq!(a_ruv_range, b_ruv_range);

    Ok(())
}

fn repl_incremental(
    from: &mut QueryServerReadTransaction<'_>,
    to: &mut QueryServerWriteTransaction<'_>,
) {
    let a_ruv_range = to
        .get_be_txn()
        .get_ruv()
        .current_ruv_range()
        .expect("Failed to get RUV range from");
    let b_ruv_range = from
        .get_be_txn()
        .get_ruv()
        .current_ruv_range()
        .expect("Failed to get RUV range to");

    trace!(?a_ruv_range);
    trace!(?b_ruv_range);
    assert!(a_ruv_range != b_ruv_range);

    // Now setup the consumer state for the next incremental replication.
    let a_ruv_range = to.consumer_get_state().expect("Unable to access RUV range");

    // Incremental.
    // Should now be on the other partner.

    // Get the changes.
    let changes = from
        .supplier_provide_changes(a_ruv_range)
        .expect("Unable to generate supplier changes");

    trace!(?changes, "supplying changes");

    // Check the changes = should be empty.
    to.consumer_apply_changes(changes)
        .expect("Unable to apply changes to consumer.");

    // RUV should be consistent again.
    let a_ruv_range = to
        .get_be_txn()
        .get_ruv()
        .current_ruv_range()
        .expect("Failed to get RUV range A");
    let b_ruv_range = from
        .get_be_txn()
        .get_ruv()
        .current_ruv_range()
        .expect("Failed to get RUV range B");

    trace!(?a_ruv_range);
    trace!(?b_ruv_range);

    // May need to be "is subset" for future when we are testing
    // some more complex scenarios.
    let valid = match ReplicationUpdateVector::range_diff(&a_ruv_range, &b_ruv_range) {
        RangeDiffStatus::Ok(require) => require.is_empty(),
        _ => false,
    };
    assert!(valid);
}

const PERSON_SCHEMA_MANIFEST: &str =
    include_str!("../../../../examples/person-schema-manifest.json");

fn person_schema_manifest(revision: u32, names: &[&str]) -> String {
    let mut manifest: serde_json::Value = serde_json::from_str(PERSON_SCHEMA_MANIFEST).unwrap();
    manifest["revision"] = revision.into();
    manifest["personAttributes"]
        .as_array_mut()
        .unwrap()
        .retain(|attr| {
            attr["name"]
                .as_str()
                .is_some_and(|name| names.contains(&name))
        });
    manifest.to_string()
}

fn schema_manifest_server(server: &QueryServer, publisher: bool) -> QueryServer {
    let origin = url::Url::parse("repl://publisher.example.com").unwrap();
    let local_origin = if publisher {
        origin.clone()
    } else {
        url::Url::parse("repl://replica.example.com").unwrap()
    };
    server
        .clone()
        .with_schema_manifest_publisher(Some(origin), &local_origin)
}

fn submit_person_schema_manifest(
    txn: &mut QueryServerWriteTransaction<'_>,
    json: &str,
) -> Result<(), OperationError> {
    txn.internal_modify_uuid(
        UUID_DOMAIN_INFO,
        &ModifyList::new_purge_and_set(Attribute::DomainSchemaManifest, Value::new_utf8s(json)),
    )
}

fn apply_person_schema_manifest(txn: &mut QueryServerWriteTransaction<'_>, json: &str) {
    let mut edit: serde_json::Value = serde_json::from_str(json).unwrap();
    if let Some(previous) = txn.domain_schema_manifest().unwrap() {
        edit["expectedHash"] = previous.hash().into();
    }
    submit_person_schema_manifest(txn, &edit.to_string()).unwrap();
}

fn create_manifest_test_person(txn: &mut QueryServerWriteTransaction<'_>) -> Uuid {
    let person = Uuid::new_v4();
    txn.internal_create(vec![entry_init!(
        (Attribute::Uuid, Value::Uuid(person)),
        (Attribute::Class, EntryClass::Person.to_value()),
        (Attribute::Class, EntryClass::Account.to_value()),
        (Attribute::Name, Value::new_iname("manifest-person")),
        (Attribute::DisplayName, Value::new_utf8s("Manifest Person"))
    )])
    .unwrap();
    person
}

fn create_reindex_marker(txn: &mut QueryServerWriteTransaction<'_>) -> String {
    // A full reindex drops index tables outside the active schema. Ordinary
    // entry indexing leaves this table alone.
    let marker = Attribute::from("reindex_marker");
    let index_type = IndexType::Equality;
    txn.get_be_txn()
        .get_idlayer()
        .create_idx(&marker, index_type)
        .unwrap();
    format!("idx_{}_{}", index_type.as_idx_str(), marker.as_str())
}

#[qs_pair_test]
async fn test_repl_increment_person_edit_keeps_indexes(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    let ct = duration_from_epoch_now();
    let mut writer = server_a.write(ct).await.unwrap();
    let person = create_manifest_test_person(&mut writer);
    writer.commit().unwrap();

    let mut replica = server_b.write(ct).await.unwrap();
    repl_initialise(&mut server_a.read().await.unwrap(), &mut replica).unwrap();
    replica.commit().unwrap();
    let mut replica = server_b.write(ct).await.unwrap();
    let marker = create_reindex_marker(&mut replica);
    replica.commit().unwrap();

    let mut writer = server_a.write(ct).await.unwrap();
    writer
        .internal_modify_uuid(
            person,
            &ModifyList::new_purge_and_set(
                Attribute::DisplayName,
                Value::new_utf8s("Updated Person"),
            ),
        )
        .unwrap();
    writer.commit().unwrap();

    let mut replica = server_b.write(ct).await.unwrap();
    repl_incremental(&mut server_a.read().await.unwrap(), &mut replica);
    replica.commit().unwrap();

    let mut replica = server_b.read().await.unwrap();
    assert!(replica
        .get_be_txn()
        .list_indexes()
        .unwrap()
        .contains(&marker));
    let person_id = replica.internal_search_uuid(person).unwrap().get_id();
    let index = replica
        .get_be_txn()
        .list_index_content("idx_eq_displayname")
        .unwrap();
    assert_eq!(
        index
            .iter()
            .find(|(key, _)| key == "Updated Person")
            .map(|(_, ids)| ids),
        Some(&[person_id].into_iter().collect())
    );
    assert!(index.iter().all(|(key, _)| key != "Manifest Person"));
}

#[qs_pair_test(domain_level = DOMAIN_LEVEL_1_13)]
async fn test_repl_domain_schema_manifest_scim_batch_publication_authority(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    for (server, allow) in [(server_a, true), (server_b, false)] {
        let server = schema_manifest_server(server, allow);
        let mut txn = server.write(duration_from_epoch_now()).await.unwrap();
        let admin = txn.internal_search_uuid(UUID_ADMIN).unwrap();
        let ident = Identity::from_impersonate_entry_readwrite(admin);
        let put = ScimEntryPutGeneric {
            id: UUID_DOMAIN_INFO,
            attrs: [(
                Attribute::DomainSchemaManifest,
                Some(PERSON_SCHEMA_MANIFEST.into()),
            )]
            .into(),
            query: Default::default(),
        };
        let event = crate::server::scim::ScimEntryPutEvent::try_from(ident, put, &mut txn).unwrap();
        if allow {
            txn.scim_put(event).unwrap();
            assert_eq!(txn.domain_schema_manifest().unwrap().unwrap().revision(), 1);
            txn.commit().unwrap();
        } else {
            assert!(matches!(
                txn.scim_put(event),
                Err(OperationError::AccessDenied)
            ));
            assert!(txn.domain_schema_manifest().unwrap().is_none());
        }
    }
}

fn restore_test_backup(source: &mut QueryServerReadTransaction<'_>) -> QueryServer {
    let mut backup = Vec::new();
    source
        .get_be_txn()
        .backup(&mut backup, BackupCompression::Gzip)
        .unwrap();
    let core_schema = Schema::new().unwrap();
    let idxmeta = core_schema.write().reload_idxmeta();
    let backend = Backend::new(BackendConfig::new_test("schema_restore"), idxmeta, false).unwrap();
    let mut transaction = backend.write().unwrap();
    transaction
        .restore(backup.as_slice(), BackupCompression::Gzip)
        .unwrap();
    transaction.commit().unwrap();

    // Match offline restore: build the core indexes before opening the directory.
    let mut transaction = backend.write().unwrap();
    transaction.reindex(true).unwrap();
    transaction.commit().unwrap();
    QueryServer::new(
        backend,
        core_schema,
        "example.com".to_string(),
        Duration::ZERO,
    )
    .unwrap()
}

async fn initialise_restored_test_backup(server: &QueryServer, domain_level: DomainVersion) {
    let ct = duration_from_epoch_now();
    server.initialise_helper(ct, domain_level).await.unwrap();

    // Startup loads the restored domain's schema, including published fields.
    let mut transaction = server.write(ct).await.unwrap();
    transaction.reindex(true).unwrap();
    transaction.commit().unwrap();
}

async fn restore_manifest_test_backup(
    source: &mut QueryServerReadTransaction<'_>,
    publisher: bool,
) -> QueryServer {
    let restored = schema_manifest_server(&restore_test_backup(source), publisher);
    initialise_restored_test_backup(&restored, source.get_domain_version()).await;
    restored
}

#[qs_pair_test]
async fn test_repl_domain_schema_manifest_before_person_updates(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    let server_a = schema_manifest_server(server_a, true);
    let server_b = schema_manifest_server(server_b, false);
    let ct = duration_from_epoch_now();
    let mut writer = server_a.write(ct).await.unwrap();
    let person = create_manifest_test_person(&mut writer);
    writer.commit().unwrap();

    let mut source = server_a.read().await.unwrap();
    let mut replica = server_b.write(ct).await.unwrap();
    repl_initialise(&mut source, &mut replica).unwrap();
    replica.commit().unwrap();
    drop(source);

    let mut writer = server_a.write(ct).await.unwrap();
    apply_person_schema_manifest(&mut writer, PERSON_SCHEMA_MANIFEST);
    writer.commit().unwrap();

    let mut writer = server_a.write(ct).await.unwrap();
    writer
        .internal_modify_uuid(
            person,
            &ModifyList::new_purge_and_set(
                Attribute::from("ext_eyecolour"),
                Value::new_utf8s("green"),
            ),
        )
        .unwrap();
    writer
        .internal_modify_uuid(
            person,
            &ModifyList::new_purge_and_set(
                Attribute::from("ext_dogsname"),
                Value::new_utf8s("Scout"),
            ),
        )
        .unwrap();
    writer.commit().unwrap();

    let mut source = server_a.read().await.unwrap();
    let mut replica = server_b.write(ct).await.unwrap();
    let initial_ruv = replica.consumer_get_state().unwrap();
    assert!(!replica
        .get_schema()
        .get_attributes()
        .contains_key(&Attribute::from("ext_eyecolour")));

    // Round-trip the real replication payload, then simulate a batch without the
    // domain metadata that authorizes its schema revision.
    let changes = source
        .supplier_provide_changes(replica.consumer_get_state().unwrap())
        .unwrap();
    let wire = serde_json::to_vec(&changes).unwrap();
    let mut incomplete: ReplIncrementalContext = serde_json::from_slice(&wire).unwrap();
    let ReplIncrementalContext::WithSchema { data, .. } = &mut incomplete else {
        panic!("expected a schema-dependent incremental batch");
    };
    assert!(!data.entries.is_empty());
    assert!(!data.meta_entries.is_empty());
    data.meta_entries.clear();
    assert!(matches!(
        replica.consumer_apply_changes(incomplete),
        Err(OperationError::InvalidSchemaState(_)),
    ));
    drop(replica);

    let mut replica = server_b.write(ct).await.unwrap();
    assert_eq!(replica.consumer_get_state().unwrap(), initial_ruv);
    assert!(replica.domain_schema_manifest().unwrap().is_none());
    assert!(replica
        .internal_search_uuid(person)
        .unwrap()
        .get_ava_single_utf8(Attribute::from("ext_eyecolour"))
        .is_none());

    let marker = create_reindex_marker(&mut replica);
    let changes = serde_json::from_slice(&wire).unwrap();
    assert!(matches!(
        replica.consumer_apply_changes(changes).unwrap(),
        ConsumerState::Ok
    ));
    // The backend has indexed the new value in the apply transaction itself.
    // A post-commit reindex must not be needed to produce this IDL.
    let eye_colour = Attribute::from("ext_eyecolour");
    let entry_id = replica.internal_search_uuid(person).unwrap().get_id();
    assert_eq!(
        replica
            .get_be_txn()
            .load_test_idl(&eye_colour, IndexType::Equality, "green")
            .unwrap(),
        Some([entry_id].into_iter().collect())
    );
    replica.commit().unwrap();

    let mut replica = server_b.read().await.unwrap();
    assert!(!replica
        .get_be_txn()
        .list_indexes()
        .unwrap()
        .contains(&marker));
    assert_eq!(
        replica.domain_schema_manifest().unwrap(),
        source.domain_schema_manifest().unwrap()
    );
    let entry = replica.internal_search_uuid(person).unwrap();
    assert_eq!(
        entry.get_ava_single_utf8(Attribute::from("ext_eyecolour")),
        Some("green")
    );
    assert_eq!(
        entry.get_ava_single_utf8(Attribute::from("ext_dogsname")),
        Some("Scout")
    );
    assert!(!entry.attribute_equality(Attribute::Class, &EntryClass::Conflict.into()));
    let found = replica
        .internal_search(filter!(f_eq(
            Attribute::from("ext_eyecolour"),
            PartialValue::new_utf8s("green")
        )))
        .unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].get_uuid(), person);
    drop(replica);

    // Full refresh must load the same definition before loading the person data.
    let mut replica = server_b.write(ct).await.unwrap();
    let refresh = source.supplier_provide_refresh().unwrap();
    assert!(matches!(refresh, ReplRefreshContext::WithSchema { .. }));
    let wire = serde_json::to_vec(&refresh).unwrap();
    let initial_cursor = replica.consumer_get_state().unwrap();
    let initial_server_uuid = replica.get_server_uuid();
    let mut incomplete: ReplRefreshContext = serde_json::from_slice(&wire).unwrap();
    let ReplRefreshContext::WithSchema { data, .. } = &mut incomplete else {
        panic!("expected a schema-dependent full refresh");
    };
    // The envelope passes preflight. Missing domain metadata fails only once
    // refresh has replaced the server UUID and removed the previous records.
    data.meta_entries.clear();
    assert!(replica.consumer_apply_refresh(incomplete).is_err());
    assert_ne!(replica.get_server_uuid(), initial_server_uuid);
    assert!(replica.internal_search_uuid(person).is_err());
    drop(replica);

    let mut replica = server_b.write(ct).await.unwrap();
    assert_eq!(replica.get_server_uuid(), initial_server_uuid);
    assert_eq!(replica.consumer_get_state().unwrap(), initial_cursor);
    assert_eq!(
        replica.domain_schema_manifest().unwrap(),
        source.domain_schema_manifest().unwrap()
    );
    assert!(replica
        .get_schema()
        .get_attributes()
        .contains_key(&eye_colour));
    assert_eq!(
        replica
            .internal_search_uuid(person)
            .unwrap()
            .get_ava_single_utf8(&eye_colour),
        Some("green")
    );
    replica
        .consumer_apply_refresh(serde_json::from_slice(&wire).unwrap())
        .unwrap();
    replica.commit().unwrap();

    let mut replica = server_b.read().await.unwrap();
    let entry = replica.internal_search_uuid(person).unwrap();
    assert_eq!(
        entry.get_ava_single_utf8(Attribute::from("ext_eyecolour")),
        Some("green")
    );
    assert_eq!(
        entry.get_ava_single_utf8(Attribute::from("ext_dogsname")),
        Some("Scout")
    );

    // A backup carries the same domain metadata, without requiring a copy of the
    // original manifest file at startup.
    let restored = restore_manifest_test_backup(&mut source, false).await;
    let mut restored_txn = restored.write(ct).await.unwrap();
    assert_eq!(
        restored_txn.domain_schema_manifest().unwrap(),
        source.domain_schema_manifest().unwrap()
    );
    assert!(restored_txn
        .get_schema()
        .get_attributes()
        .contains_key(&eye_colour));
    let entry = restored_txn.internal_search_uuid(person).unwrap();
    assert_eq!(
        entry.get_ava_single_utf8(Attribute::from("ext_eyecolour")),
        Some("green")
    );
    assert_eq!(
        entry.get_ava_single_utf8(Attribute::from("ext_dogsname")),
        Some("Scout")
    );
    restored_txn
        .internal_modify_uuid(
            person,
            &ModifyList::new_purge_and_set(eye_colour.clone(), Value::new_utf8s("blue")),
        )
        .unwrap();
    let entry_id = restored_txn.internal_search_uuid(person).unwrap().get_id();
    assert_eq!(
        restored_txn
            .get_be_txn()
            .load_test_idl(&eye_colour, IndexType::Equality, "blue")
            .unwrap(),
        Some([entry_id].into_iter().collect())
    );
    restored_txn.commit().unwrap();
    let found = restored
        .read()
        .await
        .unwrap()
        .internal_search(filter!(f_eq(eye_colour, PartialValue::new_utf8s("blue"))))
        .unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].get_uuid(), person);
}

#[qs_pair_test]
async fn test_repl_domain_schema_manifest_catch_up_through_restarted_relay(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    let publisher = schema_manifest_server(server_a, true);
    let consumer = schema_manifest_server(server_b, false);
    let ct = duration_from_epoch_now();
    let schema = Schema::new().unwrap();
    let idxmeta = schema.write().reload_idxmeta();
    let backend = Backend::new(BackendConfig::new_test("schema_relay"), idxmeta, false).unwrap();
    let relay = QueryServer::new(backend.clone(), schema, "example.com".to_string(), ct).unwrap();
    let relay = schema_manifest_server(&relay, false);
    relay.initialise_helper(ct, DOMAIN_TGT_LEVEL).await.unwrap();
    let mut writer = publisher.write(ct).await.unwrap();
    let person = create_manifest_test_person(&mut writer);
    writer.commit().unwrap();
    let mut replica = relay.write(ct).await.unwrap();
    repl_initialise(&mut publisher.read().await.unwrap(), &mut replica).unwrap();
    replica.commit().unwrap();
    let mut replica = consumer.write(ct).await.unwrap();
    repl_initialise(&mut relay.read().await.unwrap(), &mut replica).unwrap();
    replica.commit().unwrap();

    let mut writer = publisher.write(ct).await.unwrap();
    apply_person_schema_manifest(&mut writer, PERSON_SCHEMA_MANIFEST);
    writer.commit().unwrap();
    let mut replica = relay.write(ct).await.unwrap();
    repl_incremental(&mut publisher.read().await.unwrap(), &mut replica);
    replica.commit().unwrap();

    // Reload the relay from its saved state between receiving the manifest and receiving values.
    drop(relay);
    let relay = QueryServer::new(
        backend,
        Schema::new().unwrap(),
        "example.com".to_string(),
        ct,
    )
    .unwrap();
    let relay = schema_manifest_server(&relay, false);
    relay.initialise_helper(ct, DOMAIN_TGT_LEVEL).await.unwrap();
    let eye_colour = Attribute::from("ext_eyecolour");
    let mut writer = publisher.write(ct).await.unwrap();
    writer
        .internal_modify_uuid(
            person,
            &ModifyList::new_purge_and_set(eye_colour.clone(), Value::new_utf8s("green")),
        )
        .unwrap();
    writer.commit().unwrap();
    let mut replica = relay.write(ct).await.unwrap();
    repl_incremental(&mut publisher.read().await.unwrap(), &mut replica);
    replica.commit().unwrap();

    let mut replica = consumer.write(ct).await.unwrap();
    assert!(replica.domain_schema_manifest().unwrap().is_none());
    repl_incremental(&mut relay.read().await.unwrap(), &mut replica);
    assert_eq!(
        replica.domain_schema_manifest().unwrap(),
        publisher
            .read()
            .await
            .unwrap()
            .domain_schema_manifest()
            .unwrap()
    );
    assert_eq!(
        replica
            .internal_search_uuid(person)
            .unwrap()
            .get_ava_single_utf8(eye_colour),
        Some("green")
    );
    replica.commit().unwrap();
}

#[qs_pair_test]
async fn test_repl_domain_schema_manifest_restored_publisher_pauses_until_verified(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    let publisher = schema_manifest_server(server_a, true);
    let peer = schema_manifest_server(server_b, false);
    let ct = duration_from_epoch_now();
    let mut writer = publisher.write(ct).await.unwrap();
    let person = create_manifest_test_person(&mut writer);
    apply_person_schema_manifest(&mut writer, &person_schema_manifest(1, &["ext_eyeColour"]));
    writer.commit().unwrap();
    let restored = restore_manifest_test_backup(&mut publisher.read().await.unwrap(), true).await;

    let mut writer = publisher.write(ct).await.unwrap();
    apply_person_schema_manifest(
        &mut writer,
        &person_schema_manifest(2, &["ext_eyeColour", "ext_dogsName"]),
    );
    writer.commit().unwrap();
    let mut writer = publisher.write(ct).await.unwrap();
    writer
        .internal_modify_uuid(
            person,
            &ModifyList::new_purge_and_set(
                Attribute::from("ext_dogsname"),
                Value::new_utf8s("Scout"),
            ),
        )
        .unwrap();
    writer.commit().unwrap();
    let mut replica = peer.write(ct).await.unwrap();
    repl_initialise(&mut publisher.read().await.unwrap(), &mut replica).unwrap();
    replica.commit().unwrap();

    let mut peer = peer.read().await.unwrap();
    let current = peer.domain_schema_manifest().unwrap().unwrap();
    let mut transaction = restored.write(ct).await.unwrap();
    let stale = transaction.domain_schema_manifest().unwrap().unwrap();
    let mut fork: serde_json::Value = serde_json::from_str(&person_schema_manifest(
        2,
        &["ext_eyeColour", "ext_favouriteDessert"],
    ))
    .unwrap();
    fork["expectedHash"] = stale.hash().into();
    assert!(matches!(
        submit_person_schema_manifest(&mut transaction, &fork.to_string()),
        Err(OperationError::SchemaViolation(_))
    ));
    assert!(transaction
        .resume_schema_publication(Some(current.hash()))
        .is_err());
    assert_eq!(transaction.domain_schema_manifest().unwrap(), Some(stale));
    // An ordinary refresh can bring back the newer manifest and values without
    // acknowledging that this is the authoritative revision.
    repl_initialise(&mut peer, &mut transaction).unwrap();
    transaction.commit().unwrap();

    let mut transaction = restored.write(ct).await.unwrap();
    assert!(transaction
        .get_be_txn()
        .schema_publication_paused()
        .unwrap());
    assert_eq!(
        transaction.domain_schema_manifest().unwrap(),
        Some(current.clone())
    );
    assert_eq!(
        transaction
            .internal_search_uuid(person)
            .unwrap()
            .get_ava_single_utf8(Attribute::from("ext_dogsname")),
        Some("Scout")
    );
    transaction
        .resume_schema_publication(Some(current.hash()))
        .unwrap();
    transaction.commit().unwrap();

    let mut transaction = restored.write(ct).await.unwrap();
    apply_person_schema_manifest(
        &mut transaction,
        &person_schema_manifest(
            3,
            &["ext_eyeColour", "ext_dogsName", "ext_favouriteDessert"],
        ),
    );
    assert_eq!(
        transaction
            .domain_schema_manifest()
            .unwrap()
            .unwrap()
            .revision(),
        3
    );
    transaction.commit().unwrap();

    // A whole-domain rollback can use a replica as the backup supplier. The
    // publisher must be paused even when it receives the backup over replication.
    let mut transaction = restored.write(ct).await.unwrap();
    assert!(!transaction
        .get_be_txn()
        .schema_publication_paused()
        .unwrap());
    transaction
        .consumer_apply_backup_refresh(peer.supplier_provide_refresh().unwrap())
        .unwrap();
    transaction.commit().unwrap();

    let mut transaction = restored.write(ct).await.unwrap();
    assert_eq!(
        transaction.domain_schema_manifest().unwrap(),
        Some(current.clone())
    );
    assert!(transaction
        .get_be_txn()
        .schema_publication_paused()
        .unwrap());
    assert!(transaction.resume_schema_publication(None).is_err());
    transaction
        .resume_schema_publication(Some(current.hash()))
        .unwrap();
    transaction.commit().unwrap();
}

/// The label of a field reaches the replicas, and can change without changing the field.
#[qs_pair_test]
async fn test_repl_domain_schema_manifest_labels(server_a: &QueryServer, server_b: &QueryServer) {
    let ct = duration_from_epoch_now();
    let publisher = schema_manifest_server(server_a, true);
    let replica = schema_manifest_server(server_b, false);
    let eye_colour = Attribute::from("ext_eyecolour");

    let mut writer = publisher.write(ct).await.unwrap();
    let person = create_manifest_test_person(&mut writer);
    apply_person_schema_manifest(&mut writer, &person_schema_manifest(1, &["ext_eyeColour"]));
    writer.commit().unwrap();
    let mut writer = publisher.write(ct).await.unwrap();
    writer
        .internal_modify_uuid(
            person,
            &ModifyList::new_purge_and_set(eye_colour.clone(), Value::new_utf8s("green")),
        )
        .unwrap();
    writer.commit().unwrap();
    let mut consumer = replica.write(ct).await.unwrap();
    repl_initialise(&mut publisher.read().await.unwrap(), &mut consumer).unwrap();
    let plain = consumer.domain_schema_manifest().unwrap().unwrap();
    consumer.commit().unwrap();
    // Without a label the format is the one that older servers know.
    let json = plain.to_json().unwrap();
    assert!(json.contains("\"formatVersion\":1") && !json.contains("label"));

    let label = |revision: u32, format: u32, label: Option<&str>| {
        let mut edit: serde_json::Value =
            serde_json::from_str(&person_schema_manifest(revision, &["ext_eyeColour"])).unwrap();
        edit["formatVersion"] = format.into();
        if let Some(label) = label {
            edit["personAttributes"][0]["label"] = label.into();
        }
        edit.to_string()
    };
    let shown = |manifest: &crate::schema::manifest::DomainSchemaManifest| {
        manifest.person_attributes()[0].label.clone()
    };

    // An edit in the first format can't have a label.
    let mut writer = publisher.write(ct).await.unwrap();
    let mut edit: serde_json::Value =
        serde_json::from_str(&label(2, 1, Some("Eye colour"))).unwrap();
    edit["expectedHash"] = plain.hash().into();
    assert!(matches!(
        submit_person_schema_manifest(&mut writer, &edit.to_string()),
        Err(OperationError::SchemaViolation(_))
    ));
    drop(writer);

    for (revision, format, text, expected) in [
        (2, 2, Some("Eye colour"), "Eye colour"),
        (3, 2, Some("Colour of the eyes"), "Colour of the eyes"),
        // Files from before there were labels leave them alone.
        (4, 1, None, "Colour of the eyes"),
        (5, 2, None, "Colour of the eyes"),
    ] {
        let mut writer = publisher.write(ct).await.unwrap();
        apply_person_schema_manifest(&mut writer, &label(revision, format, text));
        writer.commit().unwrap();

        let mut source = publisher.read().await.unwrap();
        let mut consumer = replica.write(ct).await.unwrap();
        repl_incremental(&mut source, &mut consumer);
        let manifest = consumer.domain_schema_manifest().unwrap().unwrap();
        assert_eq!(
            source.domain_schema_manifest().unwrap().as_ref(),
            Some(&manifest)
        );
        assert_eq!(manifest.revision(), revision);
        assert_eq!(shown(&manifest).as_deref(), Some(expected));
        assert!(manifest.to_json().unwrap().contains("\"formatVersion\":2"));
        // It is still the same field.
        assert_eq!(
            manifest.person_attributes()[0].uuid,
            plain.person_attributes()[0].uuid
        );
        assert_eq!(
            consumer
                .internal_search_uuid(person)
                .unwrap()
                .get_ava_single_utf8(&eye_colour),
            Some("green")
        );
        consumer.commit().unwrap();
    }

    // A refresh brings the labels too, and a label that differs at the same revision is drift.
    let misconfigured = schema_manifest_server(server_b, true);
    let mut writer = misconfigured.write(ct).await.unwrap();
    apply_person_schema_manifest(&mut writer, &label(6, 2, Some("Iris")));
    writer.commit().unwrap();
    let mut writer = publisher.write(ct).await.unwrap();
    apply_person_schema_manifest(&mut writer, &label(6, 2, Some("Eyes")));
    writer.commit().unwrap();
    let mut source = publisher.read().await.unwrap();
    let mut consumer = replica.write(ct).await.unwrap();
    let batch = source
        .supplier_provide_changes(consumer.consumer_get_state().unwrap())
        .unwrap();
    let error = consumer.consumer_apply_changes(batch).err().unwrap();
    assert!(
        matches!(error, OperationError::InvalidSchemaState(message) if message.contains("same revision"))
    );
}

#[qs_pair_test]
async fn test_repl_domain_schema_manifest_rejects_same_revision_drift(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    let ct = duration_from_epoch_now();
    let publisher = schema_manifest_server(server_a, true);
    let replica = schema_manifest_server(server_b, false);
    let mut writer = publisher.write(ct).await.unwrap();
    let person = create_manifest_test_person(&mut writer);
    writer.commit().unwrap();
    let mut consumer = replica.write(ct).await.unwrap();
    repl_initialise(&mut publisher.read().await.unwrap(), &mut consumer).unwrap();
    consumer.commit().unwrap();

    let edit = person_schema_manifest(1, &["ext_eyeColour"]);
    let mut consumer = replica.write(ct).await.unwrap();
    assert!(matches!(
        submit_person_schema_manifest(&mut consumer, &edit),
        Err(OperationError::AccessDenied)
    ));
    assert!(consumer.domain_schema_manifest().unwrap().is_none());
    drop(consumer);

    // Model a split publisher configuration or a forked backup. Both documents
    // are valid independently and identify the same publisher and revision.
    let mut writer = publisher.write(ct).await.unwrap();
    apply_person_schema_manifest(&mut writer, &edit);
    writer.commit().unwrap();
    let misconfigured = schema_manifest_server(server_b, true);
    let mut writer = misconfigured.write(ct).await.unwrap();
    apply_person_schema_manifest(&mut writer, &person_schema_manifest(1, &["ext_dogsName"]));
    writer.commit().unwrap();

    let eye_colour = Attribute::from("ext_eyecolour");
    let mut writer = publisher.write(ct).await.unwrap();
    writer
        .internal_modify_uuid(
            person,
            &ModifyList::new_purge_and_set(eye_colour.clone(), Value::new_utf8s("green")),
        )
        .unwrap();
    writer.commit().unwrap();

    let mut source = publisher.read().await.unwrap();
    let mut consumer = replica.write(ct).await.unwrap();
    let original = consumer.domain_schema_manifest().unwrap().unwrap();
    let advertised = source.domain_schema_manifest().unwrap().unwrap();
    assert_eq!(original.revision(), advertised.revision());
    assert_ne!(original.hash(), advertised.hash());
    let cursor = consumer.consumer_get_state().unwrap();
    let batch = source
        .supplier_provide_changes(consumer.consumer_get_state().unwrap())
        .unwrap();
    let mut wire = serde_json::to_value(&batch).unwrap();
    wire["withschema"]["manifest"]["hash"] = "0".repeat(64).into();
    let corrupted = serde_json::from_value(wire).unwrap();
    assert_eq!(
        consumer.consumer_apply_changes(corrupted).err(),
        Some(crate::schema::manifest::DomainSchemaManifest::invalid(
            "canonical manifest hash does not match the document"
        ))
    );
    let error = consumer.consumer_apply_changes(batch).err().unwrap();
    assert!(
        matches!(error, OperationError::InvalidSchemaState(message) if message.contains("same revision"))
    );
    // A poll with an equal cursor still reports the active revision and hash.
    let source_cursor = source.consumer_get_state().unwrap();
    let idle = source.supplier_provide_changes(source_cursor).unwrap();
    assert!(matches!(idle, ReplIncrementalContext::SchemaStatus { .. }));
    let error = consumer.consumer_apply_changes(idle).err().unwrap();
    assert!(
        matches!(error, OperationError::InvalidSchemaState(message) if message.contains("same revision"))
    );
    let refresh = source.supplier_provide_refresh().unwrap();
    let error = consumer.consumer_apply_refresh(refresh).unwrap_err();
    assert!(
        matches!(error, OperationError::InvalidSchemaState(message) if message.contains("same revision"))
    );
    assert_eq!(consumer.consumer_get_state().unwrap(), cursor);
    assert_eq!(consumer.domain_schema_manifest().unwrap(), Some(original));
    assert!(consumer
        .internal_search_uuid(person)
        .unwrap()
        .get_ava_single_utf8(&eye_colour)
        .is_none());
    drop(consumer);
    drop(source);

    // Advancing a divergent publisher does not make its field history compatible.
    let mut writer = publisher.write(ct).await.unwrap();
    apply_person_schema_manifest(
        &mut writer,
        &person_schema_manifest(2, &["ext_eyeColour", "ext_favouriteDessert"]),
    );
    writer.commit().unwrap();
    let mut consumer = replica.write(ct).await.unwrap();
    let cursor = consumer.consumer_get_state().unwrap();
    let batch = publisher
        .read()
        .await
        .unwrap()
        .supplier_provide_changes(consumer.consumer_get_state().unwrap())
        .unwrap();
    assert!(
        matches!(consumer.consumer_apply_changes(batch), Err(OperationError::InvalidSchemaState(message)) if message.contains("incompatible field definitions"))
    );
    assert_eq!(consumer.consumer_get_state().unwrap(), cursor);
}

#[qs_pair_test]
async fn test_repl_domain_schema_manifest_lag_retry_and_refresh(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    let server_a = schema_manifest_server(server_a, true);
    let server_b = schema_manifest_server(server_b, false);
    let ct = duration_from_epoch_now();
    let mut local = server_a.write(ct).await.unwrap();
    let person = create_manifest_test_person(&mut local);
    local.commit().unwrap();
    let mut peer = server_b.write(ct).await.unwrap();
    repl_initialise(&mut server_a.read().await.unwrap(), &mut peer).unwrap();
    peer.commit().unwrap();

    let revision_one = person_schema_manifest(1, &["ext_eyeColour"]);
    let mut local = server_a.write(ct).await.unwrap();
    apply_person_schema_manifest(&mut local, &revision_one);
    local.commit().unwrap();

    let mut retry = server_a.write(ct).await.unwrap();
    let before = retry.internal_search_uuid(UUID_DOMAIN_INFO).unwrap();
    submit_person_schema_manifest(&mut retry, &revision_one).unwrap();
    retry.commit().unwrap();
    let mut reader = server_a.read().await.unwrap();
    let after = reader.internal_search_uuid(UUID_DOMAIN_INFO).unwrap();
    let (
        State::Live {
            changes: before, ..
        },
        State::Live { changes: after, .. },
    ) = (
        before.get_changestate().current(),
        after.get_changestate().current(),
    )
    else {
        panic!("expected live domain metadata");
    };
    let before = before.get(&Attribute::DomainSchemaManifest);
    assert!(before.is_some());
    assert_eq!(before, after.get(&Attribute::DomainSchemaManifest));
    drop(reader);

    let mut peer = server_b.write(ct).await.unwrap();
    peer.internal_modify_uuid(
        person,
        &ModifyList::new_purge_and_set(
            Attribute::DisplayName,
            Value::new_utf8s("From lagging replica"),
        ),
    )
    .unwrap();
    peer.commit().unwrap();
    let mut local = server_a.write(ct).await.unwrap();
    repl_incremental(&mut server_b.read().await.unwrap(), &mut local);
    assert!(local.domain_schema_manifest().unwrap().is_some());
    assert_eq!(
        local
            .internal_search_uuid(person)
            .unwrap()
            .get_ava_single_utf8(Attribute::DisplayName),
        Some("From lagging replica")
    );
    local.commit().unwrap();

    let mut peer = server_b.write(ct).await.unwrap();
    repl_incremental(&mut server_a.read().await.unwrap(), &mut peer);
    peer.commit().unwrap();

    let mut local = server_a.write(ct).await.unwrap();
    let previous_server_uuid = local.get_server_uuid();
    repl_initialise(&mut server_b.read().await.unwrap(), &mut local).unwrap();
    assert_ne!(local.get_server_uuid(), previous_server_uuid);
    local.commit().unwrap();

    let revision_two = person_schema_manifest(2, &["ext_eyeColour", "ext_dogsName"]);
    let mut local = server_a.write(ct).await.unwrap();
    apply_person_schema_manifest(&mut local, &revision_two);
    local.commit().unwrap();
    let mut local = server_a.write(ct).await.unwrap();
    local
        .internal_modify_uuid(
            person,
            &ModifyList::new_purge_and_set(
                Attribute::from("ext_dogsname"),
                Value::new_utf8s("Scout"),
            ),
        )
        .unwrap();
    local.commit().unwrap();

    let mut peer = server_b.write(ct).await.unwrap();
    assert!(matches!(
        submit_person_schema_manifest(&mut peer, &revision_one),
        Err(OperationError::AccessDenied)
    ));
    peer.internal_modify_uuid(
        person,
        &ModifyList::new_purge_and_set(Attribute::from("ext_eyecolour"), Value::new_utf8s("green")),
    )
    .unwrap();
    peer.commit().unwrap();

    let mut local = server_a.write(ct).await.unwrap();
    repl_incremental(&mut server_b.read().await.unwrap(), &mut local);
    let entry = local.internal_search_uuid(person).unwrap();
    assert_eq!(
        entry.get_ava_single_utf8(Attribute::from("ext_eyecolour")),
        Some("green")
    );
    assert_eq!(
        entry.get_ava_single_utf8(Attribute::from("ext_dogsname")),
        Some("Scout")
    );
    local.commit().unwrap();
    let mut local = server_a.read().await.unwrap();
    let mut peer = server_b.write(ct).await.unwrap();
    repl_incremental(&mut local, &mut peer);
    assert_eq!(
        peer.domain_schema_manifest().unwrap(),
        local.domain_schema_manifest().unwrap()
    );
    assert!(peer
        .get_schema()
        .get_attributes()
        .contains_key(&Attribute::from("ext_dogsname")));
    assert_eq!(
        peer.internal_search_uuid(person)
            .unwrap()
            .get_ava_single_utf8(Attribute::from("ext_dogsname")),
        Some("Scout")
    );
    peer.commit().unwrap();
}

#[qs_pair_test]
async fn test_repl_domain_schema_manifest_backup_recovery(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    let server_a = schema_manifest_server(server_a, true);
    let server_b = schema_manifest_server(server_b, false);
    let ct = duration_from_epoch_now();
    let mut local = server_a.write(ct).await.unwrap();
    let person = create_manifest_test_person(&mut local);
    local.commit().unwrap();
    let mut source = server_a.read().await.unwrap();
    let wrong_domain = server_b
        .read()
        .await
        .unwrap()
        .supplier_provide_refresh()
        .unwrap();
    let mut replica = server_b.write(ct).await.unwrap();
    repl_initialise(&mut source, &mut replica).unwrap();
    replica.commit().unwrap();
    let pre_activation = serde_json::to_vec(&source.supplier_provide_refresh().unwrap()).unwrap();
    drop(source);

    let mut local = server_a.write(ct).await.unwrap();
    apply_person_schema_manifest(&mut local, &person_schema_manifest(1, &["ext_eyeColour"]));
    local.commit().unwrap();
    let mut source = server_a.read().await.unwrap();
    let previous_revision =
        serde_json::to_vec(&source.supplier_provide_refresh().unwrap()).unwrap();
    drop(source);

    let mut local = server_a.write(ct).await.unwrap();
    apply_person_schema_manifest(
        &mut local,
        &person_schema_manifest(2, &["ext_eyeColour", "ext_dogsName"]),
    );
    local.commit().unwrap();
    let mut local = server_a.write(ct).await.unwrap();
    local
        .internal_modify_uuid(
            person,
            &ModifyList::new_purge_and_set(
                Attribute::from("ext_dogsname"),
                Value::new_utf8s("Scout"),
            ),
        )
        .unwrap();
    local.commit().unwrap();
    let mut source = server_a.read().await.unwrap();
    let latest = serde_json::to_vec(&source.supplier_provide_refresh().unwrap()).unwrap();
    let mut replica = server_b.write(ct).await.unwrap();
    repl_initialise(&mut source, &mut replica).unwrap();
    replica.commit().unwrap();
    drop(source);

    for (snapshot, retained_field) in [
        (&previous_revision, Some(Attribute::from("ext_eyecolour"))),
        (&pre_activation, None),
    ] {
        let mut replica = server_b.write(ct).await.unwrap();
        let initial_ruv = replica.consumer_get_state().unwrap();
        assert!(matches!(
            replica.consumer_apply_refresh(serde_json::from_slice(snapshot).unwrap()),
            Err(OperationError::InvalidSchemaState(_))
        ));
        drop(replica);

        let mut replica = server_b.write(ct).await.unwrap();
        assert_eq!(replica.consumer_get_state().unwrap(), initial_ruv);
        assert_eq!(
            replica
                .internal_search_uuid(person)
                .unwrap()
                .get_ava_single_utf8(Attribute::from("ext_dogsname")),
            Some("Scout")
        );
        replica
            .consumer_apply_backup_refresh(serde_json::from_slice(snapshot).unwrap())
            .unwrap();
        replica.commit().unwrap();

        let replica = server_b.read().await.unwrap();
        assert!(!replica
            .get_schema()
            .get_attributes()
            .contains_key(&Attribute::from("ext_dogsname")));
        assert_eq!(
            replica
                .get_schema()
                .get_attributes()
                .contains_key(&Attribute::from("ext_eyecolour")),
            retained_field.is_some()
        );
        drop(replica);

        let mut replica = server_b.write(ct).await.unwrap();
        replica
            .consumer_apply_refresh(serde_json::from_slice(&latest).unwrap())
            .unwrap();
        replica.commit().unwrap();
    }
    let mut replica = server_b.write(ct).await.unwrap();
    assert!(matches!(
        replica.consumer_apply_backup_refresh(wrong_domain),
        Err(OperationError::ReplDomainUuidMismatch)
    ));
}

async fn assert_incompatible_supplier(supplier: &QueryServer, consumer: &QueryServer) {
    // Invalidation is external to the database transaction and cannot be rolled back.
    let consumer = consumer
        .clone()
        .with_scim_outbound_invalidation(std::sync::Arc::new(|| {
            panic!("an incompatible supplier must not deactivate the writer")
        }));
    let mut supplier = supplier.read().await.unwrap();
    let mut tx = consumer.write(duration_from_epoch_now()).await.unwrap();
    let cursor = tx.consumer_get_state().unwrap();
    let replica = tx.scim_outbound_replica();
    let incremental = supplier
        .supplier_provide_changes(tx.consumer_get_state().unwrap())
        .unwrap();
    assert!(matches!(
        tx.consumer_apply_changes(incremental),
        Err(OperationError::ReplDomainLevelUnsatisfiable)
    ));
    assert_eq!(tx.scim_outbound_replica(), replica);
    assert_eq!(tx.consumer_get_state().unwrap(), cursor);
    drop(tx);

    // Explicit manifest rollback is no exception to the domain-level check.
    for backup in [false, true] {
        let mut tx = consumer.write(duration_from_epoch_now()).await.unwrap();
        let refresh = supplier.supplier_provide_refresh().unwrap();
        let result = if backup {
            tx.consumer_apply_backup_refresh(refresh)
        } else {
            tx.consumer_apply_refresh(refresh)
        };
        assert!(matches!(
            result,
            Err(OperationError::ReplDomainLevelUnsatisfiable)
        ));
        assert_eq!(tx.scim_outbound_replica(), replica);
        assert_eq!(tx.consumer_get_state().unwrap(), cursor);
    }
}

#[qs_test(domain_level = DOMAIN_LEVEL_1_13)]
async fn test_repl_scim_outbound_rejects_mixed_levels(server_a: &QueryServer) {
    use crate::idm::scim_outbound::storage::{check_schema, AddressPolicy, Config};
    use kanidm_proto::scim_outbound::{EmailMode, UsernameFormat};
    let ct = duration_from_epoch_now();
    // A backup provides the pre-upgrade domain and replication history. The
    // current binary cannot join a topology from a level-17 supplier.
    let server_b = restore_test_backup(&mut server_a.read().await.unwrap());
    // Give the peer its own identity before startup can commit directory changes.
    let mut replica = server_b.write(ct).await.unwrap();
    replica.reset_server_uuid().unwrap();
    replica.commit().unwrap();
    initialise_restored_test_backup(&server_b, DOMAIN_LEVEL_1_13).await;

    let mut supplier = server_a.write(ct).await.unwrap();
    supplier
        .internal_apply_domain_migration(DOMAIN_LEVEL_1_14)
        .unwrap();
    let destination = Uuid::new_v4();
    let policy = AddressPolicy {
        username_format: UsernameFormat::Email,
        allowed_domains: ["example.org".into(), "consulting.example.org".into()].into(),
        email_mode: EmailMode::ManagedAliases,
        one_per_person_per_domain: false,
    };
    Config::create(
        &mut supplier,
        destination,
        Url::parse("https://provider.example.org/scim/v2").unwrap(),
        policy.clone(),
    )
    .unwrap();
    let before = Config::read(&mut supplier, destination).unwrap();
    assert_eq!(before.policy, policy);
    supplier.commit().unwrap();

    // An older supplier with actual writes must leave the upgraded consumer's
    // schema, configuration and replication cursor untouched.
    let mut old = server_b.write(ct).await.unwrap();
    assert_eq!(old.get_domain_version(), DOMAIN_LEVEL_1_13);
    assert!(check_schema(&old).is_err());
    assert!(!old.internal_exists_uuid(destination).unwrap());
    let pending = create_manifest_test_person(&mut old);
    old.commit().unwrap();
    assert_incompatible_supplier(&server_b, server_a).await;
    let mut upgraded = server_a.write(ct).await.unwrap();
    assert_eq!(upgraded.get_domain_version(), DOMAIN_LEVEL_1_14);
    assert_eq!(Config::read(&mut upgraded, destination).unwrap(), before);
    assert!(!upgraded.internal_exists_uuid(pending).unwrap());
    drop(upgraded);

    // Both sides accumulated writes. Once the second replica upgrades, they
    // must be able to catch up without wiping either side by full refresh.
    let mut peer = server_b.write(duration_from_epoch_now()).await.unwrap();
    peer.internal_apply_domain_migration(DOMAIN_LEVEL_1_14)
        .unwrap();
    peer.commit().unwrap();
    for (from, to) in [(server_a, &server_b), (&server_b, server_a)] {
        let mut tx = to.write(duration_from_epoch_now()).await.unwrap();
        repl_incremental(&mut from.read().await.unwrap(), &mut tx);
        tx.commit().unwrap();
    }
    for server in [server_a, &server_b] {
        let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
        check_schema(&tx).unwrap();
        assert!(tx.internal_exists_uuid(pending).unwrap());
        assert_eq!(Config::read(&mut tx, destination).unwrap(), before);
    }
}

/// Lifecycle changes wake the writer even when the destination configuration is unchanged.
#[qs_pair_test(domain_level = DOMAIN_LEVEL_1_14)]
async fn test_repl_scim_destination_recycle_and_revive_are_not_progress(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    use crate::idm::scim_outbound::storage::{AddressPolicy, Config};
    use crate::migration_data::scim_outbound::CONFIG;

    let destination = Uuid::new_v4();
    let mut supplier = server_a.write(duration_from_epoch_now()).await.unwrap();
    Config::create(
        &mut supplier,
        destination,
        Url::parse("https://provider.example.org/scim/v2").unwrap(),
        AddressPolicy::default(),
    )
    .unwrap();
    let original = supplier
        .internal_search_uuid(destination)
        .unwrap()
        .get_ava_set(Attribute::from(CONFIG))
        .cloned();
    supplier.commit().unwrap();

    let mut consumer = server_b.write(duration_from_epoch_now()).await.unwrap();
    repl_initialise(&mut server_a.read().await.unwrap(), &mut consumer).unwrap();
    consumer.commit().unwrap();

    for recycled in [true, false] {
        let mut supplier = server_a.write(duration_from_epoch_now()).await.unwrap();
        if recycled {
            supplier.internal_delete_uuid(destination).unwrap();
        } else {
            supplier.internal_revive_uuid(destination).unwrap();
        }
        let entry = supplier.internal_search_all_uuid(destination).unwrap();
        assert_eq!(
            entry.get_ava_set(Attribute::from(CONFIG)).cloned(),
            original
        );
        supplier.commit().unwrap();

        let mut consumer = server_b.write(duration_from_epoch_now()).await.unwrap();
        repl_incremental(&mut server_a.read().await.unwrap(), &mut consumer);
        assert!(consumer.changed_uuid.contains(&destination));
        let entry = consumer.internal_search_all_uuid(destination).unwrap();
        assert_eq!(
            entry.get_ava_set(Attribute::from(CONFIG)).cloned(),
            original
        );
        assert_eq!(
            entry.attribute_equality(Attribute::Class, &EntryClass::Recycled.into()),
            recycled
        );
        consumer.commit().unwrap();
    }
}

#[qs_test(domain_level = DOMAIN_LEVEL_1_12)]
async fn test_repl_domain_schema_manifest_requires_upgraded_replicas(server_a: &QueryServer) {
    let server_a = schema_manifest_server(server_a, true);
    let ct = duration_from_epoch_now();
    // Simulate an already-joined older replica. The current fork cannot bootstrap
    // a new replication topology at the previous domain level.
    let server_b = restore_manifest_test_backup(&mut server_a.read().await.unwrap(), false).await;
    let mut consumer = server_b.write(ct).await.unwrap();
    consumer.reset_server_uuid().unwrap();
    consumer.commit().unwrap();

    let mut supplier = server_a.write(ct).await.unwrap();
    supplier
        .internal_apply_domain_migration(DOMAIN_LEVEL_1_13)
        .unwrap();
    let profiles = supplier
        .internal_search(filter!(f_eq(
            Attribute::Name,
            PartialValue::new_iname("idm_acp_schema_manifest_manage")
        )))
        .unwrap();
    assert_eq!(profiles.len(), 1);
    supplier.commit().unwrap();

    let mut supplier = server_a.write(ct).await.unwrap();
    supplier
        .internal_apply_domain_migration(DOMAIN_TGT_LEVEL)
        .unwrap();
    apply_person_schema_manifest(&mut supplier, PERSON_SCHEMA_MANIFEST);
    supplier.commit().unwrap();

    let mut supplier = server_a.read().await.unwrap();
    let mut consumer = server_b.write(ct).await.unwrap();
    let original_cursor = consumer.consumer_get_state().unwrap();
    let incremental = supplier
        .supplier_provide_changes(consumer.consumer_get_state().unwrap())
        .unwrap();
    assert!(matches!(
        incremental,
        ReplIncrementalContext::WithSchema { .. }
    ));
    assert!(matches!(
        consumer.consumer_apply_changes(incremental),
        Err(OperationError::ReplDomainLevelUnsatisfiable)
    ));
    let refresh = supplier.supplier_provide_refresh().unwrap();
    assert!(matches!(
        consumer.consumer_apply_refresh(refresh),
        Err(OperationError::ReplDomainLevelUnsatisfiable)
    ));
    assert_eq!(consumer.consumer_get_state().unwrap(), original_cursor);
    assert!(consumer.domain_schema_manifest().unwrap().is_none());
    assert_eq!(consumer.get_domain_version(), DOMAIN_LEVEL_1_12);
    consumer
        .internal_apply_domain_migration(DOMAIN_TGT_LEVEL)
        .unwrap();
    consumer.commit().unwrap();

    let mut consumer = server_b.write(ct).await.unwrap();
    repl_incremental(&mut supplier, &mut consumer);
    assert_eq!(
        consumer.domain_schema_manifest().unwrap(),
        supplier.domain_schema_manifest().unwrap()
    );
    consumer.commit().unwrap();
}

#[qs_pair_test]
async fn test_repl_refresh_basic(server_a: &QueryServer, server_b: &QueryServer) {
    // Rebuild / refresh the content of server a with the content from b.

    // To ensure we have a spectrum of content, we do some setup here such as creating
    // tombstones.

    let mut server_a_txn = server_a.write(duration_from_epoch_now()).await.unwrap();

    let mut server_b_txn = server_b.read().await.unwrap();

    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn)
        .and_then(|_| server_a_txn.commit())
        .is_ok());

    // Verify the content of server_a and server_b are identical.
    let mut server_a_txn = server_a.read().await.unwrap();

    let domain_entry_a = server_a_txn
        .internal_search_uuid(UUID_DOMAIN_INFO)
        .expect("Failed to access domain info");

    let domain_entry_b = server_b_txn
        .internal_search_uuid(UUID_DOMAIN_INFO)
        .expect("Failed to access domain info");

    // Same d_vers / domain info.
    assert_eq!(domain_entry_a, domain_entry_b);

    trace!(
        "domain_changestate a {:#?}",
        domain_entry_a.get_changestate()
    );
    trace!(
        "domain_changestate b {:#?}",
        domain_entry_b.get_changestate()
    );

    // Compare that their change states are identical too.
    assert_eq!(
        domain_entry_a.get_changestate(),
        domain_entry_b.get_changestate()
    );

    // There is some metadata here we should also consider testing such as key
    // reloads? These are done at the IDM level, but this is QS level, so do we need to change
    // these tests? Or should they be separate repl tests later?
    assert_eq!(*server_a_txn.d_info, *server_b_txn.d_info);

    // Now assert everything else in the db matches.

    let entries_a = server_a_txn
        .internal_search(filter_all!(f_pres(Attribute::Class)))
        .map(|ents| {
            ents.into_iter()
                .map(|e| (e.get_uuid(), e))
                .collect::<BTreeMap<_, _>>()
        })
        .expect("Failed to access all entries");

    let entries_b = server_a_txn
        .internal_search(filter_all!(f_pres(Attribute::Class)))
        .map(|ents| {
            ents.into_iter()
                .map(|e| (e.get_uuid(), e))
                .collect::<BTreeMap<_, _>>()
        })
        .expect("Failed to access all entries");

    // Basically do a select * then put into btreemaps and compare them all.

    // Need to have the same length!
    assert_eq!(entries_a.len(), entries_b.len());

    // We don't use the uuid-keys here since these are compared internally, they are
    // just to sort the two sets.
    std::iter::zip(entries_a.values(), entries_b.values()).for_each(|(ent_a, ent_b)| {
        assert_eq!(ent_a, ent_b);
        assert_eq!(ent_a.get_changestate(), ent_b.get_changestate());
    });

    // Done! The entry content are identical as are their replication metadata. We are good
    // to go!

    // Both servers will be post-test validated.
}

// Test that adding an entry to one side replicates correctly.
#[qs_pair_test]
async fn test_repl_increment_basic_entry_add(server_a: &QueryServer, server_b: &QueryServer) {
    let mut server_a_txn = server_a.write(duration_from_epoch_now()).await.unwrap();

    let mut server_b_txn = server_b.read().await.unwrap();

    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn)
        .and_then(|_| server_a_txn.commit())
        .is_ok());

    //  - incremental - no changes should be present
    let mut server_a_txn = server_a.read().await.unwrap();
    let a_ruv_range = server_a_txn
        .consumer_get_state()
        .expect("Unable to access RUV range");
    // End the read.
    drop(server_a_txn);

    // Get the changes.
    let changes = server_b_txn
        .supplier_provide_changes(a_ruv_range)
        .expect("Unable to generate supplier changes");

    // Check the changes = should be empty.
    let mut server_a_txn = server_a.write(duration_from_epoch_now()).await.unwrap();

    server_a_txn
        .consumer_apply_changes(changes)
        .expect("Unable to apply changes to consumer.");

    // Do a ruv check - should still be the same.
    let a_ruv_range = server_a_txn
        .get_be_txn()
        .get_ruv()
        .current_ruv_range()
        .expect("Failed to get RUV range A");
    let b_ruv_range = server_b_txn
        .get_be_txn()
        .get_ruv()
        .current_ruv_range()
        .expect("Failed to get RUV range B");

    trace!(?a_ruv_range);
    trace!(?b_ruv_range);
    assert_eq!(a_ruv_range, b_ruv_range);

    server_a_txn.commit().expect("Failed to commit");

    drop(server_b_txn);

    // Add an entry.
    let mut server_b_txn = server_b.write(duration_from_epoch_now()).await.unwrap();
    let t_uuid = Uuid::new_v4();
    assert!(server_b_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Name, Value::new_iname("testperson1")),
            (Attribute::Uuid, Value::Uuid(t_uuid)),
            (Attribute::Description, Value::new_utf8s("testperson1")),
            (Attribute::DisplayName, Value::new_utf8s("testperson1"))
        ),])
        .is_ok());
    server_b_txn.commit().expect("Failed to commit");

    // let mut server_a_txn = server_a.write(duration_from_epoch_now()).await.unwrap();
    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    // Assert the entry is not on A.
    assert_eq!(
        server_a_txn.internal_search_uuid(t_uuid),
        Err(OperationError::NoMatchingEntries)
    );

    let a_ruv_range = server_a_txn
        .get_be_txn()
        .get_ruv()
        .current_ruv_range()
        .expect("Failed to get RUV range A");
    let b_ruv_range = server_b_txn
        .get_be_txn()
        .get_ruv()
        .current_ruv_range()
        .expect("Failed to get RUV range B");

    trace!(?a_ruv_range);
    trace!(?b_ruv_range);
    assert!(a_ruv_range != b_ruv_range);

    // Now setup the consumer state for the next incremental replication.
    let a_ruv_range = server_a_txn
        .consumer_get_state()
        .expect("Unable to access RUV range");
    // End the read.
    drop(server_a_txn);

    // Incremental.
    // Should now be on the other partner.

    // Get the changes.
    let changes = server_b_txn
        .supplier_provide_changes(a_ruv_range)
        .expect("Unable to generate supplier changes");

    // Check the changes = should be empty.
    let mut server_a_txn = server_a.write(duration_from_epoch_now()).await.unwrap();

    server_a_txn
        .consumer_apply_changes(changes)
        .expect("Unable to apply changes to consumer.");

    // RUV should be consistent again.
    let a_ruv_range = server_a_txn
        .get_be_txn()
        .get_ruv()
        .current_ruv_range()
        .expect("Failed to get RUV range A");
    let b_ruv_range = server_b_txn
        .get_be_txn()
        .get_ruv()
        .current_ruv_range()
        .expect("Failed to get RUV range B");

    trace!(?a_ruv_range);
    trace!(?b_ruv_range);
    assert_eq!(a_ruv_range, b_ruv_range);

    // Assert the entry is now present, and the same on both sides
    let e1 = server_a_txn
        .internal_search_uuid(t_uuid)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_uuid(t_uuid)
        .expect("Unable to access entry.");

    assert_eq!(e1, e2);

    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);
}

// Test that adding an entry to one side, then recycling it replicates correctly.
#[qs_pair_test]
async fn test_repl_increment_basic_entry_recycle(server_a: &QueryServer, server_b: &QueryServer) {
    let mut server_a_txn = server_a.write(duration_from_epoch_now()).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn)
        .and_then(|_| server_a_txn.commit())
        .is_ok());
    drop(server_b_txn);

    // Add an entry.
    let mut server_b_txn = server_b.write(duration_from_epoch_now()).await.unwrap();
    let t_uuid = Uuid::new_v4();
    assert!(server_b_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Name, Value::new_iname("testperson1")),
            (Attribute::Uuid, Value::Uuid(t_uuid)),
            (Attribute::Description, Value::new_utf8s("testperson1")),
            (Attribute::DisplayName, Value::new_utf8s("testperson1"))
        ),])
        .is_ok());

    // Now recycle it.
    assert!(server_b_txn.internal_delete_uuid(t_uuid).is_ok());

    server_b_txn.commit().expect("Failed to commit");

    // Assert the entry is not on A.

    let mut server_a_txn = server_a.write(duration_from_epoch_now()).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    assert_eq!(
        server_a_txn.internal_search_uuid(t_uuid),
        Err(OperationError::NoMatchingEntries)
    );

    repl_incremental(&mut server_b_txn, &mut server_a_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    assert_eq!(e1, e2);

    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);
}

// Test that adding an entry to one side, then recycling it, and tombstoning it
// replicates correctly.
#[qs_pair_test]
async fn test_repl_increment_basic_entry_tombstone(server_a: &QueryServer, server_b: &QueryServer) {
    let ct = duration_from_epoch_now();

    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn)
        .and_then(|_| server_a_txn.commit())
        .is_ok());
    drop(server_b_txn);

    // Add an entry.
    let mut server_b_txn = server_b.write(ct).await.unwrap();
    let t_uuid = Uuid::new_v4();
    assert!(server_b_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Name, Value::new_iname("testperson1")),
            (Attribute::Uuid, Value::Uuid(t_uuid)),
            (Attribute::Description, Value::new_utf8s("testperson1")),
            (Attribute::DisplayName, Value::new_utf8s("testperson1"))
        ),])
        .is_ok());

    // Now recycle it.
    assert!(server_b_txn.internal_delete_uuid(t_uuid).is_ok());
    server_b_txn.commit().expect("Failed to commit");

    // Now move past the recyclebin time.
    let ct = ct + Duration::from_secs(RECYCLEBIN_MAX_AGE + 1);

    let mut server_b_txn = server_b.write(ct).await.unwrap();
    // Clean out the recycle bin.
    assert!(server_b_txn.purge_recycled().is_ok());
    server_b_txn.commit().expect("Failed to commit");

    // Assert the entry is not on A.

    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    assert_eq!(
        server_a_txn.internal_search_uuid(t_uuid),
        Err(OperationError::NoMatchingEntries)
    );

    repl_incremental(&mut server_b_txn, &mut server_a_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    assert!(e1.attribute_equality(Attribute::Class, &EntryClass::Tombstone.into()));

    assert_eq!(e1, e2);

    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);
}

// Test that adding an entry -> tombstone then the tombstone is trimmed raises
// a replication error.
#[qs_pair_test]
async fn test_repl_increment_consumer_lagging_tombstone(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    let ct = duration_from_epoch_now();

    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn)
        .and_then(|_| server_a_txn.commit())
        .is_ok());
    drop(server_b_txn);

    // Add an entry.
    let mut server_b_txn = server_b.write(ct).await.unwrap();
    let t_uuid = Uuid::new_v4();
    assert!(server_b_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Name, Value::new_iname("testperson1")),
            (Attribute::Uuid, Value::Uuid(t_uuid)),
            (Attribute::Description, Value::new_utf8s("testperson1")),
            (Attribute::DisplayName, Value::new_utf8s("testperson1"))
        ),])
        .is_ok());

    // Now recycle it.
    assert!(server_b_txn.internal_delete_uuid(t_uuid).is_ok());
    server_b_txn.commit().expect("Failed to commit");

    // Now move past the recyclebin time.
    let ct = ct + Duration::from_secs(RECYCLEBIN_MAX_AGE + 1);

    let mut server_b_txn = server_b.write(ct).await.unwrap();
    // Clean out the recycle bin.
    assert!(server_b_txn.purge_recycled().is_ok());
    server_b_txn.commit().expect("Failed to commit");

    // Now move past the tombstone trim time.
    let ct = ct + Duration::from_secs(CHANGELOG_MAX_AGE + 1);

    let mut server_b_txn = server_b.write(ct).await.unwrap();
    // Clean out the recycle bin.
    assert!(server_b_txn.purge_tombstones().is_ok());
    server_b_txn.commit().expect("Failed to commit");

    // Assert the entry is not on A *or* B.

    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    assert_eq!(
        server_a_txn.internal_search_uuid(t_uuid),
        Err(OperationError::NoMatchingEntries)
    );
    assert_eq!(
        server_b_txn.internal_search_uuid(t_uuid),
        Err(OperationError::NoMatchingEntries)
    );

    // The ruvs must be different
    let a_ruv_range = server_a_txn
        .get_be_txn()
        .get_ruv()
        .current_ruv_range()
        .expect("Failed to get RUV range A");
    let b_ruv_range = server_b_txn
        .get_be_txn()
        .get_ruv()
        .current_ruv_range()
        .expect("Failed to get RUV range B");

    trace!(?a_ruv_range);
    trace!(?b_ruv_range);
    assert!(a_ruv_range != b_ruv_range);

    let a_ruv_range = server_a_txn
        .consumer_get_state()
        .expect("Unable to access RUV range");

    let changes = server_b_txn
        .supplier_provide_changes(a_ruv_range)
        .expect("Unable to generate supplier changes");

    assert!(matches!(changes, ReplIncrementalContext::RefreshRequired));

    let result = server_a_txn
        .consumer_apply_changes(changes)
        .expect("Unable to apply changes to consumer.");

    assert!(matches!(result, ConsumerState::RefreshRequired));

    drop(server_a_txn);
    drop(server_b_txn);
}

// Write state cases.

// Create Entry an B -> A
// Write to A
// A -> B becomes consistent.

#[qs_pair_test]
async fn test_repl_increment_basic_bidirectional_write(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    let mut server_a_txn = server_a.write(duration_from_epoch_now()).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn)
        .and_then(|_| server_a_txn.commit())
        .is_ok());
    drop(server_b_txn);

    // Add an entry.
    let mut server_b_txn = server_b.write(duration_from_epoch_now()).await.unwrap();
    let t_uuid = Uuid::new_v4();
    assert!(server_b_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Name, Value::new_iname("testperson1")),
            (Attribute::Uuid, Value::Uuid(t_uuid)),
            (Attribute::Description, Value::new_utf8s("testperson1")),
            (Attribute::DisplayName, Value::new_utf8s("testperson1"))
        ),])
        .is_ok());
    server_b_txn.commit().expect("Failed to commit");

    // Assert the entry is not on A.
    let mut server_a_txn = server_a.write(duration_from_epoch_now()).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    assert_eq!(
        server_a_txn.internal_search_uuid(t_uuid),
        Err(OperationError::NoMatchingEntries)
    );

    //               from               to
    repl_incremental(&mut server_b_txn, &mut server_a_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    assert_eq!(e1, e2);

    // Now perform a write on A
    assert!(server_a_txn
        .internal_modify_uuid(t_uuid, &ModifyList::new_purge(Attribute::Description))
        .is_ok());

    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);

    // Incremental repl in the reverse direction.
    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(duration_from_epoch_now()).await.unwrap();

    //               from               to
    repl_incremental(&mut server_a_txn, &mut server_b_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    // They are consistent again.
    assert_eq!(e1, e2);
    assert!(e1.get_ava_set(Attribute::Description).is_none());

    server_b_txn.commit().expect("Failed to commit");
    drop(server_a_txn);
}

// Create Entry on A
// Delete an attr of the entry on A
// Should send the empty attr + changestate state to B

#[qs_pair_test]
async fn test_repl_increment_basic_deleted_attr(server_a: &QueryServer, server_b: &QueryServer) {
    let mut server_a_txn = server_a.write(duration_from_epoch_now()).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn)
        .and_then(|_| server_a_txn.commit())
        .is_ok());
    drop(server_b_txn);

    // Add an entry.
    let mut server_a_txn = server_a.write(duration_from_epoch_now()).await.unwrap();
    let t_uuid = Uuid::new_v4();
    assert!(server_a_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Name, Value::new_iname("testperson1")),
            (Attribute::Uuid, Value::Uuid(t_uuid)),
            (Attribute::Description, Value::new_utf8s("testperson1")),
            (Attribute::DisplayName, Value::new_utf8s("testperson1"))
        ),])
        .is_ok());
    server_a_txn.commit().expect("Failed to commit");

    // Delete an attribute so that the changestate doesn't reflect it's
    // presence
    let mut server_a_txn = server_a.write(duration_from_epoch_now()).await.unwrap();
    assert!(server_a_txn
        .internal_modify_uuid(t_uuid, &ModifyList::new_purge(Attribute::Description))
        .is_ok());
    server_a_txn.commit().expect("Failed to commit");

    // Incremental repl in the reverse direction.
    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(duration_from_epoch_now()).await.unwrap();

    //               from               to
    repl_incremental(&mut server_a_txn, &mut server_b_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    // They are consistent again.
    assert!(e1.get_ava_set(Attribute::Description).is_none());
    assert_eq!(e1, e2);

    let e1_cs = e1.get_changestate();
    let e2_cs = e2.get_changestate();
    assert_eq!(e1_cs, e2_cs);
    assert!(e1_cs.get_attr_cid(&Attribute::Description).is_some());

    server_b_txn.commit().expect("Failed to commit");
    drop(server_a_txn);
}

// Create Entry on A -> B
// Write to both
// B -> A and A -> B become consistent.

#[qs_pair_test]
async fn test_repl_increment_simultaneous_bidirectional_write(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    let mut server_a_txn = server_a.write(duration_from_epoch_now()).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn)
        .and_then(|_| server_a_txn.commit())
        .is_ok());
    drop(server_b_txn);

    // Add an entry.
    let mut server_b_txn = server_b.write(duration_from_epoch_now()).await.unwrap();
    let t_uuid = Uuid::new_v4();
    assert!(server_b_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Name, Value::new_iname("testperson1")),
            (Attribute::Uuid, Value::Uuid(t_uuid)),
            (Attribute::Description, Value::new_utf8s("testperson1")),
            (Attribute::DisplayName, Value::new_utf8s("testperson1"))
        ),])
        .is_ok());
    server_b_txn.commit().expect("Failed to commit");

    // Assert the entry is not on A.
    let mut server_a_txn = server_a.write(duration_from_epoch_now()).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    assert_eq!(
        server_a_txn.internal_search_uuid(t_uuid),
        Err(OperationError::NoMatchingEntries)
    );

    //               from               to
    repl_incremental(&mut server_b_txn, &mut server_a_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    assert_eq!(e1, e2);

    // Now perform a write on A
    assert!(server_a_txn
        .internal_modify_uuid(
            t_uuid,
            &ModifyList::new_purge_and_set(Attribute::Description, Value::new_utf8s("repl_test"))
        )
        .is_ok());

    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);

    // Also write to B.
    let mut server_b_txn = server_b.write(duration_from_epoch_now()).await.unwrap();
    assert!(server_b_txn
        .internal_modify_uuid(
            t_uuid,
            &ModifyList::new_purge_and_set(Attribute::DisplayName, Value::new_utf8s("repl_test"))
        )
        .is_ok());

    server_b_txn.commit().expect("Failed to commit");

    // Incremental repl in the both directions.
    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(duration_from_epoch_now()).await.unwrap();
    //               from               to
    repl_incremental(&mut server_a_txn, &mut server_b_txn);
    server_b_txn.commit().expect("Failed to commit");
    drop(server_a_txn);

    let mut server_a_txn = server_a.write(duration_from_epoch_now()).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();
    //               from               to
    repl_incremental(&mut server_b_txn, &mut server_a_txn);
    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);

    // Validate they are the same again.
    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    // They are consistent again.
    assert_eq!(e1, e2);
    assert_eq!(
        e1.get_ava_single_utf8(Attribute::Description),
        Some("repl_test")
    );
    assert_eq!(
        e1.get_ava_single_utf8(Attribute::DisplayName),
        Some("repl_test")
    );
}

// Create entry on A -> B
// Recycle
// Recycle propagates from A -> B
// TS on B
// B -> A TS

#[qs_pair_test]
async fn test_repl_increment_basic_bidirectional_lifecycle(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    let ct = duration_from_epoch_now();

    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn)
        .and_then(|_| server_a_txn.commit())
        .is_ok());
    drop(server_b_txn);

    // Add an entry.
    let mut server_b_txn = server_b.write(ct).await.unwrap();
    let t_uuid = Uuid::new_v4();
    assert!(server_b_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Name, Value::new_iname("testperson1")),
            (Attribute::Uuid, Value::Uuid(t_uuid)),
            (Attribute::Description, Value::new_utf8s("testperson1")),
            (Attribute::DisplayName, Value::new_utf8s("testperson1"))
        ),])
        .is_ok());
    server_b_txn.commit().expect("Failed to commit");

    // Assert the entry is not on A.
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    assert_eq!(
        server_a_txn.internal_search_uuid(t_uuid),
        Err(OperationError::NoMatchingEntries)
    );

    //               from               to
    repl_incremental(&mut server_b_txn, &mut server_a_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    assert_eq!(e1, e2);

    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);

    // Delete on A
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    assert!(server_a_txn.internal_delete_uuid(t_uuid).is_ok());
    server_a_txn.commit().expect("Failed to commit");

    // Repl A -> B
    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(ct).await.unwrap();

    repl_incremental(&mut server_a_txn, &mut server_b_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    // They are consistent again.
    assert_eq!(e1, e2);
    assert!(e1.attribute_equality(Attribute::Class, &EntryClass::Recycled.into()));

    server_b_txn.commit().expect("Failed to commit");
    drop(server_a_txn);

    // At an earlier time make a change on A.
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    assert!(server_a_txn.internal_revive_uuid(t_uuid).is_ok());
    server_a_txn.commit().expect("Failed to commit");

    // Now move past the recyclebin time.
    let ct = ct + Duration::from_secs(RECYCLEBIN_MAX_AGE + 1);

    // Now TS on B.
    let mut server_b_txn = server_b.write(ct).await.unwrap();
    assert!(server_b_txn.purge_recycled().is_ok());
    server_b_txn.commit().expect("Failed to commit");

    // Repl A -> B - B will silently reject the update due to the TS state on B.
    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(ct).await.unwrap();

    repl_incremental(&mut server_a_txn, &mut server_b_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    // They are NOT consistent.
    assert!(e1 != e2);
    // E1 from A is NOT a tombstone ... yet.
    assert!(!e1.attribute_equality(Attribute::Class, &EntryClass::Tombstone.into()));
    // E2 from B is a tombstone!
    assert!(e2.attribute_equality(Attribute::Class, &EntryClass::Tombstone.into()));

    server_b_txn.commit().expect("Failed to commit");
    drop(server_a_txn);

    // Repl B -> A - will have a TS at the end.
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    repl_incremental(&mut server_b_txn, &mut server_a_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    // Ts on both.
    assert!(e1.attribute_equality(Attribute::Class, &EntryClass::Tombstone.into()));
    assert_eq!(e1, e2);

    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);
}

// Create entry on A -> B
// Recycle on Both A/B
// Recycle propagates from A -> B, B -> A, keep latest.
// We already know the recycle -> ts state is good from other tests.

#[qs_pair_test]
async fn test_repl_increment_basic_bidirectional_recycle(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    let ct = duration_from_epoch_now();

    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn)
        .and_then(|_| server_a_txn.commit())
        .is_ok());
    drop(server_b_txn);

    // Add an entry.
    let mut server_b_txn = server_b.write(ct).await.unwrap();
    let t_uuid = Uuid::new_v4();
    assert!(server_b_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Name, Value::new_iname("testperson1")),
            (Attribute::Uuid, Value::Uuid(t_uuid)),
            (Attribute::Description, Value::new_utf8s("testperson1")),
            (Attribute::DisplayName, Value::new_utf8s("testperson1"))
        ),])
        .is_ok());
    server_b_txn.commit().expect("Failed to commit");

    // Assert the entry is not on A.
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    //               from               to
    repl_incremental(&mut server_b_txn, &mut server_a_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    assert_eq!(e1, e2);

    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);

    // On both servers, at separate timestamps, run the recycle.
    let ct = ct + Duration::from_secs(1);
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    assert!(server_a_txn.internal_delete_uuid(t_uuid).is_ok());
    server_a_txn.commit().expect("Failed to commit");

    let ct = ct + Duration::from_secs(2);
    let mut server_b_txn = server_b.write(ct).await.unwrap();
    assert!(server_b_txn.internal_delete_uuid(t_uuid).is_ok());
    server_b_txn.commit().expect("Failed to commit");

    // Send server a -> b - ignored.
    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(ct).await.unwrap();

    repl_incremental(&mut server_a_txn, &mut server_b_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    server_b_txn.commit().expect("Failed to commit");
    drop(server_a_txn);

    // They are equal, but their CL states are not. e2 should have been
    // retained due to being the latest!
    assert_eq!(e1, e2);
    assert!(e1.attribute_equality(Attribute::Class, &EntryClass::Recycled.into()));

    // Remember entry comparison doesn't compare last_mod_cid.
    assert!(e1.get_last_changed() < e2.get_last_changed());

    let e1_cs = e1.get_changestate();
    let e2_cs = e2.get_changestate();

    let valid = match (e1_cs.current(), e2_cs.current()) {
        (
            State::Live {
                at: _,
                changes: changes_left,
            },
            State::Live {
                at: _,
                changes: changes_right,
            },
        ) => match (
            changes_left.get(&Attribute::Class),
            changes_right.get(&Attribute::Class),
        ) {
            (Some(cid_left), Some(cid_right)) => cid_left < cid_right,
            _ => false,
        },
        _ => false,
    };
    assert!(valid);

    // Now go the other way. They'll be equal again.
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    repl_incremental(&mut server_b_txn, &mut server_a_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    assert_eq!(e1, e2);

    let e1_cs = e1.get_changestate();
    let e2_cs = e2.get_changestate();
    assert_eq!(e1_cs, e2_cs);

    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);
}

// Create + recycle entry on B -> A
// TS on Both,
// TS resolves to lowest AT.

#[qs_pair_test]
async fn test_repl_increment_basic_bidirectional_tombstone(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    let ct = duration_from_epoch_now();

    let mut server_b_txn = server_b.write(ct).await.unwrap();
    let t_uuid = Uuid::new_v4();
    assert!(server_b_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Name, Value::new_iname("testperson1")),
            (Attribute::Uuid, Value::Uuid(t_uuid)),
            (Attribute::Description, Value::new_utf8s("testperson1")),
            (Attribute::DisplayName, Value::new_utf8s("testperson1"))
        ),])
        .is_ok());
    // And then recycle it.
    assert!(server_b_txn.internal_delete_uuid(t_uuid).is_ok());
    server_b_txn.commit().expect("Failed to commit");

    // Now setup repl
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn).is_ok());

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    assert_eq!(e1, e2);

    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);

    // Now on both servers, perform a recycle -> ts at different times.
    let ct = ct + Duration::from_secs(RECYCLEBIN_MAX_AGE + 1);
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    assert!(server_a_txn.purge_recycled().is_ok());
    server_a_txn.commit().expect("Failed to commit");

    let ct = ct + Duration::from_secs(1);
    let mut server_b_txn = server_b.write(ct).await.unwrap();
    assert!(server_b_txn.purge_recycled().is_ok());
    server_b_txn.commit().expect("Failed to commit");

    // Now do B -> A - no change on A as it's TS was earlier.
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    repl_incremental(&mut server_b_txn, &mut server_a_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    assert!(e1.attribute_equality(Attribute::Class, &EntryClass::Tombstone.into()));
    assert!(e2.attribute_equality(Attribute::Class, &EntryClass::Tombstone.into()));
    trace!("{:?}", e1.get_last_changed());
    trace!("{:?}", e2.get_last_changed());
    assert!(e1.get_last_changed() < e2.get_last_changed());

    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);

    // A -> B - B should now have the A TS time.
    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(duration_from_epoch_now()).await.unwrap();

    repl_incremental(&mut server_a_txn, &mut server_b_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    assert!(e1.attribute_equality(Attribute::Class, &EntryClass::Tombstone.into()));
    assert!(e2.attribute_equality(Attribute::Class, &EntryClass::Tombstone.into()));
    assert_eq!(e1.get_last_changed(), e2.get_last_changed());

    server_b_txn.commit().expect("Failed to commit");
    drop(server_a_txn);
}

// conflict cases.

// both add entry with same uuid - only one can win!
#[qs_pair_test]
async fn test_repl_increment_creation_uuid_conflict(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    let ct = duration_from_epoch_now();
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn).is_ok());

    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);

    // Now create the same entry on both servers.
    let t_uuid = Uuid::new_v4();
    let e_init = entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (Attribute::Class, EntryClass::Account.to_value()),
        (Attribute::Class, EntryClass::Person.to_value()),
        (Attribute::Name, Value::new_iname("testperson1")),
        (Attribute::Uuid, Value::Uuid(t_uuid)),
        (Attribute::Description, Value::new_utf8s("testperson1")),
        (Attribute::DisplayName, Value::new_utf8s("testperson1"))
    );

    let mut server_b_txn = server_b.write(ct).await.unwrap();
    assert!(server_b_txn.internal_create(vec![e_init.clone(),]).is_ok());
    server_b_txn.commit().expect("Failed to commit");

    // Get a new time.
    let ct = duration_from_epoch_now();
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    assert!(server_a_txn.internal_create(vec![e_init.clone(),]).is_ok());
    server_a_txn.commit().expect("Failed to commit");

    // Replicate A to B. B should ignore.
    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(duration_from_epoch_now()).await.unwrap();

    trace!("========================================");
    repl_incremental(&mut server_a_txn, &mut server_b_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    let e1_acc = server_a_txn
        .internal_search_all_uuid(UUID_IDM_ALL_ACCOUNTS)
        .expect("Unable to access new entry.");
    let e2_acc = server_b_txn
        .internal_search_all_uuid(UUID_IDM_ALL_ACCOUNTS)
        .expect("Unable to access entry.");

    trace!("TESTMARKER 0");
    trace!(?e1);
    trace!(?e2);
    trace!(?e1_acc);
    trace!(?e2_acc);

    trace!("{:?}", e1.get_last_changed());
    trace!("{:?}", e2.get_last_changed());
    // e2 from b will be smaller as it's the older entry.
    assert!(e1.get_last_changed() > e2.get_last_changed());

    // Check that no conflict entries exist yet.
    let cnf_a = server_a_txn
        .internal_search_conflict_uuid(t_uuid)
        .expect("Unable to conflict entries.");
    assert!(cnf_a.is_empty());
    let cnf_b = server_b_txn
        .internal_search_conflict_uuid(t_uuid)
        .expect("Unable to conflict entries.");
    assert!(cnf_b.is_empty());

    server_b_txn.commit().expect("Failed to commit");
    drop(server_a_txn);

    // Replicate B to A. A should replace with B, and create the
    // conflict entry as it's the origin of the conflict.
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    trace!("========================================");
    repl_incremental(&mut server_b_txn, &mut server_a_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    let e1_acc = server_a_txn
        .internal_search_all_uuid(UUID_IDM_ALL_ACCOUNTS)
        .expect("Unable to access new entry.");
    let e2_acc = server_b_txn
        .internal_search_all_uuid(UUID_IDM_ALL_ACCOUNTS)
        .expect("Unable to access entry.");

    trace!("TESTMARKER 1");
    trace!(?e1);
    trace!(?e2);
    trace!(?e1_acc);
    trace!(?e2_acc);

    assert_eq!(e1.get_last_changed(), e2.get_last_changed());

    let cnf_a = server_a_txn
        .internal_search_conflict_uuid(t_uuid)
        .expect("Unable to conflict entries.")
        // Should be a vec.
        .pop()
        .expect("No conflict entries present");
    assert_eq!(
        cnf_a.get_ava_single_iname(Attribute::Name),
        Some("testperson1")
    );

    let cnf_b = server_b_txn
        .internal_search_conflict_uuid(t_uuid)
        .expect("Unable to conflict entries.");
    assert!(cnf_b.is_empty());

    trace!("TESTMARKER 2");
    trace!(?cnf_a);
    trace!(?cnf_b);

    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);

    // At this point server a now has the conflict entry, and we have to confirm
    // it can be sent to b.

    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(duration_from_epoch_now()).await.unwrap();

    trace!("========================================");
    repl_incremental(&mut server_a_txn, &mut server_b_txn);

    // Now the repl should have caused the conflict to be on both sides.
    let cnf_a = server_a_txn
        .internal_search_conflict_uuid(t_uuid)
        .expect("Unable to conflict entries.")
        // Should be a vec.
        .pop()
        .expect("No conflict entries present");

    let cnf_b = server_b_txn
        .internal_search_conflict_uuid(t_uuid)
        .expect("Unable to conflict entries.")
        // Should be a vec.
        .pop()
        .expect("No conflict entries present");

    trace!("TESTMARKER 3");
    trace!(?cnf_a);
    trace!(?cnf_b);

    assert_eq!(cnf_a.get_last_changed(), cnf_b.get_last_changed());

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    let e1_acc = server_a_txn
        .internal_search_all_uuid(UUID_IDM_ALL_ACCOUNTS)
        .expect("Unable to access new entry.");
    let e2_acc = server_b_txn
        .internal_search_all_uuid(UUID_IDM_ALL_ACCOUNTS)
        .expect("Unable to access entry.");

    trace!("TESTMARKER 4");
    trace!(?e1);
    trace!(?e2);
    trace!(?e1_acc);
    trace!(?e2_acc);

    server_b_txn.commit().expect("Failed to commit");
    drop(server_a_txn);
}

// both add entry with same uuid, but one becomes ts - ts always wins.
#[qs_pair_test]
async fn test_repl_increment_create_tombstone_uuid_conflict(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    let ct = duration_from_epoch_now();
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn).is_ok());

    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);

    // Now create the same entry on both servers.
    let t_uuid = Uuid::new_v4();
    let e_init = entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (Attribute::Class, EntryClass::Account.to_value()),
        (Attribute::Class, EntryClass::Person.to_value()),
        (Attribute::Name, Value::new_iname("testperson1")),
        (Attribute::Uuid, Value::Uuid(t_uuid)),
        (Attribute::Description, Value::new_utf8s("testperson1")),
        (Attribute::DisplayName, Value::new_utf8s("testperson1"))
    );

    let mut server_b_txn = server_b.write(ct).await.unwrap();
    assert!(server_b_txn.internal_create(vec![e_init.clone(),]).is_ok());
    server_b_txn.commit().expect("Failed to commit");

    // Since A was added second, this should normal be the entry that loses in the
    // conflict resolve case, but here because it's tombstoned, we actually see it
    // persist

    // Get a new time.
    let ct = duration_from_epoch_now();
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    assert!(server_a_txn.internal_create(vec![e_init.clone(),]).is_ok());
    // Immediately send it to the shadow realm
    assert!(server_a_txn.internal_delete_uuid(t_uuid).is_ok());
    server_a_txn.commit().expect("Failed to commit");

    // Tombstone the entry.
    let ct = ct + Duration::from_secs(RECYCLEBIN_MAX_AGE + 1);
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    assert!(server_a_txn.purge_recycled().is_ok());
    server_a_txn.commit().expect("Failed to commit");

    // Do B -> A - no change on A. Normally this would create the conflict
    // on A since it's the origin, but here since it's a TS it now takes
    // precedence.
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    trace!("========================================");
    repl_incremental(&mut server_b_txn, &mut server_a_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");
    assert!(e1 != e2);
    // E1 from A is a ts
    assert!(e1.attribute_equality(Attribute::Class, &EntryClass::Tombstone.into()));
    // E2 from B is not a TS
    assert!(!e2.attribute_equality(Attribute::Class, &EntryClass::Tombstone.into()));

    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);

    // Now A -> B - this should cause B to become a TS even though it's AT is
    // earlier.
    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(duration_from_epoch_now()).await.unwrap();

    trace!("========================================");
    repl_incremental(&mut server_a_txn, &mut server_b_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");
    assert_eq!(e1, e2);
    assert!(e1.attribute_equality(Attribute::Class, &EntryClass::Tombstone.into()));

    server_b_txn.commit().expect("Failed to commit");
    drop(server_a_txn);
}

// both add entry with same uuid, both become ts - merge, take lowest AT.
#[qs_pair_test]
async fn test_repl_increment_create_tombstone_conflict(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    let ct = duration_from_epoch_now();
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn).is_ok());

    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);

    // Now create the same entry on both servers.
    let t_uuid = Uuid::new_v4();
    let e_init = entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (Attribute::Class, EntryClass::Account.to_value()),
        (Attribute::Class, EntryClass::Person.to_value()),
        (Attribute::Name, Value::new_iname("testperson1")),
        (Attribute::Uuid, Value::Uuid(t_uuid)),
        (Attribute::Description, Value::new_utf8s("testperson1")),
        (Attribute::DisplayName, Value::new_utf8s("testperson1"))
    );

    let mut server_b_txn = server_b.write(ct).await.unwrap();
    assert!(server_b_txn.internal_create(vec![e_init.clone(),]).is_ok());
    // Immediately send it to the shadow realm
    assert!(server_b_txn.internal_delete_uuid(t_uuid).is_ok());
    server_b_txn.commit().expect("Failed to commit");

    // Get a new time.
    let ct = ct + Duration::from_secs(1);
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    assert!(server_a_txn.internal_create(vec![e_init.clone(),]).is_ok());
    // Immediately send it to the shadow realm
    assert!(server_a_txn.internal_delete_uuid(t_uuid).is_ok());
    server_a_txn.commit().expect("Failed to commit");

    // Tombstone on both sides.
    let ct = ct + Duration::from_secs(RECYCLEBIN_MAX_AGE + 1);
    let mut server_b_txn = server_b.write(ct).await.unwrap();
    assert!(server_b_txn.purge_recycled().is_ok());
    server_b_txn.commit().expect("Failed to commit");

    let ct = ct + Duration::from_secs(1);
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    assert!(server_a_txn.purge_recycled().is_ok());
    server_a_txn.commit().expect("Failed to commit");

    // Since B was tombstoned first, it is the tombstone that should persist.

    // This means A -> B - no change on B, it's the persisting tombstone.
    let ct = ct + Duration::from_secs(1);
    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(ct).await.unwrap();

    trace!("========================================");
    repl_incremental(&mut server_a_txn, &mut server_b_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    assert!(e1.get_last_changed() > e2.get_last_changed());
    // Yet, they are both TS. Curious.
    assert!(e1.attribute_equality(Attribute::Class, &EntryClass::Tombstone.into()));
    assert!(e2.attribute_equality(Attribute::Class, &EntryClass::Tombstone.into()));

    server_b_txn.commit().expect("Failed to commit");
    drop(server_a_txn);

    // B -> A - A should now have the lower AT reflected.
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    trace!("========================================");
    repl_incremental(&mut server_b_txn, &mut server_a_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    assert_eq!(e1, e2);
    assert!(e1.attribute_equality(Attribute::Class, &EntryClass::Tombstone.into()));

    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);
}

// Test schema conflict state - add attr A on one side, and then remove the supporting
// class on the other. On repl both sides move to conflict.
#[qs_pair_test]
async fn test_repl_increment_schema_conflict(server_a: &QueryServer, server_b: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn).is_ok());

    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);

    // Setup the entry we plan to break.
    let mut server_b_txn = server_b.write(ct).await.unwrap();
    let t_uuid = Uuid::new_v4();
    assert!(server_b_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Name, Value::new_iname("testperson1")),
            (Attribute::Uuid, Value::Uuid(t_uuid)),
            (Attribute::Description, Value::new_utf8s("testperson1")),
            (Attribute::DisplayName, Value::new_utf8s("testperson1"))
        ),])
        .is_ok());
    server_b_txn.commit().expect("Failed to commit");

    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    trace!("========================================");
    repl_incremental(&mut server_b_txn, &mut server_a_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    assert_eq!(e1, e2);

    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);

    // Now at this point we need to write to both sides. The order *does* matter
    // here because we need the displayname write to happen *after* the purge
    // on the B node.

    // This is a really rare/wild change to swap an object out to a group but it
    // works well for our test here.
    let ct = ct + Duration::from_secs(1);
    let mut server_b_txn = server_b.write(ct).await.unwrap();
    let modlist = ModifyList::new_list(vec![
        Modify::Removed(Attribute::Class, EntryClass::Person.into()),
        Modify::Removed(Attribute::Class, EntryClass::Account.into()),
        Modify::Present(Attribute::Class, EntryClass::Group.into()),
        Modify::Purged(Attribute::NameHistory),
        Modify::Purged(Attribute::DisplayName),
    ]);
    assert!(server_b_txn.internal_modify_uuid(t_uuid, &modlist).is_ok());
    server_b_txn.commit().expect("Failed to commit");

    // On A we'll change the displayname which is predicated on being a person still
    let ct = ct + Duration::from_secs(1);
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    assert!(server_a_txn
        .internal_modify_uuid(
            t_uuid,
            &ModifyList::new_purge_and_set(
                Attribute::DisplayName,
                Value::Utf8("Updated displayname".to_string())
            )
        )
        .is_ok());
    server_a_txn.commit().expect("Failed to commit");

    // Now we have to replicate again. It shouldn't matter *which* direction we go first
    // because *both* should end in the conflict state.
    //
    // B -> A
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    trace!("========================================");
    repl_incremental(&mut server_b_txn, &mut server_a_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access new entry.");

    trace!(?e1);

    assert!(e1.attribute_equality(Attribute::Class, &EntryClass::Conflict.into()));

    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);

    // A -> B
    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(duration_from_epoch_now()).await.unwrap();

    trace!("========================================");
    repl_incremental(&mut server_a_txn, &mut server_b_txn);

    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    assert!(e2.attribute_equality(Attribute::Class, &EntryClass::Conflict.into()));

    server_b_txn.commit().expect("Failed to commit");
    drop(server_a_txn);
}

// Test RUV content when a server's changes have been trimmed out and are not present
// in a refresh. This is not about tombstones, this is about attribute state.
#[qs_pair_test]
async fn test_repl_increment_consumer_lagging_attributes(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    let ct = duration_from_epoch_now();

    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn)
        .and_then(|_| server_a_txn.commit())
        .is_ok());
    drop(server_b_txn);

    // Add an entry.
    let mut server_b_txn = server_b.write(ct).await.unwrap();
    let t_uuid = Uuid::new_v4();
    assert!(server_b_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Name, Value::new_iname("testperson1")),
            (Attribute::Uuid, Value::Uuid(t_uuid)),
            (Attribute::Description, Value::new_utf8s("testperson1")),
            (Attribute::DisplayName, Value::new_utf8s("testperson1"))
        ),])
        .is_ok());

    server_b_txn.commit().expect("Failed to commit");

    // Now setup bidirectional replication. We only need to trigger B -> A
    // here because that's all that has changes.
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    trace!("========================================");
    repl_incremental(&mut server_b_txn, &mut server_a_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    assert_eq!(e1, e2);

    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);

    // Okay, now we do a change on B and then we'll push time ahead of changelog
    // ruv trim. This should mean that the indexes to find those changes are lost.
    let ct = ct + Duration::from_secs(1);
    let mut server_b_txn = server_b.write(ct).await.unwrap();
    assert!(server_b_txn
        .internal_modify_uuid(
            t_uuid,
            &ModifyList::new_purge_and_set(
                Attribute::DisplayName,
                Value::Utf8("Updated displayname".to_string())
            )
        )
        .is_ok());
    server_b_txn.commit().expect("Failed to commit");

    // Now we advance the time.
    let ct = ct + Duration::from_secs(CHANGELOG_MAX_AGE + 1);

    // And setup the ruv trim. This is triggered by purge/reap tombstones.
    let mut server_b_txn = server_b.write(ct).await.unwrap();
    assert!(server_b_txn.purge_tombstones().is_ok());
    server_b_txn.commit().expect("Failed to commit");

    // Okay, ready to go. When we do A -> B or B -> A we should get appropriate
    // errors regarding the delay state.
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    let a_ruv_range = server_a_txn
        .consumer_get_state()
        .expect("Unable to access RUV range");

    let changes = server_b_txn
        .supplier_provide_changes(a_ruv_range)
        .expect("Unable to generate supplier changes");

    assert!(matches!(changes, ReplIncrementalContext::RefreshRequired));

    let result = server_a_txn
        .consumer_apply_changes(changes)
        .expect("Unable to apply changes to consumer.");

    assert!(matches!(result, ConsumerState::RefreshRequired));

    drop(server_a_txn);
    drop(server_b_txn);

    // Reverse it!
    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(ct).await.unwrap();

    let b_ruv_range = server_b_txn
        .consumer_get_state()
        .expect("Unable to access RUV range");

    let changes = server_a_txn
        .supplier_provide_changes(b_ruv_range)
        .expect("Unable to generate supplier changes");

    assert!(matches!(changes, ReplIncrementalContext::UnwillingToSupply));

    let before = server_b_txn.consumer_get_state().unwrap();
    let result = server_b_txn
        .consumer_apply_changes(changes)
        .expect("Unable to apply changes to consumer.");

    assert!(matches!(result, ConsumerState::UnwillingToSupply));
    assert_eq!(server_b_txn.consumer_get_state().unwrap(), before);

    drop(server_a_txn);
    drop(server_b_txn);
}

async fn create_group_batch(server: &QueryServer, now: Duration) -> (Uuid, Uuid, Cid) {
    let mut tx = server.write(now).await.unwrap();
    let group = |id, name| {
        entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Uuid, Value::Uuid(id)),
            (Attribute::Name, Value::new_iname(name))
        )
    };
    let first = Uuid::new_v4();
    let second = Uuid::new_v4();
    let creation = *tx.get_cid();
    tx.internal_create(vec![group(first, "first"), group(second, "second")])
        .unwrap();
    tx.commit().unwrap();
    (first, second, creation)
}

/// A single entry still carries attribute CIDs from its creation. Applying an
/// unrelated edit must not republish a trimmed CID for only part of that batch.
#[qs_pair_test]
async fn test_repl_increment_preserves_trimmed_batch(a: &QueryServer, b: &QueryServer) {
    let now = duration_from_epoch_now();
    let (first, second, creation) = create_group_batch(a, now).await;

    let later = now + Duration::from_secs(CHANGELOG_MAX_AGE + 1);
    let mut tx = a.write(later).await.unwrap();
    tx.purge_tombstones().unwrap();
    tx.commit().unwrap();
    let mut source = a.read().await.unwrap();
    assert!(!source
        .get_be_txn()
        .get_ruv()
        .ruv_snapshot()
        .contains_key(&creation));
    let refresh = source.supplier_provide_refresh().unwrap();
    drop(source);

    let mut tx = b.write(later).await.unwrap();
    tx.consumer_apply_refresh(refresh).unwrap();
    tx.commit().unwrap();
    let mut tx = b.write(later).await.unwrap();
    tx.internal_modify_uuid(
        first,
        &ModifyList::new_purge_and_set(Attribute::Description, Value::new_utf8s("edited")),
    )
    .unwrap();
    let edit = *tx.get_cid();
    tx.commit().unwrap();

    let mut tx = a.write(later).await.unwrap();
    let mut source = b.read().await.unwrap();
    repl_incremental(&mut source, &mut tx);
    tx.commit().unwrap();
    let mut replica = a.read().await.unwrap();
    for id in [first, second] {
        assert_eq!(
            replica.internal_search_uuid(id).unwrap(),
            source.internal_search_uuid(id).unwrap()
        );
    }
    let ruv = replica.get_be_txn().get_ruv().ruv_snapshot();
    assert_eq!(ruv.get(&edit).unwrap().len(), 1);
    assert!(!ruv.contains_key(&creation));
}

/// B no longer has a range for A. A will supply from zero, but only the
/// anchors it retains can identify complete batches.
async fn replay_after_trim(a: &QueryServer, b: &QueryServer, trim_supplier: bool) {
    let now = duration_from_epoch_now();
    let (first, second, creation) = create_group_batch(a, now).await;
    let mut tx = b.write(now).await.unwrap();
    repl_initialise(&mut a.read().await.unwrap(), &mut tx).unwrap();
    tx.commit().unwrap();

    // Keep one recent point of overlap from B while A's old range expires on B.
    let overlap = now + Duration::from_secs(2);
    let mut tx = b.write(overlap).await.unwrap();
    tx.internal_modify_uuid(
        first,
        &ModifyList::new_purge_and_set(Attribute::Description, Value::new_utf8s("first edit")),
    )
    .unwrap();
    tx.commit().unwrap();
    let mut tx = a.write(overlap).await.unwrap();
    repl_incremental(&mut b.read().await.unwrap(), &mut tx);
    tx.commit().unwrap();
    let later = now + Duration::from_secs(CHANGELOG_MAX_AGE + 1);
    let mut tx = b.write(later).await.unwrap();
    tx.purge_tombstones().unwrap();
    tx.commit().unwrap();

    if trim_supplier {
        let mut tx = a.write(later).await.unwrap();
        tx.purge_tombstones().unwrap();
        tx.commit().unwrap();
    }
    let mut tx = a.write(later).await.unwrap();
    tx.internal_modify_uuid(
        second,
        &ModifyList::new_purge_and_set(Attribute::Description, Value::new_utf8s("second edit")),
    )
    .unwrap();
    tx.commit().unwrap();
    let mut tx = b.write(later).await.unwrap();
    assert!(!tx
        .get_be_txn()
        .get_ruv()
        .ruv_snapshot()
        .contains_key(&creation));
    repl_incremental(&mut a.read().await.unwrap(), &mut tx);
    tx.commit().unwrap();
    let mut replica = b.read().await.unwrap();
    let first_id = replica.internal_search_uuid(first).unwrap().get_id();
    let second_entry = replica.internal_search_uuid(second).unwrap();
    assert!(second_entry.attribute_equality(
        Attribute::Description,
        &PartialValue::new_utf8s("second edit")
    ));
    let ruv = replica.get_be_txn().get_ruv().ruv_snapshot();
    if trim_supplier {
        assert!(!ruv.contains_key(&creation));
    } else {
        let batch = ruv.get(&creation).unwrap();
        assert!(batch.contains(first_id));
        assert!(batch.contains(second_entry.get_id()));
    }
}

#[qs_pair_test]
async fn test_repl_increment_reindexes_replayed_batch(a: &QueryServer, b: &QueryServer) {
    replay_after_trim(a, b, false).await;
}

#[qs_pair_test]
async fn test_repl_increment_omits_trimmed_batch_on_replay(a: &QueryServer, b: &QueryServer) {
    replay_after_trim(a, b, true).await;
}

// Test two synchronised nodes where no changes occurred in a TS/RUV window.
#[qs_pair_test]
async fn test_repl_increment_consumer_ruv_trim_past_valid(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    let ct = duration_from_epoch_now();

    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn)
        .and_then(|_| server_a_txn.commit())
        .is_ok());
    drop(server_b_txn);

    // Add an entry. We need at least one change on B, else it won't have anything
    // to ship in it's RUV to A.
    let ct = duration_from_epoch_now();
    let mut server_b_txn = server_b.write(ct).await.unwrap();
    let t_uuid = Uuid::new_v4();
    assert!(server_b_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Name, Value::new_iname("testperson1")),
            (Attribute::Uuid, Value::Uuid(t_uuid)),
            (Attribute::Description, Value::new_utf8s("testperson1")),
            (Attribute::DisplayName, Value::new_utf8s("testperson1"))
        ),])
        .is_ok());

    server_b_txn.commit().expect("Failed to commit");

    // Now setup bidirectional replication. We only need to trigger B -> A
    // here because that's all that has changes.
    let ct = duration_from_epoch_now();
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    trace!("========================================");
    repl_incremental(&mut server_b_txn, &mut server_a_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    assert_eq!(e1, e2);

    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);

    // Everything is consistent!

    // Compare RUV's

    // Push time ahead past a changelog max age.
    let ct = ct + Duration::from_secs(CHANGELOG_MAX_AGE * 4);

    // And setup the ruv trim. This is triggered by purge/reap tombstones.
    // Apply this to both nodes so that they shift their RUV states.
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    assert!(server_a_txn.purge_tombstones().is_ok());
    server_a_txn.commit().expect("Failed to commit");

    let mut server_b_txn = server_b.write(ct).await.unwrap();
    assert!(server_b_txn.purge_tombstones().is_ok());
    server_b_txn.commit().expect("Failed to commit");

    // At this point, purge_tombstones now writes an anchor cid to the RUV, which means
    // both servers will detect the deception and error.

    // Now check incremental in both directions. Should show *no* changes
    // needed (rather than an error/lagging).
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    let a_ruv_range = server_a_txn
        .consumer_get_state()
        .expect("Unable to access RUV range");

    trace!(?a_ruv_range);

    let changes = server_b_txn
        .supplier_provide_changes(a_ruv_range)
        .expect("Unable to generate supplier changes");

    trace!(?changes);

    assert!(matches!(changes, ReplIncrementalContext::UnwillingToSupply));

    let before = server_a_txn.consumer_get_state().unwrap();
    let result = server_a_txn
        .consumer_apply_changes(changes)
        .expect("Unable to apply changes to consumer.");

    assert!(matches!(result, ConsumerState::UnwillingToSupply));
    assert_eq!(server_a_txn.consumer_get_state().unwrap(), before);

    drop(server_a_txn);
    drop(server_b_txn);

    // Reverse it!
    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(ct).await.unwrap();

    let b_ruv_range = server_b_txn
        .consumer_get_state()
        .expect("Unable to access RUV range");

    trace!(?b_ruv_range);

    let changes = server_a_txn
        .supplier_provide_changes(b_ruv_range)
        .expect("Unable to generate supplier changes");

    trace!(?changes);

    assert!(matches!(changes, ReplIncrementalContext::UnwillingToSupply));

    let before = server_b_txn.consumer_get_state().unwrap();
    let result = server_b_txn
        .consumer_apply_changes(changes)
        .expect("Unable to apply changes to consumer.");

    assert!(matches!(result, ConsumerState::UnwillingToSupply));
    assert_eq!(server_b_txn.consumer_get_state().unwrap(), before);

    drop(server_a_txn);
    drop(server_b_txn);
}

// Test two synchronised nodes where changes are not occurring - this situation would previously
// cause issues because when a change did occur, the ruv would "jump" ahead and cause desyncs.w
#[qs_pair_test]
async fn test_repl_increment_consumer_ruv_trim_idle_servers(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    let ct = duration_from_epoch_now();
    let changelog_quarter_life = Duration::from_secs(CHANGELOG_MAX_AGE / 4);
    let one_second = Duration::from_secs(1);

    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn)
        .and_then(|_| server_a_txn.commit())
        .is_ok());
    drop(server_b_txn);

    // Add an entry. We need at least one change on B, else it won't have anything
    // to ship in it's RUV to A.
    let ct = ct + one_second;
    let mut server_b_txn = server_b.write(ct).await.unwrap();
    let t_uuid = Uuid::new_v4();
    assert!(server_b_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Name, Value::new_iname("testperson1")),
            (Attribute::Uuid, Value::Uuid(t_uuid)),
            (Attribute::Description, Value::new_utf8s("testperson1")),
            (Attribute::DisplayName, Value::new_utf8s("testperson1"))
        ),])
        .is_ok());

    server_b_txn.commit().expect("Failed to commit");

    // Now setup bidirectional replication. We only need to trigger B -> A
    // here because that's all that has changes.
    let ct = ct + one_second;
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    trace!("========================================");
    repl_incremental(&mut server_b_txn, &mut server_a_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    assert_eq!(e1, e2);

    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);

    // Everything is consistent!
    let mut ct = ct;

    // We now loop periodically, and everything should stay in sync.
    for i in 0..8 {
        trace!("========================================");
        trace!("repl iteration {}", i);
        // Purge tombstones.
        let mut server_a_txn = server_a.write(ct).await.unwrap();
        assert!(server_a_txn.purge_tombstones().is_ok());
        server_a_txn.commit().expect("Failed to commit");

        ct += one_second;

        let mut server_b_txn = server_b.write(ct).await.unwrap();
        assert!(server_b_txn.purge_tombstones().is_ok());
        server_b_txn.commit().expect("Failed to commit");

        ct += one_second;

        // Now check incremental in both directions. Should show *no* changes
        // needed (rather than an error/lagging).
        let mut server_a_txn = server_a.write(ct).await.unwrap();
        let mut server_b_txn = server_b.read().await.unwrap();

        let a_ruv_range = server_a_txn
            .consumer_get_state()
            .expect("Unable to access RUV range");

        trace!(?a_ruv_range);

        let changes = server_b_txn
            .supplier_provide_changes(a_ruv_range)
            .expect("Unable to generate supplier changes");

        assert!(matches!(changes, ReplIncrementalContext::V1(_)));

        let result = server_a_txn
            .consumer_apply_changes(changes)
            .expect("Unable to apply changes to consumer.");

        assert!(matches!(result, ConsumerState::Ok));

        server_a_txn.commit().expect("Failed to commit");
        drop(server_b_txn);

        ct += one_second;

        // Reverse it!
        let mut server_a_txn = server_a.read().await.unwrap();
        let mut server_b_txn = server_b.write(ct).await.unwrap();

        let b_ruv_range = server_b_txn
            .consumer_get_state()
            .expect("Unable to access RUV range");

        trace!(?b_ruv_range);

        let changes = server_a_txn
            .supplier_provide_changes(b_ruv_range)
            .expect("Unable to generate supplier changes");

        assert!(matches!(changes, ReplIncrementalContext::V1(_)));

        let result = server_b_txn
            .consumer_apply_changes(changes)
            .expect("Unable to apply changes to consumer.");

        assert!(matches!(result, ConsumerState::Ok));

        drop(server_a_txn);
        server_b_txn.commit().expect("Failed to commit");

        ct += changelog_quarter_life;
    }

    // Done!
}

// Test change of a domain name over incremental.
#[qs_pair_test]
async fn test_repl_increment_domain_rename(server_a: &QueryServer, server_b: &QueryServer) {
    let ct = duration_from_epoch_now();

    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn)
        .and_then(|_| server_a_txn.commit())
        .is_ok());
    drop(server_b_txn);

    // Rename the domain. We do this on server_a.
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    assert!(server_a_txn
        .danger_domain_rename("new.example.com")
        .and_then(|_| server_a_txn.commit())
        .is_ok());

    // Add an entry to server_b. This should have it's spn regenerated after
    // the domain rename is replicated.
    // - satisfies:
    // Test domain rename where the receiver of the rename has added entries, and
    // they need spn regen to stabilise.

    let mut server_b_txn = server_b.write(duration_from_epoch_now()).await.unwrap();
    let t_uuid = Uuid::new_v4();
    assert!(server_b_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Name, Value::new_iname("testperson1")),
            (Attribute::Uuid, Value::Uuid(t_uuid)),
            (Attribute::Description, Value::new_utf8s("testperson1")),
            (Attribute::DisplayName, Value::new_utf8s("testperson1"))
        ),])
        .is_ok());
    server_b_txn.commit().expect("Failed to commit");

    // Now replicate from a to b. This will be fun won't it.
    // This means A -> B - no change on B, it's the persisting tombstone.
    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(duration_from_epoch_now()).await.unwrap();

    trace!("========================================");
    repl_incremental(&mut server_a_txn, &mut server_b_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(UUID_DOMAIN_INFO)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(UUID_DOMAIN_INFO)
        .expect("Unable to access entry.");

    assert_eq!(e1, e2);

    let e1_cs = e1.get_changestate();
    let e2_cs = e2.get_changestate();
    assert_eq!(e1_cs, e2_cs);

    // Check that an existing user was updated properly.
    let e1 = server_a_txn
        .internal_search_all_uuid(UUID_ADMIN)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(UUID_ADMIN)
        .expect("Unable to access entry.");

    let vx1 = e1.get_ava_single(Attribute::Spn).expect("spn not present");
    let ex1 = Value::new_spn_str("admin", "new.example.com");
    assert_eq!(vx1, ex1);

    trace!(?e1);
    trace!(?e2);
    assert_eq!(e1, e2);

    // Due to the domain rename, the spn regens on everything. This only occurs
    // once per-replica, and is not unlimited.
    let e1_cs = e1.get_changestate();
    let e2_cs = e2.get_changestate();

    trace!(?e1_cs);
    trace!(?e2_cs);
    assert!(e1_cs != e2_cs);

    // Check that the user on server_b had it's spn regenerated too.
    assert_eq!(
        server_a_txn.internal_search_uuid(t_uuid),
        Err(OperationError::NoMatchingEntries)
    );

    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    let vx2 = e2.get_ava_single(Attribute::Spn).expect("spn not present");
    let ex2 = Value::new_spn_str("testperson1", "new.example.com");
    assert_eq!(vx2, ex2);

    server_b_txn.commit().expect("Failed to commit");
    drop(server_a_txn);

    // Now we have to check a bunch of things are correct after the domain
    // rename has completed. Generally this is that the spn is now correct and
    // our other configs have reloaded.
    //
    // Possible to check the webauthn rp_id?

    let mut server_a_txn = server_a.write(duration_from_epoch_now()).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    trace!("========================================");
    //               from               to
    repl_incremental(&mut server_b_txn, &mut server_a_txn);

    // Check the admin is now in sync
    let e1 = server_a_txn
        .internal_search_all_uuid(UUID_ADMIN)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(UUID_ADMIN)
        .expect("get_ava_single(spn).");

    let vx1 = e1.get_ava_single(Attribute::Spn).expect("spn not present");
    let ex1 = Value::new_spn_str("admin", "new.example.com");
    assert_eq!(vx1, ex1);
    assert_eq!(e1, e2);

    let e1_cs = e1.get_changestate();
    let e2_cs = e2.get_changestate();
    assert_eq!(e1_cs, e2_cs);

    // Check the test person is back over and now in sync.
    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    let vx2 = e2.get_ava_single(Attribute::Spn).expect("spn not present");
    let ex2 = Value::new_spn_str("testperson1", "new.example.com");
    assert_eq!(vx2, ex2);
    assert_eq!(e1, e2);

    let e1_cs = e1.get_changestate();
    let e2_cs = e2.get_changestate();
    assert_eq!(e1_cs, e2_cs);

    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);
}

/*
// NOTE: This is commented out so that when we add custom attributes we can modify and re-use this test

// Test schema addition / change over incremental.
#[qs_pair_test]
async fn test_repl_increment_schema_dynamic(server_a: &QueryServer, server_b: &QueryServer) {
    let ct = duration_from_epoch_now();

    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn)
        .and_then(|_| server_a_txn.commit())
        .is_ok());
    drop(server_b_txn);

    let mut server_a_txn = server_a.write(ct).await.unwrap();
    // Add a new schema entry/item.
    let s_uuid = Uuid::new_v4();
    assert!(server_a_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::ClassType.to_value()),
            (Attribute::ClassName, EntryClass::TestClass.to_value()),
            (Attribute::Uuid, Value::Uuid(s_uuid)),
            (Attribute::Description, Value::new_utf8s("Test Class")),
            (Attribute::May, Value::from(Attribute::Name))
        )])
        .is_ok());
    // Schema doesn't take effect til after a commit.
    server_a_txn.commit().expect("Failed to commit");

    // Now use the new schema in an entry.
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let t_uuid = Uuid::new_v4();
    assert!(server_a_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::TestClass.to_value()),
            (Attribute::Uuid, Value::Uuid(t_uuid))
        )])
        .is_ok());

    server_a_txn.commit().expect("Failed to commit");

    // Now replicate from A to B. B should not only get the new schema,
    // but should accept the entry that was created.

    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(ct).await.unwrap();

    trace!("========================================");
    repl_incremental(&mut server_a_txn, &mut server_b_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(s_uuid)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(s_uuid)
        .expect("Unable to access entry.");

    assert_eq!(e1, e2);

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    assert_eq!(e1, e2);

    server_b_txn.commit().expect("Failed to commit");
    drop(server_a_txn);
}
*/

// Test memberof over replication boundaries.
#[qs_pair_test]
async fn test_repl_increment_memberof_basic(server_a: &QueryServer, server_b: &QueryServer) {
    let ct = duration_from_epoch_now();

    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn)
        .and_then(|_| server_a_txn.commit())
        .is_ok());
    drop(server_b_txn);

    // Since memberof isn't replicated, we have to check that when a group with
    // a member is sent over, it's re-calced on the other side.

    let mut server_a_txn = server_a.write(duration_from_epoch_now()).await.unwrap();
    let t_uuid = Uuid::new_v4();
    assert!(server_a_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Name, Value::new_iname("testperson1")),
            (Attribute::Uuid, Value::Uuid(t_uuid)),
            (Attribute::Description, Value::new_utf8s("testperson1")),
            (Attribute::DisplayName, Value::new_utf8s("testperson1"))
        ),])
        .is_ok());

    let g_uuid = Uuid::new_v4();
    assert!(server_a_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Name, Value::new_iname("testgroup1")),
            (Attribute::Uuid, Value::Uuid(g_uuid)),
            (Attribute::Member, Value::ReferN(t_uuid))
        ),])
        .is_ok());

    server_a_txn.commit().expect("Failed to commit");

    // Now replicated A -> B

    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(ct).await.unwrap();

    trace!("========================================");
    repl_incremental(&mut server_a_txn, &mut server_b_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(g_uuid)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(g_uuid)
        .expect("Unable to access entry.");

    assert_eq!(e1, e2);

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    assert_eq!(e1, e2);
    assert!(e1.attribute_equality(Attribute::MemberOf, &PartialValue::Refer(g_uuid)));
    // We should also check dyngroups too here :)
    assert!(e1.attribute_equality(
        Attribute::MemberOf,
        &PartialValue::Refer(UUID_IDM_ALL_ACCOUNTS)
    ));

    server_b_txn.commit().expect("Failed to commit");
    drop(server_a_txn);
}

fn dynamic_group_filter(member_display_name: &str) -> Value {
    Value::JsonFilt(ProtoFilter::Eq(
        Attribute::DisplayName.to_string(),
        member_display_name.to_string(),
    ))
}

fn dynamic_group_entry(group: Uuid, name: &str, filter: Value) -> Entry<EntryInit, EntryNew> {
    let mut entry = entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (Attribute::Class, EntryClass::Group.to_value()),
        (Attribute::Class, EntryClass::DynGroup.to_value()),
        (Attribute::Name, Value::new_iname(name)),
        (Attribute::Uuid, Value::Uuid(group))
    );
    entry.add_ava(Attribute::DynGroupFilter, filter);
    entry
}

fn dynamic_group_person_entry(person: Uuid, name: &str) -> Entry<EntryInit, EntryNew> {
    entry_init!(
        (Attribute::Uuid, Value::Uuid(person)),
        (Attribute::Class, EntryClass::Person.to_value()),
        (Attribute::Class, EntryClass::Account.to_value()),
        (Attribute::Name, Value::new_iname(name)),
        (Attribute::DisplayName, Value::new_utf8s(name))
    )
}

fn assert_dynamic_group_membership(
    txn: &mut QueryServerReadTransaction<'_>,
    group: Uuid,
    member_uuid: Uuid,
    member: bool,
) {
    let group_entry = txn.internal_search_uuid(group).unwrap();
    assert_eq!(
        group_entry.attribute_equality(Attribute::DynMember, &PartialValue::Refer(member_uuid)),
        member,
        "dynamic group {group} forward membership for {member_uuid}"
    );
    let member_entry = txn.internal_search_uuid(member_uuid).unwrap();
    for attribute in [Attribute::DirectMemberOf, Attribute::MemberOf] {
        assert_eq!(
            member_entry.attribute_equality(attribute.clone(), &PartialValue::Refer(group)),
            member,
            "dynamic group {group} reverse membership for {member_uuid} via {attribute}"
        );
    }
}

#[qs_pair_test]
async fn test_repl_increment_dyngroup_create(supplier: &QueryServer, consumer: &QueryServer) {
    let existing_group = Uuid::new_v4();
    let new_group = Uuid::new_v4();
    let edited_person = Uuid::new_v4();
    let unchanged_person = Uuid::new_v4();
    let mut writer = supplier.write(duration_from_epoch_now()).await.unwrap();
    writer
        .internal_create(vec![
            dynamic_group_person_entry(edited_person, "repl-old-name"),
            dynamic_group_person_entry(unchanged_person, "repl-new-name"),
            dynamic_group_entry(
                existing_group,
                "repl-existing-group",
                dynamic_group_filter("repl-old-name"),
            ),
        ])
        .unwrap();
    writer.commit().unwrap();

    let mut replica = consumer.write(duration_from_epoch_now()).await.unwrap();
    repl_initialise(&mut supplier.read().await.unwrap(), &mut replica).unwrap();
    replica.commit().unwrap();
    assert_dynamic_group_membership(
        &mut consumer.read().await.unwrap(),
        existing_group,
        edited_person,
        true,
    );

    // The display name edit affects both the new and existing definitions.
    let mut writer = supplier.write(duration_from_epoch_now()).await.unwrap();
    writer
        .internal_create(vec![dynamic_group_entry(
            new_group,
            "repl-new-group",
            dynamic_group_filter("repl-new-name"),
        )])
        .unwrap();
    writer
        .internal_modify_uuid(
            edited_person,
            &ModifyList::new_purge_and_set(
                Attribute::DisplayName,
                Value::new_utf8s("repl-new-name"),
            ),
        )
        .unwrap();
    writer.commit().unwrap();

    let mut reader = supplier.read().await.unwrap();
    assert_dynamic_group_membership(&mut reader, new_group, edited_person, true);
    assert_dynamic_group_membership(&mut reader, new_group, unchanged_person, true);
    assert_dynamic_group_membership(&mut reader, existing_group, edited_person, false);

    let mut replica = consumer.write(duration_from_epoch_now()).await.unwrap();
    let changes = reader
        .supplier_provide_changes(replica.consumer_get_state().unwrap())
        .unwrap();
    let ReplIncrementalContext::V1(mut data) = changes else {
        panic!("expected incremental entries");
    };
    // Place the new definition first so that mismatched pre and post pairs
    // would hide the person's old display name from the cached group.
    data.entries.sort_by_key(|entry| entry.uuid != new_group);
    let supplied_uuids: Vec<_> = data.entries.iter().map(|entry| entry.uuid).collect();
    assert_eq!(supplied_uuids, [new_group, edited_person]);
    let state = replica
        .consumer_apply_changes(ReplIncrementalContext::V1(data))
        .expect("Unable to apply changes to consumer");
    assert!(matches!(state, ConsumerState::Ok));
    replica.commit().unwrap();
    drop(reader);

    let mut replica_reader = consumer.read().await.unwrap();
    assert_dynamic_group_membership(&mut replica_reader, new_group, edited_person, true);
    assert_dynamic_group_membership(&mut replica_reader, new_group, unchanged_person, true);
    assert_dynamic_group_membership(&mut replica_reader, existing_group, edited_person, false);
    drop(replica_reader);

    // A subsequent person-only update must use the newly cached filter.
    let mut writer = supplier.write(duration_from_epoch_now()).await.unwrap();
    writer
        .internal_modify_uuid(
            edited_person,
            &ModifyList::new_purge_and_set(
                Attribute::DisplayName,
                Value::new_utf8s("repl-old-name"),
            ),
        )
        .unwrap();
    writer.commit().unwrap();

    let mut replica = consumer.write(duration_from_epoch_now()).await.unwrap();
    repl_incremental(&mut supplier.read().await.unwrap(), &mut replica);
    replica.commit().unwrap();

    let mut replica_reader = consumer.read().await.unwrap();
    assert_dynamic_group_membership(&mut replica_reader, new_group, edited_person, false);
    assert_dynamic_group_membership(&mut replica_reader, new_group, unchanged_person, true);
    assert_dynamic_group_membership(&mut replica_reader, existing_group, edited_person, true);
}

const REFINT_STATIC_GROUP_NAME: &str = "repl-refint-static";

fn refint_dynamic_group(group: Uuid, name: &str, has_members: bool) -> Entry<EntryInit, EntryNew> {
    let member_present = ProtoFilter::Pres(Attribute::Member.to_string());
    let member_filter = if has_members {
        member_present
    } else {
        ProtoFilter::AndNot(Box::new(member_present))
    };
    dynamic_group_entry(
        group,
        name,
        Value::JsonFilt(ProtoFilter::And(vec![
            ProtoFilter::Eq(
                Attribute::Name.to_string(),
                REFINT_STATIC_GROUP_NAME.to_string(),
            ),
            member_filter,
        ])),
    )
}

async fn initialise_dyngroup_refint(
    supplier: &QueryServer,
    consumer: &QueryServer,
    mut entries: Vec<Entry<EntryInit, EntryNew>>,
) -> (Uuid, Uuid) {
    let person = Uuid::new_v4();
    let static_group = Uuid::new_v4();
    entries.extend([
        dynamic_group_person_entry(person, "repl-refint-person"),
        entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Name, Value::new_iname(REFINT_STATIC_GROUP_NAME)),
            (Attribute::Uuid, Value::Uuid(static_group))
        ),
    ]);
    let mut writer = supplier.write(duration_from_epoch_now()).await.unwrap();
    writer.internal_create(entries).unwrap();
    writer.commit().unwrap();

    let mut replica = consumer.write(duration_from_epoch_now()).await.unwrap();
    repl_initialise(&mut supplier.read().await.unwrap(), &mut replica).unwrap();
    replica.commit().unwrap();
    (person, static_group)
}

#[qs_pair_test]
async fn test_repl_increment_dyngroup_create_after_refint(
    supplier: &QueryServer,
    consumer: &QueryServer,
) {
    let dynamic_group = Uuid::new_v4();
    let cached_group = Uuid::new_v4();
    let (person, static_group) = initialise_dyngroup_refint(
        supplier,
        consumer,
        vec![refint_dynamic_group(
            cached_group,
            "repl-refint-cached",
            true,
        )],
    )
    .await;

    let mut replica = consumer.write(duration_from_epoch_now()).await.unwrap();
    replica.internal_delete_uuid(person).unwrap();
    replica.commit().unwrap();

    // The supplier still sees the person, but the consumer must remove the new reference.
    let mut writer = supplier.write(duration_from_epoch_now()).await.unwrap();
    writer
        .internal_modify_uuid(
            static_group,
            &ModifyList::new_purge_and_set(Attribute::Member, Value::ReferN(person)),
        )
        .unwrap();
    writer
        .internal_create(vec![refint_dynamic_group(
            dynamic_group,
            "repl-refint-dynamic",
            true,
        )])
        .unwrap();
    writer.commit().unwrap();

    let mut reader = supplier.read().await.unwrap();
    assert_dynamic_group_membership(&mut reader, dynamic_group, static_group, true);
    assert_dynamic_group_membership(&mut reader, cached_group, static_group, true);
    let mut replica = consumer.write(duration_from_epoch_now()).await.unwrap();
    repl_incremental_test_entries(&mut reader, &mut replica, &[static_group, dynamic_group]);
    replica.commit().unwrap();

    let mut replica_reader = consumer.read().await.unwrap();
    let entry = replica_reader.internal_search_uuid(static_group).unwrap();
    assert!(entry.get_ava_set(Attribute::Member).is_none());
    assert_dynamic_group_membership(&mut replica_reader, dynamic_group, static_group, false);
    assert_dynamic_group_membership(&mut replica_reader, cached_group, static_group, false);
}

fn repl_incremental_test_entries(
    supplier: &mut QueryServerReadTransaction<'_>,
    consumer: &mut QueryServerWriteTransaction<'_>,
    expected: &[Uuid],
) {
    let changes = supplier
        .supplier_provide_changes(consumer.consumer_get_state().unwrap())
        .unwrap();
    let ReplIncrementalContext::V1(data) = &changes else {
        panic!("expected incremental entries");
    };
    // Recycling a person can also send updates for built-in dynamic groups.
    let supplied_uuids: BTreeSet<_> = data
        .entries
        .iter()
        .map(|entry| entry.uuid)
        .filter(|uuid| *uuid >= DYNAMIC_RANGE_MINIMUM_UUID)
        .collect();
    assert_eq!(supplied_uuids, expected.iter().copied().collect());
    let state = consumer.consumer_apply_changes(changes).unwrap();
    assert!(matches!(state, ConsumerState::Ok));
}

#[qs_pair_test]
async fn test_repl_increment_dyngroup_cached_after_refint(
    supplier: &QueryServer,
    consumer: &QueryServer,
) {
    let cached_group = Uuid::new_v4();
    let (person, static_group) = initialise_dyngroup_refint(
        supplier,
        consumer,
        vec![refint_dynamic_group(
            cached_group,
            "repl-refint-cached",
            true,
        )],
    )
    .await;
    assert_dynamic_group_membership(
        &mut consumer.read().await.unwrap(),
        cached_group,
        static_group,
        false,
    );

    let mut replica = consumer.write(duration_from_epoch_now()).await.unwrap();
    replica.internal_delete_uuid(person).unwrap();
    replica.commit().unwrap();

    // Only the supplier still sees the person and matches the static group.
    let mut writer = supplier.write(duration_from_epoch_now()).await.unwrap();
    writer
        .internal_modify_uuid(
            static_group,
            &ModifyList::new_purge_and_set(Attribute::Member, Value::ReferN(person)),
        )
        .unwrap();
    writer.commit().unwrap();

    let mut reader = supplier.read().await.unwrap();
    assert_dynamic_group_membership(&mut reader, cached_group, static_group, true);
    let mut replica = consumer.write(duration_from_epoch_now()).await.unwrap();
    repl_incremental_test_entries(&mut reader, &mut replica, &[static_group]);
    replica.commit().unwrap();

    let mut replica_reader = consumer.read().await.unwrap();
    let entry = replica_reader.internal_search_uuid(static_group).unwrap();
    assert!(entry.get_ava_set(Attribute::Member).is_none());
    assert_dynamic_group_membership(&mut replica_reader, cached_group, static_group, false);
}

#[qs_pair_test]
async fn test_repl_increment_dyngroup_cached_after_refint_side_effect(
    supplier: &QueryServer,
    consumer: &QueryServer,
) {
    let cached_group = Uuid::new_v4();
    let empty_group = Uuid::new_v4();
    let (person, static_group) = initialise_dyngroup_refint(
        supplier,
        consumer,
        vec![
            refint_dynamic_group(cached_group, "repl-refint-cached", true),
            refint_dynamic_group(empty_group, "repl-refint-empty", false),
        ],
    )
    .await;

    // The reference exists only on the consumer. The supplier has no group
    // change to send when it recycles the person.
    let mut replica = consumer.write(duration_from_epoch_now()).await.unwrap();
    replica
        .internal_modify_uuid(
            static_group,
            &ModifyList::new_purge_and_set(Attribute::Member, Value::ReferN(person)),
        )
        .unwrap();
    replica.commit().unwrap();
    let mut replica_reader = consumer.read().await.unwrap();
    assert_dynamic_group_membership(&mut replica_reader, cached_group, static_group, true);
    assert_dynamic_group_membership(&mut replica_reader, empty_group, static_group, false);
    drop(replica_reader);

    let mut writer = supplier.write(duration_from_epoch_now()).await.unwrap();
    writer.internal_delete_uuid(person).unwrap();
    writer.commit().unwrap();

    let mut replica = consumer.write(duration_from_epoch_now()).await.unwrap();
    repl_incremental_test_entries(&mut supplier.read().await.unwrap(), &mut replica, &[person]);
    replica.commit().unwrap();

    let mut replica_reader = consumer.read().await.unwrap();
    assert!(matches!(
        replica_reader.internal_search_uuid(person),
        Err(OperationError::NoMatchingEntries)
    ));
    let entry = replica_reader.internal_search_uuid(static_group).unwrap();
    assert!(entry.get_ava_set(Attribute::Member).is_none());
    assert_dynamic_group_membership(&mut replica_reader, cached_group, static_group, false);
    assert_dynamic_group_membership(&mut replica_reader, empty_group, static_group, true);
}

#[qs_pair_test]
async fn test_repl_increment_dyngroup_filter_update(
    supplier: &QueryServer,
    consumer: &QueryServer,
) {
    let group = Uuid::new_v4();
    let former_member = Uuid::new_v4();
    let new_member = Uuid::new_v4();
    let mut writer = supplier.write(duration_from_epoch_now()).await.unwrap();
    writer
        .internal_create(vec![
            dynamic_group_person_entry(former_member, "repl-former-member"),
            dynamic_group_person_entry(new_member, "repl-new-member"),
            dynamic_group_entry(
                group,
                "repl-dynamic-group",
                dynamic_group_filter("repl-former-member"),
            ),
        ])
        .unwrap();
    writer.commit().unwrap();

    let mut replica = consumer.write(duration_from_epoch_now()).await.unwrap();
    repl_initialise(&mut supplier.read().await.unwrap(), &mut replica).unwrap();
    replica.commit().unwrap();
    let mut replica_reader = consumer.read().await.unwrap();
    assert_dynamic_group_membership(&mut replica_reader, group, former_member, true);
    assert_dynamic_group_membership(&mut replica_reader, group, new_member, false);
    drop(replica_reader);

    // Change the existing definition so one person leaves and another joins.
    let mut writer = supplier.write(duration_from_epoch_now()).await.unwrap();
    writer
        .internal_modify_uuid(
            group,
            &ModifyList::new_purge_and_set(
                Attribute::DynGroupFilter,
                dynamic_group_filter("repl-new-member"),
            ),
        )
        .unwrap();
    writer.commit().unwrap();

    let mut reader = supplier.read().await.unwrap();
    assert_dynamic_group_membership(&mut reader, group, former_member, false);
    assert_dynamic_group_membership(&mut reader, group, new_member, true);
    let mut replica = consumer.write(duration_from_epoch_now()).await.unwrap();
    repl_incremental(&mut reader, &mut replica);
    replica.commit().unwrap();

    let mut replica_reader = consumer.read().await.unwrap();
    assert_dynamic_group_membership(&mut replica_reader, group, former_member, false);
    assert_dynamic_group_membership(&mut replica_reader, group, new_member, true);
}

// Test when a group has a member A, and then the group is conflicted, that when
// group is moved to conflict the memberShip of A is removed. The conflict must be
// a non group, or a group that doesn't have the member A.
#[qs_pair_test]
async fn test_repl_increment_memberof_conflict(server_a: &QueryServer, server_b: &QueryServer) {
    let ct = duration_from_epoch_now();

    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn)
        .and_then(|_| server_a_txn.commit())
        .is_ok());
    drop(server_b_txn);

    // First, we need to create a group on b that will conflict. This needs to be
    // at a time point earlier than A.
    let mut server_b_txn = server_b.write(ct).await.unwrap();
    let g_uuid = Uuid::new_v4();

    assert!(server_b_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Name, Value::new_iname("testgroup_conflict")),
            (Attribute::Uuid, Value::Uuid(g_uuid))
        ),])
        .is_ok());

    server_b_txn.commit().expect("Failed to commit");

    // Advance the clock so that A's operation is later than B
    let ct = ct + Duration::from_secs(1);
    // Now on a, use the same uuid, make the user and a group as it's member.
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let t_uuid = Uuid::new_v4();
    assert!(server_a_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Name, Value::new_iname("testperson1")),
            (Attribute::Uuid, Value::Uuid(t_uuid)),
            (Attribute::Description, Value::new_utf8s("testperson1")),
            (Attribute::DisplayName, Value::new_utf8s("testperson1"))
        ),])
        .is_ok());

    assert!(server_a_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Name, Value::new_iname("testgroup1")),
            // This UUID is what will conflict
            (Attribute::Uuid, Value::Uuid(g_uuid)),
            (Attribute::Member, Value::ReferN(t_uuid))
        ),])
        .is_ok());

    server_a_txn.commit().expect("Failed to commit");

    // Now do A -> B. B should show that the second group was a conflict and
    // the membership drops.
    let ct = ct + Duration::from_secs(1);
    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(ct).await.unwrap();

    trace!("========================================");
    repl_incremental(&mut server_a_txn, &mut server_b_txn);

    let e = server_b_txn
        .internal_search_all_uuid(g_uuid)
        .expect("Unable to access entry.");
    assert!(!e.attribute_equality(Attribute::Member, &PartialValue::Refer(t_uuid)));
    assert!(e.attribute_equality(
        Attribute::Name,
        &PartialValue::new_iname("testgroup_conflict")
    ));

    let e = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");
    assert!(!e.attribute_equality(Attribute::MemberOf, &PartialValue::Refer(g_uuid)));

    server_b_txn.commit().expect("Failed to commit");
    drop(server_a_txn);

    // Now B -> A. A will now reflect the conflict as well, causing the local group on A
    // to become a conflict, and the group from B will take over. This causes the membership
    // on test user to be dropped.
    let ct = ct + Duration::from_secs(1);
    let mut server_b_txn = server_b.read().await.unwrap();
    let mut server_a_txn = server_a.write(ct).await.unwrap();

    trace!("========================================");
    repl_incremental(&mut server_b_txn, &mut server_a_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(g_uuid)
        .expect("Unable to access entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(g_uuid)
        .expect("Unable to access entry.");

    assert_eq!(e1, e2);
    assert!(!e1.attribute_equality(Attribute::Member, &PartialValue::Refer(t_uuid)));
    assert!(e1.attribute_equality(
        Attribute::Name,
        &PartialValue::new_iname("testgroup_conflict")
    ));

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    assert_eq!(e1, e2);
    assert!(!e1.attribute_equality(Attribute::MemberOf, &PartialValue::Refer(g_uuid)));

    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);
}

// Ref int deletes references when tombstone is replicated over. May need consumer
// to have some extra groups that need cleanup
#[qs_pair_test]
async fn test_repl_increment_refint_tombstone(server_a: &QueryServer, server_b: &QueryServer) {
    let ct = duration_from_epoch_now();

    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn)
        .and_then(|_| server_a_txn.commit())
        .is_ok());
    drop(server_b_txn);

    // Create a person / group on a. Don't add membership yet.
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let t_uuid = Uuid::new_v4();
    assert!(server_a_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Name, Value::new_iname("testperson1")),
            (Attribute::Uuid, Value::Uuid(t_uuid)),
            (Attribute::Description, Value::new_utf8s("testperson1")),
            (Attribute::DisplayName, Value::new_utf8s("testperson1"))
        ),])
        .is_ok());

    let g_uuid = Uuid::new_v4();
    assert!(server_a_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Name, Value::new_iname("testgroup1")),
            (Attribute::Uuid, Value::Uuid(g_uuid)) // Don't add the membership yet!
                                                   // (Attribute::Member, Value::Refer(t_uuid))
        ),])
        .is_ok());

    server_a_txn.commit().expect("Failed to commit");

    // A -> B repl.
    let ct = duration_from_epoch_now();
    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(ct).await.unwrap();

    trace!("========================================");
    repl_incremental(&mut server_a_txn, &mut server_b_txn);

    server_b_txn.commit().expect("Failed to commit");
    drop(server_a_txn);

    // On B, delete the person.
    let ct = duration_from_epoch_now();
    let mut server_b_txn = server_b.write(ct).await.unwrap();
    assert!(server_b_txn.internal_delete_uuid(t_uuid).is_ok());
    server_b_txn.commit().expect("Failed to commit");

    // On A, add person to group.
    let ct = duration_from_epoch_now();
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    assert!(server_a_txn
        .internal_modify_uuid(
            g_uuid,
            &ModifyList::new_purge_and_set(Attribute::Member, Value::ReferN(t_uuid))
        )
        .is_ok());
    server_a_txn.commit().expect("Failed to commit");

    // A -> B - B should remove the reference.
    let ct = duration_from_epoch_now();
    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(ct).await.unwrap();

    trace!("========================================");
    repl_incremental(&mut server_a_txn, &mut server_b_txn);

    // Assert on B that Member is now gone.
    let e = server_b_txn
        .internal_search_all_uuid(g_uuid)
        .expect("Unable to access entry.");
    assert!(!e.attribute_equality(Attribute::Member, &PartialValue::Refer(t_uuid)));

    server_b_txn.commit().expect("Failed to commit");
    drop(server_a_txn);

    // B -> A - A should remove the reference, everything is consistent again.
    let ct = duration_from_epoch_now();
    let mut server_b_txn = server_b.read().await.unwrap();
    let mut server_a_txn = server_a.write(ct).await.unwrap();

    trace!("========================================");
    repl_incremental(&mut server_b_txn, &mut server_a_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(g_uuid)
        .expect("Unable to access entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(g_uuid)
        .expect("Unable to access entry.");

    let e1_cs = e1.get_changestate();
    let e2_cs = e2.get_changestate();

    assert_eq!(e1_cs, e2_cs);

    assert_eq!(e1, e2);
    assert!(!e1.attribute_equality(Attribute::Member, &PartialValue::Refer(t_uuid)));

    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);
}

#[qs_pair_test]
async fn test_repl_increment_refint_conflict(server_a: &QueryServer, server_b: &QueryServer) {
    let mut server_a_txn = server_a.write(duration_from_epoch_now()).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn)
        .and_then(|_| server_a_txn.commit())
        .is_ok());
    drop(server_b_txn);

    // On B, create a conflicting person.
    let mut server_b_txn = server_b.write(duration_from_epoch_now()).await.unwrap();
    let t_uuid = Uuid::new_v4();
    assert!(server_b_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Name, Value::new_iname("testperson_conflict")),
            (Attribute::Uuid, Value::Uuid(t_uuid)),
            (Attribute::Description, Value::new_utf8s("testperson1")),
            (Attribute::DisplayName, Value::new_utf8s("testperson1"))
        ),])
        .is_ok());
    server_b_txn.commit().expect("Failed to commit");

    // Create a person / group on a. Add person to group.
    let mut server_a_txn = server_a.write(duration_from_epoch_now()).await.unwrap();
    assert!(server_a_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Name, Value::new_iname("testperson1")),
            (Attribute::Uuid, Value::Uuid(t_uuid)),
            (Attribute::Description, Value::new_utf8s("testperson1")),
            (Attribute::DisplayName, Value::new_utf8s("testperson1"))
        ),])
        .is_ok());

    let g_uuid = Uuid::new_v4();
    assert!(server_a_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Name, Value::new_iname("testgroup1")),
            (Attribute::Uuid, Value::Uuid(g_uuid)),
            (Attribute::Member, Value::ReferN(t_uuid))
        ),])
        .is_ok());

    server_a_txn.commit().expect("Failed to commit");

    // A -> B - B should remove the reference.
    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(duration_from_epoch_now()).await.unwrap();

    trace!("========================================");
    repl_incremental(&mut server_a_txn, &mut server_b_txn);

    // Note that in the case an entry conflicts we remove references to the entry that
    // had the collision. This is because we don't know if our references are reflecting
    // the true intent of the situation now.
    //
    // In this example, the users created on server A was intended to be a member of
    // the group, but the user on server B *was not* intended to be a member. Therefore
    // it's wrong that we retain the user from Server B *while* also the membership
    // that was intended for the user on A.
    let e = server_b_txn
        .internal_search_all_uuid(g_uuid)
        .expect("Unable to access entry.");
    assert!(!e.attribute_equality(Attribute::Member, &PartialValue::Refer(t_uuid)));

    server_b_txn.commit().expect("Failed to commit");
    drop(server_a_txn);

    // B -> A - A should remove the reference.
    let mut server_b_txn = server_b.read().await.unwrap();
    let mut server_a_txn = server_a.write(duration_from_epoch_now()).await.unwrap();

    trace!("========================================");
    repl_incremental(&mut server_b_txn, &mut server_a_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(g_uuid)
        .expect("Unable to access entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(g_uuid)
        .expect("Unable to access entry.");

    let e1_cs = e1.get_changestate();
    let e2_cs = e2.get_changestate();
    assert_eq!(e1_cs, e2_cs);

    assert_eq!(e1, e2);
    assert!(!e1.attribute_equality(Attribute::Member, &PartialValue::Refer(t_uuid)));

    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);
}

// Ref int when we transmit a delete over the boundary. This is the opposite order to
// a previous test, where the delete is sent to the member holder first.
#[qs_pair_test]
async fn test_repl_increment_refint_delete_to_member_holder(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    let ct = duration_from_epoch_now();

    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn)
        .and_then(|_| server_a_txn.commit())
        .is_ok());
    drop(server_b_txn);

    // Create a person / group on a. Don't add membership yet.
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let t_uuid = Uuid::new_v4();
    assert!(server_a_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Name, Value::new_iname("testperson1")),
            (Attribute::Uuid, Value::Uuid(t_uuid)),
            (Attribute::Description, Value::new_utf8s("testperson1")),
            (Attribute::DisplayName, Value::new_utf8s("testperson1"))
        ),])
        .is_ok());

    let g_uuid = Uuid::new_v4();
    assert!(server_a_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Name, Value::new_iname("testgroup1")),
            (Attribute::Uuid, Value::Uuid(g_uuid)) // Don't add the membership yet!
                                                   // (Attribute::Member, Value::Refer(t_uuid))
        ),])
        .is_ok());

    server_a_txn.commit().expect("Failed to commit");

    // A -> B repl.
    let ct = duration_from_epoch_now();
    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(ct).await.unwrap();

    trace!("========================================");
    repl_incremental(&mut server_a_txn, &mut server_b_txn);

    server_b_txn.commit().expect("Failed to commit");
    drop(server_a_txn);

    // On A, add person to group.
    let ct = duration_from_epoch_now();
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    assert!(server_a_txn
        .internal_modify_uuid(
            g_uuid,
            &ModifyList::new_purge_and_set(Attribute::Member, Value::ReferN(t_uuid))
        )
        .is_ok());
    server_a_txn.commit().expect("Failed to commit");

    // On B, delete the person.
    let ct = duration_from_epoch_now();
    let mut server_b_txn = server_b.write(ct).await.unwrap();
    assert!(server_b_txn.internal_delete_uuid(t_uuid).is_ok());
    server_b_txn.commit().expect("Failed to commit");

    // B -> A - A should remove the reference, everything is consistent again.
    let ct = duration_from_epoch_now();
    let mut server_b_txn = server_b.read().await.unwrap();
    let mut server_a_txn = server_a.write(ct).await.unwrap();

    trace!("========================================");
    repl_incremental(&mut server_b_txn, &mut server_a_txn);

    let e = server_a_txn
        .internal_search_all_uuid(g_uuid)
        .expect("Unable to access entry.");
    assert!(!e.attribute_equality(Attribute::Member, &PartialValue::Refer(t_uuid)));

    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);

    // A -> B - Should just reflect what happened on A.
    let ct = duration_from_epoch_now();
    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(ct).await.unwrap();

    trace!("========================================");
    repl_incremental(&mut server_a_txn, &mut server_b_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(g_uuid)
        .expect("Unable to access entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(g_uuid)
        .expect("Unable to access entry.");

    let e1_cs = e1.get_changestate();
    let e2_cs = e2.get_changestate();

    assert_eq!(e1_cs, e2_cs);
    assert_eq!(e1, e2);
    assert!(!e1.attribute_equality(Attribute::Member, &PartialValue::Refer(t_uuid)));

    server_b_txn.commit().expect("Failed to commit");
    drop(server_a_txn);
}

// Test attrunique conflicts
// Test ref-int when attrunique makes a conflict
// Test memberof when attrunique makes a conflict
#[qs_pair_test]
async fn test_repl_increment_attrunique_conflict_basic(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    let ct = duration_from_epoch_now();

    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn)
        .and_then(|_| server_a_txn.commit())
        .is_ok());
    drop(server_b_txn);

    let mut server_a_txn = server_a.write(duration_from_epoch_now()).await.unwrap();

    // To test memberof, we add a user who is MO A/B
    let t_uuid = Uuid::new_v4();
    assert!(server_a_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Name, Value::new_iname("testperson1")),
            (Attribute::Uuid, Value::Uuid(t_uuid)),
            (Attribute::Description, Value::new_utf8s("testperson1")),
            (Attribute::DisplayName, Value::new_utf8s("testperson1"))
        ),])
        .is_ok());

    let g_a_uuid = Uuid::new_v4();
    assert!(server_a_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Name, Value::new_iname("testgroup_a")),
            (Attribute::Uuid, Value::Uuid(g_a_uuid)),
            (Attribute::Member, Value::ReferN(t_uuid))
        ),])
        .is_ok());

    let g_b_uuid = Uuid::new_v4();
    assert!(server_a_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Name, Value::new_iname("testgroup_b")),
            (Attribute::Uuid, Value::Uuid(g_b_uuid)),
            (Attribute::Member, Value::ReferN(t_uuid))
        ),])
        .is_ok());

    // To test ref-int, we make a third group that has both a and b as members.
    let g_c_uuid = Uuid::new_v4();
    assert!(server_a_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Name, Value::new_iname("testgroup_c")),
            (Attribute::Uuid, Value::Uuid(g_c_uuid)),
            (Attribute::Member, Value::ReferN(g_a_uuid)),
            (Attribute::Member, Value::ReferN(g_b_uuid))
        ),])
        .is_ok());

    server_a_txn.commit().expect("Failed to commit");

    // Now replicated A -> B

    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(duration_from_epoch_now()).await.unwrap();

    trace!("========================================");
    repl_incremental(&mut server_a_txn, &mut server_b_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(g_a_uuid)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(g_a_uuid)
        .expect("Unable to access entry.");

    assert_eq!(e1, e2);

    let e1 = server_a_txn
        .internal_search_all_uuid(g_b_uuid)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(g_b_uuid)
        .expect("Unable to access entry.");

    assert_eq!(e1, e2);
    server_b_txn.commit().expect("Failed to commit");
    drop(server_a_txn);

    // At this point both sides now have the groups. Now on each node we will rename them
    // so that they conflict.

    let mut server_a_txn = server_a.write(duration_from_epoch_now()).await.unwrap();
    assert!(server_a_txn
        .internal_modify_uuid(
            g_a_uuid,
            &ModifyList::new_purge_and_set(Attribute::Name, Value::new_iname("name_conflict"))
        )
        .is_ok());
    server_a_txn.commit().expect("Failed to commit");

    let mut server_b_txn = server_b.write(duration_from_epoch_now()).await.unwrap();
    assert!(server_b_txn
        .internal_modify_uuid(
            g_b_uuid,
            &ModifyList::new_purge_and_set(Attribute::Name, Value::new_iname("name_conflict"))
        )
        .is_ok());
    server_b_txn.commit().expect("Failed to commit");

    // Now each node has an entry, separate uuids, but a name that will violate attr
    // unique on the next replicate.
    //
    // Order of replication doesn't matter here! Which ever one see's it first will
    // conflict the entries. In this case, A will detect the attr unique violation
    // and create the conflicts.
    let mut server_b_txn = server_b.read().await.unwrap();
    let mut server_a_txn = server_a.write(duration_from_epoch_now()).await.unwrap();

    trace!("========================================");
    repl_incremental(&mut server_b_txn, &mut server_a_txn);

    // The conflict should now have occurred.
    // Check both groups are conflicts.
    let cnf_a = server_a_txn
        .internal_search_conflict_uuid(g_a_uuid)
        .expect("Unable to search conflict entries.")
        .pop()
        .expect("No conflict entries present");
    assert_eq!(
        cnf_a.get_ava_single_iname(Attribute::Name),
        Some("name_conflict")
    );

    let cnf_b = server_a_txn
        .internal_search_conflict_uuid(g_b_uuid)
        .expect("Unable to search conflict entries.")
        .pop()
        .expect("No conflict entries present");
    assert_eq!(
        cnf_b.get_ava_single_iname(Attribute::Name),
        Some("name_conflict")
    );

    // Check the person has MO A/B removed.
    let e = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");
    assert!(!e.attribute_equality(Attribute::MemberOf, &PartialValue::Refer(g_a_uuid)));
    assert!(!e.attribute_equality(Attribute::MemberOf, &PartialValue::Refer(g_b_uuid)));

    // Check the group has M A/B removed.
    let e = server_a_txn
        .internal_search_all_uuid(g_c_uuid)
        .expect("Unable to access entry.");
    assert!(!e.attribute_equality(Attribute::Member, &PartialValue::Refer(g_a_uuid)));
    assert!(!e.attribute_equality(Attribute::Member, &PartialValue::Refer(g_b_uuid)));

    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);

    // Reverse it - The conflicts will now be sent back A -> B, meaning that
    // everything is consistent once more.
    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(duration_from_epoch_now()).await.unwrap();

    trace!("========================================");
    repl_incremental(&mut server_a_txn, &mut server_b_txn);

    let cnf_a = server_b_txn
        .internal_search_conflict_uuid(g_a_uuid)
        .expect("Unable to search conflict entries.")
        .pop()
        .expect("No conflict entries present");
    assert_eq!(
        cnf_a.get_ava_single_iname(Attribute::Name),
        Some("name_conflict")
    );

    let cnf_b = server_b_txn
        .internal_search_conflict_uuid(g_b_uuid)
        .expect("Unable to search conflict entries.")
        .pop()
        .expect("No conflict entries present");
    assert_eq!(
        cnf_b.get_ava_single_iname(Attribute::Name),
        Some("name_conflict")
    );

    server_b_txn.commit().expect("Failed to commit");
    drop(server_a_txn);
}

// Test a complex attr unique situation when the attrunique conflict would occur normally but is
// skipped because the entry it is going to conflict against is actually a uuid conflict.

#[qs_pair_test]
async fn test_repl_increment_attrunique_conflict_complex(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    let ct = duration_from_epoch_now();

    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn)
        .and_then(|_| server_a_txn.commit())
        .is_ok());
    drop(server_b_txn);

    let mut server_a_txn = server_a.write(duration_from_epoch_now()).await.unwrap();

    // Create two entries on A - The entry that will be an attrunique conflict
    // and the entry that will UUID conflict to the second entry. The second entry
    // should not attrunique conflict within server_a

    let g_a_uuid = Uuid::new_v4();
    assert!(server_a_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Name, Value::new_iname("name_conflict")),
            (Attribute::Uuid, Value::Uuid(g_a_uuid))
        ),])
        .is_ok());

    let g_b_uuid = Uuid::new_v4();
    assert!(server_a_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Name, Value::new_iname("uuid_conflict")),
            (Attribute::Uuid, Value::Uuid(g_b_uuid))
        ),])
        .is_ok());

    server_a_txn.commit().expect("Failed to commit");

    let mut server_b_txn = server_b.write(duration_from_epoch_now()).await.unwrap();

    // Create an entry on B that is a uuid conflict to the second entry on A. This entry
    // should *also* have an attr conflict to name on the first entry from A.
    assert!(server_b_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Group.to_value()),
            // Conflicting name
            (Attribute::Name, Value::new_iname("name_conflict")),
            // Conflicting uuid
            (Attribute::Uuid, Value::Uuid(g_b_uuid))
        ),])
        .is_ok());

    server_b_txn.commit().expect("Failed to commit");

    // We have to replicate B -> A first. This is so that A will not load the conflict
    // entry, and the entries g_a_uuid and g_b_uuid stay present.
    let mut server_b_txn = server_b.read().await.unwrap();
    let mut server_a_txn = server_a.write(duration_from_epoch_now()).await.unwrap();

    trace!("========================================");
    repl_incremental(&mut server_b_txn, &mut server_a_txn);

    // Check these entries are still present and were NOT conflicted due to attrunique
    let e = server_a_txn
        .internal_search_all_uuid(g_a_uuid)
        .expect("Unable to access entry.");
    assert!(e.attribute_equality(Attribute::Name, &PartialValue::new_iname("name_conflict")));

    let e = server_a_txn
        .internal_search_all_uuid(g_b_uuid)
        .expect("Unable to access entry.");
    assert!(e.attribute_equality(Attribute::Name, &PartialValue::new_iname("uuid_conflict")));

    // The other entry will not be conflicted here, since A is not the origin node.

    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);

    // Replicate A -> B now. This will cause the entry to be persisted as a conflict
    // as this is the origin node. We should end up with the two entries from
    // server A remaining.
    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(duration_from_epoch_now()).await.unwrap();

    trace!("========================================");
    repl_incremental(&mut server_a_txn, &mut server_b_txn);

    // Check these entries are still present and were NOT conflicted due to attrunique
    let e = server_b_txn
        .internal_search_all_uuid(g_a_uuid)
        .expect("Unable to access entry.");
    assert!(e.attribute_equality(Attribute::Name, &PartialValue::new_iname("name_conflict")));

    let e = server_b_txn
        .internal_search_all_uuid(g_b_uuid)
        .expect("Unable to access entry.");
    assert!(e.attribute_equality(Attribute::Name, &PartialValue::new_iname("uuid_conflict")));

    // Check the conflict was also now created.
    let cnf_a = server_b_txn
        .internal_search_conflict_uuid(g_b_uuid)
        .expect("Unable to search conflict entries.")
        .pop()
        .expect("No conflict entries present");
    assert_eq!(
        cnf_a.get_ava_single_iname(Attribute::Name),
        Some("name_conflict")
    );

    server_b_txn.commit().expect("Failed to commit");
    drop(server_a_txn);
}

// Test the behaviour of a "new server join". This will have the supplier and
// consumer mismatch on the domain_uuid, leading to the consumer with a
// refresh required message. This should then be refreshed and succeed

#[qs_pair_test]
async fn test_repl_initial_consumer_join(server_a: &QueryServer, server_b: &QueryServer) {
    let ct = duration_from_epoch_now();

    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    let a_ruv_range = server_a_txn
        .consumer_get_state()
        .expect("Unable to access RUV range");

    let changes = server_b_txn
        .supplier_provide_changes(a_ruv_range)
        .expect("Unable to generate supplier changes");

    assert!(matches!(changes, ReplIncrementalContext::DomainMismatch));

    let result = server_a_txn
        .consumer_apply_changes(changes)
        .expect("Unable to apply changes to consumer.");

    assert!(matches!(result, ConsumerState::RefreshRequired));

    drop(server_a_txn);
    drop(server_b_txn);

    // Then a refresh resolves.
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn)
        .and_then(|_| server_a_txn.commit())
        .is_ok());
    drop(server_b_txn);
}

// Test handling of sessions over replication

#[qs_pair_test]
async fn test_repl_increment_session_new(server_a: &QueryServer, server_b: &QueryServer) {
    let ct = duration_from_epoch_now();

    // First create a user.

    let mut server_b_txn = server_b.write(ct).await.unwrap();

    let t_uuid = Uuid::new_v4();

    let p = CryptoPolicy::minimum();
    let cred = Credential::new_password_only(&p, "test_password", OffsetDateTime::UNIX_EPOCH + ct)
        .unwrap();
    let cred_id = cred.uuid;

    let e1 = entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (Attribute::Class, EntryClass::Person.to_value()),
        (Attribute::Class, EntryClass::Account.to_value()),
        (Attribute::Name, Value::new_iname("testperson1")),
        (Attribute::Uuid, Value::Uuid(t_uuid)),
        (Attribute::Description, Value::new_utf8s("testperson1")),
        (Attribute::DisplayName, Value::new_utf8s("testperson1")),
        (
            Attribute::PrimaryCredential,
            Value::Cred("primary".to_string(), cred.clone())
        )
    );

    let ce = CreateEvent::new_internal(vec![e1]);
    assert!(server_b_txn.create(&ce).is_ok());

    server_b_txn.commit().expect("Failed to commit");

    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn)
        .and_then(|_| server_a_txn.commit())
        .is_ok());
    drop(server_b_txn);

    // Update a session on A.

    let mut server_a_txn = server_a.write(ct).await.unwrap();

    let curtime_odt = OffsetDateTime::UNIX_EPOCH + ct;
    let exp_curtime = ct + Duration::from_secs(60);
    let exp_curtime_odt = OffsetDateTime::UNIX_EPOCH + exp_curtime;

    // Create a fake session.
    let session_id_a = Uuid::new_v4();
    let state = SessionState::ExpiresAt(exp_curtime_odt);
    let issued_at = curtime_odt;
    let issued_by = IdentityId::User(t_uuid);
    let scope = SessionScope::ReadOnly;
    let type_ = AuthType::Passkey;

    let session = Value::Session(
        session_id_a,
        Session {
            label: "label".to_string(),
            state,
            issued_at,
            issued_by,
            cred_id,
            scope,
            type_,
            ext_metadata: Default::default(),
        },
    );

    let modlist = ModifyList::new_append(Attribute::UserAuthTokenSession, session);

    server_a_txn
        .internal_modify(
            &filter!(f_eq(Attribute::Uuid, PartialValue::Uuid(t_uuid))),
            &modlist,
        )
        .expect("Failed to modify user");

    server_a_txn.commit().expect("Failed to commit");

    // And a session on B.

    let ct = duration_from_epoch_now();
    let mut server_b_txn = server_b.write(ct).await.unwrap();

    let curtime_odt = OffsetDateTime::UNIX_EPOCH + ct;
    let exp_curtime = ct + Duration::from_secs(60);
    let exp_curtime_odt = OffsetDateTime::UNIX_EPOCH + exp_curtime;

    // Create a fake session.
    let session_id_b = Uuid::new_v4();
    let state = SessionState::ExpiresAt(exp_curtime_odt);
    let issued_at = curtime_odt;
    let issued_by = IdentityId::User(t_uuid);
    let scope = SessionScope::ReadOnly;
    let type_ = AuthType::Passkey;

    let session = Value::Session(
        session_id_b,
        Session {
            label: "label".to_string(),
            state,
            issued_at,
            issued_by,
            cred_id,
            scope,
            type_,
            ext_metadata: Default::default(),
        },
    );

    let modlist = ModifyList::new_append(Attribute::UserAuthTokenSession, session);

    server_b_txn
        .internal_modify(
            &filter!(f_eq(Attribute::Uuid, PartialValue::Uuid(t_uuid))),
            &modlist,
        )
        .expect("Failed to modify user");

    server_b_txn.commit().expect("Failed to commit");

    // Now incremental in both directions.

    let ct = duration_from_epoch_now();
    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(ct).await.unwrap();

    trace!("========================================");
    repl_incremental(&mut server_a_txn, &mut server_b_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    // Here, A's session should have merged with B.
    let sessions_a = e1
        .get_ava_as_session_map(Attribute::UserAuthTokenSession)
        .unwrap();

    assert_eq!(sessions_a.len(), 1);
    assert!(sessions_a.get(&session_id_a).is_some());
    assert!(sessions_a.get(&session_id_b).is_none());

    let sessions_b = e2
        .get_ava_as_session_map(Attribute::UserAuthTokenSession)
        .unwrap();

    assert_eq!(sessions_b.len(), 2);
    assert!(sessions_b.get(&session_id_a).is_some());
    assert!(sessions_b.get(&session_id_b).is_some());

    server_b_txn.commit().expect("Failed to commit");
    drop(server_a_txn);

    let ct = duration_from_epoch_now();
    let mut server_b_txn = server_b.read().await.unwrap();
    let mut server_a_txn = server_a.write(ct).await.unwrap();

    trace!("========================================");
    repl_incremental(&mut server_b_txn, &mut server_a_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    let e1_cs = e1.get_changestate();
    let e2_cs = e2.get_changestate();

    assert_eq!(e1_cs, e2_cs);
    trace!(?e1);
    trace!(?e2);
    assert_eq!(e1, e2);

    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);
}

async fn api_token_test_idms(server: &QueryServer) -> IdmServer {
    let origin = Url::parse("https://idm.example.com").unwrap();
    let (idms, _delayed, _audit) =
        IdmServer::new(server.clone(), &origin, true, duration_from_epoch_now())
            .await
            .unwrap();
    idms
}

async fn api_token_generate(
    idms: &IdmServer,
    target: Uuid,
    compact: bool,
    ct: Duration,
) -> JwsCompact {
    let mut txn = idms.proxy_write(ct).await.unwrap();
    let mut event = GenerateApiTokenEvent::new_internal(target, "token", None);
    event.compact = compact;
    let token = txn.service_account_generate_api_token(&event, ct).unwrap();
    txn.commit().unwrap();
    token
}

async fn api_token_destroy(idms: &IdmServer, target: Uuid, token_id: Uuid, ct: Duration) {
    let mut txn = idms.proxy_write(ct).await.unwrap();
    txn.service_account_destroy_api_token(&DestroyApiTokenEvent::new_internal(target, token_id))
        .unwrap();
    txn.commit().unwrap();
}

/// The session id of a token if this server lets it be used.
async fn api_token_use(idms: &IdmServer, token: &JwsCompact, ct: Duration) -> Option<Uuid> {
    let mut txn = idms.proxy_read().await.unwrap();
    txn.validate_client_auth_info_to_ident(token.clone().into(), ct)
        .ok()
        .map(|ident| ident.get_session_id())
}

async fn replicate(from: &QueryServer, to: &QueryServer, ct: Duration) {
    let mut from_txn = from.read().await.unwrap();
    let mut to_txn = to.write(ct).await.unwrap();
    repl_incremental(&mut from_txn, &mut to_txn);
    to_txn.commit().unwrap();
}

/// Whichever server pulls first merges the changes. The other must then get the result.
async fn replicate_both_ways(
    server_a: &QueryServer,
    server_b: &QueryServer,
    a_supplies_first: bool,
    ct: Duration,
) {
    let (first, second) = if a_supplies_first {
        (server_a, server_b)
    } else {
        (server_b, server_a)
    };
    replicate(first, second, ct).await;
    replicate(second, first, ct).await;
}

/// One server revokes a token while the other issues a new token for the same account. Both
/// changes must be kept, whichever of them is the latest.
async fn check_api_token_revoke_and_issue(
    server_a: &QueryServer,
    server_b: &QueryServer,
    compact: bool,
    revoke_first: bool,
    revoke_supplied_first: bool,
) {
    let ct = duration_from_epoch_now();
    let account = Uuid::new_v4();

    let mut server_a_txn = server_a.write(ct).await.unwrap();
    server_a_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::ServiceAccount.to_value()),
            (Attribute::Name, Value::new_iname("test_service")),
            (Attribute::Uuid, Value::Uuid(account)),
            (Attribute::DisplayName, Value::new_utf8s("test_service"))
        )])
        .unwrap();
    server_a_txn.commit().unwrap();

    let idms_a = api_token_test_idms(server_a).await;
    let revoked = api_token_generate(&idms_a, account, compact, ct).await;
    let retained = api_token_generate(&idms_a, account, compact, ct).await;

    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(ct).await.unwrap();
    repl_initialise(&mut server_a_txn, &mut server_b_txn).unwrap();
    server_b_txn.commit().unwrap();
    drop(server_a_txn);
    let idms_b = api_token_test_idms(server_b).await;

    // No token can rely on the grace window from here on.
    let ct = ct + AUTH_TOKEN_GRACE_WINDOW + Duration::from_secs(1);
    let revoked_id = api_token_use(&idms_a, &revoked, ct).await.unwrap();
    assert_eq!(api_token_use(&idms_b, &revoked, ct).await, Some(revoked_id));

    let later = ct + Duration::from_secs(1);
    let (revoke_at, issue_at) = if revoke_first {
        (ct, later)
    } else {
        (later, ct)
    };
    api_token_destroy(&idms_a, account, revoked_id, revoke_at).await;
    let issued = api_token_generate(&idms_b, account, compact, issue_at).await;
    assert!(api_token_use(&idms_a, &revoked, later).await.is_none());

    let ct = later + Duration::from_secs(1);
    replicate_both_ways(server_a, server_b, revoke_supplied_first, ct).await;

    let ct = ct + AUTH_TOKEN_GRACE_WINDOW + Duration::from_secs(1);
    let mut state = Vec::new();
    for idms in [&idms_a, &idms_b] {
        state.push((
            api_token_use(idms, &revoked, ct).await.is_some(),
            api_token_use(idms, &retained, ct).await.is_some(),
            api_token_use(idms, &issued, ct).await.is_some(),
        ));
    }
    // Revoked, retained, issued.
    assert_eq!(state, vec![(false, true, true); 2]);
}

/// One server withdraws consent, while the other approves requests without knowing that. None of these
/// approvals counts, whatever their time. One that follows the withdrawal does.
#[qs_pair_test]
async fn test_repl_oauth2_consent(server_a: &QueryServer, server_b: &QueryServer) {
    const SERVICE: Uuid = uuid!("5d9b7cf0-5c38-4a52-8f5e-9b8f0d1c2e63");
    const OTHER: Uuid = uuid!("0a2f6c1e-7d55-4d0c-9a8b-1c3e5f7a9b20");

    fn consent_of(entry: &EntrySealedCommitted) -> OAuth2AccountConsent {
        entry
            .get_ava_set(Attribute::OAuth2Consent)
            .and_then(|vs| vs.as_oauth2_consent())
            .cloned()
            .unwrap_or_default()
    }

    async fn approve(server: &QueryServer, person: Uuid, client: Uuid, scope: &str, ct: Duration) {
        let mut txn = server.write(ct).await.unwrap();
        let approval = OAuth2Approval {
            at: *txn.get_cid(),
            redirect_uri: Url::parse("https://service.example.com/cb").unwrap(),
            scopes: btreeset![scope.to_string()],
            resource: None,
        };
        let mut consent = consent_of(&txn.internal_search_uuid(person).unwrap());
        consent.approve(client, approval);
        txn.internal_modify_uuid(
            person,
            &ModifyList::new_append(Attribute::OAuth2Consent, Value::OAuth2Consent(consent)),
        )
        .unwrap();
        txn.commit().unwrap();
    }

    /// An administrator does this, whether this server knows an approval or not.
    async fn withdraw(
        server: &QueryServer,
        person: Uuid,
        changes: ModifyList<ModifyInvalid>,
        ct: Duration,
    ) {
        let mut txn = server.write(ct).await.unwrap();
        let admin = txn.internal_search_uuid(UUID_IDM_ADMIN).unwrap();
        let target = filter_all!(f_eq(Attribute::Uuid, PartialValue::Uuid(person)));
        txn.impersonate_modify(
            &target,
            &target,
            &changes,
            &Identity::from_impersonate_entry_readwrite(admin),
        )
        .unwrap();
        txn.commit().unwrap();
    }

    async fn approved(server: &QueryServer, person: Uuid, client: Uuid) -> Vec<&'static str> {
        let entry = server
            .read()
            .await
            .unwrap()
            .internal_search_uuid(person)
            .unwrap();
        let uri = Url::parse("https://service.example.com/cb").unwrap();
        let stored = consent_of(&entry);
        let consent = stored.client(&client);
        ["first", "second"]
            .into_iter()
            .filter(|scope| {
                consent.is_some_and(|c| c.covers(&uri, &btreeset![scope.to_string()], None))
            })
            .collect()
    }

    let person = |name: &str, uuid: Uuid| {
        entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Name, Value::new_iname(name)),
            (Attribute::Uuid, Value::Uuid(uuid)),
            (Attribute::DisplayName, Value::new_utf8s(name))
        )
    };
    let one = ModifyList::new_remove(Attribute::OAuth2Consent, PartialValue::Refer(SERVICE));
    let all = ModifyList::new_purge(Attribute::OAuth2Consent);
    // Whether the second server knows an approval when it withdraws one client or all.
    let people = [
        ("known_one", Uuid::new_v4(), true, one.clone()),
        ("known_all", Uuid::new_v4(), true, all.clone()),
        ("unknown_one", Uuid::new_v4(), false, one),
        ("unknown_all", Uuid::new_v4(), false, all),
    ];

    let ct = duration_from_epoch_now();
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    server_a_txn
        .internal_create(
            people
                .iter()
                .map(|(name, id, ..)| person(name, *id))
                .collect(),
        )
        .unwrap();
    let service = |name: &str, uuid: Uuid| {
        entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (
                Attribute::Class,
                EntryClass::OAuth2ResourceServer.to_value()
            ),
            (
                Attribute::Class,
                EntryClass::OAuth2ResourceServerPublic.to_value()
            ),
            (Attribute::Uuid, Value::Uuid(uuid)),
            (Attribute::Name, Value::new_iname(name)),
            (Attribute::DisplayName, Value::new_utf8s(name)),
            (
                Attribute::OAuth2RsOriginLanding,
                Value::new_url_s("https://service.example.com/cb").unwrap()
            )
        )
    };
    let (never_approved, group) = (Uuid::new_v4(), Uuid::new_v4());
    server_a_txn
        .internal_create(vec![
            service("service", SERVICE),
            service("other", OTHER),
            person("never_approved", never_approved),
            entry_init!(
                (Attribute::Class, EntryClass::Object.to_value()),
                (Attribute::Class, EntryClass::Group.to_value()),
                (Attribute::Name, Value::new_iname("unrelated")),
                (Attribute::Uuid, Value::Uuid(group)),
                (Attribute::Member, Value::ReferN(never_approved))
            ),
        ])
        .unwrap();
    server_a_txn.commit().unwrap();
    for (name, id, is_known, _) in &people {
        if *name != "unknown_all" {
            approve(server_a, *id, OTHER, "first", ct).await;
        }
        if *is_known {
            approve(server_a, *id, SERVICE, "first", ct).await;
        }
    }

    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(ct).await.unwrap();
    repl_initialise(&mut server_a_txn, &mut server_b_txn).unwrap();
    server_b_txn.commit().unwrap();
    drop(server_a_txn);
    for (name, id, is_known, _) in &people {
        assert_eq!(
            approved(server_b, *id, SERVICE).await.len(),
            usize::from(*is_known)
        );
        let others = usize::from(*name != "unknown_all");
        assert_eq!(approved(server_b, *id, OTHER).await.len(), others);
    }

    // The clock of the first server is ahead, so its approvals have a later time than the withdrawals
    // that it doesn't know yet.
    let (ct_a, ct_b) = (ct + Duration::from_secs(60), ct + Duration::from_secs(10));
    for (_, id, _, changes) in &people {
        approve(server_a, *id, SERVICE, "first", ct_a).await;
        withdraw(server_b, *id, changes.clone(), ct_b).await;
        approve(server_a, *id, SERVICE, "second", ct_a).await;
    }
    // Removing a reference that has nothing to do with it doesn't undo a withdrawal either.
    let purge = ModifyList::new_purge(Attribute::OAuth2Consent);
    withdraw(server_b, never_approved, purge, ct_b).await;
    let mut txn = server_a.write(ct_a).await.unwrap();
    txn.internal_delete_uuid(group).unwrap();
    txn.commit().unwrap();

    replicate_both_ways(server_a, server_b, true, ct + Duration::from_secs(70)).await;
    for server in [server_a, server_b] {
        for (name, id, ..) in &people {
            assert!(approved(server, *id, SERVICE).await.is_empty(), "{name}");
            let others = usize::from(name.ends_with("_one"));
            assert_eq!(approved(server, *id, OTHER).await.len(), others, "{name}");
        }
        let entry = server
            .read()
            .await
            .unwrap()
            .internal_search_uuid(never_approved)
            .unwrap();
        assert!(!consent_of(&entry).is_empty());
    }

    // Both know the withdrawal now, so another approval counts.
    for (_, id, ..) in &people {
        approve(
            server_b,
            *id,
            SERVICE,
            "second",
            ct + Duration::from_secs(80),
        )
        .await;
    }
    replicate_both_ways(server_a, server_b, true, ct + Duration::from_secs(90)).await;
    for server in [server_a, server_b] {
        for (name, id, ..) in &people {
            assert_eq!(approved(server, *id, SERVICE).await, ["second"], "{name}");
        }
    }
}

#[qs_pair_test]
async fn test_repl_api_token_revoke_then_issue(server_a: &QueryServer, server_b: &QueryServer) {
    check_api_token_revoke_and_issue(server_a, server_b, false, true, true).await;
}

#[qs_pair_test]
async fn test_repl_api_token_revoke_then_issue_reverse(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    check_api_token_revoke_and_issue(server_a, server_b, false, true, false).await;
}

#[qs_pair_test]
async fn test_repl_api_token_issue_then_revoke(server_a: &QueryServer, server_b: &QueryServer) {
    check_api_token_revoke_and_issue(server_a, server_b, false, false, true).await;
}

#[qs_pair_test]
async fn test_repl_api_token_issue_then_revoke_reverse(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    check_api_token_revoke_and_issue(server_a, server_b, false, false, false).await;
}

#[qs_pair_test]
async fn test_repl_compact_api_token_revoke_then_issue(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    check_api_token_revoke_and_issue(server_a, server_b, true, true, true).await;
}

#[qs_pair_test]
async fn test_repl_compact_api_token_revoke_then_issue_reverse(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    check_api_token_revoke_and_issue(server_a, server_b, true, true, false).await;
}

#[qs_pair_test]
async fn test_repl_compact_api_token_issue_then_revoke(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    check_api_token_revoke_and_issue(server_a, server_b, true, false, true).await;
}

#[qs_pair_test]
async fn test_repl_compact_api_token_issue_then_revoke_reverse(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    check_api_token_revoke_and_issue(server_a, server_b, true, false, false).await;
}

/// The ids of an account's tokens, and whether the given id is recorded as revoked.
async fn api_token_state(server: &QueryServer, target: Uuid, id: Uuid) -> (Vec<Uuid>, bool) {
    let mut txn = server.read().await.unwrap();
    let entry = txn.internal_search_uuid(target).unwrap();
    let tokens = entry
        .get_ava_as_apitoken_map(Attribute::ApiTokenSession)
        .map(|tokens| tokens.keys().copied().collect())
        .unwrap_or_default();
    (tokens, entry.is_revoked_id(Attribute::ApiTokenSession, &id))
}

async fn api_token_account(server: &QueryServer, ct: Duration) -> Uuid {
    let account = Uuid::new_v4();
    let mut txn = server.write(ct).await.unwrap();
    txn.internal_create(vec![entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (Attribute::Class, EntryClass::Account.to_value()),
        (Attribute::Class, EntryClass::ServiceAccount.to_value()),
        (Attribute::Name, Value::new_iname("test_service")),
        (Attribute::Uuid, Value::Uuid(account)),
        (Attribute::DisplayName, Value::new_utf8s("test_service"))
    )])
    .unwrap();
    txn.commit().unwrap();
    account
}

async fn refresh(from: &QueryServer, to: &QueryServer, ct: Duration) {
    let mut from_txn = from.read().await.unwrap();
    let mut to_txn = to.write(ct).await.unwrap();
    repl_initialise(&mut from_txn, &mut to_txn).unwrap();
    to_txn.commit().unwrap();
}

/// The record of a revoked token is sent when the account has no other token.
#[qs_pair_test]
async fn test_repl_api_token_revoke_last(server_a: &QueryServer, server_b: &QueryServer) {
    let ct = duration_from_epoch_now();
    let account = api_token_account(server_a, ct).await;
    let idms_a = api_token_test_idms(server_a).await;
    let revoked = api_token_generate(&idms_a, account, false, ct).await;
    let revoked_id = api_token_use(&idms_a, &revoked, ct).await.unwrap();
    refresh(server_a, server_b, ct).await;
    let idms_b = api_token_test_idms(server_b).await;

    let ct = ct + Duration::from_secs(1);
    let issued = api_token_generate(&idms_b, account, false, ct).await;
    let issued_id = api_token_use(&idms_b, &issued, ct).await.unwrap();
    // This server has no record of the new token yet, so it relies on the grace window.
    assert_eq!(api_token_use(&idms_a, &issued, ct).await, Some(issued_id));
    let grace_end = ct + AUTH_TOKEN_GRACE_WINDOW + Duration::from_secs(1);
    assert!(api_token_use(&idms_a, &issued, grace_end).await.is_none());

    let ct = ct + Duration::from_secs(1);
    api_token_destroy(&idms_a, account, revoked_id, ct).await;
    assert_eq!(
        api_token_state(server_a, account, revoked_id).await,
        (vec![], true)
    );
    // The grace window is not for a revoked token.
    assert!(api_token_use(&idms_a, &revoked, ct).await.is_none());
    // The record isn't a token, so a search for accounts that have one doesn't find it.
    let mut txn = server_a.read().await.unwrap();
    assert!(txn
        .internal_search(filter!(f_and!([
            f_eq(Attribute::Uuid, PartialValue::Uuid(account)),
            f_pres(Attribute::ApiTokenSession)
        ])))
        .unwrap()
        .is_empty());
    drop(txn);

    let ct = ct + Duration::from_secs(1);
    replicate_both_ways(server_a, server_b, true, ct).await;
    for server in [server_a, server_b] {
        assert_eq!(
            api_token_state(server, account, revoked_id).await,
            (vec![issued_id], true)
        );
    }
    assert!(api_token_use(&idms_b, &revoked, ct).await.is_none());

    // A refresh has the records too.
    let ct = ct + Duration::from_secs(1);
    api_token_destroy(&idms_a, account, issued_id, ct).await;
    refresh(server_a, server_b, ct).await;
    assert_eq!(
        api_token_state(server_b, account, issued_id).await,
        (vec![], true)
    );
}

/// A service account becomes a person before this server knows of a new token. A person can't have
/// tokens, so the token must go.
async fn check_api_token_issue_then_into_person(
    server_a: &QueryServer,
    server_b: &QueryServer,
    a_supplies_first: bool,
) {
    let ct = duration_from_epoch_now();
    let account = api_token_account(server_a, ct).await;
    let idms_a = api_token_test_idms(server_a).await;
    api_token_generate(&idms_a, account, false, ct).await;
    refresh(server_a, server_b, ct).await;
    let idms_b = api_token_test_idms(server_b).await;

    let ct = ct + Duration::from_secs(1);
    api_token_generate(&idms_b, account, false, ct).await;
    let ct = ct + Duration::from_secs(1);
    let mut txn = idms_a.proxy_write(ct).await.unwrap();
    txn.service_account_into_person(&Identity::from_internal(), account)
        .unwrap();
    txn.commit().unwrap();

    let ct = ct + Duration::from_secs(1);
    replicate_both_ways(server_a, server_b, a_supplies_first, ct).await;
    for server in [server_a, server_b] {
        let mut txn = server.read().await.unwrap();
        // This would not find a conflict.
        let entry = txn.internal_search_uuid(account).unwrap();
        assert!(entry.attribute_equality(Attribute::Class, &EntryClass::Person.into()));
        assert!(entry.get_ava_set(Attribute::ApiTokenSession).is_none());
    }
}

#[qs_pair_test]
async fn test_repl_api_token_issue_then_into_person(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    check_api_token_issue_then_into_person(server_a, server_b, true).await;
}

#[qs_pair_test]
async fn test_repl_api_token_issue_then_into_person_reverse(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    check_api_token_issue_then_into_person(server_a, server_b, false).await;
}

async fn sync_token_modify(server: &QueryServer, target: Uuid, modify: Modify, ct: Duration) {
    let mut txn = server.write(ct).await.unwrap();
    txn.internal_modify_uuid(target, &ModifyList::new_list(vec![modify]))
        .unwrap();
    txn.commit().unwrap();
}

/// A server that restarts after a merge must still supply the result. Here nothing else changes
/// with the merge, as a synchronisation account is not in groups.
#[qs_pair_test]
async fn test_repl_sync_token_merge_supplied_after_restart(
    _server_a: &QueryServer,
    server_b: &QueryServer,
) {
    let ct = duration_from_epoch_now();
    // The state that a server only has in memory must be gone, so this needs a real database.
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("kanidm.db");
    let start = || {
        let schema = Schema::new().unwrap();
        let idxmeta = schema.write().reload_idxmeta();
        let config = BackendConfig::new(Some(&path), 1, FsType::Generic, Some(2048));
        let backend = Backend::new(config, idxmeta, false).unwrap();
        QueryServer::new(backend, schema, "example.com".to_string(), ct).unwrap()
    };
    let server_a = start();
    server_a
        .initialise_helper(ct, DOMAIN_TGT_LEVEL)
        .await
        .unwrap();

    let account = Uuid::new_v4();
    let revoked = Uuid::new_v4();
    let issued = Uuid::new_v4();
    let attr = Attribute::SyncTokenSession;
    let token = |id: Uuid| {
        Value::ApiToken(
            id,
            ApiToken {
                label: "token".to_string(),
                expiry: None,
                issued_at: OffsetDateTime::UNIX_EPOCH + ct,
                issued_by: IdentityId::Internal(UUID_SYSTEM),
                scope: ApiTokenScope::Synchronise,
            },
        )
    };
    let mut server_b_txn = server_b.write(ct).await.unwrap();
    server_b_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::SyncAccount.to_value()),
            (Attribute::Name, Value::new_iname("test_sync")),
            (Attribute::Uuid, Value::Uuid(account)),
            (Attribute::SyncTokenSession, token(revoked))
        )])
        .unwrap();
    server_b_txn.commit().unwrap();
    refresh(server_b, &server_a, ct).await;

    // Remove it in the way that this is done for a synchronisation account.
    let ct = ct + Duration::from_secs(1);
    sync_token_modify(&server_a, account, Modify::Purged(attr.clone()), ct).await;
    let ct = ct + Duration::from_secs(1);
    let modify = Modify::Present(attr.clone(), token(issued));
    sync_token_modify(server_b, account, modify, ct).await;
    let ct = ct + Duration::from_secs(1);
    replicate(server_b, &server_a, ct).await;

    drop(server_a);
    let server_a = start();
    server_a
        .initialise_helper(ct, DOMAIN_TGT_LEVEL)
        .await
        .unwrap();

    replicate(&server_a, server_b, ct + Duration::from_secs(1)).await;
    for server in [&server_a, server_b] {
        let mut txn = server.read().await.unwrap();
        let entry = txn.internal_search_uuid(account).unwrap();
        let tokens = entry.get_ava_as_apitoken_map(&attr).unwrap();
        assert_eq!(tokens.keys().collect::<Vec<_>>(), vec![&issued]);
        assert!(entry.is_revoked_id(&attr, &revoked));
    }
}

/// Login sessions merge in the same way as tokens, so their merges must be supplied too.
async fn check_session_revoke_then_issue(
    server_a: &QueryServer,
    server_b: &QueryServer,
    ahead: Duration,
) {
    let ct = duration_from_epoch_now();
    let person = Uuid::new_v4();
    let cred = Credential::new_password_only(
        &CryptoPolicy::minimum(),
        "test_password",
        OffsetDateTime::UNIX_EPOCH + ct,
    )
    .unwrap();
    let session = || {
        Value::Session(
            Uuid::new_v4(),
            Session {
                label: "label".to_string(),
                state: SessionState::NeverExpires,
                issued_at: OffsetDateTime::UNIX_EPOCH + ct,
                issued_by: IdentityId::User(person),
                cred_id: cred.uuid,
                scope: SessionScope::ReadOnly,
                type_: AuthType::Password,
                ext_metadata: Default::default(),
            },
        )
    };
    let revoked = session();
    let Value::Session(revoked_id, _) = &revoked else {
        unreachable!()
    };
    let revoked_id = *revoked_id;
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    server_a_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Name, Value::new_iname("test_person")),
            (Attribute::Uuid, Value::Uuid(person)),
            (Attribute::DisplayName, Value::new_utf8s("test_person")),
            (
                Attribute::PrimaryCredential,
                Value::Cred("primary".to_string(), cred.clone())
            ),
            (Attribute::UserAuthTokenSession, revoked.clone())
        )])
        .unwrap();
    server_a_txn.commit().unwrap();
    refresh(server_a, server_b, ct).await;

    let ct = ct + Duration::from_secs(1);
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    server_a_txn
        .internal_modify_uuid(
            person,
            &ModifyList::new_remove(
                Attribute::UserAuthTokenSession,
                PartialValue::Refer(revoked_id),
            ),
        )
        .unwrap();
    server_a_txn.commit().unwrap();
    let ct = ct + Duration::from_secs(1);
    let mut server_b_txn = server_b.write(ct + ahead).await.unwrap();
    server_b_txn
        .internal_modify_uuid(
            person,
            &ModifyList::new_append(Attribute::UserAuthTokenSession, session()),
        )
        .unwrap();
    server_b_txn.commit().unwrap();

    let session_cid = |entry: &EntrySealedCommitted| {
        *entry
            .get_changestate()
            .get_attr_cid(&Attribute::UserAuthTokenSession)
            .unwrap()
    };
    let issued_cid = {
        let mut txn = server_b.read().await.unwrap();
        session_cid(&txn.internal_search_uuid(person).unwrap())
    };

    replicate_both_ways(server_a, server_b, false, ct + Duration::from_secs(1)).await;
    for server in [server_a, server_b] {
        let mut txn = server.read().await.unwrap();
        let entry = txn.internal_search_uuid(person).unwrap();
        // The merge is later than the changes that it contains.
        assert!(session_cid(&entry) > issued_cid);
        let sessions = entry
            .get_ava_as_session_map(Attribute::UserAuthTokenSession)
            .unwrap();
        assert_eq!(sessions.len(), 2);
        assert!(matches!(
            sessions[&revoked_id].state,
            SessionState::RevokedAt(_)
        ));
    }
}

#[qs_pair_test]
async fn test_repl_session_revoke_then_issue_reverse(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    check_session_revoke_then_issue(server_a, server_b, Duration::ZERO).await;
}

/// The clock of the merging server is behind that of the other server.
#[qs_pair_test]
async fn test_repl_session_revoke_then_issue_reverse_clock_behind(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    check_session_revoke_then_issue(server_a, server_b, Duration::from_secs(60)).await;
}

/// When the clock of the other server is too far ahead, a merge must not move ours to its time.
#[qs_pair_test]
async fn test_repl_merge_ignores_wrong_clock(server_a: &QueryServer, server_b: &QueryServer) {
    let ct = duration_from_epoch_now();
    let account = api_token_account(server_a, ct).await;
    refresh(server_a, server_b, ct).await;
    let idms_a = api_token_test_idms(server_a).await;
    let idms_b = api_token_test_idms(server_b).await;
    api_token_generate(&idms_a, account, false, ct).await;
    // In tests, servers whose changes are further apart than this window don't replicate.
    let wrong = ct + REPL_SUPPLIER_ADVANCE_WINDOW - Duration::from_secs(100);
    api_token_generate(&idms_b, account, false, wrong).await;

    let ct = ct - Duration::from_secs(200);
    replicate(server_b, server_a, ct).await;
    let (tokens, _) = api_token_state(server_a, account, account).await;
    assert_eq!(tokens.len(), 2);
    let txn = server_a.write(ct).await.unwrap();
    assert!(txn.get_cid().ts < wrong);
}

const APP_PASSWORD_PERSON: Uuid = uuid!("5f1c7c55-7d3e-4a43-9d7c-3f0a4e2b6c01");
const APP_PASSWORD_GROUP: Uuid = uuid!("5f1c7c55-7d3e-4a43-9d7c-3f0a4e2b6c02");
const APP_PASSWORD_APPLICATION: Uuid = uuid!("5f1c7c55-7d3e-4a43-9d7c-3f0a4e2b6c03");

async fn app_password_generate(idms: &IdmServer, label: &str, ct: Duration) -> (String, Uuid) {
    let mut txn = idms.proxy_write(ct).await.unwrap();
    let event = GenerateApplicationPasswordEvent::new_internal(
        APP_PASSWORD_PERSON,
        APP_PASSWORD_APPLICATION,
        label.to_string(),
    );
    let password = txn.generate_application_password(&event).unwrap();
    txn.commit().unwrap();
    password
}

async fn app_password_delete(idms: &IdmServer, id: Uuid, ct: Duration) {
    let mut txn = idms.proxy_write(ct).await.unwrap();
    txn.application_password_delete(&Identity::from_internal(), APP_PASSWORD_PERSON, id)
        .unwrap();
    txn.commit().unwrap();
}

/// Whether this server lets a password be used.
async fn app_password_use(idms: &IdmServer, password: &str, ct: Duration) -> bool {
    let mut txn = idms.auth().await.unwrap();
    let event =
        LdapApplicationAuthEvent::new("test_app", APP_PASSWORD_PERSON, password.to_string())
            .unwrap();
    txn.application_auth_ldap(&event, ct)
        .await
        .unwrap()
        .is_some()
}

/// One server ends a password, by its deletion or replacement, while the other adds a new password
/// for the same account. Both changes must be kept, whichever of them is the latest.
async fn check_app_password_end_and_add(
    server_a: &QueryServer,
    server_b: &QueryServer,
    replace: bool,
    end_first: bool,
    end_supplied_first: bool,
) {
    let ct = duration_from_epoch_now();

    let mut server_a_txn = server_a.write(ct).await.unwrap();
    server_a_txn
        .internal_create(vec![
            entry_init!(
                (Attribute::Class, EntryClass::Object.to_value()),
                (Attribute::Class, EntryClass::Account.to_value()),
                (Attribute::Class, EntryClass::Person.to_value()),
                (Attribute::Name, Value::new_iname("test_person")),
                (Attribute::Uuid, Value::Uuid(APP_PASSWORD_PERSON)),
                (Attribute::DisplayName, Value::new_utf8s("test_person"))
            ),
            entry_init!(
                (Attribute::Class, EntryClass::Object.to_value()),
                (Attribute::Class, EntryClass::Group.to_value()),
                (Attribute::Name, Value::new_iname("test_app_group")),
                (Attribute::Uuid, Value::Uuid(APP_PASSWORD_GROUP)),
                (Attribute::Member, Value::ReferN(APP_PASSWORD_PERSON))
            ),
            entry_init!(
                (Attribute::Class, EntryClass::Object.to_value()),
                (Attribute::Class, EntryClass::Account.to_value()),
                (Attribute::Class, EntryClass::ServiceAccount.to_value()),
                (Attribute::Class, EntryClass::Application.to_value()),
                (Attribute::DisplayName, Value::new_utf8s("test_app")),
                (Attribute::Name, Value::new_iname("test_app")),
                (Attribute::Uuid, Value::Uuid(APP_PASSWORD_APPLICATION)),
                (Attribute::LinkedGroup, Value::Refer(APP_PASSWORD_GROUP))
            ),
        ])
        .unwrap();
    server_a_txn.commit().unwrap();

    let idms_a = api_token_test_idms(server_a).await;
    let (ended, ended_id) = app_password_generate(&idms_a, "ended", ct).await;
    let (retained, _) = app_password_generate(&idms_a, "retained", ct).await;

    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(ct).await.unwrap();
    repl_initialise(&mut server_a_txn, &mut server_b_txn).unwrap();
    server_b_txn.commit().unwrap();
    drop(server_a_txn);
    let idms_b = api_token_test_idms(server_b).await;
    assert!(app_password_use(&idms_a, &ended, ct).await);
    assert!(app_password_use(&idms_b, &ended, ct).await);

    let (end_at, add_at) = if end_first {
        (ct + Duration::from_secs(1), ct + Duration::from_secs(2))
    } else {
        (ct + Duration::from_secs(2), ct + Duration::from_secs(1))
    };
    let replacement = if replace {
        Some(app_password_generate(&idms_a, "ended", end_at).await.0)
    } else {
        app_password_delete(&idms_a, ended_id, end_at).await;
        None
    };
    let (added, added_id) = app_password_generate(&idms_b, "added", add_at).await;
    let ct = ct + Duration::from_secs(3);
    assert!(!app_password_use(&idms_a, &ended, ct).await);

    // This server doesn't know of the new password yet, so it must not claim to have deleted it.
    let mut txn = idms_a.proxy_write(ct).await.unwrap();
    assert_eq!(
        txn.application_password_delete(&Identity::from_internal(), APP_PASSWORD_PERSON, added_id),
        Err(OperationError::NoMatchingEntries)
    );
    // Once it's deleted, the same request can be repeated.
    if !replace {
        txn.application_password_delete(&Identity::from_internal(), APP_PASSWORD_PERSON, ended_id)
            .unwrap();
    }
    drop(txn);

    replicate_both_ways(server_a, server_b, end_supplied_first, ct).await;

    let mut state = Vec::new();
    for idms in [&idms_a, &idms_b] {
        let replacement = match &replacement {
            Some(replacement) => app_password_use(idms, replacement, ct).await,
            None => true,
        };
        state.push((
            app_password_use(idms, &ended, ct).await,
            app_password_use(idms, &retained, ct).await,
            app_password_use(idms, &added, ct).await,
            replacement,
        ));
    }
    // Ended, retained, added, replacement.
    assert_eq!(state, vec![(false, true, true, true); 2]);
}

#[qs_pair_test]
async fn test_repl_app_password_delete_then_add(server_a: &QueryServer, server_b: &QueryServer) {
    check_app_password_end_and_add(server_a, server_b, false, true, true).await;
}

#[qs_pair_test]
async fn test_repl_app_password_delete_then_add_reverse(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    check_app_password_end_and_add(server_a, server_b, false, true, false).await;
}

#[qs_pair_test]
async fn test_repl_app_password_add_then_delete(server_a: &QueryServer, server_b: &QueryServer) {
    check_app_password_end_and_add(server_a, server_b, false, false, true).await;
}

#[qs_pair_test]
async fn test_repl_app_password_add_then_delete_reverse(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    check_app_password_end_and_add(server_a, server_b, false, false, false).await;
}

#[qs_pair_test]
async fn test_repl_app_password_replace_then_add(server_a: &QueryServer, server_b: &QueryServer) {
    check_app_password_end_and_add(server_a, server_b, true, true, true).await;
}

#[qs_pair_test]
async fn test_repl_app_password_replace_then_add_reverse(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    check_app_password_end_and_add(server_a, server_b, true, true, false).await;
}

#[qs_pair_test]
async fn test_repl_app_password_add_then_replace(server_a: &QueryServer, server_b: &QueryServer) {
    check_app_password_end_and_add(server_a, server_b, true, false, true).await;
}

#[qs_pair_test]
async fn test_repl_app_password_add_then_replace_reverse(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    check_app_password_end_and_add(server_a, server_b, true, false, false).await;
}

/// Test the process of refreshing a consumer once it has entered a lag state.
///
/// It was noticed in a production instance that it was possible for a consumer
/// to enter an unrecoverable state where replication could no longer proceed.
///
/// We have server A and B. We will focus on A and it's RUV state.
///
/// - A accepts a change setting it's RUV to A: 1
/// - A replicates to B, setting B ruv to A: 1
/// - Now A begins to lag and exceeds the changelog max age.
/// - At this point incremental replication will cease to function.
/// - The correct response (and automatically occurs) is that A would be
///   refreshed from B. This then sets A ruv to A:1 - which is significantly
///   behind the changelog max age.
/// - Then A does a RUV trim. This set's it's RUV to A: X where X is > 1 + CL max.
/// - On next replication to B, the replication stops as now "B" appears to be
///   lagging since there is no overlap of it's RUV window to A.
///
/// The resolution in this case is two-fold.
/// On a server refresh, the server-replication-id must be reset and regenerated. This
/// ensures that any RUV state to a server is now fresh and unique
///
/// Second, to prevent tainting the RUV with outdated information, we need to stop it
/// propagating when consumed. At the end of each consumption, the RUV should be trimmed
/// if and only if entries exist in it that exceed the CL max. It is only trimmed conditionally
/// to prevent infinite replication loops since a trim implies the creation of a new anchor.

#[qs_pair_test]
async fn test_repl_increment_consumer_lagging_refresh(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    let ct = duration_from_epoch_now();

    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn)
        .and_then(|_| server_a_txn.commit())
        .is_ok());
    drop(server_b_txn);

    // - A accepts a change setting it's RUV to A: 1
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let t_uuid = Uuid::new_v4();
    assert!(server_a_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Name, Value::new_iname("testperson1")),
            (Attribute::Uuid, Value::Uuid(t_uuid)),
            (Attribute::Description, Value::new_utf8s("testperson1")),
            (Attribute::DisplayName, Value::new_utf8s("testperson1"))
        ),])
        .is_ok());

    // Take a copy of the CID here for it's s_uuid - this allows us to
    // validate later that the s_uuid is rotated, and trimmed from the
    // RUV.
    let server_a_initial_uuid = server_a_txn.get_server_uuid();

    server_a_txn.commit().expect("Failed to commit");

    // - A replicates to B, setting B ruv to A: 1
    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(duration_from_epoch_now()).await.unwrap();

    repl_incremental(&mut server_a_txn, &mut server_b_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    assert_eq!(e1.get_last_changed(), e2.get_last_changed());

    server_b_txn.commit().expect("Failed to commit");
    drop(server_a_txn);

    // - B working properly, creates an update within the max win
    let ct_half = ct + Duration::from_secs(CHANGELOG_MAX_AGE / 2);

    let mut server_b_txn = server_b.write(ct_half).await.unwrap();
    assert!(server_b_txn.purge_tombstones().is_ok());
    server_b_txn.commit().expect("Failed to commit");

    // - Now A begins to lag and exceeds the changelog max age.
    let ct = ct + Duration::from_secs(CHANGELOG_MAX_AGE + 1);

    trace!("========================================");
    // Purge tombstones - this triggers a write anchor to be created
    // on both servers, and it will also trim the old values from the ruv.
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    assert!(server_a_txn.purge_tombstones().is_ok());
    server_a_txn.commit().expect("Failed to commit");

    let mut server_b_txn = server_b.write(ct).await.unwrap();
    assert!(server_b_txn.purge_tombstones().is_ok());
    server_b_txn.commit().expect("Failed to commit");

    // - At this point incremental replication will cease to function in either
    //   direction.
    let ct = ct + Duration::from_secs(1);

    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    // The ruvs must be different
    let a_ruv_range = server_a_txn
        .get_be_txn()
        .get_ruv()
        .current_ruv_range()
        .expect("Failed to get RUV range A");
    let b_ruv_range = server_b_txn
        .get_be_txn()
        .get_ruv()
        .current_ruv_range()
        .expect("Failed to get RUV range B");

    trace!(?a_ruv_range);
    trace!(?b_ruv_range);
    assert!(a_ruv_range != b_ruv_range);

    let a_ruv_range = server_a_txn
        .consumer_get_state()
        .expect("Unable to access RUV range");

    let changes = server_b_txn
        .supplier_provide_changes(a_ruv_range)
        .expect("Unable to generate supplier changes");

    trace!(?changes);
    assert!(matches!(changes, ReplIncrementalContext::UnwillingToSupply));

    drop(server_a_txn);
    drop(server_b_txn);

    // - The correct response (and automatically occurs) is that A would be
    //   refreshed from B. This then sets A ruv to A:1 - which is significantly
    //   behind the changelog max age.
    let ct = ct + Duration::from_secs(1);

    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    // First, build the refresh context.
    let refresh_context = server_b_txn
        .supplier_provide_refresh()
        .expect("Unable to supply refresh");

    // Apply it to the server
    server_a_txn
        .consumer_apply_refresh(refresh_context)
        .expect("Unable to apply refresh");

    // Need same d_uuid
    assert_eq!(
        server_b_txn.get_domain_uuid(),
        server_a_txn.get_domain_uuid()
    );

    // Assert that the server's repl uuid was rotated as part of the refresh.
    let server_a_rotated_uuid = server_a_txn.get_server_uuid();
    assert_ne!(server_a_initial_uuid, server_a_rotated_uuid);

    // Ruvs are the same now
    let a_ruv_range = server_a_txn
        .get_be_txn()
        .get_ruv()
        .current_ruv_range()
        .expect("Failed to get RUV range A");
    let b_ruv_range = server_b_txn
        .get_be_txn()
        .get_ruv()
        .current_ruv_range()
        .expect("Failed to get RUV range B");

    trace!(?a_ruv_range);
    trace!(?b_ruv_range);

    assert!(server_a_txn.commit().is_ok());
    drop(server_b_txn);

    // - Then A does a RUV trim. This set's it's RUV to A: X where X is > 1 + CL max.

    let mut server_a_txn = server_a.write(ct).await.unwrap();
    assert!(server_a_txn.purge_tombstones().is_ok());

    let a_ruv_range = server_a_txn
        .get_be_txn()
        .get_ruv()
        .current_ruv_range()
        .expect("Failed to get RUV range A");
    trace!(?a_ruv_range);

    server_a_txn.commit().expect("Failed to commit");

    // ERROR CASE: On next replication to B, the replication stops as now "B"
    //             appears to be lagging since there is no overlap of it's RUV
    //             window to A.
    // EXPECTED: replication proceeds as usual as consumer was refreshed and should
    //           be in sync now!

    let ct = ct + Duration::from_secs(1);

    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    repl_incremental(&mut server_b_txn, &mut server_a_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    assert_eq!(e1.get_last_changed(), e2.get_last_changed());

    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);

    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(ct).await.unwrap();

    repl_incremental(&mut server_a_txn, &mut server_b_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    assert_eq!(e1.get_last_changed(), e2.get_last_changed());

    server_b_txn.commit().expect("Failed to commit");
    drop(server_a_txn);

    // Now we run the incremental replication in a loop to trim out the initial server uuid.

    let mut ct = ct;
    let changelog_quarter_life = Duration::from_secs(CHANGELOG_MAX_AGE / 4);
    let one_second = Duration::from_secs(1);

    for i in 0..8 {
        trace!("========================================");
        trace!("repl iteration {}", i);
        // Purge tombstones.
        let mut server_a_txn = server_a.write(ct).await.unwrap();
        assert!(server_a_txn.purge_tombstones().is_ok());
        server_a_txn.commit().expect("Failed to commit");

        ct += one_second;

        let mut server_b_txn = server_b.write(ct).await.unwrap();
        assert!(server_b_txn.purge_tombstones().is_ok());
        server_b_txn.commit().expect("Failed to commit");

        ct += one_second;

        // Now check incremental in both directions. Should show *no* changes
        // needed (rather than an error/lagging).
        let mut server_a_txn = server_a.write(ct).await.unwrap();
        let mut server_b_txn = server_b.read().await.unwrap();

        let a_ruv_range = server_a_txn
            .consumer_get_state()
            .expect("Unable to access RUV range");

        trace!(?a_ruv_range);

        let changes = server_b_txn
            .supplier_provide_changes(a_ruv_range)
            .expect("Unable to generate supplier changes");

        assert!(matches!(changes, ReplIncrementalContext::V1(_)));

        let result = server_a_txn
            .consumer_apply_changes(changes)
            .expect("Unable to apply changes to consumer.");

        assert!(matches!(result, ConsumerState::Ok));

        server_a_txn.commit().expect("Failed to commit");
        drop(server_b_txn);

        ct += one_second;

        // Reverse it!
        let mut server_a_txn = server_a.read().await.unwrap();
        let mut server_b_txn = server_b.write(ct).await.unwrap();

        let b_ruv_range = server_b_txn
            .consumer_get_state()
            .expect("Unable to access RUV range");

        trace!(?b_ruv_range);

        let changes = server_a_txn
            .supplier_provide_changes(b_ruv_range)
            .expect("Unable to generate supplier changes");

        assert!(matches!(changes, ReplIncrementalContext::V1(_)));

        let result = server_b_txn
            .consumer_apply_changes(changes)
            .expect("Unable to apply changes to consumer.");

        assert!(matches!(result, ConsumerState::Ok));

        drop(server_a_txn);
        server_b_txn.commit().expect("Failed to commit");

        ct += changelog_quarter_life;
    }

    // Finally, verify that the former server RUV has been trimmed out.
    let mut server_b_txn = server_b.read().await.unwrap();
    let mut server_a_txn = server_a.read().await.unwrap();

    assert_ne!(server_a_initial_uuid, server_a_rotated_uuid);

    // Ruvs are the same now
    let a_ruv_range = server_a_txn
        .get_be_txn()
        .get_ruv()
        .current_ruv_range()
        .expect("Failed to get RUV range A");

    let b_ruv_range = server_b_txn
        .get_be_txn()
        .get_ruv()
        .current_ruv_range()
        .expect("Failed to get RUV range B");

    trace!("TRACE MARKER");
    trace!(?server_a_initial_uuid, ?server_a_rotated_uuid);
    trace!(?a_ruv_range);
    trace!(?b_ruv_range);

    assert!(!a_ruv_range.contains_key(&server_a_initial_uuid));
    assert!(!b_ruv_range.contains_key(&server_a_initial_uuid));
}

// A challenge of reference entries is that we can't easily tell who they
// related to in a uuid conflict case. Thankfully, uuid conflicts are RARE
// but if they happen we need to go scortched earth and just delete anything
// that referenced a uuid in a conflict state.
#[qs_pair_test]
async fn test_repl_increment_reference_conflicts(server_a: &QueryServer, server_b: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    let cert_data = Box::new(
        Certificate::from_pem(TEST_X509_CERT_DATA).expect("Unable to parse test X509 cert data"),
    );

    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn).is_ok());

    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);

    // Now create the same entry on both servers.
    let t_uuid = Uuid::new_v4();
    let e_init = entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (Attribute::Class, EntryClass::Account.to_value()),
        (Attribute::Class, EntryClass::Person.to_value()),
        (Attribute::Name, Value::new_iname("testperson1")),
        (Attribute::Uuid, Value::Uuid(t_uuid)),
        (Attribute::Description, Value::new_utf8s("testperson1")),
        (Attribute::DisplayName, Value::new_utf8s("testperson1"))
    );

    // Create a reference on both servers to show the difference in handling.
    let ref_uuid_a = Uuid::new_v4();
    let ref_entry_a = entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (Attribute::Class, EntryClass::ClientCertificate.to_value()),
        (Attribute::Uuid, Value::Uuid(ref_uuid_a)),
        (Attribute::Refers, Value::Refer(t_uuid)),
        (
            Attribute::Certificate,
            Value::Certificate(cert_data.clone())
        )
    );

    let ref_uuid_b = Uuid::new_v4();
    let ref_entry_b = entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (Attribute::Class, EntryClass::ClientCertificate.to_value()),
        (Attribute::Uuid, Value::Uuid(ref_uuid_b)),
        (Attribute::Refers, Value::Refer(t_uuid)),
        (
            Attribute::Certificate,
            Value::Certificate(cert_data.clone())
        )
    );

    // Create on B first
    let mut server_b_txn = server_b.write(ct).await.unwrap();
    assert!(server_b_txn
        .internal_create(vec![e_init.clone(), ref_entry_b.clone()])
        .is_ok());
    server_b_txn.commit().expect("Failed to commit");

    // Get a new time.
    let ct = duration_from_epoch_now();
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    assert!(server_a_txn
        .internal_create(vec![e_init.clone(), ref_entry_a.clone()])
        .is_ok());
    server_a_txn.commit().expect("Failed to commit");

    trace!("========================================");
    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(duration_from_epoch_now()).await.unwrap();

    repl_incremental(&mut server_a_txn, &mut server_b_txn);
    // Replicate A to B. B should ignore the incoming conflict entry, but it will
    // delete it's reference entry. It also needs to ignore the incoming reference.

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    // A is newer than B, so this is a basic assertion.
    assert!(e1.get_last_changed() > e2.get_last_changed());

    // Should not have been brought in.
    let ref_a_on_b = server_b_txn
        .internal_search_all_uuid(ref_uuid_a)
        .expect("Unable to access new entry.");

    // Must now be a conflict
    let cnf_ref_b_on_b = server_b_txn
        .internal_search_conflict_uuid(ref_uuid_b)
        .expect("Unable to conflict entries.")
        .pop()
        .expect("No conflict entries present");

    trace!(?ref_a_on_b);
    trace!(?cnf_ref_b_on_b);

    server_b_txn.commit().expect("Failed to commit");
    drop(server_a_txn);

    trace!("========================================");
    // Replicate B to A. A should replace with B, and create the
    // conflict entry as it's the origin of the conflict.
    //
    // Additionally, A should now also conflict it's reference entry too.

    let mut server_a_txn = server_a.write(duration_from_epoch_now()).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    repl_incremental(&mut server_b_txn, &mut server_a_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    // These are now the same entry.
    assert_eq!(e1.get_last_changed(), e2.get_last_changed());

    // A will now have created a conflict for the original entry.
    let cnf_user_on_a = server_a_txn
        .internal_search_conflict_uuid(t_uuid)
        .expect("Unable to conflict entries.")
        .pop()
        .expect("No conflict entries present");

    // A should now have the conflict of it's reference.
    let cnf_ref_a_on_a = server_a_txn
        .internal_search_conflict_uuid(ref_uuid_a)
        .expect("Unable to conflict entries.")
        .pop()
        .expect("No conflict entries present");

    // A will have replicated in the conflict reference from B.
    let cnf_ref_b_on_a = server_a_txn
        .internal_search_conflict_uuid(ref_uuid_b)
        .expect("Unable to conflict entries.")
        .pop()
        .expect("No conflict entries present");

    trace!(?cnf_user_on_a);
    trace!(?cnf_ref_a_on_a);
    trace!(?cnf_ref_b_on_a);

    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);

    trace!("========================================");
    // Assert all the conflict entries get replicated around as expected.
    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(duration_from_epoch_now()).await.unwrap();

    repl_incremental(&mut server_a_txn, &mut server_b_txn);

    // B will now have recieve A's conflict for the original entry.
    let cnf_user_on_b = server_b_txn
        .internal_search_conflict_uuid(t_uuid)
        .expect("Unable to conflict entries.")
        .pop()
        .expect("No conflict entries present");

    // B should now have the conflict of A's reference.
    let cnf_ref_a_on_b = server_b_txn
        .internal_search_conflict_uuid(ref_uuid_a)
        .expect("Unable to conflict entries.")
        .pop()
        .expect("No conflict entries present");

    // And we still have conflict from B
    let cnf_ref_b_on_b = server_b_txn
        .internal_search_conflict_uuid(ref_uuid_b)
        .expect("Unable to conflict entries.")
        .pop()
        .expect("No conflict entries present");

    trace!(?cnf_user_on_b);
    trace!(?cnf_ref_a_on_b);
    trace!(?cnf_ref_b_on_b);

    server_b_txn.commit().expect("Failed to commit");
    drop(server_a_txn);
}

// Test change of domain version over incremental.
//
// todo when I have domain version migrations working.

fn branding_record(split: bool) -> Vec<u8> {
    use crate::server::branding::{encode_theme, BrandingImage};
    use kanidm_proto::internal::{BrandingFields, BrandingLayout, BrandingMediaType};

    encode_theme(BrandingFields {
        logo: Some(BrandingImage {
            media_type: BrandingMediaType::Png,
            data: include_bytes!("../server/branding/fixtures/grey.png").to_vec(),
        }),
        layout: Some(if split {
            BrandingLayout::Split
        } else {
            BrandingLayout::Centred
        }),
        ..Default::default()
    })
    .unwrap()
}

fn write_branding(tx: &mut QueryServerWriteTransaction<'_>, record: Option<Vec<u8>>) {
    let attr = Attribute::DomainUiBranding;
    let change = match record {
        Some(bytes) => ModifyList::new_purge_and_set(attr, Value::PrivateBinary(bytes)),
        None => ModifyList::new_purge(attr),
    };
    tx.internal_modify_uuid(UUID_DOMAIN_INFO, &change).unwrap();
}

async fn assert_branding(
    server: &QueryServer,
    expected: Option<&[u8]>,
    state: &str,
) -> crate::server::branding::BrandingSnapshot {
    use crate::server::branding::{digest, BrandingSnapshot};
    let mut tx = server.read().await.unwrap();
    let entry = tx.internal_search_uuid(UUID_DOMAIN_INFO).unwrap();
    assert_eq!(
        entry.get_ava_single_private_binary(Attribute::DomainUiBranding),
        expected
    );
    let snapshot = tx.domain_info().branding();
    assert_eq!(snapshot.state(), state);
    assert_eq!(
        snapshot.revision(),
        expected.map_or_else(|| "unset".to_string(), digest)
    );
    if let BrandingSnapshot::Ready(ready) = snapshot {
        for (_, image) in ready.theme().images() {
            assert_eq!(ready.asset(&digest(&image.data)).unwrap().data, image.data);
        }
    }
    snapshot.clone()
}

#[qs_pair_test]
async fn test_repl_branding_whole_theme(server_a: &QueryServer, server_b: &QueryServer) {
    let ct = duration_from_epoch_now();
    let original = branding_record(false);
    let different = branding_record(true);
    let mut writer = server_a.write(ct).await.unwrap();
    write_branding(&mut writer, Some(original.clone()));
    writer.commit().unwrap();

    let mut supplier = server_a.read().await.unwrap();
    let mut consumer = server_b.write(ct).await.unwrap();
    repl_initialise(&mut supplier, &mut consumer).unwrap();
    consumer.commit().unwrap();
    drop(supplier);
    assert_eq!(
        assert_branding(server_a, Some(&original), "ready").await,
        assert_branding(server_b, Some(&original), "ready").await
    );

    for (round, (reset, a_supplies_first)) in
        [(false, true), (false, false), (true, true), (true, false)]
            .into_iter()
            .enumerate()
    {
        let ct = ct + Duration::from_secs(10 * (round as u64 + 1));
        let mut a = server_a.write(ct).await.unwrap();
        write_branding(&mut a, Some(different.clone()));
        let cid_a = *a
            .internal_search_uuid(UUID_DOMAIN_INFO)
            .unwrap()
            .get_changestate()
            .get_attr_cid(&Attribute::DomainUiBranding)
            .unwrap();
        a.commit().unwrap();
        let mut b = server_b.write(ct).await.unwrap();
        if reset {
            write_branding(&mut b, None);
        } else {
            write_branding(&mut b, Some(original.clone()));
        }
        let cid_b = *b
            .internal_search_uuid(UUID_DOMAIN_INFO)
            .unwrap()
            .get_changestate()
            .get_attr_cid(&Attribute::DomainUiBranding)
            .unwrap();
        b.commit().unwrap();
        if round != 0 {
            assert_eq!(cid_a.ts, cid_b.ts);
        }

        let mut b = server_b.write(ct + Duration::from_secs(1)).await.unwrap();
        b.internal_modify_uuid(
            UUID_DOMAIN_INFO,
            &ModifyList::new_purge_and_set(
                Attribute::DomainDisplayName,
                Value::new_utf8(format!("Synthetic site {round}")),
            ),
        )
        .unwrap();
        b.commit().unwrap();
        replicate_both_ways(
            server_a,
            server_b,
            a_supplies_first,
            ct + Duration::from_secs(2),
        )
        .await;

        let expected: Option<&[u8]> = match (cid_a > cid_b, reset) {
            (false, false) => Some(&original),
            (true, _) => Some(&different),
            (false, true) => None,
        };
        let state = if expected.is_some() { "ready" } else { "unset" };
        assert_eq!(
            assert_branding(server_a, expected, state).await,
            assert_branding(server_b, expected, state).await
        );
        let expected_display = format!("Synthetic site {round}");
        for server in [server_a, server_b] {
            assert_eq!(
                server.read().await.unwrap().domain_info().display_name(),
                expected_display
            );
        }
        // Start the next race from a third known value, so both peers
        // actually change the attribute and always have equal timestamps.
        let mut a = server_a.write(ct + Duration::from_secs(3)).await.unwrap();
        // Reuse the same art with a different, valid surface setting.
        use crate::server::branding::{encode_theme, BrandingImage};
        use kanidm_proto::internal::{BrandingFields, BrandingSurface};
        let starter = encode_theme(BrandingFields::<BrandingImage> {
            surface: Some(if round % 2 == 0 {
                BrandingSurface::Plain
            } else {
                BrandingSurface::Paper
            }),
            ..Default::default()
        })
        .unwrap();
        write_branding(&mut a, Some(starter));
        a.commit().unwrap();
        replicate(server_a, server_b, ct + Duration::from_secs(4)).await;
    }
}

fn replace_wire_branding(batch: &mut serde_json::Value, replacement: &[u8], expected: &[u8]) {
    fn replace(
        value: &mut serde_json::Value,
        replacement: &[u8],
        expected: &serde_json::Value,
    ) -> usize {
        match value {
            serde_json::Value::Object(map) => {
                if let Some(attr) = map.get_mut(ATTR_DOMAIN_UI_BRANDING) {
                    let bytes = &mut attr["attr"]["E2"][0];
                    assert_eq!(bytes, expected);
                    *bytes = serde_json::to_value(replacement).unwrap();
                    1
                } else {
                    map.values_mut()
                        .map(|value| replace(value, replacement, expected))
                        .sum()
                }
            }
            serde_json::Value::Array(items) => items
                .iter_mut()
                .map(|item| replace(item, replacement, expected))
                .sum(),
            _ => 0,
        }
    }
    assert_eq!(
        replace(batch, replacement, &serde_json::to_value(expected).unwrap()),
        1
    );
}

#[qs_pair_test]
async fn test_repl_branding_invalid_is_local_to_presentation(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    use crate::server::branding::MAX_BRANDING_RECORD;

    let ct = duration_from_epoch_now();
    let first = branding_record(false);
    let second = branding_record(true);
    for (round, invalid) in [
        vec![0xff],
        vec![0x82, 2, 0xff],
        vec![0; MAX_BRANDING_RECORD + 1],
    ]
    .into_iter()
    .enumerate()
    {
        let ct = ct + Duration::from_secs(10 * round as u64);
        let person = Uuid::new_v4();
        let session_id = Uuid::new_v4();
        let credential = |password| {
            Credential::new_password_only(
                &CryptoPolicy::minimum(),
                password,
                OffsetDateTime::UNIX_EPOCH + ct,
            )
            .unwrap()
        };
        let original = credential("synthetic example one");
        let replacement = credential("synthetic example two");
        let mut a = server_a.write(ct).await.unwrap();
        write_branding(&mut a, Some(first.clone()));
        a.internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Uuid, Value::Uuid(person)),
            (
                Attribute::Name,
                Value::new_iname(&format!("synthetic{round}"))
            ),
            (
                Attribute::DisplayName,
                Value::new_utf8s("Synthetic test account")
            ),
            (
                Attribute::PrimaryCredential,
                Value::Cred("primary".into(), original.clone())
            ),
            (
                Attribute::UserAuthTokenSession,
                Value::Session(
                    session_id,
                    Session {
                        label: "synthetic".into(),
                        state: SessionState::NeverExpires,
                        issued_at: OffsetDateTime::UNIX_EPOCH + ct,
                        issued_by: IdentityId::User(person),
                        cred_id: original.uuid,
                        scope: SessionScope::ReadOnly,
                        type_: AuthType::Password,
                        ext_metadata: Default::default(),
                    }
                )
            )
        )])
        .unwrap();
        a.commit().unwrap();
        {
            let mut a = server_a.read().await.unwrap();
            let mut b = server_b.write(ct).await.unwrap();
            repl_initialise(&mut a, &mut b).unwrap();
            b.commit().unwrap();
        }
        assert_branding(server_b, Some(&first), "ready").await;

        let mut a = server_a.write(ct + Duration::from_secs(1)).await.unwrap();
        write_branding(&mut a, Some(second.clone()));
        a.internal_modify_uuid(
            person,
            &ModifyList::new_list(vec![
                Modify::Removed(
                    Attribute::UserAuthTokenSession,
                    PartialValue::Refer(session_id),
                ),
                Modify::Purged(Attribute::PrimaryCredential),
                Modify::Present(
                    Attribute::PrimaryCredential,
                    Value::Cred("primary".into(), replacement.clone()),
                ),
            ]),
        )
        .unwrap();
        a.commit().unwrap();

        for refresh in [false, true] {
            let mut b = server_b.write(ct + Duration::from_secs(2)).await.unwrap();
            let mut a = server_a.read().await.unwrap();
            if refresh {
                let mut wire = serde_json::to_value(a.supplier_provide_refresh().unwrap()).unwrap();
                replace_wire_branding(&mut wire, &invalid, &second);
                b.consumer_apply_refresh(serde_json::from_value(wire).unwrap())
                    .unwrap();
            } else {
                let batch = a
                    .supplier_provide_changes(b.consumer_get_state().unwrap())
                    .unwrap();
                let mut wire = serde_json::to_value(batch).unwrap();
                replace_wire_branding(&mut wire, &invalid, &second);
                b.consumer_apply_changes(serde_json::from_value(wire).unwrap())
                    .unwrap();
            }
            b.commit().unwrap();
            drop(a);
            assert_branding(server_b, Some(&invalid), "unavailable").await;

            let mut b = server_b.read().await.unwrap();
            let account = b.internal_search_uuid(person).unwrap();
            assert_eq!(
                account
                    .get_ava_set(Attribute::PrimaryCredential)
                    .unwrap()
                    .to_value_iter()
                    .next()
                    .and_then(|value| match value {
                        Value::Cred(_, credential) => Some(credential.uuid),
                        _ => None,
                    }),
                Some(replacement.uuid)
            );
            assert!(matches!(
                account
                    .get_ava_as_session_map(Attribute::UserAuthTokenSession)
                    .unwrap()[&session_id]
                    .state,
                SessionState::RevokedAt(_)
            ));
            let mut backup = Vec::new();
            b.get_be_txn()
                .backup(&mut backup, BackupCompression::NoCompression)
                .unwrap();
            drop(b);
            let schema = Schema::new().unwrap();
            let indexes = schema.write().reload_idxmeta();
            let be =
                Backend::new(BackendConfig::new_test("branding_restore"), indexes, false).unwrap();
            {
                let mut tx = be.write().unwrap();
                tx.restore(backup.as_slice(), BackupCompression::NoCompression)
                    .unwrap();
                tx.commit().unwrap();
            }
            let restored =
                QueryServer::new(be, schema, "example.com".to_owned(), Duration::ZERO).unwrap();
            restored
                .initialise_helper(ct + Duration::from_secs(3), DOMAIN_LEVEL_1_14)
                .await
                .unwrap();
            assert_branding(&restored, Some(&invalid), "unavailable").await;
            let mut tx = restored.write(ct + Duration::from_secs(4)).await.unwrap();
            tx.internal_modify_uuid(
                UUID_DOMAIN_INFO,
                &ModifyList::new_purge_and_set(
                    Attribute::DomainDisplayName,
                    Value::new_utf8s("Synthetic restored site"),
                ),
            )
            .unwrap();
            tx.commit().unwrap();
            assert_branding(&restored, Some(&invalid), "unavailable").await;
            let mut tx = restored.write(ct + Duration::from_secs(5)).await.unwrap();
            write_branding(&mut tx, None);
            tx.commit().unwrap();
            assert_branding(&restored, None, "unset").await;
        }
    }
}

#[qs_pair_test]
async fn test_repl_branding_cap_cost(server_a: &QueryServer, server_b: &QueryServer) {
    use crate::server::branding::{encode_theme, BrandingImage, MAX_BRANDING_RECORD};
    use kanidm_proto::internal::{BrandingFields, BrandingMediaType};
    use std::time::Instant;

    // Empty consecutive IDAT chunks are legal and do not affect pixels. Use
    // them to reach the exact aggregate limit with no external artwork.
    const SLOT: usize = 192 * 1024;
    const EMPTY_IDAT: &[u8] = &[0, 0, 0, 0, b'I', b'D', b'A', b'T', 0x35, 0xaf, 0x06, 0x1e];
    let mut data = (1..=512)
        .find_map(|width| {
            let pixels: Vec<_> = (0..width).map(|i| ((i * 79 + i / 7) % 256) as u8).collect();
            let png =
                lodepng::encode_memory(&pixels, width, 1, lodepng::ColorType::GREY, 8).unwrap();
            (SLOT - png.len())
                .is_multiple_of(EMPTY_IDAT.len())
                .then_some(png)
        })
        .unwrap();
    let end = data.split_off(data.len() - 12);
    while data.len() + end.len() < SLOT {
        data.extend_from_slice(EMPTY_IDAT);
    }
    data.extend_from_slice(&end);
    assert_eq!(data.len(), SLOT);
    let image = BrandingImage {
        media_type: BrandingMediaType::Png,
        data,
    };
    let record = encode_theme(BrandingFields {
        sign_in: Some(image.clone()),
        sign_in_compact: Some(image.clone()),
        help: Some(image.clone()),
        signed_out: Some(image),
        ..Default::default()
    })
    .unwrap();
    assert!(record.len() <= MAX_BRANDING_RECORD);
    let ct = duration_from_epoch_now();

    let started = Instant::now();
    let mut a = server_a.write(ct).await.unwrap();
    write_branding(&mut a, Some(record.clone()));
    a.commit().unwrap();
    let write = started.elapsed();

    let started = Instant::now();
    let mut a = server_a.read().await.unwrap();
    let refresh = a.supplier_provide_refresh().unwrap();
    let refresh_json = serde_json::to_vec(&refresh).unwrap();
    let mut b = server_b.write(ct).await.unwrap();
    b.consumer_apply_refresh(serde_json::from_slice(&refresh_json).unwrap())
        .unwrap();
    b.commit().unwrap();
    let refresh = started.elapsed();

    let started = Instant::now();
    let mut backup = Vec::new();
    a.get_be_txn()
        .backup(&mut backup, BackupCompression::NoCompression)
        .unwrap();
    let backup_elapsed = started.elapsed();
    drop(a);
    assert_branding(server_b, Some(&record), "ready").await;
    eprintln!(
        "branding cap: {} image bytes, {} record bytes, {} refresh JSON bytes, {} backup bytes, write {:?}, refresh {:?}, backup {:?}",
        4 * SLOT, record.len(), refresh_json.len(), backup.len(), write, refresh, backup_elapsed
    );
}
