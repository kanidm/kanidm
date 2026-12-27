//! These contain the server "cores". These are able to startup the server
//! (bootstrap) to a running state and then execute tasks. This is where modules
//! are logically ordered based on their depenedncies for execution. Some of these
//! are task-only i.e. reindexing, and some of these launch the server into a
//! fully operational state (https, ldap, etc).
//!
//! Generally, this is the "entry point" where the server begins to run, and
//! the entry point for all client traffic which is then directed to the
//! various `actors`.

#![deny(warnings)]
#![warn(unused_extern_crates)]
#![warn(unused_imports)]
#![deny(clippy::todo)]
#![deny(clippy::unimplemented)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]
#![deny(clippy::panic)]
#![deny(clippy::unreachable)]
#![deny(clippy::await_holding_lock)]
#![deny(clippy::needless_pass_by_value)]
#![deny(clippy::trivially_copy_pass_by_ref)]
#![deny(clippy::indexing_slicing)]

#[macro_use]
extern crate tracing;
#[macro_use]
extern crate kanidmd_lib;

mod actors;
pub mod admin;
pub mod config;
mod crypto;
#[cfg(test)]
mod dcr_browser_rehearsal;
mod https;
mod interval;
mod ldaps;
mod repl;
pub mod scim_outbound;
mod tcp;
mod utils;

use crate::{
    actors::{QueryServerReadV1, QueryServerWriteV1},
    admin::AdminActor,
    config::{Configuration, ServerRole},
    interval::IntervalActor,
    repl::ReplicationServerHandles,
    scim_outbound::{ActivationStore, Writer},
    utils::touch_file_or_quit,
};
use crypto_glue::{
    s256::{Sha256, Sha256Output},
    traits::Digest,
};
use kanidm_proto::{
    backup::BackupCompression, internal::OperationError, scim_v1::client::ScimAssertGeneric,
};
use kanidmd_lib::{
    be::{Backend, BackendConfig, BackendTransaction, BackendWriteTransaction},
    idm::ldap::LdapServer,
    prelude::*,
    schema::Schema,
    server::scim_outbound::has_destinations,
    status::StatusActor,
    value::CredentialType,
};
use regex::Regex;
use sketching::LoggerType;
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::{Display, Formatter},
    path::{Path, PathBuf},
    sync::{Arc, LazyLock},
    time::Duration,
};
use tokio::{sync::broadcast, task};
use tokio_rustls::TlsAcceptor;

#[cfg(not(target_family = "windows"))]
use libc::umask;

pub const KANIDM_PKG_VERSION: &str = env!("KANIDM_PKG_VERSION");

// === internal setup helpers

fn setup_backend(config: &Configuration, schema: &Schema) -> Result<Backend, OperationError> {
    setup_backend_vacuum(config, schema, false)
}

fn setup_backend_vacuum(
    config: &Configuration,
    schema: &Schema,
    vacuum: bool,
) -> Result<Backend, OperationError> {
    // Limit the scope of the schema txn.
    // let schema_txn = task::block_on(schema.write());
    let schema_txn = schema.write();
    let idxmeta = schema_txn.reload_idxmeta();

    let pool_size: u32 = config.threads as u32;

    let cfg = BackendConfig::new(
        config.db_path.as_deref(),
        pool_size,
        config.db_fs_type.unwrap_or_default(),
        config.db_arc_size,
    );

    Backend::new(cfg, idxmeta, vacuum)
}

// TODO #54: We could move most of the be/schema/qs setup and startup
// outside of this call, then pass in "what we need" in a cloneable
// form, this way we could have separate Idm vs Qs threads, and dedicated
// threads for write vs read
async fn setup_qs_idms(
    be: Backend,
    schema: Schema,
    config: &Configuration,
    #[cfg(test)] dcr_browser_fixture: bool,
) -> Result<
    (
        QueryServer,
        IdmServer,
        IdmServerDelayed,
        IdmServerAudit,
        Option<ActivationStore>,
    ),
    OperationError,
> {
    let curtime = duration_from_epoch_now();
    #[cfg(test)]
    let (query_server, activation) = if dcr_browser_fixture {
        let fixture =
            dcr_browser_rehearsal::initialise_fixture(be, schema, config, curtime).await?;
        (fixture, None)
    } else {
        initialise_query_server(be, schema, config, curtime).await?
    };
    #[cfg(not(test))]
    let (query_server, activation) = initialise_query_server(be, schema, config, curtime).await?;

    // We generate a SINGLE idms only!
    let is_integration_test = config.integration_test_config.is_some();
    let (idms, idms_delayed, idms_audit) = IdmServer::new(
        query_server.clone(),
        &config.origin,
        is_integration_test,
        curtime,
    )
    .await?;

    Ok((query_server, idms, idms_delayed, idms_audit, activation))
}

async fn setup_qs(
    be: Backend,
    schema: Schema,
    config: &Configuration,
) -> Result<QueryServer, OperationError> {
    let (server, _) =
        initialise_query_server(be, schema, config, duration_from_epoch_now()).await?;
    Ok(server)
}

async fn initialise_query_server(
    be: Backend,
    schema: Schema,
    config: &Configuration,
    curtime: Duration,
) -> Result<(QueryServer, Option<ActivationStore>), OperationError> {
    let (server, activation) = configured_query_server(be, schema, config, curtime)?;
    server.initialise_helper(curtime, DOMAIN_TGT_LEVEL).await?;
    Ok((server, activation))
}

fn configured_query_server(
    be: Backend,
    schema: Schema,
    config: &Configuration,
    curtime: Duration,
) -> Result<(QueryServer, Option<ActivationStore>), OperationError> {
    let local_origin = config
        .schema_manifest_local_origin
        .as_ref()
        .or_else(|| config.repl_config.as_ref().map(|repl| &repl.origin))
        .unwrap_or(&config.origin);
    if config.schema_manifest_local_origin.is_some()
        && config.schema_manifest_publisher.as_ref() != Some(local_origin)
    {
        return Err(OperationError::InvalidSchemaState(
            "schema_manifest_local_origin must match schema_manifest_publisher".into(),
        ));
    }
    let server = QueryServer::new(be, schema, config.domain.clone(), curtime)?
        .with_schema_manifest_publisher(config.schema_manifest_publisher.clone(), local_origin);
    // Refresh and the worker must serialise changes through the same activation store.
    let Some(db_path) = &config.db_path else {
        return Ok((server, None));
    };
    let activation = ActivationStore::for_database(db_path);
    let refresh = activation.clone();
    let server = server.with_scim_outbound_invalidation(Arc::new(move || {
        refresh.invalidate().map_err(|err| {
            error!(?err, "Unable to deactivate outbound SCIM on this host");
            OperationError::InvalidState
        })
    }));
    Ok((server, Some(activation)))
}

async fn outbound_writer(
    server: QueryServer,
    activation: Option<ActivationStore>,
    config: &Configuration,
    config_test: bool,
    trusted_cas: BTreeMap<Uuid, Vec<u8>>,
) -> Option<Arc<Writer>> {
    let store = activation?;
    if config_test
        || config.integration_test_config.is_some()
        || config.role == ServerRole::ReadOnlyReplica
    {
        return None;
    }
    let tx = server
        .read()
        .await
        .inspect_err(|err| {
            error!(?err, "Unable to check outbound SCIM schema");
        })
        .ok()?;
    // Unsupported domain levels have no worker.
    kanidmd_lib::idm::scim_outbound::storage::check_schema(&tx).ok()?;
    drop(tx);
    let writer = Arc::new(Writer::new(server, store, trusted_cas));
    writer
        .finish_restore()
        .await
        .inspect_err(|err| {
            error!(
                ?err,
                "Outbound SCIM disabled until restored designations can be retired"
            );
        })
        .ok()?;
    Some(writer)
}

async fn outbound_shutdown(mut receiver: broadcast::Receiver<CoreAction>) {
    // A lost shutdown signal must also stop the writer.
    while let Ok(CoreAction::Reload) = receiver.recv().await {}
}

#[cfg(test)]
mod schema_publisher_tests {
    use super::*;
    use kanidmd_lib::{constants::uuids::UUID_DOMAIN_INFO, schema::SchemaTransaction};

    #[tokio::test]
    async fn publisher_keeps_original_identity_when_replication_origin_changes() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = Configuration::new_for_test();
        config.db_path = Some(dir.path().join("publisher.db"));
        let standalone_origin = config.origin.clone();
        config.schema_manifest_publisher = Some(standalone_origin.clone());
        let schema = Schema::new().unwrap();
        let backend = setup_backend(&config, &schema).unwrap();
        let server = setup_qs(backend, schema, &config).await.unwrap();
        let mut edit: serde_json::Value = serde_json::from_str(include_str!(
            "../../../examples/person-schema-manifest.json"
        ))
        .unwrap();
        let change = ModifyList::new_purge_and_set(
            Attribute::DomainSchemaManifest,
            Value::new_utf8(edit.to_string()),
        );
        let mut txn = server.write(duration_from_epoch_now()).await.unwrap();
        txn.internal_modify_uuid(UUID_DOMAIN_INFO, &change).unwrap();
        txn.commit().unwrap();
        let initial = serde_json::to_value(
            server
                .read()
                .await
                .unwrap()
                .supplier_provide_refresh()
                .unwrap(),
        )
        .unwrap();
        drop(server);

        let replication_origin = "repl://replica.example.com:8444".parse().unwrap();
        config.repl_config = Some(repl::config::ReplicationConfiguration {
            origin: replication_origin,
            ..Default::default()
        });
        let schema = Schema::new().unwrap();
        let backend = setup_backend(&config, &schema).unwrap();
        let replica = setup_qs(backend, schema, &config).await.unwrap();
        let mut txn = replica.write(duration_from_epoch_now()).await.unwrap();
        assert!(matches!(
            txn.internal_modify_uuid(UUID_DOMAIN_INFO, &change),
            Err(OperationError::AccessDenied)
        ));
        drop(txn);
        drop(replica);

        config.schema_manifest_local_origin = Some(standalone_origin);
        let schema = Schema::new().unwrap();
        let backend = setup_backend(&config, &schema).unwrap();
        let publisher = setup_qs(backend, schema, &config).await.unwrap();
        let mut txn = publisher.write(duration_from_epoch_now()).await.unwrap();
        assert!(txn
            .get_schema()
            .get_attributes()
            .contains_key(&Attribute::from("ext_eyecolour")));
        edit["revision"] = 2.into();
        edit["expectedHash"] = initial["withschema"]["manifest"]["hash"].clone();
        edit["personAttributes"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({
                "name": "ext_office", "syntax": "string"
            }));
        let next_change = ModifyList::new_purge_and_set(
            Attribute::DomainSchemaManifest,
            Value::new_utf8(edit.to_string()),
        );
        txn.internal_modify_uuid(UUID_DOMAIN_INFO, &next_change)
            .unwrap();
        txn.commit().unwrap();
        let active = serde_json::to_value(
            publisher
                .read()
                .await
                .unwrap()
                .supplier_provide_refresh()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(active["withschema"]["manifest"]["document"]["revision"], 2);
        assert_eq!(
            active["withschema"]["manifest"]["document"]["publisher"],
            config.schema_manifest_publisher.as_ref().unwrap().as_str()
        );
        drop(publisher);

        config.schema_manifest_local_origin = None;
        config.schema_manifest_publisher =
            Some(config.repl_config.as_ref().unwrap().origin.clone());
        let schema = Schema::new().unwrap();
        let backend = setup_backend(&config, &schema).unwrap();
        assert!(matches!(
            setup_qs(backend, schema, &config).await,
            Err(OperationError::SchemaViolation(_))
        ));
    }

    #[tokio::test]
    async fn schema_free_backup_keeps_publication_paused_on_disk_until_confirmed() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = Configuration::new_for_test();
        config.db_path = Some(dir.path().join("publisher.db"));
        config.schema_manifest_publisher = Some(config.origin.clone());
        let schema = Schema::new().unwrap();
        let backend = setup_backend(&config, &schema).unwrap();
        let server = setup_qs(backend, schema, &config).await.unwrap();
        let mut backup = Vec::new();
        server
            .read()
            .await
            .unwrap()
            .get_be_txn()
            .backup(&mut backup, BackupCompression::Gzip)
            .unwrap();
        drop(server);

        let schema = Schema::new().unwrap();
        let backend = setup_backend(&config, &schema).unwrap();
        let mut txn = backend.write().unwrap();
        txn.restore(backup.as_slice(), BackupCompression::Gzip)
            .unwrap();
        txn.commit().unwrap();
        drop(backend);

        let schema = Schema::new().unwrap();
        let backend = setup_backend(&config, &schema).unwrap();
        let server = setup_qs(backend, schema, &config).await.unwrap();
        let edit: serde_json::Value = serde_json::from_str(include_str!(
            "../../../examples/person-schema-manifest.json"
        ))
        .unwrap();
        let change = ModifyList::new_purge_and_set(
            Attribute::DomainSchemaManifest,
            Value::new_utf8(edit.to_string()),
        );
        let mut txn = server.write(duration_from_epoch_now()).await.unwrap();
        assert!(matches!(
            txn.internal_modify_uuid(UUID_DOMAIN_INFO, &change),
            Err(OperationError::SchemaViolation(_))
        ));
        assert!(txn
            .resume_schema_publication(Some(&"0".repeat(64)))
            .is_err());
        txn.resume_schema_publication(None).unwrap();
        txn.commit().unwrap();

        let mut txn = server.write(duration_from_epoch_now()).await.unwrap();
        txn.internal_modify_uuid(UUID_DOMAIN_INFO, &change).unwrap();
        txn.commit().unwrap();
        let mut txn = server.write(duration_from_epoch_now()).await.unwrap();
        assert!(txn.resume_schema_publication(None).is_err());
    }
}

#[cfg(test)]
mod scim_outbound_activation_tests {
    use super::*;
    use kanidmd_lib::entry::{Entry, EntryInit, EntryNew};
    use serde_json::json;

    async fn start(config: &Configuration) -> QueryServer {
        let schema = Schema::new().unwrap();
        let backend = setup_backend(config, &schema).unwrap();
        setup_qs(backend, schema, config).await.unwrap()
    }

    #[tokio::test]
    async fn only_serving_writable_replicas_start_a_writer() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = Configuration::new_for_test();
        config.db_path = Some(dir.path().join("unconfigured.db"));
        config.integration_test_config = None;
        let server = start(&config).await;
        let store = ActivationStore::for_database(config.db_path.as_ref().unwrap());
        for (role, config_test, expected) in [
            (ServerRole::WriteReplicaNoUI, true, false),
            (ServerRole::ReadOnlyReplica, false, false),
            (ServerRole::WriteReplicaNoUI, false, true),
        ] {
            config.role = role;
            let writer = outbound_writer(
                server.clone(),
                Some(store.clone()),
                &config,
                config_test,
                BTreeMap::new(),
            )
            .await;
            assert_eq!(writer.is_some(), expected);
        }
        // Starting the worker must not implicitly activate a destination.
        assert!(!dir
            .path()
            .join("unconfigured.db.scim-outbound.json")
            .exists());
    }

    #[tokio::test]
    async fn shutdown_ignores_reload_and_stops_on_lost_messages() {
        let (send, receive) = broadcast::channel(1);
        let stop = outbound_shutdown(receive);
        tokio::pin!(stop);
        send.send(CoreAction::Reload).unwrap();
        tokio::select! {
            biased;
            () = &mut stop => panic!("Reload stopped the writer"),
            () = tokio::task::yield_now() => {}
        }
        send.send(CoreAction::Shutdown).unwrap();
        stop.await;
        let receive = send.subscribe();
        send.send(CoreAction::Shutdown).unwrap();
        send.send(CoreAction::Reload).unwrap();
        outbound_shutdown(receive).await;
    }

    /// Nothing can activate a host without the draft schema, so write the record.
    fn activate(db_path: &Path) -> (ActivationStore, Uuid) {
        let store = ActivationStore::for_database(db_path);
        let destination = Uuid::new_v4();
        let designation = json!({"replica": Uuid::new_v4(), "generation": Uuid::new_v4()});
        let record = json!({
            "version": 1,
            "active": {destination.to_string(): designation},
            "restored": false,
            "retired": [],
        });
        let mut path = db_path.as_os_str().to_owned();
        path.push(".scim-outbound.json");
        std::fs::write(path, record.to_string()).unwrap();
        assert!(store.get(destination).unwrap().is_some());
        (store, destination)
    }

    async fn unavailable_backup_preserves_host(backup: &Path) {
        let dir = tempfile::tempdir().unwrap();
        let mut config = Configuration::new_for_test();
        let database = dir.path().join("kanidm.db");
        config.db_path = Some(database.clone());
        drop(start(&config).await);
        let (store, destination) = activate(&database);
        let activation = dir.path().join("kanidm.db.scim-outbound.json");
        let original_database = std::fs::read(&database).unwrap();
        let original_activation = std::fs::read(&activation).unwrap();

        assert_eq!(
            restore_server_core(&config, backup).await,
            Err(OperationError::FsError)
        );

        assert_eq!(std::fs::read(&database).unwrap(), original_database);
        assert_eq!(std::fs::read(&activation).unwrap(), original_activation);
        assert!(store.get(destination).unwrap().is_some());

        // Preflight must also avoid creating a new database or host sidecar.
        let new_database = dir.path().join("new.db");
        config.db_path = Some(new_database.clone());
        assert_eq!(
            restore_server_core(&config, backup).await,
            Err(OperationError::FsError)
        );
        assert!(!new_database.exists());
        assert!(!dir.path().join("new.db.scim-outbound.json").exists());
    }

    #[tokio::test]
    async fn missing_backup_preserves_database_and_activation() {
        let dir = tempfile::tempdir().unwrap();
        let backup = dir.path().join("missing.json.gz");
        assert!(std::fs::File::open(&backup).is_err());
        unavailable_backup_preserves_host(&backup).await;
    }

    #[tokio::test]
    async fn directory_backup_preserves_database_and_activation() {
        let dir = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        assert!(std::fs::File::open(dir.path()).is_ok());
        unavailable_backup_preserves_host(dir.path()).await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unreadable_backup_preserves_database_and_activation() {
        use std::os::unix::fs::PermissionsExt;

        // Root can read mode-000 files; the missing-input test still runs as root.
        if kanidm_utils_users::get_effective_uid() == 0 {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let backup = dir.path().join("unreadable.json.gz");
        std::fs::write(&backup, b"unreadable backup").unwrap();
        std::fs::set_permissions(&backup, std::fs::Permissions::from_mode(0o000)).unwrap();
        assert!(std::fs::File::open(&backup).is_err());
        unavailable_backup_preserves_host(&backup).await;
    }

    #[tokio::test]
    async fn restore_deactivates_new_and_previous_hosts() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = Configuration::new_for_test();
        let db_path = dir.path().join("kanidm.db");
        config.db_path = Some(db_path.clone());
        drop(start(&config).await);
        let (store, destination) = activate(&db_path);

        // An ordinary restart keeps the activation, and a backup doesn't contain it.
        drop(start(&config).await);
        assert!(store.get(destination).unwrap().is_some());
        let backup = dir.path().join("backup.json.gz");
        backup_server_core(&config, Some(&backup));
        assert!(backup.exists());

        restore_server_core(&config, &backup).await.unwrap();
        assert_eq!(store.get(destination), Ok(None));
        drop(start(&config).await);
        assert_eq!(store.get(destination), Ok(None));

        // A new host was never active, and this backup has no designation to retire.
        config.db_path = Some(dir.path().join("other.db"));
        restore_server_core(&config, &backup).await.unwrap();
        assert!(dir.path().join("other.db").exists());
        assert!(!dir.path().join("other.db.scim-outbound.json").exists());
    }

    /// A new host could otherwise be activated for the generation of the original one.
    #[tokio::test]
    async fn restore_marks_a_new_host_if_the_backup_has_destinations() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = Configuration::new_for_test();
        config.db_path = Some(dir.path().join("kanidm.db"));
        let server = start(&config).await;
        let mut txn = server.write(duration_from_epoch_now()).await.unwrap();
        txn.internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Name, Value::new_iname("synthetic_destination"))
        )])
        .unwrap();
        txn.commit().unwrap();
        let mut backup = Vec::new();
        server
            .read()
            .await
            .unwrap()
            .get_be_txn()
            .backup(&mut backup, BackupCompression::NoCompression)
            .unwrap();
        drop(server);

        // No release registers the class, so nothing can create such an entry here.
        let mut backup: serde_json::Value = serde_json::from_slice(&backup).unwrap();
        let entry = backup["entries"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|entry| entry.to_string().contains("synthetic_destination"))
            .unwrap();
        entry["ent"]["V3"]["attrs"]["class"]["I8"]
            .as_array_mut()
            .unwrap()
            .push("scimoutbounddestination".into());
        let path = dir.path().join("backup.json");
        std::fs::write(&path, backup.to_string()).unwrap();

        let db_path = dir.path().join("other.db");
        config.db_path = Some(db_path.clone());
        restore_server_core(&config, &path).await.unwrap();
        let record = std::fs::read(dir.path().join("other.db.scim-outbound.json")).unwrap();
        let record: serde_json::Value = serde_json::from_slice(&record).unwrap();
        assert_eq!(record["restored"], true);
        let store = ActivationStore::for_database(&db_path);
        assert_eq!(store.get(Uuid::new_v4()), Ok(None));
    }

    #[tokio::test]
    async fn refresh_deactivates_the_configured_host() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = Configuration::new_for_test();
        config.db_path = Some(dir.path().join("supplier.db"));
        let supplier = start(&config).await;
        let db_path = dir.path().join("consumer.db");
        config.db_path = Some(db_path.clone());
        let consumer = start(&config).await;
        let (store, destination) = activate(&db_path);

        let refresh = supplier
            .read()
            .await
            .unwrap()
            .supplier_provide_refresh()
            .unwrap();
        let mut txn = consumer.write(duration_from_epoch_now()).await.unwrap();
        txn.consumer_apply_refresh(refresh).unwrap();
        txn.commit().unwrap();
        assert_eq!(store.get(destination), Ok(None));
    }
}

macro_rules! dbscan_setup_be {
    (
        $config:expr
    ) => {{
        let schema = match Schema::new() {
            Ok(s) => s,
            Err(e) => {
                error!("Failed to setup in memory schema: {:?}", e);
                std::process::exit(1);
            }
        };

        match setup_backend($config, &schema) {
            Ok(be) => be,
            Err(e) => {
                error!("Failed to setup BE: {:?}", e);
                return;
            }
        }
    }};
}

pub fn dbscan_list_indexes_core(config: &Configuration) {
    let be = dbscan_setup_be!(config);
    let mut be_rotxn = match be.read() {
        Ok(txn) => txn,
        Err(err) => {
            error!(?err, "Unable to proceed, backend read transaction failure.");
            return;
        }
    };

    match be_rotxn.list_indexes() {
        Ok(mut idx_list) => {
            idx_list.sort_unstable();
            idx_list.iter().for_each(|idx_name| {
                println!("{idx_name}");
            })
        }
        Err(e) => {
            error!("Failed to retrieve index list: {:?}", e);
        }
    };
}

pub fn dbscan_list_id2entry_core(config: &Configuration) {
    let be = dbscan_setup_be!(config);
    let mut be_rotxn = match be.read() {
        Ok(txn) => txn,
        Err(err) => {
            error!(?err, "Unable to proceed, backend read transaction failure.");
            return;
        }
    };

    match be_rotxn.list_id2entry() {
        Ok(mut id_list) => {
            id_list.sort_unstable_by_key(|k| k.0);
            id_list.iter().for_each(|(id, value)| {
                println!("{id:>8}: {value}");
            })
        }
        Err(e) => {
            error!("Failed to retrieve id2entry list: {:?}", e);
        }
    };
}

pub fn dbscan_list_index_analysis_core(config: &Configuration) {
    let _be = dbscan_setup_be!(config);
    // TBD in after slopes merge.
}

pub fn dbscan_list_index_core(config: &Configuration, index_name: &str) {
    let be = dbscan_setup_be!(config);
    let mut be_rotxn = match be.read() {
        Ok(txn) => txn,
        Err(err) => {
            error!(?err, "Unable to proceed, backend read transaction failure.");
            return;
        }
    };

    match be_rotxn.list_index_content(index_name) {
        Ok(mut idx_list) => {
            idx_list.sort_unstable_by(|a, b| a.0.cmp(&b.0));
            idx_list.iter().for_each(|(key, value)| {
                println!("{key:>50}: {value:?}");
            })
        }
        Err(e) => {
            error!("Failed to retrieve index list: {:?}", e);
        }
    };
}

pub fn dbscan_get_id2entry_core(config: &Configuration, id: u64) {
    let be = dbscan_setup_be!(config);
    let mut be_rotxn = match be.read() {
        Ok(txn) => txn,
        Err(err) => {
            error!(?err, "Unable to proceed, backend read transaction failure.");
            return;
        }
    };

    match be_rotxn.get_id2entry(id) {
        Ok((id, value)) => println!("{id:>8}: {value}"),
        Err(e) => {
            error!("Failed to retrieve id2entry value: {:?}", e);
        }
    };
}

pub fn dbscan_quarantine_id2entry_core(config: &Configuration, id: u64) {
    let be = dbscan_setup_be!(config);
    let mut be_wrtxn = match be.write() {
        Ok(txn) => txn,
        Err(err) => {
            error!(
                ?err,
                "Unable to proceed, backend write transaction failure."
            );
            return;
        }
    };

    match be_wrtxn
        .quarantine_entry(id)
        .and_then(|_| be_wrtxn.commit())
    {
        Ok(()) => {
            println!("quarantined - {id:>8}")
        }
        Err(e) => {
            error!("Failed to quarantine id2entry value: {:?}", e);
        }
    };
}

pub fn dbscan_list_quarantined_core(config: &Configuration) {
    let be = dbscan_setup_be!(config);
    let mut be_rotxn = match be.read() {
        Ok(txn) => txn,
        Err(err) => {
            error!(?err, "Unable to proceed, backend read transaction failure.");
            return;
        }
    };

    match be_rotxn.list_quarantined() {
        Ok(mut id_list) => {
            id_list.sort_unstable_by_key(|k| k.0);
            id_list.iter().for_each(|(id, value)| {
                println!("{id:>8}: {value}");
            })
        }
        Err(e) => {
            error!("Failed to retrieve id2entry list: {:?}", e);
        }
    };
}

pub fn dbscan_restore_quarantined_core(config: &Configuration, id: u64) {
    let be = dbscan_setup_be!(config);
    let mut be_wrtxn = match be.write() {
        Ok(txn) => txn,
        Err(err) => {
            error!(
                ?err,
                "Unable to proceed, backend write transaction failure."
            );
            return;
        }
    };

    match be_wrtxn
        .restore_quarantined(id)
        .and_then(|_| be_wrtxn.commit())
    {
        Ok(()) => {
            println!("restored - {id:>8}")
        }
        Err(e) => {
            error!("Failed to restore quarantined id2entry value: {:?}", e);
        }
    };
}

pub fn backup_server_core(config: &Configuration, dst_path: Option<&Path>) {
    let schema = match Schema::new() {
        Ok(s) => s,
        Err(e) => {
            error!("Failed to setup in memory schema: {:?}", e);
            std::process::exit(1);
        }
    };

    let be = match setup_backend(config, &schema) {
        Ok(be) => be,
        Err(e) => {
            error!("Failed to setup BE: {:?}", e);
            return;
        }
    };

    let mut be_ro_txn = match be.read() {
        Ok(txn) => txn,
        Err(err) => {
            error!(?err, "Unable to proceed, backend read transaction failure.");
            return;
        }
    };

    let compression = match config.online_backup.as_ref() {
        Some(backup_config) => backup_config.compression,
        None => BackupCompression::default(),
    };

    if let Some(dst_path) = dst_path {
        if dst_path.exists() {
            error!(
                "backup file {} already exists, will not overwrite it.",
                dst_path.display()
            );
            return;
        }

        let output = match std::fs::File::create(dst_path) {
            Ok(output) => output,
            Err(err) => {
                error!(?err, "File::create error creating {}", dst_path.display());
                return;
            }
        };

        match be_ro_txn.backup(output, compression) {
            Ok(_) => info!("Backup success!"),
            Err(e) => {
                error!("Backup failed: {:?}", e);
                std::process::exit(1);
            }
        };
    } else {
        // No path set, default to stdout
        let stdout = std::io::stdout().lock();

        match be_ro_txn.backup(stdout, compression) {
            Ok(_) => info!("Backup success!"),
            Err(e) => {
                error!("Backup failed: {:?}", e);
                std::process::exit(1);
            }
        };
    };
    // Let the txn abort, even on success.
}

/// The host that made a backup can still be an active outbound SCIM writer, so nobody may activate
/// this one for the same designations. Do this before the restore is committed, so that an
/// interruption can't skip it.
fn retire_restored_designations(
    config: &Configuration,
    be_wr_txn: &mut BackendWriteTransaction<'_>,
) -> Result<(), OperationError> {
    let Some(db_path) = config.db_path.as_ref() else {
        return Ok(());
    };
    if !has_destinations(be_wr_txn)? {
        return Ok(());
    }
    ActivationStore::for_database(db_path)
        .mark_restored()
        .map_err(|err| {
            error!(?err, "Unable to retire restored outbound SCIM designations");
            OperationError::InvalidState
        })
}

pub async fn restore_server_core(
    config: &Configuration,
    dst_path: &Path,
) -> Result<(), OperationError> {
    // Inspect backup input before touching a database or creating a DCR hold.
    let input = std::fs::File::open(dst_path).map_err(|error| {
        error!(?error, path = %dst_path.display(), "File::open error reading backup input");
        OperationError::FsError
    })?;
    let metadata = input.metadata().map_err(|error| {
        error!(?error, path = %dst_path.display(), "Unable to inspect backup input");
        OperationError::FsError
    })?;
    // Existing non-directory inputs may be pipes; do not require a regular file.
    if metadata.is_dir() {
        error!(path = %dst_path.display(), "Backup input is a directory");
        return Err(OperationError::FsError);
    }

    // If it's an in memory database, we don't need to touch anything
    if let Some(db_path) = config.db_path.as_ref() {
        // The backup can predate what this host already sent. Invalidate before any
        // database mutation, so an interrupted restore can't leave an active writer.
        if let Err(err) = ActivationStore::for_database(db_path).invalidate_for_restore() {
            error!(
                ?err,
                "Unable to deactivate outbound SCIM, refusing to restore"
            );
            return Err(OperationError::InvalidState);
        }
        touch_file_or_quit(db_path);
    }

    // First, we provide the in-memory schema so that core attrs are indexed correctly.
    let schema = match Schema::new() {
        Ok(s) => s,
        Err(e) => {
            error!("Failed to setup in memory schema: {:?}", e);
            return Err(e);
        }
    };

    let be = match setup_backend(config, &schema) {
        Ok(be) => be,
        Err(e) => {
            error!("Failed to setup backend: {:?}", e);
            return Err(e);
        }
    };

    let mut be_wr_txn = match be.write() {
        Ok(txn) => txn,
        Err(err) => {
            error!(
                ?err,
                "Unable to proceed, backend write transaction failure."
            );
            return Err(err);
        }
    };

    let compression = BackupCompression::identify_file(dst_path);

    let r = be_wr_txn
        .restore(input, compression)
        .and_then(|_| retire_restored_designations(config, &mut be_wr_txn))
        .and_then(|_| be_wr_txn.commit());

    if let Err(error) = r {
        error!(?error, "Failed to restore database");
        return Err(error);
    }
    info!("Database loaded successfully");

    reindex_inner(be, schema, config).await;

    info!("✅ Restore Success!");
    Ok(())
}

pub async fn reindex_server_core(config: &Configuration) {
    // First, we provide the in-memory schema so that core attrs are indexed correctly.
    let schema = match Schema::new() {
        Ok(s) => s,
        Err(e) => {
            error!("Failed to setup in memory schema: {:?}", e);
            std::process::exit(1);
        }
    };

    let be = match setup_backend(config, &schema) {
        Ok(be) => be,
        Err(e) => {
            error!("Failed to setup BE: {:?}", e);
            return;
        }
    };

    reindex_inner(be, schema, config).await;

    info!("✅ Reindex Success!");
}

async fn reindex_inner(be: Backend, schema: Schema, config: &Configuration) {
    info!("Start Index Phase 1 ...");
    // Reindex only the core schema attributes to bootstrap the process.
    let mut be_wr_txn = match be.write() {
        Ok(txn) => txn,
        Err(err) => {
            error!(
                ?err,
                "Unable to proceed, backend write transaction failure."
            );
            return;
        }
    };

    let r = be_wr_txn.reindex(true).and_then(|_| be_wr_txn.commit());

    // Now that's done, setup a minimal qs and reindex from that.
    if r.is_err() {
        error!("Failed to reindex database: {:?}", r);
        std::process::exit(1);
    }
    info!("Index Phase 1 Success!");

    debug!("Attempting to init query server ...");

    let (qs, _idms, _idms_delayed, _idms_audit, _) = match setup_qs_idms(
        be,
        schema,
        config,
        #[cfg(test)]
        false,
    )
    .await
    {
        Ok(t) => t,
        Err(e) => {
            error!("Unable to setup query server or idm server -> {:?}", e);
            return;
        }
    };
    debug!("Init Query Server Success!");

    info!("Start Index Phase 2 ...");

    let Ok(mut qs_write) = qs.write(duration_from_epoch_now()).await else {
        error!("Unable to acquire write transaction");
        return;
    };
    let r = qs_write.reindex(true).and_then(|_| qs_write.commit());

    match r {
        Ok(_) => info!("Index Phase 2 Success!"),
        Err(e) => {
            error!("Reindex failed: {:?}", e);
            std::process::exit(1);
        }
    };
}

pub fn vacuum_server_core(config: &Configuration) {
    let schema = match Schema::new() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Failed to setup in memory schema: {e:?}");
            std::process::exit(1);
        }
    };

    // The schema doesn't matter here. Vacuum is run as part of db open to avoid
    // locking.
    let r = setup_backend_vacuum(config, &schema, true);

    match r {
        Ok(_) => eprintln!("Vacuum Success!"),
        Err(e) => {
            eprintln!("Vacuum failed: {e:?}");
            std::process::exit(1);
        }
    };
}

pub async fn domain_rename_core(config: &Configuration) {
    let schema = match Schema::new() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Failed to setup in memory schema: {e:?}");
            std::process::exit(1);
        }
    };

    // Start the backend.
    let be = match setup_backend(config, &schema) {
        Ok(be) => be,
        Err(e) => {
            error!("Failed to setup BE: {:?}", e);
            return;
        }
    };

    // Setup the qs, and perform any migrations and changes we may have.
    let qs = match setup_qs(be, schema, config).await {
        Ok(t) => t,
        Err(e) => {
            error!("Unable to setup query server -> {:?}", e);
            return;
        }
    };

    let new_domain_name = config.domain.as_str();

    // make sure we're actually changing the domain name...
    match qs.read().await.map(|qs| qs.get_domain_name().to_string()) {
        Ok(old_domain_name) => {
            admin_info!(?old_domain_name, ?new_domain_name);
            if old_domain_name == new_domain_name {
                admin_info!("Domain name not changing, stopping.");
                return;
            }
            admin_debug!(
                "Domain name is changing from {:?} to {:?}",
                old_domain_name,
                new_domain_name
            );
        }
        Err(e) => {
            admin_error!("Failed to query domain name, quitting! -> {:?}", e);
            return;
        }
    }

    let Ok(mut qs_write) = qs.write(duration_from_epoch_now()).await else {
        error!("Unable to acquire write transaction");
        return;
    };
    let r = qs_write
        .danger_domain_rename(new_domain_name)
        .and_then(|_| qs_write.commit());

    match r {
        Ok(_) => info!("Domain Rename Success!"),
        Err(e) => {
            error!("Domain Rename Failed - Rollback has occurred: {:?}", e);
            std::process::exit(1);
        }
    };
}

pub async fn verify_server_core(config: &Configuration) {
    let curtime = duration_from_epoch_now();
    // setup the qs - without initialise!
    let schema_mem = match Schema::new() {
        Ok(sc) => sc,
        Err(e) => {
            error!("Failed to setup in memory schema: {:?}", e);
            return;
        }
    };
    // Setup the be
    let be = match setup_backend(config, &schema_mem) {
        Ok(be) => be,
        Err(e) => {
            error!("Failed to setup BE: {:?}", e);
            return;
        }
    };

    let (server, _) = match configured_query_server(be, schema_mem, config, curtime) {
        Ok(qs) => qs,
        Err(err) => {
            error!(?err, "Failed to setup query server");
            return;
        }
    };

    // Run verifications.
    let r = server.verify().await;

    if r.is_empty() {
        eprintln!("Verification passed!");
        std::process::exit(0);
    } else {
        for er in r {
            error!("{:?}", er);
        }
        std::process::exit(1);
    }

    // Now add IDM server verifications?
}

pub fn cert_generate_core(config: &Configuration) {
    // Get the cert root

    let (tls_key_path, tls_chain_path) = match &config.tls_config {
        Some(tls_config) => (tls_config.key.as_path(), tls_config.chain.as_path()),
        None => {
            error!("Unable to find TLS configuration");
            std::process::exit(1);
        }
    };

    if tls_key_path.exists() && tls_chain_path.exists() {
        info!(
            "TLS key and chain already exist - remove them first if you intend to regenerate these"
        );
        return;
    }

    let origin_domain = match config.origin.domain() {
        Some(val) => val,
        None => {
            error!("origin does not contain a valid domain");
            std::process::exit(1);
        }
    };

    let cert_root = match tls_key_path.parent() {
        Some(parent) => parent,
        None => {
            error!("Unable to find parent directory of {:?}", tls_key_path);
            std::process::exit(1);
        }
    };

    let ca_cert = cert_root.join("ca.pem");
    let ca_key = cert_root.join("cakey.pem");
    let tls_cert_path = cert_root.join("cert.pem");

    let ca_handle = if !ca_cert.exists() || !ca_key.exists() {
        // Generate the CA again.
        let ca_handle = match crypto::build_ca() {
            Ok(ca_handle) => ca_handle,
            Err(e) => {
                error!(err = ?e, "Failed to build CA");
                std::process::exit(1);
            }
        };

        if crypto::write_ca(ca_key, ca_cert, &ca_handle).is_err() {
            error!("Failed to write CA");
            std::process::exit(1);
        }

        ca_handle
    } else {
        match crypto::load_ca(ca_key, ca_cert) {
            Ok(ca_handle) => ca_handle,
            Err(_) => {
                error!("Failed to load CA");
                std::process::exit(1);
            }
        }
    };

    if !tls_key_path.exists() || !tls_chain_path.exists() || !tls_cert_path.exists() {
        // Generate the cert from the ca.
        let cert_handle = match crypto::build_cert(origin_domain, &ca_handle) {
            Ok(cert_handle) => cert_handle,
            Err(e) => {
                error!(err = ?e, "Failed to build certificate");
                std::process::exit(1);
            }
        };

        if crypto::write_cert(tls_key_path, tls_chain_path, tls_cert_path, &cert_handle).is_err() {
            error!("Failed to write certificates");
            std::process::exit(1);
        }
    }
    info!("certificate generation complete");
}

static MIGRATION_PATH_RE: LazyLock<Regex> = LazyLock::new(|| {
    #[allow(clippy::expect_used)]
    Regex::new("^\\d\\d-.*\\.h?json$").expect("Invalid SPN regex found")
});

struct ScimMigration {
    path: PathBuf,
    hash: Sha256Output,
    assertions: ScimAssertGeneric,
}

async fn migration_reload_supervisor(
    mut broadcast_rx: broadcast::Receiver<CoreAction>,
    server_write_ref: &'static QueryServerWriteV1,
    migration_path: PathBuf,
) {
    loop {
        tokio::select! {
            Ok(action) = broadcast_rx.recv() => {
                match action {
                    CoreAction::Shutdown => break,
                    CoreAction::Reload => {
                        // Read the migrations.
                        // Apply them.
                        let eventid = Uuid::new_v4();
                        migration_apply(
                            eventid,
                            server_write_ref,
                            migration_path.as_path(),
                        ).await;

                        info!("Migration reload complete");
                    },
                }
            }
        }
    }
    info!("Stopped {}", TaskName::MigrationReload);
}

#[instrument(
    level = "info",
    fields(uuid = ?eventid),
    skip_all,
)]
async fn migration_apply(
    eventid: Uuid,
    server_write_ref: &'static QueryServerWriteV1,
    migration_path: &Path,
) {
    if !migration_path.exists() {
        info!(migration_path = %migration_path.display(), "Migration path does not exist - migrations will be skipped.");
        return;
    }

    let mut dir_ents = match tokio::fs::read_dir(migration_path).await {
        Ok(dir_ents) => dir_ents,
        Err(err) => {
            error!(?err, "Unable to read migration directory.");
            let diag = kanidm_lib_file_permissions::diagnose_path(migration_path);
            info!(%diag);
            return;
        }
    };

    let mut migration_paths = Vec::with_capacity(8);

    loop {
        match dir_ents.next_entry().await {
            Ok(Some(dir_ent)) => migration_paths.push(dir_ent.path()),
            Ok(None) => {
                // Complete,
                break;
            }
            Err(err) => {
                error!(?err, "Unable to read directory entries.");
                return;
            }
        }
    }

    // Filter these.

    let mut migration_paths: Vec<_> = migration_paths.into_iter()
        .filter(|path| {
            if !path.is_file() {
                info!(path = %path.display(), "ignoring path that is not a file.");
                return false;
            }

            let Some(file_name) = path.file_name().and_then(std::ffi::OsStr::to_str) else {
                info!(path = %path.display(), "ignoring path that has no file name, or is not a valid utf-8 file name.");
                return false;
            };

            if !MIGRATION_PATH_RE.is_match(file_name) {
                info!(path = %path.display(), "ignoring file that does not match naming pattern.");
                info!("expected pattern 'XX-NAME.json' where XX are two numbers, followed by a hypen, with the file extension .json");
                return false;
            }

            true
        })
        .collect();

    migration_paths.sort_unstable();
    let mut migrations = Vec::with_capacity(migration_paths.len());

    for migration_path in migration_paths {
        info!(path = %migration_path.display(), "examining migration");

        let migration_content = match tokio::fs::read(&migration_path).await {
            Ok(bytes) => bytes,
            Err(err) => {
                error!(?err, "Unable to read migration - it will be ignored.");
                let diag = kanidm_lib_file_permissions::diagnose_path(&migration_path);
                info!(%diag);
                continue;
            }
        };

        // Is it valid json?
        let assertions: ScimAssertGeneric = match serde_hjson::from_slice(&migration_content) {
            Ok(assertions) => assertions,
            Err(err) => {
                error!(?err, path = %migration_path.display(), "Invalid JSON SCIM Assertion");
                continue;
            }
        };

        // Hash the content.
        let mut hasher = Sha256::new();
        hasher.update(&migration_content);
        let migration_hash: Sha256Output = hasher.finalize();

        migrations.push(ScimMigration {
            path: migration_path,
            hash: migration_hash,
            assertions,
        });
    }

    let mut migration_ids = BTreeSet::new();
    for migration in &migrations {
        // BTreeSet returns false on duplicate value insertion.
        if !migration_ids.insert(migration.assertions.id) {
            error!(path = %migration.path.display(), uuid = ?migration.assertions.id, "Duplicate migration UUID found, refusing to proceed!!! All migrations must have a unique ID!!!");
            return;
        }
    }

    // Okay, we're setup to go - apply them all. Note that we do these
    // separately, each migration occurs in its own transaction.
    for ScimMigration {
        path,
        hash,
        assertions,
    } in migrations
    {
        if let Err(err) = server_write_ref
            .handle_scim_migration_apply(eventid, assertions, hash)
            .await
        {
            error!(?err, path = %path.display(), "Failed to apply migration");
        };
    }
}

#[derive(Clone, Debug)]
pub enum CoreAction {
    Shutdown,
    Reload,
}

pub(crate) enum TaskName {
    AdminSocket,
    AuditdActor,
    BackupActor,
    DelayedActionActor,
    HttpsServer,
    IntervalActor,
    OutboundScim,
    LdapActor,
    ReplicationSupervisor,
    TlsAcceptorReload,
    MigrationReload,
}

impl Display for TaskName {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}",
            match self {
                TaskName::AdminSocket => "Admin Socket",
                TaskName::AuditdActor => "Auditd Actor",
                TaskName::BackupActor => "Backup Actor",
                TaskName::DelayedActionActor => "Delayed Action Actor",
                TaskName::HttpsServer => "HTTPS Server",
                TaskName::IntervalActor => "Interval Actor",
                TaskName::OutboundScim => "Outbound SCIM",
                TaskName::LdapActor => "LDAP Acceptor Actor",
                TaskName::ReplicationSupervisor => "Replication Supervisor",
                TaskName::TlsAcceptorReload => "TlsAcceptor Reload Monitor",
                TaskName::MigrationReload => "Migration Reload Monitor",
            }
        )
    }
}

pub struct CoreHandle {
    clean_shutdown: bool,
    tx: broadcast::Sender<CoreAction>,
    /// This stores a name for the handle, and the handle itself so we can tell which failed/succeeded at the end.
    handles: Vec<(TaskName, task::JoinHandle<()>)>,
}

impl CoreHandle {
    pub fn subscribe(&mut self) -> broadcast::Receiver<CoreAction> {
        self.tx.subscribe()
    }

    pub async fn shutdown(&mut self) {
        if self.tx.send(CoreAction::Shutdown).is_err() {
            eprintln!("No receivers acked shutdown request. Treating as unclean.");
            return;
        }

        // Wait on the handles.
        while let Some((handle_name, handle)) = self.handles.pop() {
            debug!("Waiting for {handle_name} ...");
            if let Err(error) = handle.await {
                eprintln!("Task {handle_name} failed to finish: {error:?}");
            }
        }

        self.clean_shutdown = true;
    }

    pub async fn reload(&mut self) {
        if self.tx.send(CoreAction::Reload).is_err() {
            eprintln!("No receivers acked reload request.");
        }
    }
}

impl Drop for CoreHandle {
    fn drop(&mut self) {
        if !self.clean_shutdown {
            eprintln!("⚠️  UNCLEAN SHUTDOWN OCCURRED ⚠️ ");
        }
        // Can't enable yet until we clean up unix_int cache layer test
        // debug_assert!(self.clean_shutdown);
    }
}

#[allow(clippy::result_unit_err)]
pub async fn create_server_core(
    config: Configuration,
    config_test: bool,
) -> Result<CoreHandle, ()> {
    create_server_core_inner(
        config,
        config_test,
        #[cfg(test)]
        false,
    )
    .await
}

async fn create_server_core_inner(
    mut config: Configuration,
    config_test: bool,
    #[cfg(test)] dcr_browser_fixture: bool,
) -> Result<CoreHandle, ()> {
    config.validate_oauth2_relay().map_err(|reason| {
        error!(%reason, "Invalid oauth2_relay configuration");
    })?;
    let trusted_cas = config.load_scim_outbound_ca().map_err(|err| {
        error!(%err, "Invalid scim_outbound_ca configuration");
    })?;
    // Until this point, we probably want to write to the log macro fns.
    let (mut broadcast_tx, _broadcast_rx) = broadcast::channel(4);

    if config.integration_test_config.is_some() {
        warn!("RUNNING IN INTEGRATION TEST MODE.");
        warn!("IF YOU SEE THIS IN PRODUCTION YOU MUST CONTACT SUPPORT IMMEDIATELY.");
    } else if config.tls_config.is_none() {
        // TLS is great! We won't run without it.
        error!("Running without TLS is not supported! Quitting!");
        return Err(());
    }

    info!(
        "Starting kanidm with {}configuration: {}",
        if config_test { "TEST " } else { "" },
        config
    );
    for destination in trusted_cas.keys() {
        info!(%destination, "Loaded custom outbound SCIM CA trust");
    }
    // Setup umask, so that every we touch or create is secure.
    #[cfg(not(target_family = "windows"))]
    unsafe {
        umask(0o0027)
    };

    // Setup TLS (if any)
    let maybe_tls_acceptor = match crypto::setup_tls(&config.tls_config) {
        Ok(tls_acc) => tls_acc,
        Err(err) => {
            error!(?err, "Failed to configure TLS acceptor");
            return Err(());
        }
    };

    let schema = match Schema::new() {
        Ok(s) => s,
        Err(e) => {
            error!("Failed to setup in memory schema: {:?}", e);
            return Err(());
        }
    };

    // Setup the be for the qs.
    let be = match setup_backend(&config, &schema) {
        Ok(be) => be,
        Err(e) => {
            error!("Failed to setup BE -> {:?}", e);
            return Err(());
        }
    };
    // Start the IDM server.
    let (qs, idms, idms_delayed, idms_audit, activation) = match setup_qs_idms(
        be,
        schema,
        &config,
        #[cfg(test)]
        dcr_browser_fixture,
    )
    .await
    {
        Ok(t) => t,
        Err(e) => {
            error!("Unable to setup query server or idm server -> {:?}", e);
            return Err(());
        }
    };

    // Any pre-start tasks here.
    if let Some(itc) = &config.integration_test_config {
        let Ok(mut idms_prox_write) = idms.proxy_write(duration_from_epoch_now()).await else {
            error!("Unable to acquire write transaction");
            return Err(());
        };
        // We need to set the admin pw.
        match idms_prox_write.recover_account(&itc.admin_user, Some(&itc.admin_password)) {
            Ok(_) => {}
            Err(e) => {
                error!(
                    "Unable to configure INTEGRATION TEST {} account -> {:?}",
                    &itc.admin_user, e
                );
                return Err(());
            }
        };
        // set the idm_admin account password
        match idms_prox_write.recover_account(&itc.idm_admin_user, Some(&itc.idm_admin_password)) {
            Ok(_) => {}
            Err(e) => {
                error!(
                    "Unable to configure INTEGRATION TEST {} account -> {:?}",
                    &itc.idm_admin_user, e
                );
                return Err(());
            }
        };

        // Add admin to idm_admins to allow tests more flexibility wrt to permissions.
        // This way our default access controls can be stricter to prevent lateral
        // movement.
        match idms_prox_write.qs_write.internal_modify_uuid(
            UUID_IDM_ADMINS,
            &ModifyList::new_append(Attribute::Member, Value::ReferN(UUID_ADMIN)),
        ) {
            Ok(_) => {}
            Err(e) => {
                error!(
                    "Unable to configure INTEGRATION TEST admin as member of idm_admins -> {:?}",
                    e
                );
                return Err(());
            }
        };

        match idms_prox_write.qs_write.internal_modify_uuid(
            UUID_IDM_ALL_PERSONS,
            &ModifyList::new_purge_and_set(
                Attribute::CredentialTypeMinimum,
                CredentialType::Any.into(),
            ),
        ) {
            Ok(_) => {}
            Err(e) => {
                error!(
                    "Unable to configure INTEGRATION TEST default credential policy -> {:?}",
                    e
                );
                return Err(());
            }
        };

        match idms_prox_write.commit() {
            Ok(_) => {}
            Err(e) => {
                error!("Unable to commit INTEGRATION TEST setup -> {:?}", e);
                return Err(());
            }
        }
    }

    let ldap = match LdapServer::new(&idms).await {
        Ok(l) => l,
        Err(e) => {
            error!("Unable to start LdapServer -> {:?}", e);
            return Err(());
        }
    };

    // Arc the idms and ldap
    let idms_arc = Arc::new(idms);
    let ldap_arc = Arc::new(ldap);

    let writer = outbound_writer(qs, activation, &config, config_test, trusted_cas).await;
    let server_read_ref =
        QueryServerReadV1::start_static(idms_arc.clone(), ldap_arc, writer.clone());
    let server_write_ref = QueryServerWriteV1::start_static(idms_arc.clone(), writer.clone());

    let mut handles: Vec<(TaskName, task::JoinHandle<()>)> = Vec::with_capacity(16);

    let startup_success = if config_test {
        info!("This config rocks! 🪨 ");
        Ok(())
    } else {
        launch_server_tasks(
            &mut handles,
            &config,
            &mut broadcast_tx,
            idms_delayed,
            idms_audit,
            server_read_ref,
            server_write_ref,
            idms_arc,
            maybe_tls_acceptor,
        )
        .await
    };

    // Only dispatch after the listeners, replication and migration tasks started successfully.
    if startup_success.is_ok() {
        if let Some(writer) = writer {
            let shutdown = outbound_shutdown(broadcast_tx.subscribe());
            let handle = task::spawn(async move { writer.run(shutdown).await });
            handles.push((TaskName::OutboundScim, handle));
        }
    }

    let mut server_ctx = CoreHandle {
        clean_shutdown: false,
        tx: broadcast_tx,
        handles,
    };

    if startup_success.is_ok() {
        Ok(server_ctx)
    } else {
        server_ctx.shutdown().await;
        Err(())
    }
}

#[allow(clippy::too_many_arguments)]
async fn launch_server_tasks(
    handles: &mut Vec<(TaskName, task::JoinHandle<()>)>,

    config: &Configuration,
    broadcast_tx: &mut broadcast::Sender<CoreAction>,

    mut idms_delayed: IdmServerDelayed,
    mut idms_audit: IdmServerAudit,

    server_read_ref: &'static QueryServerReadV1,
    server_write_ref: &'static QueryServerWriteV1,

    idms_arc: Arc<IdmServer>,

    maybe_tls_acceptor: Option<TlsAcceptor>,
) -> Result<(), ()> {
    // Similar, create a stats task which aggregates statistics from the
    // server as they come in.
    let status_ref = StatusActor::start();

    // Delayed actions
    let mut broadcast_rx = broadcast_tx.subscribe();

    let delayed_handle = task::spawn(async move {
        let mut buffer = Vec::with_capacity(DELAYED_ACTION_BATCH_SIZE);
        loop {
            tokio::select! {
                added = idms_delayed.recv_many(&mut buffer) => {
                    if added == 0 {
                        // Channel has closed, stop the task.
                        break
                    }
                    server_write_ref.handle_delayedaction(&mut buffer).await;
                }
                Ok(action) = broadcast_rx.recv() => {
                    match action {
                        CoreAction::Shutdown => break,
                        CoreAction::Reload => {},
                    }
                }
            }
        }
        info!("Stopped {}", TaskName::DelayedActionActor);
    });

    handles.push((TaskName::DelayedActionActor, delayed_handle));

    // Auditing tasks
    let mut broadcast_rx = broadcast_tx.subscribe();

    let auditd_handle = task::spawn(async move {
        loop {
            tokio::select! {
                Ok(action) = broadcast_rx.recv() => {
                    match action {
                        CoreAction::Shutdown => break,
                        CoreAction::Reload => {},
                    }
                }
                audit_event = idms_audit.audit_rx().recv() => {
                    match serde_json::to_string(&audit_event) {
                        Ok(audit_event) => {
                            warn!(%audit_event);
                        }
                        Err(e) => {
                            error!(err=?e, "Unable to process audit event to json.");
                            warn!(?audit_event, json=false);
                        }
                    }

                }
            }
        }
        info!("Stopped {}", TaskName::AuditdActor);
    });

    handles.push((TaskName::AuditdActor, auditd_handle));

    // Run the migrations *once*, only in production though.
    let migration_path = config
        .migration_path
        .clone()
        .unwrap_or(PathBuf::from(env!("KANIDM_SERVER_MIGRATION_PATH")));

    if config.integration_test_config.is_none() {
        let eventid = Uuid::new_v4();
        migration_apply(eventid, server_write_ref, migration_path.as_path()).await;
        // Skip all these handles in integration test mode.

        // Setup the Migration Reload Trigger.
        let broadcast_rx = broadcast_tx.subscribe();
        let migration_reload_handle = task::spawn(async move {
            migration_reload_supervisor(broadcast_rx, server_write_ref, migration_path).await
        });

        handles.push((TaskName::MigrationReload, migration_reload_handle));

        // Setup timed events associated to the write thread
        let interval_handle = IntervalActor::start(server_write_ref, broadcast_tx.subscribe());

        handles.push((TaskName::IntervalActor, interval_handle));

        // Setup timed events associated to the read thread
        match &config.online_backup {
            Some(online_backup_config) => {
                if online_backup_config.enabled {
                    let backup_handle = IntervalActor::start_online_backup(
                        server_read_ref,
                        online_backup_config,
                        broadcast_tx.subscribe(),
                    )?;
                    handles.push((TaskName::BackupActor, backup_handle));
                } else {
                    debug!("Backups disabled");
                }
            }
            None => {
                debug!("Online backup not configured, skipping");
            }
        };

        // If we have replication configured, setup the listener with its initial replication
        // map (if any).
        let maybe_repl_ctrl_tx = match &config.repl_config {
            Some(rc) => {
                // ⚠️  only start the sockets and listeners in non-config-test modes.
                let repl_server_handles = repl::create_repl_server(
                    idms_arc.clone(),
                    rc,
                    config.oauth2_relay.as_ref(),
                    server_write_ref.oauth_relay.clone(),
                    broadcast_tx.subscribe(),
                )
                .await?;

                let ReplicationServerHandles {
                    repl_handle,
                    ctrl_tx,
                } = repl_server_handles;

                handles.push((TaskName::ReplicationSupervisor, repl_handle));

                Some(ctrl_tx)
            }
            None => {
                debug!("Replication not configured, skipping");
                None
            }
        };

        let broadcast_tx_ = broadcast_tx.clone();

        let admin_handle = AdminActor::create_admin_sock(
            config.adminbindpath.as_str(),
            server_write_ref,
            server_read_ref,
            broadcast_tx_,
            maybe_repl_ctrl_tx,
        )
        .await?;

        handles.push((TaskName::AdminSocket, admin_handle));
    }

    // Setup a TLS Acceptor Reload trigger.

    let mut broadcast_rx = broadcast_tx.subscribe();
    let tls_config = config.tls_config.clone();

    let (tls_acceptor_reload_tx, _tls_acceptor_reload_rx) = broadcast::channel(1);
    let tls_acceptor_reload_tx_c = tls_acceptor_reload_tx.clone();

    let tls_acceptor_reload_handle = task::spawn(async move {
        loop {
            tokio::select! {
                Ok(action) = broadcast_rx.recv() => {
                    match action {
                        CoreAction::Shutdown => break,
                        CoreAction::Reload => {
                            let tls_acceptor = match crypto::setup_tls(&tls_config) {
                                Ok(Some(tls_acc)) => tls_acc,
                                Ok(None) => {
                                    warn!("TLS not configured, ignoring reload request.");
                                    continue;
                                }
                                Err(err) => {
                                    error!(?err, "Failed to configure and reload TLS acceptor");
                                    continue;
                                }
                            };

                            // We don't log here as the receivers will notify when they have completed
                            // the reload.
                            if tls_acceptor_reload_tx_c.send(tls_acceptor).is_err() {
                                error!("TLS acceptor did not accept the reload, the server may have failed!");
                            };
                            info!("TLS acceptor reload notification sent");
                        },
                    }
                }
            }
        }
        info!("Stopped {}", TaskName::TlsAcceptorReload);
    });

    handles.push((TaskName::TlsAcceptorReload, tls_acceptor_reload_handle));

    // If we have been requested to init LDAP, configure it now.
    match &config.ldapbindaddress {
        Some(la) => {
            let logging_pipeline = match config.otel_grpc_endpoint {
                Some(_) => LoggerType::OpenTelemetry,
                None => LoggerType::TracingForest,
            };
            let opt_ldap_ssl_acceptor = maybe_tls_acceptor.clone();

            let ldap_handles = ldaps::create_ldap_server(
                la,
                opt_ldap_ssl_acceptor,
                server_read_ref,
                broadcast_tx,
                &tls_acceptor_reload_tx,
                Arc::new(config.ldap_client_address_info.trusted_tcp_info()),
                logging_pipeline,
            )
            .await?;
            for ldap_handle in ldap_handles {
                handles.push((TaskName::LdapActor, ldap_handle));
            }
        }
        None => {
            debug!("LDAP not requested, skipping");
        }
    };

    // Finally launch the https tasks.
    let http_handles: Vec<task::JoinHandle<()>> = https::create_https_server(
        config.clone(),
        status_ref,
        server_write_ref,
        server_read_ref,
        broadcast_tx.clone(),
        maybe_tls_acceptor,
        &tls_acceptor_reload_tx,
    )
    .await
    .inspect_err(|err| {
        error!(?err, "Failed to start HTTPS server");
    })?;

    if config.role != ServerRole::WriteReplicaNoUI {
        admin_info!("Ready to rock! 🪨  UI available at: {}", config.origin);
    } else {
        admin_info!("Ready to rock! 🪨 ");
    }

    for http_handle in http_handles {
        handles.push((TaskName::HttpsServer, http_handle))
    }

    Ok(())
}
