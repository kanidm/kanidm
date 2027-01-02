use super::*;
use crate::schema::SchemaTransaction;

#[qs_test]
async fn failed_dirty_flush_preserves_query_snapshots(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let before_cid = (*server.cid_max.read()).clone();
    let before_domain = (*server.d_info.read()).clone();
    let before_system = (*server.system_config.read()).clone();
    let before_schema = server.schema.read().get_attributes()[&Attribute::Description]
        .description
        .clone();
    let before_search = server.accesscontrols.read().get_search().len();
    assert!(before_search > 0);

    let valid = filter!(f_eq(Attribute::Uuid, PartialValue::Uuid(UUID_ADMIN)))
        .validate(&server.schema.read())
        .unwrap();
    let resolved = valid
        .resolve(&Identity::from_internal(), None, None)
        .unwrap();
    let cache_key = (
        Identity::from_internal().get_event_origin_id(),
        Arc::new(valid),
    );
    let mut cache = server.resolve_filter_cache.write();
    cache.insert(cache_key.clone(), Arc::new(resolved));
    cache.commit();
    assert!(server.resolve_filter_cache.read().get(&cache_key).is_some());
    let uuid = Uuid::new_v4();
    let mut tx = server.write(ct).await.unwrap();
    tx.internal_create(vec![entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (Attribute::Class, EntryClass::Account.to_value()),
        (Attribute::Class, EntryClass::Person.to_value()),
        (Attribute::Name, Value::new_iname("aborted_snapshot_person")),
        (
            Attribute::DisplayName,
            Value::new_utf8s("Aborted snapshot person")
        ),
        (Attribute::Uuid, Value::Uuid(uuid))
    )])
    .unwrap();
    tx.d_info.d_display = "Unpublished domain".to_string();
    tx.system_config
        .denied_names
        .insert("unpublished-name".to_string());
    tx.accesscontrols.update_search(Vec::new()).unwrap();
    let mut attributes: Vec<_> = tx.schema.get_attributes().values().cloned().collect();
    attributes
        .iter_mut()
        .find(|a| a.name == Attribute::Description)
        .unwrap()
        .description = "Unpublished schema".to_string();
    tx.schema.update_attributes(attributes.into_iter()).unwrap();
    tx.resolve_filter_cache_clear = true;
    tx.be_txn
        .test_execute_batch(
            "CREATE TEMP TRIGGER reject_atomicity_flush BEFORE INSERT ON id2entry \
         BEGIN SELECT RAISE(ABORT, 'synthetic flush failure'); END;",
        )
        .unwrap();
    assert_eq!(tx.commit(), Err(OperationError::SqliteError));

    assert_eq!(*server.cid_max.read(), before_cid);
    assert_eq!(*server.d_info.read(), before_domain);
    assert_eq!(*server.system_config.read(), before_system);
    assert_eq!(
        server.schema.read().get_attributes()[&Attribute::Description].description,
        before_schema
    );
    assert_eq!(
        server.accesscontrols.read().get_search().len(),
        before_search
    );
    assert!(server.resolve_filter_cache.read().get(&cache_key).is_some());
    let mut read = server.read().await.unwrap();
    assert!(matches!(
        read.internal_search_uuid(uuid),
        Err(OperationError::NoMatchingEntries)
    ));
    drop(read);
    // Pool-size-one permits and connection capacity survived the failed prepare.
    server.write(ct).await.unwrap().commit().unwrap();
}

#[qs_test]
async fn read_callback_captures_outer_cell_in_same_publication(server: &QueryServer) {
    // This is the same capture/publication API used by IDM constructors and commit.
    let outer = concread::cowcell::CowCell::new("old".to_string());
    let (old, old_outer) = server.read_with(|| outer.read()).await.unwrap();
    assert_eq!(old_outer.as_str(), "old");
    drop(old); // The in-memory fixture has one database connection.
    let mut tx = server.write(duration_from_epoch_now()).await.unwrap();
    tx.d_info.d_display = "new".to_string();
    let mut outer_write = outer.write();
    *outer_write = "new".to_string();
    tx.prepare()
        .unwrap()
        .commit_with(|| outer_write.commit())
        .unwrap();
    let (new, new_outer) = server.read_with(|| outer.read()).await.unwrap();
    assert_eq!(new.get_domain_display_name(), "new");
    assert_eq!(new_outer.as_str(), "new");
    assert_eq!(old_outer.as_str(), "old");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_query_capture_waits_for_final_outer_publication() {
    use crate::be::BackendConfig;
    use kanidm_proto::internal::FsType;
    use std::sync::mpsc;

    let directory = tempfile::tempdir().unwrap();
    let schema = Schema::new().unwrap();
    let indexes = schema.write().reload_idxmeta();
    let backend = Backend::new(
        BackendConfig::new(
            Some(&directory.path().join("query-publication.db")),
            2,
            FsType::Generic,
            Some(2048),
        ),
        indexes,
        false,
    )
    .unwrap();
    let ct = duration_from_epoch_now();
    let server = QueryServer::new(backend, schema, "example.com".to_string(), ct).unwrap();
    server
        .initialise_helper(ct, DOMAIN_LEVEL_1_13)
        .await
        .unwrap();
    let outer = concread::cowcell::CowCell::new("old".to_string());
    let old_outer = outer.read();
    let marker = Uuid::new_v4();
    let runtime = tokio::runtime::Handle::current();

    std::thread::scope(|scope| {
        let server = &server;
        let outer = &outer;
        let writer_runtime = runtime.clone();
        let (committed_tx, committed_rx) = mpsc::sync_channel(0);
        let (release_tx, release_rx) = mpsc::sync_channel(0);
        let writer = scope.spawn(move || {
            let mut tx = writer_runtime.block_on(server.write(ct)).unwrap();
            tx.internal_create(vec![entry_init!(
                (Attribute::Class, EntryClass::Object.to_value()),
                (Attribute::Class, EntryClass::ExtensibleObject.to_value()),
                (Attribute::Uuid, Value::Uuid(marker)),
                (
                    Attribute::Description,
                    Value::new_utf8s("new directory value")
                )
            )])
            .unwrap();
            tx.d_info.d_display = "new domain value".to_string();
            let mut outer_write = outer.write();
            *outer_write = "new outer value".to_string();
            tx.prepare()
                .unwrap()
                .commit_with(|| {
                    // SQLite and QS caches have committed, but the IDM-style outer
                    // cell has not. read_with must not capture this mixed interval.
                    committed_tx.send(()).unwrap();
                    release_rx.recv().unwrap();
                    outer_write.commit();
                })
                .unwrap();
        });
        committed_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let (started_tx, started_rx) = mpsc::sync_channel(0);
        let (captured_tx, captured_rx) = mpsc::sync_channel(0);
        let reader = scope.spawn(move || {
            started_tx.send(()).unwrap();
            let (mut read, outer_read) =
                runtime.block_on(server.read_with(|| outer.read())).unwrap();
            let description = read
                .internal_search_uuid(marker)
                .unwrap()
                .get_ava_single_utf8(Attribute::Description)
                .unwrap()
                .to_string();
            captured_tx
                .send((
                    read.get_domain_display_name().to_string(),
                    outer_read.to_string(),
                    description,
                ))
                .unwrap();
        });
        started_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(matches!(
            captured_rx.recv_timeout(Duration::from_millis(100)),
            Err(mpsc::RecvTimeoutError::Timeout)
        ));
        release_tx.send(()).unwrap();
        assert_eq!(
            captured_rx.recv_timeout(Duration::from_secs(5)).unwrap(),
            (
                "new domain value".to_string(),
                "new outer value".to_string(),
                "new directory value".to_string(),
            )
        );
        writer.join().unwrap();
        reader.join().unwrap();
    });
    assert_eq!(old_outer.as_str(), "old");
}

#[qs_test]
async fn failed_branding_commit_keeps_old_snapshot(server: &QueryServer) {
    use crate::server::branding::encode_theme;
    use kanidm_proto::internal::{BrandingFields, BrandingLayout};

    let ct = duration_from_epoch_now();
    let theme = |layout| {
        encode_theme(BrandingFields {
            layout: Some(layout),
            ..Default::default()
        })
        .unwrap()
    };
    let original = theme(BrandingLayout::Centred);
    let mut tx = server.write(ct).await.unwrap();
    tx.internal_modify_uuid(
        UUID_DOMAIN_INFO,
        &ModifyList::new_purge_and_set(
            Attribute::DomainUiBranding,
            Value::PrivateBinary(original.clone()),
        ),
    )
    .unwrap();
    tx.commit().unwrap();
    let before = server
        .read()
        .await
        .unwrap()
        .domain_info()
        .branding()
        .clone();

    let mut tx = server.write(ct).await.unwrap();
    tx.internal_modify_uuid(
        UUID_DOMAIN_INFO,
        &ModifyList::new_purge_and_set(
            Attribute::DomainUiBranding,
            Value::PrivateBinary(theme(BrandingLayout::Split)),
        ),
    )
    .unwrap();
    tx.be_txn
        .test_execute_batch(
            "CREATE TEMP TRIGGER reject_branding_flush BEFORE INSERT ON id2entry
         BEGIN SELECT RAISE(ABORT, 'synthetic branding flush failure'); END;",
        )
        .unwrap();
    assert_eq!(tx.commit(), Err(OperationError::SqliteError));
    let mut read = server.read().await.unwrap();
    assert_eq!(read.domain_info().branding(), &before);
    assert_eq!(
        read.internal_search_uuid(UUID_DOMAIN_INFO)
            .unwrap()
            .get_ava_single_private_binary(Attribute::DomainUiBranding),
        Some(original.as_slice()),
    );
}
