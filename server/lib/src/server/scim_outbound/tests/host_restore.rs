//! A cold host copy retains both the activation file and a pending suspension.
//! Unlike a database restore, nothing automatically distinguishes it from a restart.
use super::*;
use kanidm_proto::{
    internal::FsType,
    scim_outbound::{LocalActivation, Reply, WriterBlock},
};
use std::{
    future::Future,
    path::Path,
    sync::atomic::{AtomicUsize, Ordering},
};

/// Count even requests stopped at the simulated egress fence, before reqwest can connect.
pub(super) async fn observe<F: Future>(blocked: bool, work: F) -> (usize, F::Output) {
    let attempts = Arc::new(AtomicUsize::new(0));
    let count = attempts.clone();
    let before_send = Box::new(move || {
        count.fetch_add(1, Ordering::Relaxed);
        !blocked
    });
    let result = exporter::BEFORE_SEND.scope(before_send, work).await;
    (attempts.load(Ordering::Relaxed), result)
}

async fn open(database: &Path) -> QueryServer {
    let schema = Schema::new().unwrap();
    let indexes = schema.write().reload_idxmeta();
    let config = BackendConfig::new(Some(database), 1, FsType::Generic, Some(2048));
    let backend = Backend::new(config, indexes, false).unwrap();
    let server = QueryServer::new(backend, schema, "example.com".into(), Duration::ZERO).unwrap();
    server
        .initialise_helper(duration_from_epoch_now(), DOMAIN_LEVEL_1_14)
        .await
        .unwrap();
    server
}

fn disk_writer(server: &QueryServer, database: &Path, ca: &TestCa) -> Writer {
    Writer::new(
        server.clone(),
        ActivationStore::for_database(database),
        BTreeMap::from([(DEST, std::fs::read(ca.certificate_path()).unwrap())]),
    )
}

/// Model an older restored config and a newer config arriving after startup. This deliberately
/// replaces the stored config instead of Designate, which always allocates a fresh generation.
async fn replace_config(server: &QueryServer, config: &Config) {
    let mut tx = write(server).await;
    let saved = serde_cbor::to_vec(&(1u8, config)).unwrap();
    tx.internal_modify_uuid(
        DEST,
        &ModifyList::new_set(CONFIG.into(), ValueSetPrivateBinary::new(saved)),
    )
    .unwrap();
    tx.commit().unwrap();
}

#[tokio::test]
async fn restore_retires_local_generation_missing_from_database() {
    for host_copy in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let database = dir.path().join("kanidm.db");
        let mut lab = Lab::start_inactive(&open(&database).await, Behaviour::default()).await;
        lab.writer = disk_writer(&lab.server, &database, &lab.ca);
        lab.designate_and_activate().await;
        let backed_up = Config::read(&mut lab.server.read().await.unwrap(), DEST).unwrap();
        let mut tx = write(&lab.server).await;
        let replica = tx.scim_outbound_replica();
        let newer = change(&mut tx, Change::Designate(replica));
        tx.commit().unwrap();
        let generation = newer.designation.unwrap().generation;
        lab.writer.activate(DEST, generation).await.unwrap();

        // Restore an older config while retaining the newer local activation. Marking happens
        // with the database closed, before the restored writer is constructed.
        replace_config(&lab.server, &backed_up).await;
        drop(lab.writer);
        drop(lab.server);
        let store = ActivationStore::for_database(&database);
        assert_eq!(store.get(DEST).unwrap(), newer.designation);
        if host_copy {
            ActivationStore::mark_host_copy_restored(&database).unwrap();
        } else {
            store.invalidate_for_restore().unwrap();
        }
        lab.server = open(&database).await;
        lab.writer = disk_writer(&lab.server, &database, &lab.ca);
        lab.writer.finish_restore().await.unwrap();

        // A stale operator-supplied generation is rejected because it does not match the config.
        assert_eq!(
            lab.writer.activate(DEST, generation).await,
            Err(Stopped::NotDesignated)
        );
        // Now the stored designation really does match. It still must remain retired, including
        // after another restore has processed the older designation a second time.
        store.mark_restored().unwrap();
        lab.writer.finish_restore().await.unwrap();
        replace_config(&lab.server, &newer).await;
        assert_eq!(
            Config::read(&mut lab.server.read().await.unwrap(), DEST)
                .unwrap()
                .designation,
            newer.designation
        );
        let (attempts, ()) = observe(false, async {
            assert_eq!(
                lab.writer.activate(DEST, generation).await,
                Err(Stopped::Activation(ActivationError::Retired))
            );
            assert_silent(&lab, Stopped::NotActivated).await;
        })
        .await;
        assert_eq!(attempts, 0);
        assert!(lab.proxy.events().is_empty());

        // A newly designated generation remains eligible for explicit activation.
        let mut tx = write(&lab.server).await;
        let fresh = change(&mut tx, Change::Designate(replica));
        tx.commit().unwrap();
        lab.writer
            .activate(DEST, fresh.designation.unwrap().generation)
            .await
            .unwrap();
        assert_eq!(store.get(DEST).unwrap(), fresh.designation);
        assert!(lab.proxy.events().is_empty());
    }
}

#[tokio::test]
async fn fenced_host_copy_retains_pending_suspension() {
    let source = tempfile::tempdir().unwrap();
    let database = source.path().join("kanidm.db");
    let mut lab = Lab::start_inactive(&open(&database).await, Behaviour::default()).await;
    lab.writer = disk_writer(&lab.server, &database, &lab.ca);
    lab.designate_and_activate().await;
    lab.only_staff().await;
    assert_eq!(lab.pass().await[&STAFF_ID], Status::Settled);
    let previous = ActivationStore::for_database(&database)
        .get(DEST)
        .unwrap()
        .unwrap();

    // Positive control: the original writer attempts a read, but the provider sees nothing.
    lab.leave_staff().await;
    let traffic = lab.proxy.events().len();
    let (attempts, report) = observe(true, lab.writer.reconcile(DEST)).await;
    assert_eq!(report.stopped, Some(Stopped::Unreachable));
    assert_eq!(attempts, 1);
    assert_eq!(lab.proxy.events().len(), traffic);
    let pending = lab.row(STAFF_ID).await;
    assert!(is_pending(&pending));
    assert_eq!(login(&pending), Some("sam@example.org"));

    // Close every database handle and keep the original writer offline.
    drop(lab.writer);
    drop(lab.server);
    let copy = tempfile::tempdir().unwrap();
    for file in std::fs::read_dir(source.path()).unwrap() {
        let file = file.unwrap();
        std::fs::copy(file.path(), copy.path().join(file.file_name())).unwrap();
    }
    let restored = copy.path().join("kanidm.db");
    let store = ActivationStore::for_database(&restored);
    assert_eq!(store.get(DEST), Ok(Some(previous)));

    // Mark the clone offline, before opening the database or starting a writer.
    let (attempts, (server, writer)) = observe(true, async {
        ActivationStore::mark_host_copy_restored(&restored).unwrap();
        assert_eq!(store.get(DEST), Ok(None));
        let server = open(&restored).await;
        let mut tx = write(&server).await;
        // The fixture's test-only ACPs live in memory.
        grant(&mut tx, READ, WRITE);
        tx.commit().unwrap();
        let writer = disk_writer(&server, &restored, &lab.ca);
        writer.finish_restore().await.unwrap();
        let report = writer.reconcile(DEST).await;
        assert_eq!(report.stopped, Some(Stopped::NotActivated));
        (server, writer)
    })
    .await;
    lab.server = server;
    lab.writer = writer;
    assert_eq!(attempts, 0);
    assert_eq!(lab.proxy.events().len(), traffic);

    let operator = lab.operator().await;
    let status = lab.status(&operator).await;
    assert_eq!(status.designation, Some(previous));
    assert_eq!(status.local_activation, LocalActivation::Inactive);
    assert_eq!(status.pending_suspensions, 1);
    let activate = |revision, generation| Command::Activate {
        revision,
        generation,
        previous_writer_isolated: true,
    };

    // Even with connectivity restored, neither the copied generation nor a fresh
    // designation alone permits a request. Pausing also survives activation.
    let (attempts, ()) = observe(false, async {
        assert!(matches!(
            lab.administer(&operator, activate(status.revision, previous.generation))
                .await,
            Ok(Reply::WriterBlocked(WriterBlock::Retired))
        ));
        assert_silent(&lab, Stopped::NotActivated).await;
        lab.administer(
            &operator,
            Command::Designate {
                revision: status.revision,
                replica: previous.replica,
            },
        )
        .await
        .unwrap();
        let status = lab.status(&operator).await;
        let generation = status.designation.unwrap().generation;
        assert_ne!(generation, previous.generation);
        assert_silent(&lab, Stopped::NotActivated).await;
        lab.administer(
            &operator,
            Command::Pause {
                revision: status.revision,
            },
        )
        .await
        .unwrap();
        let revision = lab.status(&operator).await.revision;
        assert!(matches!(
            lab.administer(&operator, activate(revision, generation))
                .await,
            Ok(Reply::Activated)
        ));
        assert_silent(&lab, Stopped::Paused).await;
        assert_eq!(lab.row(STAFF_ID).await, pending);
        lab.administer(&operator, Command::Resume { revision })
            .await
            .unwrap();
    })
    .await;
    assert_eq!(attempts, 0);
    assert_eq!(lab.proxy.events().len(), traffic);

    let (attempts, statuses) = observe(false, lab.pass()).await;
    assert_eq!(statuses[&STAFF_ID], Status::Settled);
    assert!(attempts > 0);
    assert_eq!(lab.proxy.events().len() - traffic, attempts);
    assert_eq!((lab.forwarded("POST"), lab.forwarded("PATCH")), (1, 1));
    let settled = lab.row(STAFF_ID).await;
    assert_eq!(provider_id(&settled), provider_id(&pending));
    assert_eq!(login(&settled), login(&pending));
    assert_eq!(active(&settled), Some(false));
    for row in [pending, settled] {
        assert!(row.unwrap().claims().any(|(login, claim)| {
            login == "sam@example.org"
                && matches!(
                    claim,
                    Claim::Attempt {
                        assignment: STAFF_ID,
                        person: SAM
                    }
                )
        }));
    }
    assert_eq!(lab.status(&operator).await.pending_suspensions, 0);
}
