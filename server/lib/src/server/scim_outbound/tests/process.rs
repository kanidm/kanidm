//! Handover and recovery between separate processes, each with its own database on disk.
//!
//! A host is a directory. Each step starts this test binary again for one host, runs [`host`] and
//! ends that process, so nothing is kept in memory. The tests carry the replication messages
//! between hosts, and so decide what one knows about the other. For concurrent passes to the
//! same destination, each host resolves the same HTTPS URL to a separate loopback listener.
//!
//! These aren't whole `kanidmd` servers. The storage only accepts its draft schema here.

use super::*;
use crate::idm::scim_outbound::assignment_id;
use crate::repl::proto::{ReplIncrementalContext, ReplRefreshContext, ReplRuvRange};
use kanidm_proto::internal::FsType;
use kanidm_proto::scim_outbound::{
    Command as ManagedCommand, RecoveryReview as ManagedRecoveryReview, Reply, WriterBlock,
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::io::Write;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

const COMMAND: &str = "KANIDM_TEST_SCIM_OUTBOUND_HOST";
const ROBIN: Uuid = uuid!("0cca62ad-3689-4599-bcef-9fb9173ee4ed");

#[derive(Clone, Debug, Serialize, Deserialize)]
enum Step {
    Start,
    SupplyRefresh,
    ApplyRefresh(PathBuf),
    State,
    SupplyChanges(PathBuf),
    ApplyChanges(PathBuf),
    Configure {
        destination: Uuid,
        endpoint: Url,
        token: String,
    },
    /// Designate this host and activate it.
    TakeOver(Uuid),
    Pass(Uuid),
    Drain,
    Deactivate,
    ReviewEmptyInventory,
    FinishEmptyReview {
        generation: Uuid,
        revision: Uuid,
    },
    /// Accept whatever a review shows, and return it.
    FinishRecovery,
    /// Change membership after the managed inventory review, before its final write.
    FinishRecoveryAfterMembershipChange,
    Leave,
    AddRobin,
    Row,
    Unresolved,
}

#[derive(Serialize, Deserialize)]
struct Command {
    dir: PathBuf,
    ca: PathBuf,
    step: Step,
    port: Option<u16>,
    attempts: PathBuf,
}

/// What one of Sam's assignments looks like on a host.
#[derive(Debug, Default, PartialEq, Serialize, Deserialize)]
struct Row {
    attempts: usize,
    provider_id: Option<String>,
    active: Option<bool>,
    pending: bool,
}

struct Host {
    dir: TempDir,
    ca: PathBuf,
    port: Option<u16>,
    attempts: tempfile::NamedTempFile,
}

fn save<T: Serialize>(path: &Path, value: &T) {
    std::fs::write(path, serde_json::to_vec(value).unwrap()).unwrap();
}

fn load<T: DeserializeOwned>(path: &Path) -> T {
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

impl Host {
    fn new(ca: &TestCa) -> Self {
        Host {
            dir: tempfile::tempdir().unwrap(),
            ca: ca.certificate_path(),
            port: None,
            attempts: tempfile::NamedTempFile::new().unwrap(),
        }
    }

    fn attempts(&self) -> u64 {
        self.attempts.as_file().metadata().unwrap().len()
    }

    fn result(&self) -> PathBuf {
        self.dir.path().join("result.json")
    }

    fn spawn(&self, step: Step) -> std::process::Child {
        let command = Command {
            dir: self.dir.path().to_path_buf(),
            ca: self.ca.clone(),
            step,
            port: self.port,
            attempts: self.attempts.path().to_path_buf(),
        };
        std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "server::scim_outbound::tests::process::host"])
            .env(COMMAND, serde_json::to_string(&command).unwrap())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap()
    }

    /// Run one step in a new process, while this one keeps serving the provider.
    async fn run(&self, step: Step) -> PathBuf {
        let name = format!("{step:?}");
        let _ = std::fs::remove_file(self.result());
        let child = self.spawn(step);
        let output = tokio::task::spawn_blocking(move || child.wait_with_output().unwrap())
            .await
            .unwrap();
        assert!(
            output.status.success() && self.result().exists(),
            "{name} failed: {}",
            String::from_utf8_lossy(&output.stdout)
        );
        self.result()
    }

    async fn get<T: DeserializeOwned>(&self, step: Step) -> T {
        load(&self.run(step).await)
    }

    async fn configure(&self, destination: Uuid, proxy: &FaultProxy) {
        let credential = proxy.credential();
        let mut endpoint = credential.endpoint().clone();
        if destination == DEST && self.port.is_some() {
            // Only the first destination uses per-host resolution. Explicit ports win over DNS.
            endpoint.set_port(None).unwrap();
        }
        self.run(Step::Configure {
            destination,
            endpoint,
            token: credential.expose().to_string(),
        })
        .await;
        self.run(Step::TakeOver(destination)).await;
    }

    /// The reason that the pass stopped and the status of each assignment, as debug output.
    async fn pass_for(&self, destination: Uuid) -> (Option<String>, BTreeMap<Uuid, String>) {
        let before = self.attempts();
        let result: (Option<String>, BTreeMap<Uuid, String>) =
            self.get(Step::Pass(destination)).await;
        match result.0.as_deref() {
            Some("NotActivated" | "NotDesignated" | "Drained") => {
                assert_eq!(self.attempts(), before)
            }
            Some("Unreachable") => assert!(self.attempts() > before),
            _ => {}
        }
        result
    }

    async fn pass(&self) -> (Option<String>, BTreeMap<Uuid, String>) {
        self.pass_for(DEST).await
    }

    async fn staff(&self) -> Option<String> {
        let (stopped, mut statuses) = self.pass().await;
        assert_eq!(stopped, None);
        statuses.remove(&STAFF_ID)
    }

    async fn row(&self) -> Option<Row> {
        self.get(Step::Row).await
    }

    /// Bring everything that this host committed to another one.
    async fn replicate_to(&self, other: &Host) {
        let state = other.run(Step::State).await;
        let changes = self.run(Step::SupplyChanges(state)).await;
        other.run(Step::ApplyChanges(changes)).await;
    }

    /// A copy of the whole host, including its activation.
    fn copy(&self) -> Self {
        let dir = tempfile::tempdir().unwrap();
        for file in std::fs::read_dir(self.dir.path()).unwrap() {
            let file = file.unwrap();
            std::fs::copy(file.path(), dir.path().join(file.file_name())).unwrap();
        }
        Host {
            dir,
            ca: self.ca.clone(),
            port: None,
            attempts: tempfile::NamedTempFile::new().unwrap(),
        }
    }
}

struct Pair {
    a: Host,
    b: Host,
    fixture: Fixture,
    proxy: FaultProxy,
    ca: TestCa,
}

const HELD: &str = "Held(RecoveryRequired)";
const SETTLED: &str = "Settled";

impl Pair {
    /// A is the active writer. B has the configuration and Sam, but nothing that A sends.
    async fn start(server: &QueryServer) -> Self {
        let pair = Self::new(server).await;
        pair.bootstrap().await;
        pair
    }

    async fn new(server: &QueryServer) -> Self {
        let ca = TestCa::from_server(&mut write(server).await);
        let (fixture, proxy) = Self::provider(&ca).await;
        let (a, b) = (Host::new(&ca), Host::new(&ca));
        Pair {
            a,
            b,
            fixture,
            proxy,
            ca,
        }
    }

    /// Separate listeners admit each writer independently, even across restarts.
    async fn with_fenced_replacement(server: &QueryServer) -> (Self, FaultProxy) {
        let mut pair = Self::new(server).await;
        let replacement = pair.proxy.peer(&pair.ca).await;
        pair.a.port = pair.proxy.credential().endpoint().port();
        pair.b.port = replacement.credential().endpoint().port();
        assert_ne!(pair.a.port, pair.b.port);
        replacement.fence(true);
        pair.bootstrap().await;
        (pair, replacement)
    }

    async fn bootstrap(&self) {
        self.a.run(Step::Start).await;
        self.b.run(Step::Start).await;
        let refresh = self.a.run(Step::SupplyRefresh).await;
        self.b.run(Step::ApplyRefresh(refresh)).await;
        self.a.configure(DEST, &self.proxy).await;
        self.a.replicate_to(&self.b).await;
    }

    async fn provider(ca: &TestCa) -> (Fixture, FaultProxy) {
        let behaviour = Behaviour {
            domains: vec!["example.org".into()],
            emails_are_aliases: true,
            ..Behaviour::default()
        };
        let fixture = Fixture::start(ca, behaviour).await;
        let proxy = FaultProxy::start(ca, fixture.credential(), Some(&ca.certificate_path())).await;
        (fixture, proxy)
    }

    fn count(&self) -> usize {
        self.fixture.count(&STAFF_ID.to_string())
    }

    async fn assert_suspensions(
        &self,
        other: Uuid,
        other_fixture: &Fixture,
        other_proxy: &FaultProxy,
    ) {
        // Check independently of the writers that both original Users are suspended.
        for (provider, log, assignment) in [
            (&self.fixture, &self.proxy, STAFF_ID),
            (other_fixture, other_proxy, assignment_id(other, SAM, STAFF)),
        ] {
            let observer =
                client::ScimClient::new(provider.credential(), Some(&self.ca.certificate_path()));
            let result = observer
                .lookup(client::Query::ExternalId(&assignment.to_string()), 10)
                .await;
            assert!(result.complete);
            assert_eq!(result.matches.len(), 1);
            assert_eq!(
                Some(&result.matches[0].id),
                log.forwarded_creates()[0].resource_id.as_ref()
            );
            assert_eq!(result.matches[0].active, Some(false));
        }
    }

    async fn kill_during_create(&self) {
        self.proxy.inject(Fault::StallResponse);
        let mut child = self.a.spawn(Step::Pass(DEST));
        tokio::time::timeout(Duration::from_secs(30), self.proxy.stalled())
            .await
            .unwrap();
        child.kill().unwrap();
        child.wait().unwrap();
    }

    /// A stale host must learn that it was replaced, and then send nothing.
    async fn assert_a_is_replaced(&self) {
        self.b.replicate_to(&self.a).await;
        let requests = self.proxy.events().len();
        let (stopped, _) = self.a.pass().await;
        assert_eq!(stopped.as_deref(), Some("NotDesignated"));
        assert_eq!(self.proxy.events().len(), requests);
    }

    /// A's create is still on its way when B takes over and finds nothing.
    async fn delayed_create(&self, leaves: bool) {
        self.proxy.inject(Fault::DelayRequest);
        assert_eq!(
            self.a.staff().await.as_deref(),
            Some("Held(AttemptOutstanding)")
        );

        self.b.run(Step::TakeOver(DEST)).await;
        for _ in 0..2 {
            assert_eq!(self.b.staff().await.as_deref(), Some(HELD));
        }
        assert_eq!(self.b.row().await, None);
        assert_eq!(self.proxy.forwarded_creates().len(), 0);
        if leaves {
            self.b.run(Step::Leave).await;
            assert_eq!(self.b.staff().await, None);
        }

        assert_eq!(
            self.proxy.release_delayed().await,
            hyper::StatusCode::CREATED
        );
        let first = self.proxy.forwarded_creates()[0].resource_id.clone();
        self.b.pass().await;
        assert_eq!(self.b.get::<usize>(Step::Unresolved).await, 1);
        // Now the operator can see who may be missing, and whether they still qualify.
        let review: Vec<(Uuid, Option<bool>)> = self.b.get(Step::FinishRecovery).await;
        assert_eq!(review, [(STAFF_ID, Some(!leaves))]);

        // That doesn't prove whose User it is, so B neither replaces nor suspends it.
        let status = self.b.staff().await;
        if leaves {
            assert_eq!(
                status.as_deref(),
                Some("Held(Issues([UnverifiedOwnership]))")
            );
            assert_eq!(self.b.row().await, None);
        } else {
            assert_eq!(
                status.as_deref(),
                Some("Held(Issues([LoginConflict, UnverifiedOwnership]))")
            );
        }
        assert_eq!(self.b.get::<usize>(Step::Unresolved).await, 1);
        assert_eq!((self.proxy.forwarded_creates().len(), self.count()), (1, 1));

        // Once A's record arrives, B can link the original User and finish the work.
        self.a.replicate_to(&self.b).await;
        assert_eq!(self.b.staff().await.as_deref(), Some(SETTLED));
        let row = self.b.row().await.unwrap();
        assert_eq!(row.provider_id, first);
        assert_eq!((row.active, row.pending), (Some(!leaves), false));
        assert_eq!(self.b.get::<usize>(Step::Unresolved).await, 0);
        assert_eq!((self.proxy.forwarded_creates().len(), self.count()), (1, 1));
        self.assert_a_is_replaced().await;
    }
}

#[qs_test]
async fn handover_during_a_create(server: &QueryServer) {
    Pair::start(server).await.delayed_create(false).await;
}

#[qs_test]
async fn handover_during_a_create_after_the_last_path_ended(server: &QueryServer) {
    Pair::start(server).await.delayed_create(true).await;
}

/// The process is killed after the provider created the User. The host then restarts normally.
#[qs_test]
async fn killed_process_continues_after_a_restart(server: &QueryServer) {
    let pair = Pair::start(server).await;
    pair.kill_during_create().await;
    let row = pair.a.row().await.unwrap();
    assert_eq!((row.attempts, row.provider_id), (1, None));
    assert_eq!(pair.a.staff().await.as_deref(), Some(SETTLED));
    let row = pair.a.row().await.unwrap();
    assert_eq!(row.attempts, 1);
    assert_eq!(
        row.provider_id,
        pair.proxy.forwarded_creates()[0].resource_id
    );
    assert_eq!((pair.proxy.forwarded_creates().len(), pair.count()), (1, 1));
}

fn writes(gate: &FaultProxy) -> Vec<String> {
    gate.events()
        .into_iter()
        .filter(|event| event.phase == proxy::Phase::Forwarded)
        .filter_map(|event| event.method)
        .filter(|method| method != "GET")
        .collect::<Vec<_>>()
}

/// A dies after the provider commits a create. B has A's intent but no provider ID.
/// Recovery of that destination must never block B's own suspensions or new assignments.
#[qs_test]
async fn second_destination_continues_during_crash_handover(server: &QueryServer) {
    let (pair, replacement) = Pair::with_fenced_replacement(server).await;
    let other = Uuid::new_v4();
    let (fixture, proxy) = Pair::provider(&pair.ca).await;
    pair.b.configure(other, &proxy).await;
    pair.b.replicate_to(&pair.a).await;
    assert_eq!(
        pair.a.pass_for(other).await.0.as_deref(),
        Some("NotDesignated")
    );
    assert_eq!(pair.b.pass().await.0.as_deref(), Some("NotDesignated"));
    assert_eq!((pair.a.attempts(), pair.b.attempts()), (0, 0));
    assert!(
        pair.proxy.events().is_empty()
            && replacement.events().is_empty()
            && proxy.events().is_empty()
    );

    let other_sam = assignment_id(other, SAM, STAFF);
    let robin = assignment_id(DEST, ROBIN, STAFF);
    let other_robin = assignment_id(other, ROBIN, STAFF);
    let (stopped, statuses) = pair.b.pass_for(other).await;
    assert_eq!(stopped, None);
    assert_eq!(statuses[&other_sam], SETTLED);
    pair.kill_during_create().await;
    pair.a.replicate_to(&pair.b).await;
    let intent = pair.b.row().await.unwrap();
    assert_eq!((intent.attempts, intent.provider_id), (1, None));
    pair.b.run(Step::Leave).await;

    // A has an outstanding POST. Fence new connections before promoting B and keep
    // the fence outside A's process so it survives repeated stale restarts.
    pair.proxy.fence(true);
    let before = pair.proxy.events().len();
    let attempts = pair.a.attempts();
    // The stalled POST logged both forwarding and the withheld response.
    assert_eq!(before as u64, attempts + 1);
    let (a, b) = tokio::join!(pair.a.pass(), pair.b.pass_for(other));
    assert_eq!(a.0.as_deref(), Some("Unreachable"));
    assert_eq!(b.0, None);
    assert_eq!(b.1[&other_sam], SETTLED);

    // Activation doesn't open either gate. Both hosts try and fail independently.
    pair.b.run(Step::TakeOver(DEST)).await;
    pair.b.run(Step::AddRobin).await;
    let (a, b) = tokio::join!(pair.a.pass(), pair.b.pass());
    assert_eq!(a.0.as_deref(), Some("Unreachable"));
    assert_eq!(b.0.as_deref(), Some("Unreachable"));
    let denied = replacement.events();
    assert_eq!(denied.len(), 1);
    assert_eq!(denied[0].phase, proxy::Phase::ConnectionRefused);

    // Open only B's route. It can suspend the original User from the replicated
    // intent but cannot create a new one before recovery review.
    replacement.fence(false);
    let (a, (stopped, statuses)) = tokio::join!(pair.a.pass(), pair.b.pass());
    assert_eq!(a.0.as_deref(), Some("Unreachable"));
    let events = pair.proxy.events();
    assert_eq!(events.len(), before + 3);
    assert!(events[before..]
        .iter()
        .all(|event| event.phase == proxy::Phase::ConnectionRefused));
    assert_eq!(pair.a.attempts(), attempts + 3);
    assert_eq!(stopped, None);
    assert_eq!(statuses[&STAFF_ID], SETTLED);
    assert_eq!(statuses[&robin], HELD);
    let (stopped, statuses) = pair.b.pass_for(other).await;
    assert_eq!(stopped, None);
    assert_eq!(statuses[&other_robin], SETTLED);
    assert_eq!(fixture.count(&other_robin.to_string()), 1);
    assert_eq!(pair.fixture.count(&robin.to_string()), 0);

    // Deactivate A while still stale, replicate the new designation, then
    // reconnect. Neither the closed nor the reopened gate sees another attempt.
    let traffic = proxy.events().len();
    pair.a.run(Step::Deactivate).await;
    assert_eq!(pair.a.pass().await.0.as_deref(), Some("NotActivated"));
    pair.b.replicate_to(&pair.a).await;
    pair.proxy.fence(false);
    assert_eq!(pair.a.pass().await.0.as_deref(), Some("NotDesignated"));
    assert_eq!(
        pair.a.pass_for(other).await.0.as_deref(),
        Some("NotDesignated")
    );
    assert_eq!(proxy.events().len(), traffic);

    // Only B resumes creates after review.
    let review: Vec<(Uuid, Option<bool>)> = pair.b.get(Step::FinishRecovery).await;
    assert!(review.is_empty());
    let (stopped, statuses) = pair.b.pass().await;
    assert_eq!(stopped, None);
    assert_eq!(statuses[&robin], SETTLED);
    assert_eq!(pair.fixture.count(&robin.to_string()), 1);
    assert_eq!(proxy.events().len(), traffic);
    assert_eq!(pair.a.attempts(), attempts + 3);
    assert_eq!(pair.proxy.events().len(), events.len());
    assert_eq!(
        pair.b.attempts(),
        (replacement.events().len() + traffic) as u64
    );

    pair.assert_suspensions(other, &fixture, &proxy).await;
    assert_eq!(writes(&pair.proxy), ["POST"]);
    assert_eq!(writes(&replacement), ["PATCH", "POST"]);
    assert_eq!(writes(&proxy), ["POST", "PATCH", "POST"]);
}

/// The fence cannot recall A's admitted POST. B loses the last path before promotion
/// and sees neither intent nor User when it first reviews the provider.
#[qs_test]
async fn delayed_create_invalidates_review_during_fenced_handover(server: &QueryServer) {
    let (pair, replacement) = Pair::with_fenced_replacement(server).await;
    let other = Uuid::new_v4();
    let (fixture, proxy) = Pair::provider(&pair.ca).await;
    pair.b.configure(other, &proxy).await;
    let other_sam = assignment_id(other, SAM, STAFF);
    let other_robin = assignment_id(other, ROBIN, STAFF);
    let robin = assignment_id(DEST, ROBIN, STAFF);
    assert_eq!(pair.b.pass_for(other).await.1[&other_sam], SETTLED);

    pair.proxy.inject(Fault::DelayRequest);
    assert_eq!(
        pair.a.staff().await.as_deref(),
        Some("Held(AttemptOutstanding)")
    );
    pair.proxy.fence(true);
    // A may read again after the lost response. Track the admitted POST by ID.
    let initial = pair.proxy.events();
    let delayed = initial
        .iter()
        .find(|event| event.phase == proxy::Phase::RequestDelayed)
        .unwrap();
    assert_eq!(delayed.method.as_deref(), Some("POST"));
    let correlation = delayed.correlation_id.unwrap();
    assert_eq!(pair.count(), 0);
    assert_eq!(pair.b.row().await, None);
    pair.b.run(Step::Leave).await;
    pair.b.run(Step::TakeOver(DEST)).await;
    pair.b.run(Step::AddRobin).await;
    replacement.fence(false);

    // B can read an empty inventory, but cannot race the outstanding create.
    let (a, (stopped, statuses)) = tokio::join!(pair.a.pass(), pair.b.pass());
    assert_eq!(a.0.as_deref(), Some("Unreachable"));
    assert_eq!(stopped, None);
    assert_eq!(statuses[&robin], HELD);
    assert!(!statuses.contains_key(&STAFF_ID));
    let (generation, revision) = pair.b.get(Step::ReviewEmptyInventory).await;
    assert!(writes(&replacement).is_empty());

    // Only the already admitted request can pass A's fence. Its arrival invalidates
    // the saved review even though B's designation and configuration are unchanged.
    assert_eq!(
        pair.proxy.release_delayed().await,
        hyper::StatusCode::CREATED
    );
    let unresolved_id: String = pair
        .b
        .get(Step::FinishEmptyReview {
            generation,
            revision,
        })
        .await;
    let (a, (stopped, statuses)) = tokio::join!(pair.a.pass(), pair.b.pass());
    assert_eq!(a.0.as_deref(), Some("Unreachable"));
    assert_eq!(stopped, None);
    assert_eq!(statuses[&STAFF_ID], "Held(Issues([UnverifiedOwnership]))");
    assert_eq!(statuses[&robin], HELD);
    assert_eq!(pair.b.get::<usize>(Step::Unresolved).await, 1);
    assert_eq!(pair.b.row().await, None);
    assert!(writes(&replacement).is_empty());
    let events = pair.proxy.events();
    assert_eq!(
        events[initial.len()..]
            .iter()
            .map(|e| e.phase)
            .collect::<Vec<_>>(),
        [
            proxy::Phase::ConnectionRefused,
            proxy::Phase::Forwarded,
            proxy::Phase::ConnectionRefused
        ]
    );

    let original = &pair.proxy.forwarded_creates()[0];
    assert_eq!(original.correlation_id, Some(correlation));
    assert_eq!(original.resource_id.as_ref(), Some(&unresolved_id));

    // The other destination sees both directory changes while the first is held.
    let (stopped, statuses) = pair.b.pass_for(other).await;
    assert_eq!(stopped, None);
    assert_eq!(statuses[&other_sam], SETTLED);
    assert_eq!(statuses[&other_robin], SETTLED);
    assert_eq!(fixture.count(&other_robin.to_string()), 1);
    assert_eq!(pair.fixture.count(&robin.to_string()), 0);

    // The late intent establishes ownership. Suspend before accepting a fresh
    // review, then send the new assignment only through B.
    pair.a.run(Step::Deactivate).await;
    pair.a.replicate_to(&pair.b).await;
    let (stopped, statuses) = pair.b.pass().await;
    assert_eq!(stopped, None);
    assert_eq!(statuses[&STAFF_ID], SETTLED);
    assert_eq!(statuses[&robin], HELD);
    assert_eq!(pair.b.get::<usize>(Step::Unresolved).await, 0);
    assert_eq!(writes(&replacement), ["PATCH"]);
    pair.assert_suspensions(other, &fixture, &proxy).await;
    let review: Vec<(Uuid, Option<bool>)> = pair.b.get(Step::FinishRecovery).await;
    assert!(review.is_empty());
    assert_eq!(pair.b.pass().await.1[&robin], SETTLED);
    assert_eq!(pair.fixture.count(&robin.to_string()), 1);

    pair.b.replicate_to(&pair.a).await;
    pair.proxy.fence(false);
    assert_eq!(pair.a.pass().await.0.as_deref(), Some("NotDesignated"));
    let settled = pair.b.row().await.unwrap();
    assert_eq!(settled.provider_id, original.resource_id);
    assert_eq!((settled.active, settled.pending), (Some(false), false));
    assert_eq!(pair.a.row().await, Some(settled));
    assert_eq!(pair.proxy.events().len(), events.len());
    // Releasing a delayed POST records one extra event without another attempt.
    assert_eq!(pair.a.attempts() + 1, events.len() as u64);
    assert_eq!(
        pair.b.attempts(),
        (replacement.events().len() + proxy.events().len()) as u64
    );
    assert_eq!(writes(&pair.proxy), ["POST"]);
    assert_eq!(writes(&replacement), ["PATCH", "POST"]);
    assert_eq!(writes(&proxy), ["POST", "PATCH", "POST"]);
}

/// A stops cleanly, so B can prove that it has everything and needs no operator.
#[qs_test]
async fn drained_handover_continues_at_once(server: &QueryServer) {
    let pair = Pair::start(server).await;
    assert_eq!(pair.a.staff().await.as_deref(), Some(SETTLED));
    let original = pair.a.row().await.unwrap().provider_id;
    pair.a.run(Step::Drain).await;
    let requests = pair.proxy.events().len();
    assert_eq!(pair.a.pass().await.0.as_deref(), Some("NotActivated"));
    assert_eq!(pair.proxy.events().len(), requests);

    pair.a.replicate_to(&pair.b).await;
    pair.b.run(Step::TakeOver(DEST)).await;
    pair.b.run(Step::AddRobin).await;
    let (stopped, statuses) = pair.b.pass().await;
    assert_eq!(stopped, None);
    assert_eq!(statuses.len(), 2);
    assert!(statuses.values().all(|status| status == SETTLED));
    assert_eq!(pair.b.row().await.unwrap().provider_id, original);
    assert_eq!((pair.proxy.forwarded_creates().len(), pair.count()), (2, 1));
    pair.assert_a_is_replaced().await;
}

/// A's request was really lost, so B creates the User after the recovery. Both hosts then have a
/// record that the other one didn't know about.
#[qs_test]
async fn records_of_both_hosts_are_reconciled(server: &QueryServer) {
    let pair = Pair::start(server).await;
    pair.proxy.inject(Fault::LoseRequest);
    pair.a.pass().await;
    pair.b.run(Step::TakeOver(DEST)).await;
    let review: Vec<(Uuid, Option<bool>)> = pair.b.get(Step::FinishRecovery).await;
    assert!(review.is_empty());
    assert_eq!(pair.b.staff().await.as_deref(), Some(SETTLED));
    let original = pair.b.row().await.unwrap().provider_id;

    pair.a.replicate_to(&pair.b).await;
    assert_eq!(pair.b.staff().await.as_deref(), Some(SETTLED));
    assert_eq!(pair.b.row().await.unwrap().provider_id, original);
    assert_eq!((pair.proxy.forwarded_creates().len(), pair.count()), (1, 1));
    pair.assert_a_is_replaced().await;
}

/// A copy of the whole host also has its activation, so clear that before it can reach anything.
/// The original host may have continued since.
#[qs_test]
async fn cleared_copy_of_a_host_is_inactive(server: &QueryServer) {
    let pair = Pair::start(server).await;
    let copy = pair.a.copy();
    ActivationStore::mark_host_copy_restored(&copy.dir.path().join("kanidm.db")).unwrap();
    assert_eq!(pair.a.staff().await.as_deref(), Some(SETTLED));

    let requests = pair.proxy.events().len();
    assert_eq!(copy.pass().await.0.as_deref(), Some("NotActivated"));
    assert_eq!(pair.proxy.events().len(), requests);

    // The copy has the same identity, but doesn't know what the original sent.
    copy.run(Step::TakeOver(DEST)).await;
    pair.fixture.hide(
        pair.proxy.forwarded_creates()[0]
            .resource_id
            .as_deref()
            .unwrap(),
        2,
    );
    assert_eq!(copy.staff().await.as_deref(), Some(HELD));
    assert_eq!((pair.proxy.forwarded_creates().len(), pair.count()), (1, 1));
}

/// A separate process must use the same final managed recheck as an operator request.
#[qs_test]
async fn managed_recovery_rechecks_membership_after_review_in_a_process(server: &QueryServer) {
    let pair = Pair::start(server).await;
    pair.b.run(Step::TakeOver(DEST)).await;
    let before = writes(&pair.proxy);
    pair.b.run(Step::FinishRecoveryAfterMembershipChange).await;
    assert_eq!(writes(&pair.proxy), before);
    let review: Vec<(Uuid, Option<bool>)> = pair.b.get(Step::FinishRecovery).await;
    assert!(review.is_empty());
    assert_eq!(writes(&pair.proxy), before);
}

async fn managed_request(
    server: &QueryServer,
    writer: &Writer,
    command: ManagedCommand,
) -> admin::Dispatch {
    let mut tx = write(server).await;
    let ident = Identity::from_impersonate_entry_readwrite(tx.internal_search_uuid(ADMIN).unwrap());
    let admin::MutationResult::Dispatch(request) = admin::mutate(
        &mut tx,
        &ident,
        Mutation {
            destination: Some(DEST),
            command,
        },
        |id| writer.local_activation(id),
    )
    .unwrap() else {
        unreachable!()
    };
    request
}

async fn dispatch_managed(server: &QueryServer, writer: &Writer, command: ManagedCommand) -> Reply {
    let request = managed_request(server, writer, command).await;
    let server = server.clone();
    writer
        .dispatch(request, move || {
            let server = server.clone();
            async move {
                let mut tx = server.read().await?;
                Ok(Identity::from_impersonate_entry_readwrite(
                    tx.internal_search_uuid(ADMIN)?,
                ))
            }
        })
        .await
        .unwrap()
}

async fn managed_recovery_review(server: &QueryServer, writer: &Writer) -> ManagedRecoveryReview {
    let config = Config::read(&mut server.read().await.unwrap(), DEST).unwrap();
    let Reply::RecoveryReview(Some(review)) = dispatch_managed(
        server,
        writer,
        ManagedCommand::ReviewRecovery {
            revision: config.revision,
            generation: config.designation.unwrap().generation,
        },
    )
    .await
    else {
        unreachable!()
    };
    review
}

fn finish_managed(review: ManagedRecoveryReview) -> ManagedCommand {
    ManagedCommand::FinishRecovery {
        review,
        previous_writer_isolated: true,
        inflight_work_accounted_for: true,
    }
}

/// This isn't a test by itself. The others start it in a new process.
#[tokio::test]
async fn host() {
    let Ok(command) = std::env::var(COMMAND) else {
        return;
    };
    let Command {
        dir,
        ca,
        step,
        port,
        attempts,
    } = serde_json::from_str(&command).unwrap();
    // Count each dispatch before network I/O, including the last one if the child is killed.
    // The parent owns this file separately from the database and any copies.
    let counter = std::fs::OpenOptions::new()
        .append(true)
        .open(attempts)
        .unwrap();
    let before_send = Box::new(move || {
        (&counter).write_all(&[1]).unwrap();
        true
    });
    let work = exporter::BEFORE_SEND.scope(before_send, run_step(dir, ca, step));
    match port {
        Some(port) => exporter::LOCALHOST_PORT.scope(port, work).await,
        None => work.await,
    }
}

async fn run_step(dir: PathBuf, ca: PathBuf, step: Step) {
    let db_path = dir.join("kanidm.db");
    let result = dir.join("result.json");
    let activation = ActivationStore::for_database(&db_path);

    let schema = Schema::new().unwrap();
    let idxmeta = schema.write().reload_idxmeta();
    let config = BackendConfig::new(Some(&db_path), 4, FsType::Generic, Some(2048));
    let backend = Backend::new(config, idxmeta, false).unwrap();
    let now = duration_from_epoch_now();
    let store = activation.clone();
    let server = QueryServer::new(backend, schema, "example.com".into(), now)
        .unwrap()
        .with_scim_outbound_invalidation(Arc::new(move || {
            store.invalidate().map_err(|_| OperationError::InvalidState)
        }));
    server
        .initialise_helper(now, DOMAIN_LEVEL_1_14)
        .await
        .unwrap();
    let mut tx = write(&server).await;
    grant(&mut tx, READ, WRITE);
    let configured_destinations = destinations(&mut tx).unwrap();
    tx.commit().unwrap();
    let pem = std::fs::read(ca).unwrap();
    let trusted_cas = configured_destinations
        .into_iter()
        .map(|destination| (destination, pem.clone()))
        .collect();
    let writer = Writer::new(server.clone(), activation.clone(), trusted_cas);

    match step {
        Step::Start => save(&result, &()),
        Step::SupplyRefresh => {
            let refresh = server.read().await.unwrap().supplier_provide_refresh();
            save(&result, &refresh.unwrap());
        }
        Step::ApplyRefresh(from) => {
            let mut tx = write(&server).await;
            tx.test_replication_1_14 = true;
            tx.consumer_apply_refresh(load::<ReplRefreshContext>(&from))
                .unwrap();
            tx.commit().unwrap();
            save(&result, &());
        }
        Step::State => {
            let state: ReplRuvRange = write(&server).await.consumer_get_state().unwrap();
            save(&result, &state);
        }
        Step::SupplyChanges(state) => {
            let changes = server
                .read()
                .await
                .unwrap()
                .supplier_provide_changes(load(&state))
                .unwrap();
            save(&result, &changes);
        }
        Step::ApplyChanges(from) => {
            let changes = load::<ReplIncrementalContext>(&from);
            assert!(matches!(
                changes,
                ReplIncrementalContext::V1(_) | ReplIncrementalContext::WithSchema { .. }
            ));
            let mut tx = write(&server).await;
            tx.test_replication_1_14 = true;
            tx.consumer_apply_changes(changes).unwrap();
            tx.commit().unwrap();
            save(&result, &());
        }
        Step::Configure {
            destination,
            endpoint,
            token,
        } => {
            let mut tx = write(&server).await;
            // The first destination seeds the directory that both replicas share.
            if destination == DEST {
                tx.internal_create(vec![
                    person(SAM, "sam"),
                    group(STAFF_GROUP, "staff", SAM),
                    person(ADMIN, "operator"),
                    group(ADMINS, "operators", ADMIN),
                ])
                .unwrap();
            }
            Config::create(&mut tx, destination, endpoint, AddressPolicy::default()).unwrap();
            let staff = rule([Source::Group(STAFF_GROUP)], "@example.org");
            apply_destination_rule(&mut tx, destination, STAFF, staff);
            Config::read(&mut tx, destination)
                .unwrap()
                .change(&mut tx, Change::Credential(Some(token)))
                .unwrap();
            tx.commit().unwrap();
            save(&result, &());
        }
        Step::TakeOver(destination) => {
            writer.finish_restore().await.unwrap();
            let mut tx = write(&server).await;
            let replica = tx.scim_outbound_replica();
            let config = Config::read(&mut tx, destination)
                .unwrap()
                .change(&mut tx, Change::Designate(replica))
                .unwrap();
            tx.commit().unwrap();
            let generation = config.designation.unwrap().generation;
            writer.activate(destination, generation).await.unwrap();
            enable_if_disabled(&server, &writer, destination).await;
            save(&result, &());
        }
        Step::Pass(destination) => {
            let report = writer.reconcile(destination).await;
            let statuses: BTreeMap<_, _> = report
                .assignments
                .iter()
                .map(|(id, status)| (*id, format!("{status:?}")))
                .collect();
            let stopped = report.stopped.map(|stopped| format!("{stopped:?}"));
            save(&result, &(stopped, statuses));
        }
        Step::Deactivate => {
            writer.deactivate(DEST).unwrap();
            save(&result, &());
        }
        Step::Drain => {
            writer.drain(DEST).await.unwrap();
            save(&result, &());
        }
        Step::ReviewEmptyInventory => {
            let review = managed_recovery_review(&server, &writer).await;
            assert_eq!(review.unresolved, 0);
            save(&dir.join("recovery-review.json"), &review);
            save(&result, &(review.generation, review.revision));
        }
        Step::FinishEmptyReview {
            generation,
            revision,
        } => {
            let review: ManagedRecoveryReview = load(&dir.join("recovery-review.json"));
            assert_eq!((review.generation, review.revision), (generation, revision));
            assert!(matches!(
                dispatch_managed(&server, &writer, finish_managed(review)).await,
                Reply::WriterBlocked(WriterBlock::Changed)
            ));
            // A new designation or config revision would also reject the review.
            // Check that only the inventory changed and return the observed opaque ID.
            let current = writer.review_recovery(DEST).await.unwrap().unwrap();
            assert_eq!(current.generation, generation);
            assert_eq!(current.revision, revision);
            assert_eq!(current.unresolved.len(), 1);
            let user = current.unresolved.first().unwrap();
            assert_eq!(user.external_id, STAFF_ID);
            assert_eq!(user.assignment, Some((SAM, STAFF)));
            assert_eq!(user.qualifies, Some(false));
            assert_eq!(user.active, Some(true));
            save(&result, &user.provider_id);
        }
        Step::FinishRecovery => {
            let review = writer.review_recovery(DEST).await.unwrap().unwrap();
            let managed = managed_recovery_review(&server, &writer).await;
            assert!(matches!(
                dispatch_managed(&server, &writer, finish_managed(managed)).await,
                Reply::RecoveryFinished
            ));
            let found: Vec<_> = review
                .unresolved
                .iter()
                .map(|user| (user.external_id, user.qualifies))
                .collect();
            save(&result, &found);
        }
        Step::FinishRecoveryAfterMembershipChange => {
            let accepted = managed_recovery_review(&server, &writer).await;
            let before = Health::read(&mut server.read().await.unwrap(), DEST).unwrap();
            let request = managed_request(&server, &writer, finish_managed(accepted.clone())).await;
            let identity_server = server.clone();
            let mutation_server = server.clone();
            let reply = writer
                .dispatch_before_write(
                    request,
                    move || {
                        let server = identity_server.clone();
                        async move {
                            let mut tx = server.read().await?;
                            Ok(Identity::from_impersonate_entry_readwrite(
                                tx.internal_search_uuid(ADMIN)?,
                            ))
                        }
                    },
                    move || {
                        let server = mutation_server.clone();
                        async move {
                            let mut tx = server.write(duration_from_epoch_now()).await?;
                            tx.internal_modify_uuid(
                                STAFF_GROUP,
                                &ModifyList::new_purge(Attribute::Member),
                            )?;
                            tx.commit()
                        }
                    },
                )
                .await
                .unwrap();
            assert!(matches!(reply, Reply::WriterBlocked(WriterBlock::Changed)));
            let mut tx = server.read().await.unwrap();
            assert_eq!(Health::read(&mut tx, DEST).unwrap(), before);
            assert_eq!(
                Config::read(&mut tx, DEST).unwrap().revision,
                accepted.revision
            );
            assert_eq!(
                Snapshot::read(&mut tx, DEST).unwrap().handover(),
                Handover::Required
            );
            save(&result, &());
        }
        Step::Leave => {
            let mut tx = write(&server).await;
            tx.internal_modify_uuid(STAFF_GROUP, &ModifyList::new_purge(Attribute::Member))
                .unwrap();
            tx.commit().unwrap();
            save(&result, &());
        }
        Step::AddRobin => {
            let mut tx = write(&server).await;
            tx.internal_create(vec![person(ROBIN, "robin")]).unwrap();
            let member = ModifyList::new_append(Attribute::Member, Value::ReferN(ROBIN));
            tx.internal_modify_uuid(STAFF_GROUP, &member).unwrap();
            tx.commit().unwrap();
            save(&result, &());
        }
        Step::Row => {
            let mut tx = server.read().await.unwrap();
            let mut rows = Config::assignments(&mut tx, DEST).unwrap();
            let row = rows.remove(&STAFF_ID).map(|row| Row {
                attempts: row.attempts.len(),
                provider_id: row.link().map(|link| link.provider_id.to_string()),
                active: row.confirmed.as_ref().and_then(|user| user.active),
                pending: row.pending_suspension(),
            });
            save(&result, &row);
        }
        Step::Unresolved => {
            let mut tx = server.read().await.unwrap();
            save(&result, &Health::read(&mut tx, DEST).unwrap().unresolved);
        }
    }
}

fn person(id: Uuid, name: &str) -> EntryInitNew {
    entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (Attribute::Class, EntryClass::Person.to_value()),
        (Attribute::Class, EntryClass::Account.to_value()),
        (Attribute::Uuid, Value::Uuid(id)),
        (Attribute::Name, Value::new_iname(name)),
        (Attribute::DisplayName, Value::new_utf8s(name))
    )
}
