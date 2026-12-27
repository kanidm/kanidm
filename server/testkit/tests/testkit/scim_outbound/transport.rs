//! The exporter's own HTTP client, against the same fixture and proxy.
//!
//! The assertions about what really happened use the fixture and proxy. Everything that a decision
//! uses comes from the client.

use super::{
    client::{self, Credential},
    decision::{decide, Attempt, Decision, Evidence, HoldReason, Intent},
    fixture::{Behaviour, Etags, FilterSupport, Fixture, ListFault},
    proxy::{Fault, FaultProxy, Phase},
    tls::{Server, TestCa},
    CONSULTING_EXTERNAL_ID, STAFF_EXTERNAL_ID,
};
use hyper::{
    body::Bytes,
    header::{AUTHORIZATION, IF_MATCH, LOCATION, RETRY_AFTER},
    Method, Request, Response, StatusCode,
};
use kanidmd_core::scim_outbound::{
    CreateOutcome, EmailChanges, EntityTag, ErrorResponse, Lookup, NewUser, ObservedUser,
    ProviderId, Query, ReadError, ScimClient, Snapshot, TrustedCas, Uncertainty, UpdateOutcome,
};
use serde_json::{json, Value};
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use uuid::Uuid;

const STAFF_LOGIN: &str = "sam@example.org";
const CONSULTING_LOGIN: &str = "sam@consulting.example.org";

/// A provider behind the fault proxy, which the client uses.
struct Local {
    ca: TestCa,
    fixture: Fixture,
    proxy: FaultProxy,
    client: ScimClient,
}

async fn local(behaviour: Behaviour) -> Local {
    let ca = TestCa::generate();
    let fixture = Fixture::start(&ca, behaviour).await;
    let proxy = FaultProxy::start(&ca, fixture.credential(), Some(&ca.certificate_path())).await;
    let client = connect(&ca, &proxy.credential());
    Local {
        ca,
        fixture,
        proxy,
        client,
    }
}

fn connect(ca: &TestCa, credential: &Credential) -> ScimClient {
    let pem = std::fs::read(ca.certificate_path()).expect("Failed to read CA certificate");
    let credential = kanidmd_core::scim_outbound::Credential::bind(
        credential.endpoint().clone(),
        credential.expose(),
    )
    .expect("Invalid credential");
    ScimClient::new(credential, TrustedCas::Only(&pem)).expect("Failed to build client")
}

fn staff() -> NewUser {
    NewUser {
        external_id: STAFF_EXTERNAL_ID.to_string(),
        user_name: STAFF_LOGIN.to_string(),
        display_name: Some("Sam Smith".to_string()),
        emails: Vec::new(),
    }
}

fn consulting() -> NewUser {
    NewUser {
        external_id: CONSULTING_EXTERNAL_ID.to_string(),
        user_name: CONSULTING_LOGIN.to_string(),
        ..staff()
    }
}

async fn create(client: &ScimClient, user: &NewUser) -> Snapshot {
    match client.create(user, Uuid::new_v4()).await {
        CreateOutcome::Created(created) => *created,
        outcome => panic!("Failed to create user: {outcome:?}"),
    }
}

async fn read(client: &ScimClient, id: &ProviderId) -> Snapshot {
    let found = client.read(id).await.expect("Failed to read user");
    found.expect("The User is missing")
}

fn status(status: u16) -> ErrorResponse {
    ErrorResponse {
        status,
        scim_type: None,
        retry_after: None,
    }
}

// The contract's decisions, from what this client observes.

fn observed(user: &ObservedUser) -> client::ObservedUser {
    client::ObservedUser {
        id: user.id.as_str().to_string(),
        external_id: user.external_id.clone(),
        user_name: user.user_name.clone(),
        display_name: user.display_name.clone(),
        active: user.active,
        aliases: Default::default(),
        lists_primary: false,
        created: user.created,
        version: None,
    }
}

fn lookup(lookup: &Lookup) -> client::Lookup {
    let users = lookup.users.as_deref().unwrap_or_default();
    client::Lookup {
        matches: users.iter().map(observed).collect(),
        complete: lookup.users.is_ok(),
        pages: 1,
        provider_time: lookup.provider_time,
    }
}

fn outcome(outcome: CreateOutcome) -> client::CreateOutcome {
    match outcome {
        CreateOutcome::NotSent => client::CreateOutcome::NotSent,
        CreateOutcome::Rejected(error) => client::CreateOutcome::Rejected {
            status: error.status,
            scim_type: error.scim_type,
            retry_after: error.retry_after,
        },
        CreateOutcome::Uncertain(_) => client::CreateOutcome::Uncertain,
        CreateOutcome::Unverified { location } => client::CreateOutcome::Unverified { location },
        CreateOutcome::Created(created) => client::CreateOutcome::Created {
            id: created.user.id.as_str().to_string(),
        },
    }
}

async fn reconcile(client: &ScimClient, intent: &Intent) -> (Evidence, Decision) {
    let user = &intent.user;
    let evidence = Evidence {
        by_external_id: lookup(&client.lookup(Query::ExternalId(&user.external_id)).await),
        by_login: lookup(&client.lookup(Query::UserName(&user.login)).await),
        eligible: true,
        now: 0,
    };
    let decision = decide(intent, &evidence);
    (evidence, decision)
}

/// Look the assignment up, then send one create request with a fault.
async fn attempt(local: &Local, fault: Fault) -> Intent {
    attempt_user(&local.client, &local.proxy, staff(), fault).await
}

async fn attempt_user(
    client: &ScimClient,
    proxy: &FaultProxy,
    user: NewUser,
    fault: Fault,
) -> Intent {
    let mut intent = Intent {
        user: client::NewUser {
            external_id: user.external_id.clone(),
            login: user.user_name.clone(),
            display_name: "Sam Smith".to_string(),
            aliases: Vec::new(),
        },
        revision: 1,
        absent_at: None,
        attempts: Vec::new(),
    };
    let (evidence, decision) = reconcile(client, &intent).await;
    assert_eq!(decision, Decision::Retry);
    intent.absent_at = evidence.by_login.provider_time;
    assert!(intent.absent_at.is_some());
    // Require the login preflight on the wire, even if the external ID lookup was empty.
    tokio::time::timeout(Duration::from_secs(1), proxy.login_lookup())
        .await
        .expect("Missing userName lookup");
    // The contract requires this delay before the first attempt.
    tokio::time::sleep(Duration::from_secs(3)).await;

    proxy.inject(fault);
    let correlation_id = Uuid::new_v4();
    intent.attempts.push(Attempt {
        correlation_id,
        revision: 1,
        login: user.user_name.clone(),
        outcome: outcome(client.create(&user, correlation_id).await),
        retry_at: None,
    });
    intent
}

/// Check the shipping transport, using the independent harness to count actual creates.
#[tokio::test]
#[ignore = "requires a disposable SCIM provider"]
async fn live_transport_lost_response_and_suspend() {
    let ca = TestCa::generate();
    let harness = super::live::harness_with_ca(&ca).await;
    let client = connect(&ca, &harness.proxy.credential());
    let sam = harness.staff(&Uuid::new_v4().to_string());
    let user = NewUser {
        external_id: sam.external_id,
        user_name: sam.login,
        ..staff()
    };
    let intent = attempt_user(&client, &harness.proxy, user, Fault::LoseResponse).await;
    assert_eq!(intent.attempts[0].outcome, client::CreateOutcome::Uncertain);
    let (_, decision) = reconcile(&client, &intent).await;
    let Decision::Link { id } = decision else {
        let status = harness
            .proxy
            .forwarded_creates()
            .first()
            .and_then(|e| e.status);
        panic!("Insufficient evidence to link: {decision:?}, create status {status:?}");
    };
    let creates = harness.proxy.forwarded_creates();
    assert_eq!(creates.len(), 1);
    assert_eq!(creates[0].resource_id.as_deref(), Some(id.as_str()));
    assert_eq!(
        harness.users_at_provider(&intent.user.external_id).await,
        Some(1)
    );

    let id = ProviderId::new(&id).expect("Invalid ID");
    let original = read(&client, &id).await;
    assert_eq!(original.user.active, Some(true));
    assert_eq!(
        original.user.external_id.as_deref(),
        Some(intent.user.external_id.as_str())
    );
    let outcome = client.suspend(&id, Uuid::new_v4()).await;
    assert!(
        matches!(outcome, UpdateOutcome::Confirmed(_)),
        "{outcome:?}"
    );
    assert_eq!(read(&client, &id).await.user.active, Some(false));
}

#[tokio::test]
async fn refused_connection_permits_retry() {
    let local = local(Behaviour::default()).await;
    let intent = attempt(&local, Fault::RefuseConnection).await;
    assert_eq!(intent.attempts[0].outcome, client::CreateOutcome::NotSent);
    assert_eq!(reconcile(&local.client, &intent).await.1, Decision::Retry);
    create(&local.client, &staff()).await;
    assert_eq!(local.proxy.forwarded_creates().len(), 1);
}

#[tokio::test]
async fn lost_request_is_held() {
    let local = local(Behaviour::default()).await;
    let intent = attempt(&local, Fault::LoseRequest).await;
    assert_eq!(intent.attempts[0].outcome, client::CreateOutcome::Uncertain);
    assert_eq!(
        reconcile(&local.client, &intent).await.1,
        Decision::Hold(HoldReason::AttemptOutstanding)
    );
    // The client didn't send it again.
    assert!(local.proxy.forwarded_creates().is_empty());
    assert_eq!(local.fixture.count(STAFF_EXTERNAL_ID), 0);
}

#[tokio::test]
async fn lost_response_links_original() {
    let local = local(Behaviour::default()).await;
    let intent = attempt(&local, Fault::LoseResponse).await;
    assert_eq!(intent.attempts[0].outcome, client::CreateOutcome::Uncertain);

    let creates = local.proxy.forwarded_creates();
    assert_eq!(creates.len(), 1);
    assert_eq!(
        creates[0].correlation_id,
        Some(intent.attempts[0].correlation_id)
    );
    let id = creates[0].resource_id.clone().expect("No User was created");
    assert_eq!(
        reconcile(&local.client, &intent).await.1,
        Decision::Link { id }
    );
    assert_eq!(local.fixture.count(STAFF_EXTERNAL_ID), 1);
}

#[tokio::test]
async fn delayed_request_is_held_then_linked() {
    let local = local(Behaviour::default()).await;
    let intent = attempt(&local, Fault::DelayRequest).await;
    assert_eq!(
        reconcile(&local.client, &intent).await.1,
        Decision::Hold(HoldReason::AttemptOutstanding)
    );
    assert_eq!(local.proxy.release_delayed().await, StatusCode::CREATED);
    assert!(matches!(
        reconcile(&local.client, &intent).await.1,
        Decision::Link { .. }
    ));
    assert_eq!(local.fixture.count(STAFF_EXTERNAL_ID), 1);
}

/// A suspension can be uncertain too. Only reading the User shows whether it was applied.
#[tokio::test]
async fn uncertain_suspension_is_settled_by_reading() {
    for (fault, still_active, reason) in [
        (Fault::LoseUpdate, true, Uncertainty::Interrupted),
        (Fault::LoseUpdateResponse, false, Uncertainty::Interrupted),
        (Fault::StallUpdateResponse, false, Uncertainty::Interrupted),
        (Fault::FailUpdate, true, Uncertainty::Status(status(503))),
    ] {
        let local = local(Behaviour::default()).await;
        let id = create(&local.client, &staff()).await.user.id;
        local.proxy.inject(fault);
        assert!(matches!(
            local.client.suspend(&id, Uuid::new_v4()).await,
            UpdateOutcome::Uncertain(error) if error == reason
        ));
        let user = read(&local.client, &id).await.user;
        assert_eq!(user.active, Some(still_active), "{fault:?}");
    }
}

/// A stalled connection never sent anything. A stalled response could follow a commit.
#[tokio::test]
async fn timeouts_have_different_outcomes() {
    let local = local(Behaviour::default()).await;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("Failed to listen");
    let port = listener.local_addr().expect("Invalid address").port();
    let endpoint = format!("https://localhost:{port}/scim/v2");
    let stalled = connect(
        &local.ca,
        &Credential::bind(endpoint.parse().expect("Invalid URL"), "token".to_string()),
    );
    local.proxy.inject(Fault::StallResponse);
    let user = staff();
    let (connection, response) = tokio::join!(
        stalled.create(&user, Uuid::new_v4()),
        local.client.create(&user, Uuid::new_v4())
    );
    assert!(matches!(connection, CreateOutcome::NotSent));
    assert!(matches!(
        response,
        CreateOutcome::Uncertain(Uncertainty::Interrupted)
    ));
    assert_eq!(local.fixture.count(STAFF_EXTERNAL_ID), 1);
}

// Creating Users.

#[tokio::test]
async fn sam_has_two_independent_users() {
    let local = local(Behaviour::default()).await;
    let mut ids = Vec::new();
    for user in [staff(), consulting()] {
        let created = create(&local.client, &user).await;
        assert_eq!(created.user.external_id.as_ref(), Some(&user.external_id));
        assert_eq!(created.user.display_name, user.display_name);
        assert_eq!(created.user.active, Some(true));
        assert!(created.user.created.is_some());
        assert!(created.etag.is_some());

        let found = local
            .client
            .lookup(Query::ExternalId(&user.external_id))
            .await;
        assert!(found.provider_time.is_some());
        assert_eq!(found.users, Ok(vec![created.user.clone()]));
        // SCIM ignores the case of logins.
        let login = user.user_name.to_uppercase();
        let found = local.client.lookup(Query::UserName(&login)).await;
        assert_eq!(found.users, Ok(vec![created.user.clone()]));
        ids.push(created.user.id);
    }
    assert_ne!(ids[0], ids[1]);
}

/// A provider may only return the location, and that may not be readable yet.
#[tokio::test]
async fn created_location_is_verified_later() {
    let local = local(Behaviour {
        base_path: "",
        etags: Etags::None,
        lower_case_names: true,
        return_created_user: false,
        fail_reads: true,
        ..Behaviour::default()
    })
    .await;
    let CreateOutcome::Unverified { location } =
        local.client.create(&staff(), Uuid::new_v4()).await
    else {
        panic!("The User wasn't returned, so it can't be confirmed");
    };
    let verify = |external_id, login| local.client.verify_created(&location, external_id, login);
    assert_eq!(
        verify(STAFF_EXTERNAL_ID, STAFF_LOGIN).await.err(),
        Some(ReadError::Status(status(503)))
    );

    local
        .fixture
        .set_behaviour(|behaviour| behaviour.fail_reads = false);
    let verified = verify(STAFF_EXTERNAL_ID, STAFF_LOGIN).await;
    let Ok(CreateOutcome::Created(created)) = verified else {
        panic!("The User wasn't verified: {verified:?}");
    };
    assert_eq!(created.etag, None);
    // The location isn't evidence of ownership.
    for (external_id, login) in [
        (CONSULTING_EXTERNAL_ID, STAFF_LOGIN),
        (STAFF_EXTERNAL_ID, CONSULTING_LOGIN),
    ] {
        assert!(matches!(
            verify(external_id, login).await,
            Ok(CreateOutcome::Uncertain(Uncertainty::Mismatch { id })) if id == created.user.id
        ));
    }
}

#[tokio::test]
async fn missing_external_id_is_a_mismatch() {
    let local = local(Behaviour {
        store_external_id: false,
        ..Behaviour::default()
    })
    .await;
    assert!(matches!(
        local.client.create(&staff(), Uuid::new_v4()).await,
        CreateOutcome::Uncertain(Uncertainty::Mismatch { .. })
    ));
}

#[tokio::test]
async fn refusals_are_reported() {
    let local = local(Behaviour::default()).await;
    local.fixture.add_local_user(STAFF_LOGIN, None);
    let CreateOutcome::Rejected(error) = local.client.create(&staff(), Uuid::new_v4()).await else {
        panic!("A duplicate login was accepted");
    };
    assert_eq!(error.status, 409);
    assert_eq!(error.scim_type.as_deref(), Some("uniqueness"));

    local
        .fixture
        .set_behaviour(|behaviour| behaviour.rate_limit = Some(120));
    let CreateOutcome::Rejected(error) = local.client.create(&consulting(), Uuid::new_v4()).await
    else {
        panic!("The rate limit was ignored");
    };
    assert_eq!((error.status, error.retry_after), (429, Some(120)));

    // The proxy and provider don't accept each other's credential.
    let swapped = Credential::bind(
        local.proxy.credential().endpoint().clone(),
        local.fixture.credential().expose().to_string(),
    );
    let swapped = connect(&local.ca, &swapped);
    let unauthorised = ReadError::Status(status(401));
    assert_eq!(
        swapped.lookup(Query::All).await.users,
        Err(unauthorised.clone())
    );
    let id = ProviderId::new("fixture:1").expect("Invalid ID");
    assert_eq!(swapped.read(&id).await.err(), Some(unauthorised));
    assert!(matches!(
        swapped.suspend(&id, Uuid::new_v4()).await,
        UpdateOutcome::Rejected(error) if error.status == 401
    ));
}

#[tokio::test]
async fn untrusted_certificate_sends_nothing() {
    let local = local(Behaviour::default()).await;
    let untrusted = connect(&TestCa::generate(), &local.proxy.credential());
    assert!(matches!(
        untrusted.create(&staff(), Uuid::new_v4()).await,
        CreateOutcome::NotSent
    ));
    assert_eq!(
        untrusted.lookup(Query::All).await.users,
        Err(ReadError::NotSent)
    );
    assert!(local.proxy.events().is_empty());
}

// Lookups.

#[tokio::test]
async fn incomplete_lookups_have_no_users() {
    let filter_refused = ErrorResponse {
        scim_type: Some("invalidFilter".to_string()),
        ..status(400)
    };
    for (list_fault, filters, expected) in [
        (None, FilterSupport::Supported, None),
        (
            None,
            FilterSupport::Refused,
            Some(ReadError::Status(filter_refused)),
        ),
        (None, FilterSupport::Ignored, Some(ReadError::FilterIgnored)),
        (
            Some(ListFault::ErrorAfter(0)),
            FilterSupport::Supported,
            Some(ReadError::Status(status(500))),
        ),
        (
            Some(ListFault::Malformed),
            FilterSupport::Supported,
            Some(ReadError::Malformed),
        ),
        (
            Some(ListFault::NoSchema),
            FilterSupport::Supported,
            Some(ReadError::Malformed),
        ),
        (
            Some(ListFault::WrongSchema),
            FilterSupport::Supported,
            Some(ReadError::Malformed),
        ),
        (
            Some(ListFault::RepeatedNames),
            FilterSupport::Supported,
            Some(ReadError::Malformed),
        ),
        // The client asks caches for a new answer.
        (Some(ListFault::Cached), FilterSupport::Supported, None),
        (
            Some(ListFault::AlwaysCached),
            FilterSupport::Supported,
            Some(ReadError::Cached),
        ),
    ] {
        let local = local(Behaviour {
            list_fault,
            filters,
            ..Behaviour::default()
        })
        .await;
        local.fixture.add_local_user("other@example.org", None);
        let users = local
            .client
            .lookup(Query::ExternalId(STAFF_EXTERNAL_ID))
            .await
            .users;
        let expected = expected.map_or(Ok(Vec::new()), Err);
        assert_eq!(users, expected, "{list_fault:?} {filters:?}");
    }
}

#[tokio::test]
async fn duplicate_matches_are_visible() {
    let local = local(Behaviour::default()).await;
    // More than one page.
    for number in 0..11 {
        local
            .fixture
            .add_local_user(&format!("user-{number}"), Some(STAFF_EXTERNAL_ID));
    }
    let lookup = local.client.lookup(Query::ExternalId(STAFF_EXTERNAL_ID));
    assert_eq!(lookup.await.users.map(|users| users.len()), Ok(11));
}

#[tokio::test]
async fn inventory_must_read_the_same_twice() {
    for (fault, expected) in [
        (None, Ok(150)),
        (Some(ListFault::Reordered), Ok(150)),
        (
            Some(ListFault::ErrorAfter(100)),
            Err(ReadError::Status(status(500))),
        ),
        (
            Some(ListFault::ShortAfter(100)),
            Err(ReadError::Inconsistent),
        ),
        (Some(ListFault::ReplaceFirst), Err(ReadError::Inconsistent)),
        (Some(ListFault::WrongStart), Err(ReadError::Inconsistent)),
    ] {
        let local = local(Behaviour {
            list_fault: fault,
            ..Behaviour::default()
        })
        .await;
        for number in 0..150 {
            local
                .fixture
                .add_local_user(&format!("user-{number}"), None);
        }
        let users = local.client.lookup(Query::All).await.users;
        assert_eq!(users.map(|users| users.len()), expected, "{fault:?}");
    }
}

// Updates.

#[tokio::test]
async fn suspension_changes_one_user() {
    for etags in [Etags::Strong, Etags::None] {
        let local = local(Behaviour {
            etags,
            ..Behaviour::default()
        })
        .await;
        let staff = create(&local.client, &staff()).await;
        let consulting = create(&local.client, &consulting()).await;
        let outcome = local.client.suspend(&staff.user.id, Uuid::new_v4()).await;
        let UpdateOutcome::Confirmed(suspended) = outcome else {
            panic!("The suspension wasn't confirmed: {outcome:?}");
        };
        let expected = ObservedUser {
            active: Some(false),
            ..staff.user
        };
        assert_eq!(suspended.user, expected);
        assert_eq!(read(&local.client, &expected.id).await.user, expected);
        let other = read(&local.client, &consulting.user.id).await;
        assert_eq!(other.user, consulting.user);
    }

    let local = local(Behaviour::default()).await;
    let missing = ProviderId::new("fixture:1").expect("Invalid ID");
    assert!(matches!(
        local.client.suspend(&missing, Uuid::new_v4()).await,
        UpdateOutcome::Rejected(error) if error.status == 404
    ));
    assert!(matches!(local.client.read(&missing).await, Ok(None)));
}

#[tokio::test]
async fn stale_update_preserves_concurrent_edit() {
    for etags in [Etags::Strong, Etags::Weak] {
        let local = local(Behaviour {
            etags,
            emails_are_aliases: true,
            ..Behaviour::default()
        })
        .await;
        let client = &local.client;
        let mut user = staff();
        user.emails = vec![
            "S.Smith@example.org".to_string(),
            "kept@example.org".to_string(),
        ];
        let created = create(client, &user).await;
        let id = &created.user.id;
        let stale = created.etag.expect("The User has no ETag");
        local
            .fixture
            .add_local_alias(id.as_str(), "local@example.org");
        let edited = read(client, id).await;

        let changes = EmailChanges {
            add: vec!["new@example.org".to_string()],
            remove: vec!["s.smith@example.org".to_string()],
        };
        assert!(matches!(
            client
                .change_emails(id, &stale, &changes, Uuid::new_v4())
                .await,
            UpdateOutcome::Stale
        ));
        assert!(matches!(
            client
                .set_display_name(id, Some(&stale), "Sam Lee", Uuid::new_v4())
                .await,
            UpdateOutcome::Stale
        ));
        assert_eq!(read(client, id).await.user, edited.user);

        let fresh = edited.etag.expect("The User has no ETag");
        let outcome = client
            .change_emails(id, &fresh, &changes, Uuid::new_v4())
            .await;
        let UpdateOutcome::Confirmed(changed) = outcome else {
            panic!("The change wasn't confirmed: {outcome:?}");
        };
        assert_eq!(
            changed.user.emails,
            [
                STAFF_LOGIN,
                "kept@example.org",
                "local@example.org",
                "new@example.org"
            ]
        );
        // Each change has a new version, which the next one can use.
        assert_ne!(changed.etag, Some(fresh));
        assert!(matches!(
            client
                .set_display_name(id, changed.etag.as_ref(), "Sam Lee", Uuid::new_v4())
                .await,
            UpdateOutcome::Confirmed(_)
        ));
        let renamed = read(client, id).await.user;
        assert_eq!(renamed.display_name.as_deref(), Some("Sam Lee"));
        assert_eq!(renamed.emails, changed.user.emails);
    }
}

/// Returning ETags doesn't mean that updates can use them.
#[tokio::test]
async fn unusable_etag_is_stale() {
    let local = local(Behaviour {
        etags: Etags::WeakReadOnly,
        ..Behaviour::default()
    })
    .await;
    let created = create(&local.client, &staff()).await;
    let changes = EmailChanges {
        add: vec!["new@example.org".to_string()],
        ..EmailChanges::default()
    };
    let etag = created.etag.expect("The User has no ETag");
    let id = &created.user.id;
    let outcome = local
        .client
        .change_emails(id, &etag, &changes, Uuid::new_v4())
        .await;
    assert!(matches!(outcome, UpdateOutcome::Stale));
    assert_eq!(read(&local.client, id).await.user, created.user);
}

// Responses that the fixture never sends.

/// A provider that returns fixed responses and records what it received.
struct Raw {
    server: Server,
    requests: Arc<Mutex<Vec<Request<Bytes>>>>,
}

impl Raw {
    async fn start(
        ca: &TestCa,
        respond: impl Fn() -> Option<Response<Bytes>> + Clone + Send + Sync + 'static,
    ) -> Self {
        let requests = Arc::new(Mutex::new(Vec::new()));
        let received = requests.clone();
        let server = Server::start(
            ca,
            || true,
            move |request| {
                received.lock().expect("The server panicked").push(request);
                std::future::ready(respond())
            },
        )
        .await;
        Raw { server, requests }
    }

    fn client(&self, ca: &TestCa) -> ScimClient {
        let endpoint = self.server.url("/scim/v2");
        connect(ca, &Credential::bind(endpoint, "token".to_string()))
    }

    /// The requests since the last call.
    fn take(&self) -> Vec<Request<Bytes>> {
        std::mem::take(&mut *self.requests.lock().expect("The server panicked"))
    }
}

fn respond(status: StatusCode, body: &str) -> Response<Bytes> {
    let mut response = Response::new(body.to_string().into());
    *response.status_mut() = status;
    response
}

fn some_id() -> ProviderId {
    ProviderId::new("1").expect("Invalid ID")
}

/// Every method sends its request once, whatever happens to it.
#[tokio::test]
async fn failed_requests_are_not_repeated() {
    let ca = TestCa::generate();
    let unavailable = ErrorResponse {
        retry_after: Some(5),
        ..status(503)
    };
    for lost in [true, false] {
        let raw = Raw::start(&ca, move || {
            let mut response = respond(StatusCode::SERVICE_UNAVAILABLE, "");
            response.headers_mut().insert(RETRY_AFTER, 5.into());
            (!lost).then_some(response)
        })
        .await;
        let client = raw.client(&ca);
        let (uncertain, failed) = if lost {
            (Uncertainty::Interrupted, ReadError::Interrupted)
        } else {
            (
                Uncertainty::Status(unavailable.clone()),
                ReadError::Status(unavailable.clone()),
            )
        };

        let outcome = client.create(&staff(), Uuid::new_v4()).await;
        assert!(matches!(outcome, CreateOutcome::Uncertain(reason) if reason == uncertain));
        assert_eq!(raw.take().len(), 1);
        let outcome = client.suspend(&some_id(), Uuid::new_v4()).await;
        assert!(matches!(outcome, UpdateOutcome::Uncertain(reason) if reason == uncertain));
        assert_eq!(raw.take().len(), 1);
        assert_eq!(client.read(&some_id()).await.err(), Some(failed.clone()));
        assert_eq!(raw.take().len(), 1);
        assert_eq!(client.lookup(Query::All).await.users, Err(failed));
        assert_eq!(raw.take().len(), 1);
    }
}

#[tokio::test]
async fn redirects_are_not_followed() {
    let ca = TestCa::generate();
    let other = Raw::start(&ca, || Some(respond(StatusCode::OK, "{}"))).await;
    let location = other.server.url("/scim/v2/Users/1");
    let redirect = location.clone();
    let raw = Raw::start(&ca, move || {
        let mut response = respond(StatusCode::TEMPORARY_REDIRECT, "");
        let location = redirect.as_str().parse().expect("Invalid location");
        response.headers_mut().insert(LOCATION, location);
        Some(response)
    })
    .await;
    let client = raw.client(&ca);
    let redirected = status(307);
    assert!(matches!(
        client.create(&staff(), Uuid::new_v4()).await,
        CreateOutcome::Uncertain(Uncertainty::Status(error)) if error == redirected
    ));
    assert_eq!(
        client.lookup(Query::All).await.users,
        Err(ReadError::Status(redirected))
    );
    // This also applies to a location that a writer saved for another endpoint.
    assert_eq!(
        client
            .verify_created(&location, STAFF_EXTERNAL_ID, STAFF_LOGIN)
            .await
            .err(),
        Some(ReadError::NotSent)
    );
    assert_eq!(raw.take().len(), 2);
    assert!(other.take().is_empty());
}

#[tokio::test]
async fn created_location_must_be_approved() {
    let ca = TestCa::generate();
    for (locations, approved) in [
        (&["Users/1"][..], true),
        (&[][..], false),
        (&["Users/1", "Users/2"][..], false),
        (&["/scim/v1/Users/1"][..], false),
        (&["Users/..%2F..%2Fv1"][..], false),
        (
            &["https://localhost.example.org/scim/v2/Users/1"][..],
            false,
        ),
    ] {
        let raw = Raw::start(&ca, move || {
            let mut response = respond(StatusCode::CREATED, "");
            for location in locations {
                let location = location.parse().expect("Invalid location");
                response.headers_mut().append(LOCATION, location);
            }
            Some(response)
        })
        .await;
        let outcome = raw.client(&ca).create(&staff(), Uuid::new_v4()).await;
        if approved {
            assert!(matches!(outcome, CreateOutcome::Unverified { .. }));
        } else {
            assert!(
                matches!(outcome, CreateOutcome::Uncertain(Uncertainty::Unidentified)),
                "{locations:?}"
            );
        }
        // Reading it is a separate request, which the caller must permit.
        assert_eq!(raw.take().len(), 1);
    }
}

/// A name can also be repeated with the same case, which most parsers accept.
#[tokio::test]
async fn ambiguous_responses_prove_nothing() {
    let ca = TestCa::generate();
    let user = format!(
        r#""id": "1", "externalId": "{STAFF_EXTERNAL_ID}", "userName": "{STAFF_LOGIN}", "active": false"#
    );
    for (repeated, ambiguous) in [
        ("", false),
        (r#", "id": "1""#, true),
        (r#", "ID": "2""#, true),
        (r#", "active": true"#, true),
        (r#", "externalID": "other""#, true),
        (r#", "meta": {"created": null, "Created": null}"#, true),
    ] {
        let user = format!("{{{user}{repeated}}}");
        let list = format!(
            r#"{{"schemas": ["{}"], "totalResults": 1, "Resources": [{user}]}}"#,
            client::LIST_SCHEMA
        );

        let body = user.clone();
        let raw = Raw::start(&ca, move || Some(respond(StatusCode::CREATED, &body))).await;
        let outcome = raw.client(&ca).create(&staff(), Uuid::new_v4()).await;
        let unidentified = matches!(outcome, CreateOutcome::Uncertain(Uncertainty::Unidentified));
        assert_eq!(unidentified, ambiguous, "{repeated}");

        let raw = Raw::start(&ca, move || Some(respond(StatusCode::OK, &user))).await;
        let client = raw.client(&ca);
        let outcome = client.suspend(&some_id(), Uuid::new_v4()).await;
        let unconfirmed = matches!(outcome, UpdateOutcome::Unconfirmed);
        assert_eq!(unconfirmed, ambiguous, "{repeated}");
        let error = client.read(&some_id()).await.err();
        assert_eq!(error, ambiguous.then_some(ReadError::Malformed));

        let raw = Raw::start(&ca, move || Some(respond(StatusCode::OK, &list))).await;
        let query = Query::ExternalId(STAFF_EXTERNAL_ID);
        let error = raw.client(&ca).lookup(query).await.users.err();
        assert_eq!(error, ambiguous.then_some(ReadError::Malformed));
    }
}

/// Success without the changed User still needs a read. The request itself must be exact.
#[tokio::test]
async fn update_without_result_is_unconfirmed() {
    let ca = TestCa::generate();
    let unchanged = json!({"id": "1", "userName": STAFF_LOGIN, "active": true}).to_string();
    let other = json!({"id": "2", "userName": STAFF_LOGIN, "active": false}).to_string();
    for (code, body) in [
        (StatusCode::NO_CONTENT, String::new()),
        (StatusCode::OK, String::new()),
        (StatusCode::OK, unchanged),
        (StatusCode::OK, other),
    ] {
        let raw = Raw::start(&ca, move || Some(respond(code, &body))).await;
        let client = raw.client(&ca);
        let correlation_id = Uuid::new_v4();
        assert!(matches!(
            client.suspend(&some_id(), correlation_id).await,
            UpdateOutcome::Unconfirmed
        ));
        let etag = EntityTag::new("W/\"7\"").expect("Invalid ETag");
        let changes = EmailChanges {
            add: vec!["new@example.org".to_string()],
            remove: vec!["a\"b@example.org".to_string()],
        };
        assert!(matches!(
            client
                .change_emails(&some_id(), &etag, &changes, Uuid::new_v4())
                .await,
            UpdateOutcome::Unconfirmed
        ));
        // Nothing to change means nothing to send.
        assert!(matches!(
            client
                .change_emails(&some_id(), &etag, &EmailChanges::default(), Uuid::new_v4())
                .await,
            UpdateOutcome::NotSent
        ));

        let requests = raw.take();
        assert_eq!(requests.len(), 2);
        for request in &requests {
            assert_eq!(request.method(), Method::PATCH);
            assert_eq!(request.uri().path(), "/scim/v2/Users/1");
            assert_eq!(request.headers()[AUTHORIZATION], "Bearer token");
        }
        assert_eq!(
            request_id(&requests[0]),
            Some(correlation_id.to_string().as_str())
        );
        assert_eq!(requests[0].headers().get(IF_MATCH), None);
        assert_eq!(requests[1].headers()[IF_MATCH], "W/\"7\"");
        assert_eq!(
            operations(&requests[0]),
            json!([{"op": "replace", "path": "active", "value": false}])
        );
        assert_eq!(
            operations(&requests[1]),
            json!([
                {"op": "remove", "path": "emails[value eq \"a\\\"b@example.org\"]"},
                {"op": "add", "path": "emails", "value": [{"value": "new@example.org"}]},
            ])
        );
    }
}

fn request_id(request: &Request<Bytes>) -> Option<&str> {
    request.headers().get(client::CORRELATION_ID)?.to_str().ok()
}

fn operations(request: &Request<Bytes>) -> Value {
    let body: Value = serde_json::from_slice(request.body()).expect("Invalid request");
    assert_eq!(body["schemas"], json!([client::PATCH_SCHEMA]));
    body["Operations"].clone()
}

#[tokio::test]
async fn large_responses_are_refused() {
    let ca = TestCa::generate();
    let raw = Raw::start(&ca, || {
        let padding = " ".repeat(5 * 1024 * 1024);
        Some(respond(StatusCode::OK, &padding))
    })
    .await;
    let client = raw.client(&ca);
    assert_eq!(
        client.lookup(Query::All).await.users,
        Err(ReadError::TooLarge)
    );
    assert_eq!(
        client.read(&some_id()).await.err(),
        Some(ReadError::TooLarge)
    );
}

/// What the client returns can be logged without revealing a person or the token.
#[tokio::test]
async fn debug_output_has_no_contents() {
    let local = local(Behaviour::default()).await;
    let user = staff();
    let correlation_id = Uuid::new_v4();
    let created = local.client.create(&user, correlation_id).await;
    let lookup = local.client.lookup(Query::UserName(STAFF_LOGIN)).await;
    let refused = local.client.create(&user, Uuid::new_v4()).await;
    let output = format!("{user:?} {created:?} {lookup:?} {refused:?}");
    for private in [
        STAFF_LOGIN,
        STAFF_EXTERNAL_ID,
        "Sam Smith",
        local.proxy.credential().expose(),
    ] {
        assert!(!output.contains(private));
    }
    // The attempt can still be found in the provider's log.
    let events = local.proxy.events();
    assert!(events.iter().any(|event| {
        event.phase == Phase::Forwarded && event.correlation_id == Some(correlation_id)
    }));
}
