//! OAuth2 HTTP handlers and actors exercised using synthetic test sessions.
use super::*;
use kanidm_proto::{
    internal::{COOKIE_AUTHORISE, COOKIE_BEARER_TOKEN},
    oauth2::{AuthorisationRequest, DpopJktCapture},
    oauth2_registration::{
        Command, Cursor, DynamicProfile, GrantPage, GrantState, Query, RegistrationResponse, Reply,
    },
};
use kanidmd_lib::{
    idm::oauth2::{
        dynamic::fixtures::{Fixture, TestKey},
        AuthoriseTransaction,
    },
    prelude::*,
    testkit::{setup_idm_test, TestConfiguration},
};
use reqwest::{Client, Response};
use serde_json::{json, Value as JsonValue};
use std::collections::{BTreeMap, BTreeSet};
use tokio::task::JoinHandle;

const CALLBACK: &str = "com.example.mail:/callback";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

#[tokio::test]
#[should_panic(expected = "oauth2_dcr_test_fixture")]
async fn ordinary_constructor_cannot_export_fixture_http_logins() {
    let server = setup_idm_test(TestConfiguration::default()).await.0;
    let now = duration_from_epoch_now();
    let fixture = Fixture::initialise(&server, now).await;
    let _ = fixture.http_tokens(&server, now).await;
}

struct HttpFixture {
    server: Arc<IdmServer>,
    fixture: Fixture,
    state: ServerState,
    client: Client,
    url: String,
    person: String,
    admin: String,
    task: JoinHandle<()>,
}

impl Drop for HttpFixture {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl HttpFixture {
    async fn new() -> Self {
        let server = Arc::new(
            setup_idm_test(TestConfiguration {
                oauth2_dcr_test_fixture: true,
                ..Default::default()
            })
            .await
            .0,
        );
        let now = duration_from_epoch_now();
        let fixture = Fixture::initialise(&server, now).await;
        let (person, admin) = fixture.http_tokens(&server, now).await;
        let writer = Box::leak(Box::new(QueryServerWriteV1::new(server.clone())));
        let (router, state) = oauth2_fixture_router_with_state(server.clone(), writer).await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let task = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        Self {
            server,
            fixture,
            state,
            client: Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap(),
            url,
            person,
            admin,
            task,
        }
    }

    async fn register(&self, profile: DynamicProfile) -> String {
        let enable = Command::Enable {
            allowed_profiles: BTreeSet::from([profile]),
            scopes: BTreeSet::from(["read".to_string()]),
            eligible: BTreeSet::from([uuid!("4ad544d0-46bb-4a62-82cb-1bc68bb9c27d")]),
        };
        let response = self
            .client
            .post(format!("{}/v1/oauth2/service/_registration", self.url))
            .bearer_auth(&self.admin)
            .json(&enable)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        let background = profile == DynamicProfile::BackgroundDpop;
        let response = self.client.post(format!("{}/oauth2/openid/service/register", self.url))
            .json(&json!({"redirect_uris":[CALLBACK], "scope":"read", "client_name":"Synthetic client",
                "grant_types": if background { vec!["authorization_code", "refresh_token"] } else { vec!["authorization_code"] },
                "dpop_bound_access_tokens":background})).send().await.unwrap();
        assert_eq!(response.status(), 201);
        let metadata: RegistrationResponse = response.json().await.unwrap();
        assert_eq!(metadata.dpop_bound_access_tokens, background);
        metadata.client_id
    }

    fn request(&self, client: &str) -> JsonValue {
        json!({"response_type":"code", "client_id":client, "redirect_uri":CALLBACK,
            "scope":"read", "state":"synthetic-state", "code_challenge":"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", "code_challenge_method":"S256"})
    }

    fn query(request: &JsonValue) -> String {
        serde_urlencoded::to_string(
            request
                .as_object()
                .unwrap()
                .iter()
                .map(|(k, v)| (k, v.as_str().unwrap()))
                .collect::<Vec<_>>(),
        )
        .unwrap()
    }

    fn browser_auth(&self) -> String {
        format!("{COOKIE_BEARER_TOKEN}={}", self.person)
    }

    async fn api_get(&self, request: &JsonValue, extra: &str) -> Response {
        self.client
            .get(format!(
                "{}/oauth2/authorise?{}{}",
                self.url,
                Self::query(request),
                extra
            ))
            .bearer_auth(&self.person)
            .send()
            .await
            .unwrap()
    }

    async fn api_json(&self, request: &JsonValue, members: &str) -> Response {
        let mut body = request.to_string();
        body.pop();
        body.push_str(members);
        body.push('}');
        self.client
            .post(format!("{}/oauth2/authorise", self.url))
            .bearer_auth(&self.person)
            .header("content-type", "application/json")
            .body(body)
            .send()
            .await
            .unwrap()
    }

    async fn browser_begin(&self, request: &JsonValue, extra: &str) -> (String, String) {
        let response = self
            .client
            .get(format!(
                "{}/oauth2/authorise?{}{}",
                self.url,
                Self::query(request),
                extra
            ))
            .header("cookie", self.browser_auth())
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 303);
        let location = response
            .headers()
            .get("location")
            .unwrap()
            .to_str()
            .unwrap();
        assert!(location.starts_with("/ui/authorise?tx="));
        let tx = location.split("tx=").nth(1).unwrap().to_string();
        let cookie = response
            .headers()
            .get("set-cookie")
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();
        (tx, format!("{}; {cookie}", self.browser_auth()))
    }

    async fn next(&self, tx: &str, cookie: &str) -> Response {
        self.client
            .post(format!("{}/v1/authorise/{tx}/_next", self.url))
            .header("cookie", cookie)
            .send()
            .await
            .unwrap()
    }

    async fn decision(&self, tx: &str, cookie: &str, token: &str, permit: bool) -> Response {
        self.client
            .post(format!(
                "{}/v1/authorise/{tx}/_{}",
                self.url,
                if permit { "permit" } else { "reject" }
            ))
            .header("cookie", cookie)
            .json(&json!({"consent_token":token}))
            .send()
            .await
            .unwrap()
    }

    async fn exchange(
        &self,
        client: &str,
        code: &str,
        proof: Option<&str>,
        verifier: &str,
    ) -> Response {
        let request = self
            .client
            .post(format!("{}/oauth2/token", self.url))
            .form(&[
                ("grant_type", "authorization_code"),
                ("client_id", client),
                ("code", code),
                ("redirect_uri", CALLBACK),
                ("code_verifier", verifier),
            ]);
        let request = match proof {
            Some(proof) => request.header("dpop", proof),
            None => request,
        };
        request.send().await.unwrap()
    }

    async fn refresh(&self, client: &str, refresh: &str, proof: Option<&str>) -> Response {
        let request = self
            .client
            .post(format!("{}/oauth2/token", self.url))
            .form(&[
                ("grant_type", "refresh_token"),
                ("client_id", client),
                ("refresh_token", refresh),
            ]);
        let request = match proof {
            Some(proof) => request.header("dpop", proof),
            None => request,
        };
        request.send().await.unwrap()
    }
}

#[tokio::test]
async fn dynamic_registration_administration_reviews_all_grants() {
    let http = HttpFixture::new().await;
    let now = duration_from_epoch_now();
    let parent = "20b251c4-f496-4b05-9429-71296e73ce05";
    let administration = format!("{}/v1/oauth2/{parent}/_registration", http.url);
    let admin_cookie = format!("{COOKIE_BEARER_TOKEN}={}", http.admin);
    let same_origin = "https://idm.example.com";

    let access = http
        .client
        .get(format!("{}/v1/self/_administration", http.url))
        .header("cookie", &admin_cookie)
        .header("origin", same_origin)
        .send()
        .await
        .unwrap();
    assert_eq!(access.status(), 200);
    let access: JsonValue = access.json().await.unwrap();
    assert_eq!(access["dynamic_registration_available"], true);

    let client = http.fixture.enable_and_register(&http.server, now).await;
    for _ in 0..100 {
        http.fixture.bound_request(&http.server, &client, now).await;
    }
    http.fixture
        .bound_request_with_scopes(&http.server, &client, "email", now)
        .await;
    let sessions = http.fixture.sessions(&http.server).await;
    assert_eq!(sessions.len(), 101);
    let grant = sessions
        .values()
        .find_map(|row| row.dynamic.as_ref())
        .unwrap();
    let registration = grant.registration;
    let set_scopes = Command::SetScopes {
        generation: grant.generation,
        revision: None,
        scopes: BTreeSet::from(["read".to_string()]),
    };

    let post_query = |cookie: &str, origin: &str, after: Option<Cursor>, include_inactive| {
        http.client
            .post(format!("{administration}/_query"))
            .header("cookie", cookie)
            .header("origin", origin)
            .json(&Query::Grants {
                registration: Some(registration),
                person: None,
                include_inactive,
                after,
                limit: 100,
            })
    };
    let post_command = |cookie: &str, origin: &str, command: &Command| {
        http.client
            .post(&administration)
            .header("cookie", cookie)
            .header("origin", origin)
            .json(command)
    };
    async fn send(request: reqwest::RequestBuilder, status: u16) -> Response {
        let response = request.send().await.unwrap();
        assert_eq!(response.status(), status);
        response
    }
    async fn page(request: reqwest::RequestBuilder) -> GrantPage {
        let response = send(request, 200).await;
        assert_eq!(
            response.headers()["cache-control"],
            "no-store, no-cache, max-age=0"
        );
        let Reply::Grants(page) = response.json().await.unwrap() else {
            panic!("Expected a grants response");
        };
        page
    }

    let query =
        |after, include_inactive| post_query(&admin_cookie, same_origin, after, include_inactive);
    let command = |command: &Command| post_command(&admin_cookie, same_origin, command);
    let cross_origin = "https://other.example.com";
    send(post_query(&admin_cookie, cross_origin, None, true), 403).await;
    send(post_command(&admin_cookie, cross_origin, &set_scopes), 403).await;
    let before = page(query(None, false)).await;
    assert_eq!(before.registrations[0].grants, 101);
    // The settings are not those of this revision.
    let policy = || async {
        let request = http
            .client
            .post(format!("{administration}/_query"))
            .header("cookie", &admin_cookie)
            .header("origin", same_origin)
            .json(&Query::Status);
        let status: JsonValue = send(request, 200).await.json().await.unwrap();
        status["status"]["policy"].clone()
    };
    let reviewed = policy().await;
    let with_revision = |revision| {
        let mut command = serde_json::to_value(&set_scopes).unwrap();
        command["set_scopes"]["revision"] = revision;
        serde_json::from_value::<Command>(command).unwrap()
    };
    let stale = with_revision(json!(Uuid::new_v4()));
    send(command(&stale), 409).await;
    assert_eq!(policy().await, reviewed);
    let set_scopes = with_revision(reviewed["revision"].clone());
    send(command(&set_scopes), 200).await;
    send(command(&set_scopes), 409).await;
    let current = page(query(None, false)).await;
    assert_eq!(current.registrations[0].grants, 100);
    assert!(current.registrations[0].can_revoke);
    assert!(current.next.is_none());

    let first = page(query(None, true)).await;
    let second = page(query(first.next, true)).await;
    assert_eq!((first.grants.len(), second.grants.len()), (100, 1));
    assert_eq!(first.registrations, second.registrations);
    assert_eq!(first.registrations[0].grants, 101);
    assert!(first.registrations[0].can_revoke && second.next.is_none());
    let all = first.grants.iter().chain(&second.grants);
    assert_eq!(
        all.clone()
            .filter(|row| row.state == GrantState::Blocked)
            .count(),
        1
    );
    let reviewed: BTreeSet<_> = all.map(|row| row.grant).collect();
    let revoke = |reviewed| Command::RevokeRegistration {
        registration,
        reviewed,
    };

    let locked = http
        .fixture
        .http_expired_admin_privileges(&http.server, now)
        .await;
    let locked_cookie = format!("{COOKIE_BEARER_TOKEN}={locked}");
    let locked_page = page(post_query(&locked_cookie, same_origin, None, true)).await;
    assert!(!locked_page.registrations[0].can_revoke);
    send(
        post_command(&locked_cookie, same_origin, &revoke(reviewed.clone())),
        403,
    )
    .await;
    assert!(http
        .fixture
        .sessions(&http.server)
        .await
        .values()
        .all(|session| session.state.revoked_odt().is_none()));

    http.fixture
        .bound_request(&http.server, &client, duration_from_epoch_now())
        .await;
    send(command(&revoke(reviewed)), 409).await;
    let current = http.fixture.sessions(&http.server).await;
    assert_eq!(current.len(), 102);
    assert!(current
        .values()
        .all(|session| session.state.revoked_odt().is_none()));

    let first = page(query(None, true)).await;
    let second = page(query(first.next, true)).await;
    let reviewed: BTreeSet<_> = first
        .grants
        .iter()
        .chain(&second.grants)
        .map(|row| row.grant)
        .collect();
    assert_eq!(reviewed.len(), 102);
    let revoke = revoke(reviewed);
    let committed = send(command(&revoke), 200).await;
    assert!(matches!(
        committed.json::<Reply>().await.unwrap(),
        Reply::Revoked { grants: 102, .. }
    ));
    let history = page(query(None, true)).await;
    assert!(!history.registrations[0].can_revoke);
    assert!(history
        .grants
        .iter()
        .all(|row| row.state == GrantState::Revoked));

    http.fixture
        .bound_request(&http.server, &client, duration_from_epoch_now())
        .await;
    send(command(&revoke), 409).await;
    let fresh = page(query(None, false)).await;
    assert_eq!(fresh.grants.len(), 1);
    assert_eq!(fresh.grants[0].state, GrantState::Pending);
}

#[tokio::test]
async fn v2_capture_reaches_verified_service_over_get_and_json() {
    for profile in [DynamicProfile::Interactive, DynamicProfile::BackgroundDpop] {
        let http = HttpFixture::new().await;
        let client = http.register(profile).await;
        let request = http.request(&client);
        let before = http.fixture.sessions(&http.server).await;
        let valid = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        for (query, members, allowed) in [
            (String::new(), String::new(), true),
            (
                "&dpop_jkt=&dpop_jkt=".into(),
                r#", "dpop_jkt":"", "dpop_jkt":"""#.into(),
                true,
            ),
            (
                format!("&dpop_jkt=&dpop%5Fjkt={valid}"),
                format!(r#", "dpop_jkt":"", "dpop_jkt":"{valid}""#),
                true,
            ),
            (
                "&dpop_jkt=bad".into(),
                r#", "dpop_jkt":"bad""#.into(),
                false,
            ),
            (
                format!("&dpop_jkt={valid}&dpop_jkt={valid}"),
                format!(r#", "dpop_jkt":"{valid}", "dpop_jkt":"{valid}""#),
                false,
            ),
            (
                format!("&dpop_jkt={valid}&dpop_jkt=bad"),
                format!(r#", "dpop_jkt":"{valid}", "dpop_jkt":"bad""#),
                false,
            ),
            (
                format!("&dpop_jkt={}", "x".repeat(5000)),
                format!(r#", "dpop_jkt":"{}""#, "x".repeat(5000)),
                false,
            ),
        ] {
            for response in [
                http.api_get(&request, &query).await,
                http.api_json(&request, &members).await,
            ] {
                assert_eq!(response.status(), if allowed { 200 } else { 400 });
                if allowed {
                    let body: JsonValue = response.json().await.unwrap();
                    let consent = &body["DynamicConsentRequested"];
                    assert_eq!(
                        consent["background_access"],
                        profile == DynamicProfile::BackgroundDpop
                    );
                    assert_eq!(consent["scopes"], json!(["read"]));
                }
            }
            let browser = http
                .client
                .get(format!(
                    "{}/oauth2/authorise?{}{}",
                    http.url,
                    HttpFixture::query(&request),
                    query
                ))
                .header("cookie", http.browser_auth())
                .send()
                .await
                .unwrap();
            assert_eq!(browser.status(), 303);
            let location = browser.headers().get("location").unwrap().to_str().unwrap();
            assert_eq!(location.starts_with("/ui/authorise?tx="), allowed);
            if !allowed {
                assert!(location.starts_with("/ui/authorise/failed?opid="));
                assert!(!browser.headers().contains_key("set-cookie"));
            }
            assert!(before == http.fixture.sessions(&http.server).await);
        }
        for members in [
            r#", "dpop_jkt":null"#,
            r#", "dpop_jkt":false"#,
            r#", "dpop_jkt":[]"#,
        ] {
            assert_eq!(http.api_json(&request, members).await.status(), 400);
        }
        assert_eq!(
            http.api_json(&request, r#", "client_id":"duplicate", "dpop_jkt":null"#)
                .await
                .status(),
            422
        );
        let mut malformed = request.clone();
        malformed["redirect_uri"] = json!("not a URL");
        assert_eq!(
            http.api_json(&malformed, r#", "dpop_jkt":null"#)
                .await
                .status(),
            422
        );
        assert!(before == http.fixture.sessions(&http.server).await);
    }
}

#[tokio::test]
async fn v2_browser_consent_exchange_and_proof_denials_preserve_state() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    for (profile, advance_binding) in [
        (DynamicProfile::Interactive, true),
        (DynamicProfile::BackgroundDpop, true),
        (DynamicProfile::BackgroundDpop, false),
    ] {
        let http = HttpFixture::new().await;
        let client = http.register(profile).await;
        let request = http.request(&client);
        let key = TestKey::new();
        let extra = if advance_binding {
            format!("&dpop_jkt={}", URL_SAFE_NO_PAD.encode(key.jkt()))
        } else {
            String::new()
        };
        let (tx, cookie) = http.browser_begin(&request, &extra).await;
        let next = http.next(&tx, &cookie).await;
        assert_eq!(next.status(), 200);
        let next: JsonValue = next.json().await.unwrap();
        assert_eq!(next["step"], "dynamic_consent");
        assert_eq!(
            next["background_access"],
            profile == DynamicProfile::BackgroundDpop
        );
        assert_eq!(next["scopes"], json!(["read"]));
        assert!(next["account"]["spn"].as_str().unwrap().starts_with("sam@"));
        let token = next["consent_token"].as_str().unwrap();
        let allowed = http.decision(&tx, &cookie, token, true).await;
        assert_eq!(allowed.status(), 200);
        let allowed: JsonValue = allowed.json().await.unwrap();
        let location = Url::parse(allowed["location"].as_str().unwrap()).unwrap();
        assert!(location
            .query_pairs()
            .any(|(key, value)| key == "state" && value == "synthetic-state"));
        assert!(location
            .query_pairs()
            .any(|(key, value)| key == "iss"
                && value == "https://idm.example.com/oauth2/openid/service"));
        let code = location
            .query_pairs()
            .find(|(key, _)| key == "code")
            .unwrap()
            .1
            .into_owned();
        let pending = http.fixture.sessions(&http.server).await;
        assert_eq!(pending.len(), 1);
        let grant_id = *pending.keys().next().unwrap();
        for response in [
            http.exchange(&client, &code, None, VERIFIER).await,
            http.exchange(&client, &code, Some("invalid"), VERIFIER)
                .await,
        ] {
            assert_eq!(response.status(), 400);
            assert!(pending == http.fixture.sessions(&http.server).await);
        }
        let endpoint = Url::parse("https://idm.example.com/oauth2/token").unwrap();
        let proof = key.proof(&endpoint, duration_from_epoch_now(), "challenge", None);
        let challenge = http.exchange(&client, &code, Some(&proof), VERIFIER).await;
        assert_eq!(challenge.status(), 400);
        let nonce = challenge
            .headers()
            .get("dpop-nonce")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert_eq!(
            challenge.json::<JsonValue>().await.unwrap()["error"],
            "use_dpop_nonce"
        );
        assert!(pending == http.fixture.sessions(&http.server).await);
        if advance_binding {
            let wrong = TestKey::new().proof(
                &endpoint,
                duration_from_epoch_now(),
                "wrong-key",
                Some(&nonce),
            );
            assert_eq!(
                http.exchange(&client, &code, Some(&wrong), VERIFIER)
                    .await
                    .status(),
                400
            );
        }
        let proof = key.proof(
            &endpoint,
            duration_from_epoch_now(),
            "bad-pkce",
            Some(&nonce),
        );
        assert_eq!(
            http.exchange(&client, &code, Some(&proof), "wrong")
                .await
                .status(),
            400
        );
        assert!(pending == http.fixture.sessions(&http.server).await);
        let proof = key.proof(&endpoint, duration_from_epoch_now(), "settle", Some(&nonce));
        let response = http.exchange(&client, &code, Some(&proof), VERIFIER).await;
        assert_eq!(response.status(), 200);
        let tokens: JsonValue = response.json().await.unwrap();
        assert!(tokens["access_token"].is_string());
        assert_eq!(
            tokens["refresh_token"].is_string(),
            profile == DynamicProfile::BackgroundDpop
        );
        assert_eq!(tokens["token_type"], "Bearer");
        let settled = http.fixture.sessions(&http.server).await;
        assert!(pending != settled);
        if profile == DynamicProfile::BackgroundDpop {
            let refresh = tokens["refresh_token"].as_str().unwrap();
            assert_eq!(http.refresh(&client, refresh, None).await.status(), 400);
            assert!(settled == http.fixture.sessions(&http.server).await);
            let proof = key.proof(
                &endpoint,
                duration_from_epoch_now(),
                "refresh",
                Some(&nonce),
            );
            let refreshed = http.refresh(&client, refresh, Some(&proof)).await;
            assert_eq!(refreshed.status(), 200);
            let refreshed: JsonValue = refreshed.json().await.unwrap();
            assert!(refreshed["refresh_token"].as_str() == Some(refresh));
        }
        let fresh_proof = key.proof(
            &endpoint,
            duration_from_epoch_now(),
            "code-reuse",
            Some(&nonce),
        );
        let reused = http
            .exchange(&client, &code, Some(&fresh_proof), VERIFIER)
            .await;
        assert_eq!(reused.status(), 400);
        assert_eq!(
            reused.json::<JsonValue>().await.unwrap()["error"],
            "invalid_grant"
        );
        if profile == DynamicProfile::Interactive {
            // Reusing this settled, unrefreshed code revokes the exact grant
            // created by its approval, unlike the no-write proof/PKCE denials.
            let sessions = http.fixture.sessions(&http.server).await;
            let session = sessions.get(&grant_id).unwrap();
            assert!(matches!(
                session.state,
                kanidmd_lib::value::SessionState::RevokedAt(_)
            ));
        }
    }
}

#[tokio::test]
async fn interactive_unsolicited_invalid_proof_does_not_consume_the_code() {
    let http = HttpFixture::new().await;
    let client = http.register(DynamicProfile::Interactive).await;
    let (tx, cookie) = http.browser_begin(&http.request(&client), "").await;
    let consent: JsonValue = http.next(&tx, &cookie).await.json().await.unwrap();
    let permit = http
        .decision(
            &tx,
            &cookie,
            consent["consent_token"].as_str().unwrap(),
            true,
        )
        .await;
    assert_eq!(permit.status(), 200);
    let permit: JsonValue = permit.json().await.unwrap();
    let location = Url::parse(permit["location"].as_str().unwrap()).unwrap();
    let code = location
        .query_pairs()
        .find(|(key, _)| key == "code")
        .unwrap()
        .1
        .into_owned();
    let before = http.fixture.sessions(&http.server).await;
    assert_eq!(
        http.exchange(&client, &code, Some("invalid"), VERIFIER)
            .await
            .status(),
        400
    );
    assert!(before == http.fixture.sessions(&http.server).await);
    let issued = http.exchange(&client, &code, None, VERIFIER).await;
    assert_eq!(issued.status(), 200);
    let tokens: JsonValue = issued.json().await.unwrap();
    assert!(tokens["access_token"].is_string());
    assert!(!tokens["refresh_token"].is_string());
}

#[tokio::test]
async fn manual_and_v1_ignore_capture_and_retain_browser_cookie_capacity() {
    let http = HttpFixture::new().await;
    let legacy = http
        .fixture
        .enable_and_register(&http.server, duration_from_epoch_now())
        .await;
    for client in ["service", legacy.as_str()] {
        let mut request = http.request(client);
        if client == "service" {
            request["redirect_uri"] = json!("https://service.example.com/cb");
        }
        let before = http.fixture.sessions(&http.server).await;
        for extra in ["&dpop_jkt=bad", "&dpop_jkt=x&dpop_jkt=x"] {
            assert_eq!(http.api_get(&request, extra).await.status(), 200);
        }
        for extra in [
            r#", "dpop_jkt":null"#,
            r#", "dpop_jkt":{}"#,
            r#", "dpop_jkt":"x", "dpop_jkt":"x""#,
        ] {
            assert_eq!(http.api_json(&request, extra).await.status(), 200);
        }
        assert!(before == http.fixture.sessions(&http.server).await);
        // Find the existing 4 KiB transaction-cookie boundary using synthetic
        // state. An ignored extension must not reduce its accepted capacity.
        let mut low = 0;
        let mut high = 4096;
        while low + 1 < high {
            let middle = (low + high) / 2;
            request["state"] = json!("s".repeat(middle));
            let transaction = AuthoriseTransaction::new(
                serde_json::from_value(request.clone()).unwrap(),
                duration_from_epoch_now(),
            );
            if views::cookies::add_authorise(
                axum_extra::extract::cookie::CookieJar::new(),
                &http.state,
                &transaction,
            )
            .is_ok()
            {
                low = middle;
            } else {
                high = middle;
            }
        }
        request["state"] = json!("s".repeat(low));
        let (_, cookie) = http
            .browser_begin(&request, &format!("&dpop_jkt={}", "x".repeat(5000)))
            .await;
        let jar = axum_extra::extract::cookie::CookieJar::from_headers(
            &axum::http::HeaderMap::from_iter([(
                axum::http::header::COOKIE,
                cookie.parse().unwrap(),
            )]),
        );
        let transaction =
            views::cookies::get_signed::<AuthoriseTransaction>(&http.state, &jar, COOKIE_AUTHORISE)
                .unwrap();
        assert!(serde_json::to_value(transaction)
            .unwrap()
            .get("dpop_jkt")
            .is_none());
    }
}

#[tokio::test]
async fn browser_rejection_expiration_and_uncaptured_v2_never_grant_access() {
    let http = HttpFixture::new().await;
    let client = http.register(DynamicProfile::Interactive).await;
    let request = http.request(&client);
    let before = http.fixture.sessions(&http.server).await;
    let (tx, cookie) = http.browser_begin(&request, "").await;
    let step: JsonValue = http.next(&tx, &cookie).await.json().await.unwrap();
    let rejected = http
        .decision(&tx, &cookie, step["consent_token"].as_str().unwrap(), false)
        .await;
    assert_eq!(rejected.status(), 200);
    let rejected: JsonValue = rejected.json().await.unwrap();
    let location = Url::parse(rejected["location"].as_str().unwrap()).unwrap();
    assert!(location
        .query_pairs()
        .any(|(key, value)| key == "error" && value == "access_denied"));
    assert!(!location.query_pairs().any(|(key, _)| key == "code"));
    assert!(before == http.fixture.sessions(&http.server).await);

    for (old, captured, allowed) in [
        (false, false, false),
        (true, true, false),
        (false, true, true),
    ] {
        let now = duration_from_epoch_now();
        let mut transaction = AuthoriseTransaction::new(
            serde_json::from_value::<AuthorisationRequest>(request.clone()).unwrap(),
            if old {
                now - Duration::from_secs(16 * 60)
            } else {
                now
            },
        );
        if captured {
            transaction = transaction.with_dpop_jkt(DpopJktCapture::Absent);
        }
        let jar = views::cookies::add_authorise(
            axum_extra::extract::cookie::CookieJar::new(),
            &http.state,
            &transaction,
        )
        .unwrap();
        let cookie = jar.get(COOKIE_AUTHORISE).unwrap();
        let response = http
            .next(
                &transaction.id().to_string(),
                &format!(
                    "{}; {}={}",
                    http.browser_auth(),
                    COOKIE_AUTHORISE,
                    cookie.value()
                ),
            )
            .await;
        assert_eq!(response.status(), if allowed { 200 } else { 400 });
        if allowed {
            assert_eq!(
                response.json::<JsonValue>().await.unwrap()["step"],
                "dynamic_consent"
            );
        }
        assert!(before == http.fixture.sessions(&http.server).await);
    }
    let (tx, cookie) = http.browser_begin(&request, "").await;
    let step: JsonValue = http.next(&tx, &cookie).await.json().await.unwrap();
    let mut write = http
        .server
        .proxy_write(duration_from_epoch_now())
        .await
        .unwrap();
    write
        .qs_write
        .internal_modify_uuid(
            uuid!("4ad544d0-46bb-4a62-82cb-1bc68bb9c27d"),
            &ModifyList::new_purge(Attribute::UserAuthTokenSession),
        )
        .unwrap();
    write.commit().unwrap();
    let response = http
        .decision(&tx, &cookie, step["consent_token"].as_str().unwrap(), true)
        .await;
    assert!(!response.status().is_success());
    assert!(before == http.fixture.sessions(&http.server).await);
}

#[tokio::test]
async fn unapproved_authorisation_resources_fail_before_browser_state_is_stored() {
    for profile in [DynamicProfile::Interactive, DynamicProfile::BackgroundDpop] {
        let http = HttpFixture::new().await;
        let client = http.register(profile).await;
        let mut request = http.request(&client);
        request["state"] = json!("test-state");
        let before = http.fixture.sessions(&http.server).await;
        for extra in [
            "&resource=imaps%3A%2F%2Fmail.example.com",
            "&%72esource=first&resource=second",
        ] {
            let api = http.api_get(&request, extra).await;
            assert_eq!(api.status(), 400);
            assert_eq!(
                api.json::<JsonValue>().await.unwrap()["error"],
                "invalid_target"
            );
            let browser = http
                .client
                .get(format!(
                    "{}/oauth2/authorise?{}{}",
                    http.url,
                    HttpFixture::query(&request),
                    extra
                ))
                .header("cookie", http.browser_auth())
                .send()
                .await
                .unwrap();
            assert_eq!(browser.status(), 303);
            let location = browser.headers().get("location").unwrap().to_str().unwrap();
            let callback = Url::parse(location).unwrap();
            let mut expected = Url::parse(request["redirect_uri"].as_str().unwrap()).unwrap();
            expected.set_query(None);
            let mut actual = callback.clone();
            actual.set_query(None);
            assert_eq!(actual, expected);
            let params: BTreeMap<_, _> = callback.query_pairs().into_owned().collect();
            assert_eq!(
                params.get("error").map(String::as_str),
                Some("invalid_target")
            );
            assert_eq!(params.get("state").map(String::as_str), Some("test-state"));
            assert!(!browser.headers().contains_key("set-cookie"));
            assert!(before == http.fixture.sessions(&http.server).await);
        }
        let valueless = http.api_get(&request, "&resource=&resource").await;
        assert_eq!(valueless.status(), 200);
        assert!(
            valueless.json::<JsonValue>().await.unwrap()["DynamicConsentRequested"].is_object()
        );
        let api = http
            .api_json(&request, r#", "resource":"imaps://mail.example.com""#)
            .await;
        assert_eq!(api.status(), 400);
        assert_eq!(
            api.json::<JsonValue>().await.unwrap()["error"],
            "invalid_target"
        );
        assert!(before == http.fixture.sessions(&http.server).await);
        let mut manual = http.request("service");
        manual["redirect_uri"] = json!("https://service.example.com/cb");
        assert_eq!(
            http.api_get(&manual, "&resource=first&resource=second")
                .await
                .status(),
            400
        );
        assert_eq!(
            http.api_json(&manual, r#", "resource":"imaps://mail.example.com""#)
                .await
                .status(),
            400
        );
        let mut invalid = request.clone();
        invalid["redirect_uri"] = json!("https://different.example/redirect");
        let browser = http
            .client
            .get(format!(
                "{}/oauth2/authorise?{}&resource=imaps%3A%2F%2Fmail.example.com",
                http.url,
                HttpFixture::query(&invalid)
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(browser.status(), 303);
        assert!(browser
            .headers()
            .get("location")
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("/ui/authorise/failed?opid="));
    }
}

#[tokio::test]
async fn approved_resource_survives_browser_continuation_and_code_exchange() {
    let http = HttpFixture::new().await;
    let client = http.register(DynamicProfile::Interactive).await;
    let resource = "imaps://mail.example.com";
    http.fixture
        .set_resource(&http.server, resource, duration_from_epoch_now())
        .await;

    let target = serde_urlencoded::to_string([("resource", resource)]).unwrap();
    let (tx, cookie) = http
        .browser_begin(&http.request(&client), &format!("&{target}"))
        .await;
    let consent: JsonValue = http.next(&tx, &cookie).await.json().await.unwrap();
    assert!(consent["service_name"].as_str().unwrap().contains(resource));
    let permit = http
        .decision(
            &tx,
            &cookie,
            consent["consent_token"].as_str().unwrap(),
            true,
        )
        .await;
    assert_eq!(permit.status(), 200);
    let permit: JsonValue = permit.json().await.unwrap();
    let location = Url::parse(permit["location"].as_str().unwrap()).unwrap();
    let code = location
        .query_pairs()
        .find(|(key, _)| key == "code")
        .unwrap()
        .1;
    let tokens = http.exchange(&client, &code, None, VERIFIER).await;
    assert_eq!(tokens.status(), 200);
    let tokens: JsonValue = tokens.json().await.unwrap();
    let mut read = http.server.proxy_read().await.unwrap();
    let result = read
        .check_oauth2_token_introspect(
            &kanidm_proto::oauth2::AccessTokenIntrospectRequest {
                token: tokens["access_token"].as_str().unwrap().to_string(),
                token_type_hint: None,
                client_post_auth: Default::default(),
            },
            duration_from_epoch_now(),
        )
        .unwrap();
    assert!(result.active);
    assert_eq!(result.aud.as_deref(), Some(resource));
}

#[tokio::test]
async fn rejection_post_preserves_issuer_location_without_http_redirect() {
    let http = HttpFixture::new().await;
    let client = http.register(DynamicProfile::Interactive).await;
    let request = http.request(&client);
    let response: JsonValue = http.api_get(&request, "").await.json().await.unwrap();
    let consent = response["DynamicConsentRequested"]["consent_token"]
        .as_str()
        .unwrap();
    let before = http.fixture.sessions(&http.server).await;
    for (method, status) in [(reqwest::Method::POST, 200), (reqwest::Method::GET, 302)] {
        let url = format!("{}/oauth2/authorise/reject", http.url);
        let builder = http
            .client
            .request(method.clone(), url)
            .bearer_auth(&http.person);
        let builder = if method == reqwest::Method::POST {
            builder.form(&[("token", consent)])
        } else {
            builder.query(&[("token", consent)])
        };
        let response = builder.send().await.unwrap();
        assert_eq!(response.status(), status);
        let location = Url::parse(
            response
                .headers()
                .get("location")
                .unwrap()
                .to_str()
                .unwrap(),
        )
        .unwrap();
        assert!(location
            .query_pairs()
            .any(|(key, value)| key == "error" && value == "access_denied"));
        assert!(location
            .query_pairs()
            .any(|(key, value)| key == "iss"
                && value == "https://idm.example.com/oauth2/openid/service"));
        assert!(before == http.fixture.sessions(&http.server).await);
    }
}

#[tokio::test]
async fn introspection_authentication_challenge_has_basic_realm_and_oauth_error() {
    let http = HttpFixture::new().await;
    let now = duration_from_epoch_now();
    let request = http.fixture.manual_request(&http.server, now).await;
    let mut tx = http.server.proxy_write(now).await.unwrap();
    let issued = tx
        .check_oauth2_token_exchange(
            &ClientAuthInfo::new(Source::Internal, None, None, None, None),
            &request,
            now,
        )
        .unwrap();
    tx.commit().unwrap();
    let response = http
        .client
        .post(format!("{}/v1/oauth2/service/_registration", http.url))
        .bearer_auth(&http.admin)
        .json(&Command::IssueIntrospectionCredential)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let before = http.fixture.sessions(&http.server).await;
    let response = http
        .client
        .post(format!("{}/oauth2/token/introspect", http.url))
        .form(&[("token", issued.access_token.as_str())])
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 401);
    assert_eq!(
        response.headers().get("www-authenticate").unwrap(),
        "Basic realm=\"OAuth2 introspection\""
    );
    assert_eq!(
        response.json::<JsonValue>().await.unwrap()["error"],
        "invalid_client"
    );
    assert!(before == http.fixture.sessions(&http.server).await);
}
