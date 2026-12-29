//! Real public HTTP -> actor -> pinned mTLS -> local executor rehearsals. All
//! identities, keys, entries and servers are disposable explicit fixtures.
use super::super::config::{RepNodeConfig, ReplicationConfiguration};
use super::*;
use crate::{
    actors::QueryServerWriteV1,
    config::{Oauth2RelayConfig, Oauth2RelayPeer},
};
use crypto_glue::x509::Certificate;
use kanidmd_lib::{
    idm::oauth2::dynamic::fixtures::{self, Fixture, TestKey},
    prelude::duration_from_epoch_now,
    repl::proto::ConsumerState,
    server::QueryServerTransactionPublic,
    testkit::{setup_idm_test, setup_test, TestConfiguration},
};
use rustls::{server::WebPkiClientVerifier, ServerConfig};
use std::{net::SocketAddr, sync::atomic::Ordering};
use tokio::{net::TcpListener, task::JoinHandle};
use tokio_rustls::TlsAcceptor;

struct Credentials {
    key: PrivateKeyDer<'static>,
    cert: CertificateDer<'static>,
    configured: Certificate,
}
async fn credentials(server: &IdmServer) -> Credentials {
    let mut tx = server.proxy_write(duration_from_epoch_now()).await.unwrap();
    tx.qs_write.supplier_renew_key_cert("localhost").unwrap();
    let (key, configured) = tx.qs_write.supplier_get_key_cert("localhost").unwrap();
    tx.commit().unwrap();
    Credentials {
        key: PrivateKeyDer::try_from(key.as_bytes().to_vec()).unwrap(),
        cert: CertificateDer::from(configured.to_der().unwrap()),
        configured,
    }
}
fn acceptor(
    server: &Credentials,
    trusted: &[CertificateDer<'static>],
    relay_alpn: bool,
) -> TlsAcceptor {
    let provider = rustls::crypto::aws_lc_rs::default_provider().into();
    let mut roots = RootCertStore::empty();
    for cert in trusted {
        roots.add(cert.clone()).unwrap();
    }
    let verifier = WebPkiClientVerifier::builder_with_provider(roots.into(), Arc::clone(&provider))
        .build()
        .unwrap();
    let mut tls = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![server.cert.clone()], server.key.clone_key())
        .unwrap();
    if relay_alpn {
        tls.alpn_protocols = vec![ALPN.to_vec()];
    }
    TlsAcceptor::from(Arc::new(tls))
}
async fn fixture_server() -> Arc<IdmServer> {
    Arc::new(
        setup_idm_test(TestConfiguration {
            oauth2_dcr_test_fixture: true,
            ..Default::default()
        })
        .await
        .0,
    )
}
async fn import_synthetic_fixture_base(from: &IdmServer, to: &IdmServer) {
    let refresh = from
        .proxy_read()
        .await
        .unwrap()
        .qs_read
        .supplier_provide_refresh()
        .unwrap();
    let mut tx = to.proxy_write(duration_from_epoch_now()).await.unwrap();
    tx.qs_write.consumer_apply_refresh(refresh).unwrap();
    tx.commit().unwrap();
    let mut tx = to.proxy_write(duration_from_epoch_now()).await.unwrap();
    // Only an immutable fixture-capable instance can explicitly reconcile this
    // synthetic base import. Real full refreshes remain held for operator recovery.
    fixtures::reset_after_import(&mut tx.qs_write).unwrap();
    tx.commit().unwrap();
}
async fn replicate(from: &IdmServer, to: &IdmServer) {
    let mut tx = to.proxy_write(duration_from_epoch_now()).await.unwrap();
    let state = tx.qs_write.consumer_get_state().unwrap();
    let changes = from
        .proxy_read()
        .await
        .unwrap()
        .qs_read
        .supplier_provide_changes(state)
        .unwrap();
    assert!(matches!(
        tx.qs_write.consumer_apply_changes(changes).unwrap(),
        ConsumerState::Ok
    ));
    tx.commit().unwrap();
}
struct Node {
    idms: Arc<IdmServer>,
    actor: &'static QueryServerWriteV1,
    credentials: Credentials,
    listener: Option<TcpListener>,
    address: SocketAddr,
    http: String,
    tasks: Vec<JoinHandle<()>>,
    control: Option<tokio::sync::broadcast::Sender<crate::CoreAction>>,
}
impl Drop for Node {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}
impl Node {
    async fn new(idms: Arc<IdmServer>) -> Self {
        let credentials = credentials(&idms).await;
        let actor = Box::leak(Box::new(QueryServerWriteV1::new(idms.clone())));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let http = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", http.local_addr().unwrap());
        let router = crate::https::oauth2_fixture_router(idms.clone(), actor).await;
        let task = tokio::spawn(async move {
            axum::serve(http, router).await.unwrap();
        });
        Self {
            idms,
            actor,
            credentials,
            listener: Some(listener),
            address,
            http: url,
            tasks: vec![task],
            control: None,
        }
    }
    fn config(&self, peers: &[&Node]) -> Oauth2RelayConfig {
        let text = peers
            .iter()
            .map(|peer| {
                format!(
                    "[[peers]]\nendpoint = \"repl://localhost:{}\"\npeer_cert = \"{}\"\n",
                    peer.address.port(),
                    crypto_glue::x509::x509b64::cert_to_string(&peer.credentials.configured)
                        .unwrap(),
                )
            })
            .collect::<String>();
        toml::from_str(&text).unwrap()
    }
    async fn start(&mut self, peers: &[&Node]) {
        let config = self.config(peers);
        let replication = ReplicationConfiguration {
            origin: url::Url::parse(&format!("repl://localhost:{}", self.address.port())).unwrap(),
            bindaddress: self.address,
            ..Default::default()
        };
        self.start_supervisor(replication, Some(config)).await;
    }
    async fn start_supervisor(
        &mut self,
        replication: ReplicationConfiguration,
        relay: Option<Oauth2RelayConfig>,
    ) {
        let mut config = crate::config::Configuration::new_for_test();
        config.repl_config = Some(replication);
        config.oauth2_relay_startup = relay;
        config.validate_oauth2_relay().unwrap();
        self.start_configured(&config).await;
    }
    async fn start_configured(&mut self, config: &crate::config::Configuration) {
        // Release the fixture's reservation; the production constructor owns
        // binding the configured listener and forwarding the validated snapshot.
        drop(self.listener.take().unwrap());
        let replication = config.repl_config.as_ref().unwrap();
        self.address = replication.bindaddress;
        let (control, _) = tokio::sync::broadcast::channel(4);
        // The constructor can currently fail only while binding. A parallel
        // ephemeral socket may briefly claim the released reservation; retry
        // that bind for a bounded time, with a fresh receiver on every attempt.
        let handles = timeout(Duration::from_secs(2), async {
            loop {
                if let Ok(handles) = super::super::create_repl_server(
                    self.idms.clone(),
                    replication,
                    config.oauth2_relay.as_ref(),
                    self.actor.oauth_relay.clone(),
                    control.subscribe(),
                )
                .await
                {
                    break handles;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .unwrap();
        self.control = Some(control);
        self.tasks.push(handles.repl_handle);
        // A control response follows actual constructor/supervisor key loading,
        // acceptor setup and generation publication, including disabled input.
        let (respond, response) = tokio::sync::oneshot::channel();
        handles
            .ctrl_tx
            .send(super::super::ReplCtrl::GetCertificate { respond })
            .await
            .unwrap();
        timeout(Duration::from_secs(10), response)
            .await
            .unwrap()
            .unwrap();
    }
    async fn reload(&self) {
        let previous = self.actor.oauth_relay.current.read().await.clone();
        self.control
            .as_ref()
            .unwrap()
            .send(crate::CoreAction::Reload)
            .unwrap();
        timeout(Duration::from_secs(10), async {
            loop {
                let current = self.actor.oauth_relay.current.read().await.clone();
                if matches!((&previous, &current), (Some(old), Some(new)) if !Arc::ptr_eq(old, new))
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
    }
    fn attempts(&self) -> usize {
        self.actor
            .oauth_relay
            .consuming_attempts
            .load(Ordering::SeqCst)
    }
    fn executions(&self) -> usize {
        self.actor.oauth_relay.executions.load(Ordering::SeqCst)
    }
    async fn post(&self, request: &AccessTokenRequest, proof: &str) -> reqwest::Response {
        let form = form(request);
        reqwest::Client::new()
            .post(format!("{}/oauth2/token", self.http))
            .header("DPoP", proof)
            .form(&form)
            .send()
            .await
            .unwrap()
    }
}
fn form(request: &AccessTokenRequest) -> Vec<(String, String)> {
    let mut pairs = vec![(
        "client_id".to_string(),
        request.client_post_auth.client_id.clone().unwrap(),
    )];
    match &request.grant_type {
        GrantTypeReq::AuthorizationCode {
            code,
            redirect_uri,
            code_verifier,
            resource,
        } => {
            pairs.extend([
                ("grant_type".to_string(), "authorization_code".to_string()),
                ("code".to_string(), code.clone()),
                ("redirect_uri".to_string(), redirect_uri.to_string()),
            ]);
            if let Some(verifier) = code_verifier {
                pairs.push(("code_verifier".to_string(), verifier.clone()));
            }
            for value in resource {
                pairs.push(("resource".to_string(), value.clone()));
            }
        }
        GrantTypeReq::RefreshToken {
            refresh_token,
            scope,
            resource,
        } => {
            pairs.extend([
                ("grant_type".to_string(), "refresh_token".to_string()),
                ("refresh_token".to_string(), refresh_token.clone()),
            ]);
            if let Some(scope) = scope {
                pairs.push((
                    "scope".to_string(),
                    scope.iter().cloned().collect::<Vec<_>>().join(" "),
                ));
            }
            for value in resource {
                pairs.push(("resource".to_string(), value.clone()));
            }
        }
        _ => panic!("fixture supports code/refresh only"),
    }
    if let Some(secret) = &request.client_post_auth.client_secret {
        pairs.push(("client_secret".to_string(), secret.clone()));
    }
    pairs
}
fn endpoint() -> url::Url {
    url::Url::parse("https://idm.example.com/oauth2/token").unwrap()
}
fn clone_request(request: &AccessTokenRequest) -> AccessTokenRequest {
    serde_json::from_value(serde_json::to_value(request).unwrap()).unwrap()
}
struct Pair {
    a: Node,
    b: Node,
    request: AccessTokenRequest,
}
async fn pair() -> Pair {
    pair_with_resources(&[]).await.0
}

async fn pair_with_resources(resources: &[&str]) -> (Pair, Fixture) {
    let a = fixture_server().await;
    let fixture = Fixture::initialise(&a, duration_from_epoch_now()).await;
    let b = fixture_server().await;
    import_synthetic_fixture_base(&a, &b).await;
    let client = fixture
        .enable_and_register(&a, duration_from_epoch_now())
        .await;
    let now = duration_from_epoch_now();
    let request = if resources.is_empty() {
        fixture.bound_request(&a, &client, now).await
    } else {
        fixture
            .bound_request_for_resources(&a, &client, resources, now)
            .await
    };
    replicate(&a, &b).await;
    let mut a = Node::new(a).await;
    let mut b = Node::new(b).await;
    a.start(&[&b]).await;
    b.start(&[&a]).await;
    (Pair { a, b, request }, fixture)
}
#[tokio::test]
async fn public_http_challenges_and_consumes_once_over_real_pinned_tls() {
    let Pair { a, b, request, .. } = pair().await;
    let pending = sessions(&a.idms).await;
    assert!(pending
        .values()
        .all(|session| session.dynamic.as_ref().unwrap().pending));
    let key = TestKey::new();
    let proof = key.proof(&endpoint(), duration_from_epoch_now(), "challenge", None);
    let challenge = b.post(&request, &proof).await;
    assert_eq!(challenge.status(), 400);
    let nonce = challenge
        .headers()
        .get("dpop-nonce")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(challenge
        .headers()
        .get("cache-control")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("no-store"));
    assert_eq!(
        challenge.json::<serde_json::Value>().await.unwrap()["error"],
        "use_dpop_nonce"
    );
    assert_eq!((a.executions(), b.attempts()), (1, 1));
    let proof = key.proof(
        &endpoint(),
        duration_from_epoch_now(),
        "consume",
        Some(&nonce),
    );
    let response = b.post(&request, &proof).await;
    assert_eq!(response.status(), 200);
    let tokens = response
        .json::<kanidm_proto::oauth2::AccessTokenResponse>()
        .await
        .unwrap();
    assert!(tokens.refresh_token.is_some());
    let committed = sessions(&a.idms).await;
    assert!(committed
        .values()
        .all(|session| !session.dynamic.as_ref().unwrap().pending));
    assert_ne!(pending, committed);
    assert_eq!((a.executions(), b.attempts()), (2, 2));
    // The exact signed proof arriving on another ingress cannot consume again.
    let duplicate = a.post(&request, &proof).await;
    assert_eq!(duplicate.status(), 400);
    assert_eq!(
        duplicate.json::<serde_json::Value>().await.unwrap()["error"],
        "invalid_grant"
    );
    assert_eq!((a.executions(), b.attempts()), (2, 2));
    // Replicated settled state lets B reject reuse locally without a dispatch.
    replicate(&a.idms, &b.idms).await;
    let before = b.attempts();
    let fresh = key.proof(
        &endpoint(),
        duration_from_epoch_now(),
        "reuse",
        Some(&nonce),
    );
    assert_eq!(b.post(&request, &fresh).await.status(), 400);
    assert_eq!(b.attempts(), before);
}

#[tokio::test]
async fn resource_audience_survives_relayed_code_and_refresh() {
    const RESOURCE: &str = "imaps://mail.example.com";
    let (Pair { a, b, request }, _) = pair_with_resources(&[RESOURCE]).await;
    let key = TestKey::new();
    let (initial, nonce) = settle(&b, &request, &key).await;
    assert_eq!((a.executions(), b.attempts()), (2, 2));
    replicate(&a.idms, &b.idms).await;

    let mut refresh = refresh(&request, &initial);
    let GrantTypeReq::RefreshToken { resource, .. } = &mut refresh.grant_type else {
        unreachable!("expected refresh token grant");
    };
    resource.push(RESOURCE.to_owned());
    let response = b
        .post(
            &refresh,
            &key.proof(
                &endpoint(),
                duration_from_epoch_now(),
                "refresh",
                Some(&nonce),
            ),
        )
        .await;
    assert_eq!(response.status(), 200);
    let renewed: kanidm_proto::oauth2::AccessTokenResponse = response.json().await.unwrap();
    assert_eq!(initial.refresh_token, renewed.refresh_token);
    assert_eq!((a.executions(), b.attempts()), (3, 3));

    let mut read = b.idms.proxy_read().await.unwrap();
    for token in [initial.access_token, renewed.access_token] {
        let result = read
            .check_oauth2_token_introspect(
                &kanidm_proto::oauth2::AccessTokenIntrospectRequest {
                    token,
                    token_type_hint: None,
                    client_post_auth: Default::default(),
                },
                duration_from_epoch_now(),
            )
            .unwrap();
        assert!(result.active);
        assert_eq!(result.aud, Some(RESOURCE.into()));
    }
}

#[tokio::test]
async fn relayed_code_does_not_restore_a_removed_resource() {
    let resources = ["https://mail.example.com/jmap", "mail.example.com"];
    let (pair, fixture) = pair_with_resources(&resources).await;
    let Pair { a, b, mut request } = pair;
    request.grant_type.set_resource_indicators(Vec::new());
    // The owner doesn't know of this yet.
    fixture
        .set_resources(&b.idms, &resources[1..], duration_from_epoch_now())
        .await;
    let (tokens, _) = settle(&b, &request, &TestKey::new()).await;
    assert_eq!((a.executions(), b.attempts()), (2, 2));

    let mut read = a.idms.proxy_read().await.unwrap();
    let result = read
        .check_oauth2_token_introspect(
            &kanidm_proto::oauth2::AccessTokenIntrospectRequest {
                token: tokens.access_token,
                token_type_hint: None,
                client_post_auth: Default::default(),
            },
            duration_from_epoch_now(),
        )
        .unwrap();
    assert_eq!(result.aud, Some(resources[1].into()));
}

#[tokio::test]
async fn malformed_credentials_and_locally_invalid_grants_never_dispatch() {
    let Pair { a, b, request, .. } = pair().await;
    let key = TestKey::new();
    let proof = key.proof(
        &endpoint(),
        duration_from_epoch_now(),
        "not-yet-bound",
        None,
    );
    let mut altered = clone_request(&request);
    if let GrantTypeReq::AuthorizationCode { code_verifier, .. } = &mut altered.grant_type {
        *code_verifier = Some("wrong-verifier".to_string());
    }
    let response = b.post(&altered, &proof).await;
    assert_eq!(response.status(), 400);
    assert_eq!(
        response.json::<serde_json::Value>().await.unwrap()["error"],
        "invalid_request"
    );
    let mut unknown = clone_request(&request);
    if let GrantTypeReq::AuthorizationCode { code, .. } = &mut unknown.grant_type {
        *code = "unknown-grant".to_string();
    }
    let response = b.post(&unknown, &proof).await;
    assert_eq!(response.status(), 400);
    assert_eq!(
        response.json::<serde_json::Value>().await.unwrap()["error"],
        "invalid_request"
    );
    let mut secret = clone_request(&request);
    secret.client_post_auth.client_secret = Some("synthetic-secret".to_string());
    assert_eq!(b.post(&secret, &proof).await.status(), 400);
    assert_eq!(b.post(&request, "malformed-proof").await.status(), 400);
    let mut resources = clone_request(&request);
    if let GrantTypeReq::AuthorizationCode { resource, .. } = &mut resources.grant_type {
        resource.push("imaps://mail.example.com".to_string());
    }
    assert_eq!(b.post(&resources, &proof).await.status(), 400);
    for auth in ["Basic c3ludGhldGljOnNlY3JldA==", "malformed"] {
        let response = reqwest::Client::new()
            .post(format!("{}/oauth2/token", b.http))
            .header("Authorization", auth)
            .header("DPoP", &proof)
            .form(&form(&request))
            .send()
            .await
            .unwrap();
        assert_ne!(response.status(), 200);
    }
    let duplicate = reqwest::Client::new()
        .post(format!("{}/oauth2/token", b.http))
        .header("DPoP", &proof)
        .header("DPoP", &proof)
        .form(&form(&request))
        .send()
        .await
        .unwrap();
    assert_eq!(duplicate.status(), 400);
    assert_eq!((b.attempts(), a.executions()), (0, 0));
    // Negative traffic did not consume the valid proof or grant: a fresh
    // ordinary challenge followed by the matching proof still succeeds.
    let response = b.post(&request, &proof).await;
    assert_eq!(response.status(), 400);
    assert!(response.headers().contains_key("dpop-nonce"));
    let nonce = response
        .headers()
        .get("dpop-nonce")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let response = b
        .post(
            &request,
            &key.proof(
                &endpoint(),
                duration_from_epoch_now(),
                "after-denials",
                Some(&nonce),
            ),
        )
        .await;
    assert_eq!(response.status(), 200);
    assert_eq!((b.attempts(), a.executions()), (2, 2));
}

async fn sessions(
    server: &IdmServer,
) -> std::collections::BTreeMap<Uuid, kanidmd_lib::value::OAuth2Session> {
    fixtures::sessions(server).await
}

async fn settle(
    ingress: &Node,
    request: &AccessTokenRequest,
    key: &TestKey,
) -> (kanidm_proto::oauth2::AccessTokenResponse, String) {
    let response = ingress
        .post(
            request,
            &key.proof(
                &endpoint(),
                duration_from_epoch_now(),
                "initial-challenge",
                None,
            ),
        )
        .await;
    assert_eq!(response.status(), 400);
    let nonce = response
        .headers()
        .get("dpop-nonce")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let response = ingress
        .post(
            request,
            &key.proof(
                &endpoint(),
                duration_from_epoch_now(),
                "initial-consume",
                Some(&nonce),
            ),
        )
        .await;
    assert_eq!(response.status(), 200);
    (response.json().await.unwrap(), nonce)
}
fn refresh(
    request: &AccessTokenRequest,
    tokens: &kanidm_proto::oauth2::AccessTokenResponse,
) -> AccessTokenRequest {
    AccessTokenRequest {
        client_post_auth: ClientPostAuth {
            client_id: request.client_post_auth.client_id.clone(),
            client_secret: None,
        },
        grant_type: GrantTypeReq::RefreshToken {
            refresh_token: tokens.refresh_token.clone().unwrap(),
            scope: None,
            resource: Vec::new(),
        },
    }
}

#[tokio::test]
async fn committed_code_state_and_lost_response_are_ambiguous_without_retry() {
    let Pair { a, b, request, .. } = pair().await;
    let before = sessions(&a.idms).await;
    assert!(before
        .values()
        .all(|session| session.dynamic.as_ref().unwrap().pending));
    let key = TestKey::new();
    let response = b
        .post(
            &request,
            &key.proof(
                &endpoint(),
                duration_from_epoch_now(),
                "lost-challenge",
                None,
            ),
        )
        .await;
    let nonce = response
        .headers()
        .get("dpop-nonce")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    a.actor
        .oauth_relay
        .lose_response
        .store(true, Ordering::SeqCst);
    let response = b
        .post(
            &request,
            &key.proof(
                &endpoint(),
                duration_from_epoch_now(),
                "lost-consume",
                Some(&nonce),
            ),
        )
        .await;
    assert_eq!(response.status(), 500);
    assert!(response.headers().get("retry-after").is_none());
    assert_eq!((b.attempts(), a.executions()), (2, 2));
    let committed = sessions(&a.idms).await;
    assert!(committed
        .values()
        .all(|session| !session.dynamic.as_ref().unwrap().pending));
    assert_ne!(committed, before);
    // B retained its pending copy: the ingress never fell back or committed.
    assert!(sessions(&b.idms).await.values().all(|session| session
        .dynamic
        .as_ref()
        .unwrap()
        .pending));
}

#[tokio::test]
async fn settled_refresh_uses_nonce_issuer_with_approver_down_and_nonsticky_ingress() {
    let a = fixture_server().await;
    let fixture = Fixture::initialise(&a, duration_from_epoch_now()).await;
    let b = fixture_server().await;
    let c = fixture_server().await;
    import_synthetic_fixture_base(&a, &b).await;
    import_synthetic_fixture_base(&a, &c).await;
    let client = fixture
        .enable_and_register(&a, duration_from_epoch_now())
        .await;
    let request = fixture
        .bound_request(&a, &client, duration_from_epoch_now())
        .await;
    replicate(&a, &b).await;
    replicate(&a, &c).await;
    let mut a = Node::new(a).await;
    let mut b = Node::new(b).await;
    let mut c = Node::new(c).await;
    a.start(&[&b, &c]).await;
    b.start(&[&a, &c]).await;
    c.start(&[&a, &b]).await;
    let key = TestKey::new();
    let (tokens, approver_nonce) = settle(&b, &request, &key).await;
    replicate(&a.idms, &b.idms).await;
    replicate(&a.idms, &c.idms).await;
    let request = refresh(&request, &tokens);
    let expected = sessions(&b.idms).await;
    assert!(!expected.is_empty());
    // A remains configured as an unreachable peer. Healthy B/C refresh and
    // nonce routing must tolerate that outage without any operator edits.
    drop(a);
    let before_b = b.attempts();
    let unknown = b
        .post(
            &request,
            &key.proof(
                &endpoint(),
                duration_from_epoch_now(),
                "approver-down",
                Some(&approver_nonce),
            ),
        )
        .await;
    assert_eq!(unknown.status(), 400);
    let b_nonce = unknown
        .headers()
        .get("dpop-nonce")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert_ne!(b_nonce, approver_nonce);
    assert_eq!(b.attempts(), before_b); // metadata probes are not consuming dispatches
    let response = c
        .post(
            &request,
            &key.proof(
                &endpoint(),
                duration_from_epoch_now(),
                "b-nonce-on-c",
                Some(&b_nonce),
            ),
        )
        .await;
    assert_eq!(response.status(), 200);
    let refreshed: kanidm_proto::oauth2::AccessTokenResponse = response.json().await.unwrap();
    assert_eq!(refreshed.refresh_token, tokens.refresh_token);
    assert_eq!((c.attempts(), b.executions()), (1, 1));
    let unknown = c
        .post(
            &request,
            &key.proof(
                &endpoint(),
                duration_from_epoch_now(),
                "unknown-on-c",
                Some("unknown-nonce"),
            ),
        )
        .await;
    let c_nonce = unknown
        .headers()
        .get("dpop-nonce")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let response = b
        .post(
            &request,
            &key.proof(
                &endpoint(),
                duration_from_epoch_now(),
                "c-nonce-on-b",
                Some(&c_nonce),
            ),
        )
        .await;
    assert_eq!(response.status(), 200);
    assert_eq!(
        (
            c.attempts(),
            b.attempts() - before_b,
            b.executions(),
            c.executions()
        ),
        (1, 1, 1, 1)
    );
    assert_eq!(sessions(&b.idms).await, expected);
    // Local wrong-key/scope denials do not consume at a remote nonce owner.
    let before = c.attempts();
    let wrong = TestKey::new().proof(
        &endpoint(),
        duration_from_epoch_now(),
        "wrong-key",
        Some(&c_nonce),
    );
    let response = c.post(&request, &wrong).await;
    assert_eq!(response.status(), 400);
    assert_eq!(
        response.json::<serde_json::Value>().await.unwrap()["error"],
        "invalid_dpop_proof"
    );
    let mut excess = clone_request(&request);
    if let GrantTypeReq::RefreshToken { scope, .. } = &mut excess.grant_type {
        *scope = Some(["administrator".to_string()].into());
    }
    let response = c
        .post(
            &excess,
            &key.proof(
                &endpoint(),
                duration_from_epoch_now(),
                "wrong-scope",
                Some(&c_nonce),
            ),
        )
        .await;
    assert_eq!(response.status(), 400);
    assert_eq!(
        response.json::<serde_json::Value>().await.unwrap()["error"],
        "invalid_scope"
    );
    // A valid remote nonce would route an eligible request to B. Local
    // wrong-key/scope checks must still prevent that consuming dispatch; the
    // ordinary local executor may challenge before returning the exact denial.
    let wrong_remote = TestKey::new().proof(
        &endpoint(),
        duration_from_epoch_now(),
        "wrong-key-remote-nonce",
        Some(&b_nonce),
    );
    assert_eq!(c.post(&request, &wrong_remote).await.status(), 400);
    assert_eq!(c.attempts(), before);
    assert_eq!(sessions(&b.idms).await, expected);
    assert_eq!(sessions(&c.idms).await, expected);
    let wrong_scope_remote = key.proof(
        &endpoint(),
        duration_from_epoch_now(),
        "wrong-scope-remote-nonce",
        Some(&b_nonce),
    );
    assert_eq!(c.post(&excess, &wrong_scope_remote).await.status(), 400);
    assert_eq!(c.attempts(), before);
    assert_eq!(sessions(&b.idms).await, expected);
    assert_eq!(sessions(&c.idms).await, expected);
}

async fn open(from: &Node, to: &Node) -> TlsStream<TcpStream> {
    let generation = from.actor.oauth_relay.current.read().await.clone().unwrap();
    let peer = generation
        .peers
        .iter()
        .find(|peer| peer.endpoint.port() == Some(to.address.port()))
        .unwrap();
    connect(peer).await.unwrap()
}
async fn metadata(connection: &mut TlsStream<TcpStream>) -> ReceiverIdentity {
    write_frame(connection, &Request::Metadata { version: VERSION })
        .await
        .unwrap();
    match read_frame(connection).await.unwrap() {
        Response::Metadata {
            version: VERSION,
            receiver,
        } => receiver,
        _ => panic!("expected versioned metadata"),
    }
}
#[tokio::test]
async fn real_tls_rejects_wrong_targets_versions_oversize_and_withdrawn_generation() {
    let Pair { a, b, request, .. } = pair().await;
    let before = sessions(&a.idms).await;
    let key = TestKey::new();
    let proof = key
        .proof(&endpoint(), duration_from_epoch_now(), "wire-denial", None)
        .into_bytes();
    for field in 0..3 {
        let mut connection = open(&b, &a).await;
        let mut receiver = metadata(&mut connection).await;
        match field {
            0 => receiver.domain = Uuid::new_v4(),
            1 => receiver.server = Uuid::new_v4(),
            _ => receiver.approval_process = Uuid::new_v4(),
        }
        write_frame(
            &mut connection,
            &Request::TokenOnce {
                receiver,
                public_request: PublicRequest::from_request(&request, std::slice::from_ref(&proof))
                    .unwrap()
                    .into(),
                audit_event: Uuid::new_v4(),
            },
        )
        .await
        .unwrap();
        assert!(matches!(
            read_frame(&mut connection).await.unwrap(),
            Response::NotExecuted(NotExecuted::TargetMismatch)
        ));
    }
    for version in [VERSION - 1, VERSION + 1] {
        let mut connection = open(&b, &a).await;
        write_frame(&mut connection, &Request::Metadata { version })
            .await
            .unwrap();
        assert!(matches!(
            read_frame(&mut connection).await.unwrap(),
            Response::NotExecuted(NotExecuted::UnsupportedVersion)
        ));
    }
    let mut connection = open(&b, &a).await;
    connection.write_u64(MAX_FRAME as u64 + 1).await.unwrap();
    connection.flush().await.unwrap();
    assert!(read_frame::<Response>(&mut connection).await.is_err());
    let mut connection = open(&b, &a).await;
    let receiver = metadata(&mut connection).await;
    let mut public = PublicRequest::from_request(&request, std::slice::from_ref(&proof)).unwrap();
    public.client_id = "manual-public-client".to_string();
    write_frame(
        &mut connection,
        &Request::TokenOnce {
            receiver,
            public_request: Box::new(public),
            audit_event: Uuid::new_v4(),
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_frame(&mut connection).await.unwrap(),
        Response::NotExecuted(NotExecuted::UnsupportedRequest)
    ));
    let mut connection = open(&b, &a).await;
    let receiver = metadata(&mut connection).await;
    a.actor.oauth_relay.withdraw().await;
    write_frame(
        &mut connection,
        &Request::TokenOnce {
            receiver,
            public_request: PublicRequest::from_request(&request, &[proof])
                .unwrap()
                .into(),
            audit_event: Uuid::new_v4(),
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_frame(&mut connection).await.unwrap(),
        Response::NotExecuted(NotExecuted::Unavailable)
    ));
    assert_eq!(a.executions(), 0);
    assert_eq!(sessions(&a.idms).await, before);
}

#[tokio::test]
async fn maximum_public_body_survives_bounded_wire_roundtrip() {
    let body = vec![255; 32 * 1024];
    let response = Response::Executed(PublicResponse {
        status: 200,
        body: body.clone(),
        json: true,
        dpop_nonce: Some("test-nonce".to_string()),
        bearer_challenge: false,
    });
    let mut bytes = Vec::new();
    write_frame(&mut bytes, &response).await.unwrap();
    assert!(bytes.len() <= MAX_FRAME + 8);
    let Response::Executed(decoded) = read_frame(&mut bytes.as_slice()).await.unwrap() else {
        panic!("response shape")
    };
    assert_eq!(decoded.body, body);
}

#[tokio::test]
async fn ten_stalled_metadata_peers_cannot_block_healthy_code_owner() {
    let Pair { a, b, request, .. } = pair().await;
    let unrelated = fixture_server().await;
    let seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut config = b.config(&[&a]);
    let mut stalled = Vec::new();
    for _ in 0..10 {
        let unrelated = credentials(&unrelated).await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let tls = acceptor(&unrelated, std::slice::from_ref(&b.credentials.cert), true);
        let observed = seen.clone();
        stalled.push(tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut tls = tls.accept(stream).await.unwrap();
            assert!(matches!(
                read_frame::<Request>(&mut tls).await.unwrap(),
                Request::Metadata { version: VERSION }
            ));
            observed.fetch_add(1, Ordering::SeqCst);
            // Deliberately never answer metadata. Each bounded probe closes its
            // own connection without sending a consuming frame to this peer.
            assert!(read_frame::<Request>(&mut tls).await.is_err());
        }));
        config.peers.push(Oauth2RelayPeer {
            endpoint: url::Url::parse(&format!("repl://localhost:{}", address.port())).unwrap(),
            peer_cert: unrelated.configured.clone(),
        });
    }
    b.actor
        .oauth_relay
        .configure(&config, &b.credentials.key, &b.credentials.cert)
        .await;
    let key = TestKey::new();
    let challenge = a
        .post(
            &request,
            &key.proof(
                &endpoint(),
                duration_from_epoch_now(),
                "direct-challenge",
                None,
            ),
        )
        .await;
    let nonce = challenge
        .headers()
        .get("dpop-nonce")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let started = std::time::Instant::now();
    let response = b
        .post(
            &request,
            &key.proof(
                &endpoint(),
                duration_from_epoch_now(),
                "with-stalled-peers",
                Some(&nonce),
            ),
        )
        .await;
    assert_eq!(response.status(), 200);
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(
        (b.attempts(), a.executions(), seen.load(Ordering::SeqCst)),
        (1, 1, 10)
    );
    for task in stalled {
        timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap();
    }
}

#[tokio::test]
async fn tls_trust_cannot_replace_the_exact_relay_leaf_or_negotiated_protocol() {
    let Pair { a, b, .. } = pair().await;
    let other = credentials(&a.idms).await;
    let generation = b.actor.oauth_relay.current.read().await.clone().unwrap();
    let original = generation.peers.first().unwrap();
    let wrong_pin = RelayPeer {
        endpoint: original.endpoint.clone(),
        exact_leaf: other.cert,
        connector: original.connector.clone(),
    };
    // The connector trusts A and the TLS handshake succeeds, but the retained
    // verified leaf is different from this explicit pin.
    assert!(connect(&wrong_pin).await.is_err());
    // Exact pin trust still requires the configured DNS hostname to validate.
    let stream = TcpStream::connect(a.address).await.unwrap();
    assert!(original
        .connector
        .connect(ServerName::try_from("wrong.example.test").unwrap(), stream)
        .await
        .is_err());
    assert_eq!((b.attempts(), a.executions()), (0, 0));
    // A legacy listener accepts mTLS but advertises no relay protocol. The
    // client must reject it before writing even the metadata request.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let tls = acceptor(
        &a.credentials,
        std::slice::from_ref(&b.credentials.cert),
        false,
    );
    let task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut stream = tls.accept(stream).await.unwrap();
        assert!(read_frame::<Request>(&mut stream).await.is_err());
    });
    let legacy = RelayPeer {
        endpoint: url::Url::parse(&format!("repl://localhost:{port}")).unwrap(),
        exact_leaf: a.credentials.cert.clone(),
        connector: original.connector.clone(),
    };
    assert!(connect(&legacy).await.is_err());
    timeout(Duration::from_secs(2), task)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn manual_public_http_stays_local_and_ignores_unrelated_proof_extension() {
    let server = fixture_server().await;
    let fixture = Fixture::initialise(&server, duration_from_epoch_now()).await;
    let request = fixture
        .manual_request(&server, duration_from_epoch_now())
        .await;
    let node = Node::new(server).await;
    let response = node
        .post(&request, "malformed-but-unrelated-to-manual-client")
        .await;
    assert_eq!(response.status(), 200);
    assert!(response
        .json::<kanidm_proto::oauth2::AccessTokenResponse>()
        .await
        .unwrap()
        .refresh_token
        .is_some());
    assert_eq!((node.attempts(), node.executions()), (0, 0));
}

#[tokio::test]
async fn code_prewrite_failure_returns_server_failure_without_consuming_locally() {
    let Pair { a, b, request, .. } = pair().await;
    let before = sessions(&a.idms).await;
    a.actor.oauth_relay.withdraw().await;
    let key = TestKey::new();
    let response = b
        .post(
            &request,
            &key.proof(&endpoint(), duration_from_epoch_now(), "prewrite", None),
        )
        .await;
    assert_eq!(response.status(), 500);
    assert!(response.headers().get("retry-after").is_none());
    assert_eq!((b.attempts(), a.executions()), (0, 0));
    assert_eq!(sessions(&a.idms).await, before);
    assert_eq!(sessions(&b.idms).await, before);
}

#[tokio::test]
async fn proof_reserved_by_a_rolled_back_writer_cannot_consume_over_http_relay() {
    let Pair { a, b, request, .. } = pair().await;
    let key = TestKey::new();
    let challenge = b
        .post(
            &request,
            &key.proof(
                &endpoint(),
                duration_from_epoch_now(),
                "rollback-challenge",
                None,
            ),
        )
        .await;
    let nonce = challenge
        .headers()
        .get("dpop-nonce")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let proof = key.proof(
        &endpoint(),
        duration_from_epoch_now(),
        "rollback-reservation",
        Some(&nonce),
    );
    let expected = a.idms.oauth2_relay_identity().await.unwrap();
    let before = sessions(&a.idms).await;
    // Seed an actual local writer rollback. The process reservation is outside
    // its database transaction. The following HTTP/TLS attempt must honor it.
    let mut tx = a.idms.proxy_write(duration_from_epoch_now()).await.unwrap();
    let outcome = tx.receive_oauth2_token_relay(
        &expected,
        &ClientAuthInfo::new(
            Source::Https("127.0.0.1".parse().unwrap()),
            None,
            None,
            None,
            None,
        ),
        &request,
        &[proof.as_bytes().to_vec()],
        duration_from_epoch_now(),
    );
    assert!(matches!(
        outcome,
        kanidmd_lib::idm::oauth2::dynamic::relay::RelayExecution::Executed(Ok(_))
    ));
    drop(tx);
    assert_eq!(sessions(&a.idms).await, before);
    let response = b.post(&request, &proof).await;
    assert_eq!(response.status(), 400);
    assert_eq!(
        response.json::<serde_json::Value>().await.unwrap()["error"],
        "invalid_dpop_proof"
    );
    assert_eq!((b.attempts(), a.executions()), (2, 2));
    assert_eq!(sessions(&a.idms).await, before);
    assert_eq!(sessions(&b.idms).await, before);
}

#[tokio::test]
async fn restarted_challenger_abandons_its_old_nonce_and_refresh_gets_a_fresh_challenge() {
    let a = fixture_server().await;
    let fixture = Fixture::initialise(&a, duration_from_epoch_now()).await;
    let query_b = setup_test(TestConfiguration {
        oauth2_dcr_test_fixture: true,
        ..Default::default()
    })
    .await;
    let b = Arc::new(
        IdmServer::new(
            query_b.clone(),
            &url::Url::parse("https://idm.example.com").unwrap(),
            true,
            duration_from_epoch_now(),
        )
        .await
        .unwrap()
        .0,
    );
    import_synthetic_fixture_base(&a, &b).await;
    let client = fixture
        .enable_and_register(&a, duration_from_epoch_now())
        .await;
    let code = fixture
        .bound_request(&a, &client, duration_from_epoch_now())
        .await;
    replicate(&a, &b).await;
    let mut a = Node::new(a).await;
    let mut b = Node::new(b).await;
    a.start(&[&b]).await;
    b.start(&[&a]).await;
    let key = TestKey::new();
    let (tokens, _) = settle(&b, &code, &key).await;
    replicate(&a.idms, &b.idms).await;
    let request = refresh(&code, &tokens);
    let challenge = b
        .post(
            &request,
            &key.proof(
                &endpoint(),
                duration_from_epoch_now(),
                "b-local-challenge",
                Some("unknown"),
            ),
        )
        .await;
    let old_nonce = challenge
        .headers()
        .get("dpop-nonce")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let old_identity = b.idms.oauth2_relay_identity().await.unwrap();
    let expected = sessions(&b.idms).await;
    assert!(!expected.is_empty());
    b.actor.oauth_relay.withdraw().await;
    drop(b);
    let restarted = Arc::new(
        IdmServer::new(
            query_b,
            &url::Url::parse("https://idm.example.com").unwrap(),
            true,
            duration_from_epoch_now(),
        )
        .await
        .unwrap()
        .0,
    );
    let fresh_identity = restarted.oauth2_relay_identity().await.unwrap();
    assert_eq!(old_identity.server, fresh_identity.server);
    assert_ne!(
        old_identity.approval_process,
        fresh_identity.approval_process
    );
    assert!(fresh_identity.dpop_nonce.is_none());
    let mut b = Node::new(restarted).await;
    b.start(&[&a]).await;
    a.actor
        .oauth_relay
        .configure(&a.config(&[&b]), &a.credentials.key, &a.credentials.cert)
        .await;
    let a_before = a.attempts();
    let challenge = a
        .post(
            &request,
            &key.proof(
                &endpoint(),
                duration_from_epoch_now(),
                "old-nonce-on-a",
                Some(&old_nonce),
            ),
        )
        .await;
    assert_eq!(challenge.status(), 400);
    assert_ne!(
        challenge.headers().get("dpop-nonce").unwrap(),
        old_nonce.as_str()
    );
    assert_eq!(a.attempts(), a_before);
    let challenge = b
        .post(
            &request,
            &key.proof(
                &endpoint(),
                duration_from_epoch_now(),
                "old-nonce-on-new-b",
                Some(&old_nonce),
            ),
        )
        .await;
    assert_eq!(challenge.status(), 400);
    let fresh_nonce = challenge
        .headers()
        .get("dpop-nonce")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert_ne!(fresh_nonce, old_nonce);
    let response = b
        .post(
            &request,
            &key.proof(
                &endpoint(),
                duration_from_epoch_now(),
                "fresh-after-restart",
                Some(&fresh_nonce),
            ),
        )
        .await;
    assert_eq!(response.status(), 200);
    assert_eq!(
        response
            .json::<kanidm_proto::oauth2::AccessTokenResponse>()
            .await
            .unwrap()
            .refresh_token,
        tokens.refresh_token
    );
    assert_eq!(b.attempts(), 0);
    assert_eq!(sessions(&b.idms).await, expected);
}

#[tokio::test]
async fn postcommit_response_stall_hits_outer_deadline_without_fallback_or_retry() {
    let Pair { a, b, request, .. } = pair().await;
    let key = TestKey::new();
    let response = b
        .post(
            &request,
            &key.proof(
                &endpoint(),
                duration_from_epoch_now(),
                "stall-challenge",
                None,
            ),
        )
        .await;
    let nonce = response
        .headers()
        .get("dpop-nonce")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    a.actor
        .oauth_relay
        .stall_response
        .store(true, Ordering::SeqCst);
    let started = std::time::Instant::now();
    let response = b
        .post(
            &request,
            &key.proof(
                &endpoint(),
                duration_from_epoch_now(),
                "stall-consume",
                Some(&nonce),
            ),
        )
        .await;
    assert_eq!(response.status(), 500);
    assert!(started.elapsed() >= DEADLINE - Duration::from_secs(1));
    assert!(response.headers().get("retry-after").is_none());
    assert!(response.headers().get("dpop-nonce").is_none());
    assert_eq!((b.attempts(), a.executions()), (2, 2));
    let committed = sessions(&a.idms).await;
    assert!(!committed.is_empty());
    assert!(committed
        .values()
        .all(|session| !session.dynamic.as_ref().unwrap().pending));
    let ingress = sessions(&b.idms).await;
    assert!(!ingress.is_empty());
    assert!(ingress
        .values()
        .all(|session| session.dynamic.as_ref().unwrap().pending));
}

#[tokio::test]
async fn identical_signed_refresh_on_two_http_ingresses_has_one_success() {
    let Pair { a, b, request, .. } = pair().await;
    let key = TestKey::new();
    let (tokens, nonce) = settle(&b, &request, &key).await;
    replicate(&a.idms, &b.idms).await;
    let request = refresh(&request, &tokens);
    let before = sessions(&a.idms).await;
    assert!(!before.is_empty());
    let proof = key.proof(
        &endpoint(),
        duration_from_epoch_now(),
        "same-refresh-proof",
        Some(&nonce),
    );
    let (first, second) = tokio::join!(a.post(&request, &proof), b.post(&request, &proof));
    assert_eq!(
        [first.status(), second.status()]
            .iter()
            .filter(|status| **status == 200)
            .count(),
        1
    );
    let error = if first.status() == 400 { first } else { second };
    assert_eq!(error.status(), 400);
    assert_eq!(
        error.json::<serde_json::Value>().await.unwrap()["error"],
        "invalid_dpop_proof"
    );
    assert_eq!(b.attempts(), 3); // two code frames and one refresh frame
    assert_eq!(sessions(&a.idms).await, before);
    assert_eq!(sessions(&b.idms).await, before);
}

#[tokio::test]
async fn replication_roles_without_explicit_peers_stay_relay_disabled() {
    for role in 0..3 {
        let owner = fixture_server().await;
        let fixture = Fixture::initialise(&owner, duration_from_epoch_now()).await;
        let idms = fixture_server().await;
        import_synthetic_fixture_base(&owner, &idms).await;
        let client = fixture
            .enable_and_register(&owner, duration_from_epoch_now())
            .await;
        let request = fixture
            .bound_request(&owner, &client, duration_from_epoch_now())
            .await;
        replicate(&owner, &idms).await;
        let mut node = Node::new(idms).await;
        let peer = Node::new(owner).await;
        let before = sessions(&node.idms).await;
        let cert = peer.credentials.configured.clone();
        let role = match role {
            0 => RepNodeConfig::Pull {
                supplier_cert: cert,
                automatic_refresh: false,
            },
            1 => RepNodeConfig::AllowPull {
                consumer_cert: cert,
            },
            _ => RepNodeConfig::MutualPull {
                partner_cert: cert,
                automatic_refresh: false,
            },
        };
        node.start_supervisor(
            ReplicationConfiguration {
                origin: url::Url::parse(&format!("repl://localhost:{}", node.address.port()))
                    .unwrap(),
                bindaddress: node.address,
                manual: [(
                    url::Url::parse(&format!("repl://localhost:{}", peer.address.port())).unwrap(),
                    role,
                )]
                .into(),
                ..Default::default()
            },
            None,
        )
        .await;
        assert!(node.actor.oauth_relay.current.read().await.is_none());
        let proof = TestKey::new().proof(
            &endpoint(),
            duration_from_epoch_now(),
            "disabled-no-local-consumption",
            None,
        );
        assert_eq!(node.post(&request, &proof).await.status(), 500);
        assert_eq!((node.attempts(), peer.executions()), (0, 0));
        assert_eq!(sessions(&node.idms).await, before);
        assert_eq!(sessions(&peer.idms).await, before);
    }
}

#[tokio::test]
async fn oversized_private_success_rolls_back_before_commit_and_fresh_proof_can_retry() {
    let a = fixture_server().await;
    let fixture = Fixture::initialise(&a, duration_from_epoch_now()).await;
    let b = fixture_server().await;
    import_synthetic_fixture_base(&a, &b).await;
    let client = fixture
        .enable_and_register(&a, duration_from_epoch_now())
        .await;
    fixture
        .set_large_name_claim(&a, 40 * 1024, duration_from_epoch_now())
        .await
        .unwrap();
    let request = fixture
        .bound_request_with_scopes(&a, &client, "read openid", duration_from_epoch_now())
        .await;
    replicate(&a, &b).await;
    let mut a = Node::new(a).await;
    let mut b = Node::new(b).await;
    a.start(&[&b]).await;
    b.start(&[&a]).await;
    let key = TestKey::new();
    let response = b
        .post(
            &request,
            &key.proof(
                &endpoint(),
                duration_from_epoch_now(),
                "oversize-challenge",
                None,
            ),
        )
        .await;
    let nonce = response
        .headers()
        .get("dpop-nonce")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let before = sessions(&a.idms).await;
    assert!(!before.is_empty());
    assert!(before
        .values()
        .all(|session| session.dynamic.as_ref().unwrap().pending));
    let proof = key.proof(
        &endpoint(),
        duration_from_epoch_now(),
        "oversize-success",
        Some(&nonce),
    );
    let response = b.post(&request, &proof).await;
    assert_eq!(response.status(), 503);
    assert_eq!(
        response.json::<serde_json::Value>().await.unwrap()["error"],
        "temporarily_unavailable"
    );
    assert_eq!(sessions(&a.idms).await, before);
    assert_eq!(sessions(&b.idms).await, before);
    // Capacity rollback retains the spent proof reservation; it does not make
    // the signed credential reusable, and never silently retries the code.
    let response = b.post(&request, &proof).await;
    assert_eq!(response.status(), 400);
    assert_eq!(
        response.json::<serde_json::Value>().await.unwrap()["error"],
        "invalid_dpop_proof"
    );
    assert_eq!(sessions(&a.idms).await, before);
    fixture
        .set_large_name_claim(&a.idms, 16, duration_from_epoch_now())
        .await
        .unwrap();
    replicate(&a.idms, &b.idms).await;
    let response = b
        .post(
            &request,
            &key.proof(
                &endpoint(),
                duration_from_epoch_now(),
                "fresh-after-capacity-rollback",
                Some(&nonce),
            ),
        )
        .await;
    assert_eq!(response.status(), 200);
    let settled = sessions(&a.idms).await;
    assert!(!settled.is_empty());
    assert!(settled
        .values()
        .all(|session| !session.dynamic.as_ref().unwrap().pending));
    assert_eq!((b.attempts(), a.executions()), (4, 4));
    // An ordinary local HTTP exchange has no transport capacity constraint.
    fixture
        .set_large_name_claim(&a.idms, 40 * 1024, duration_from_epoch_now())
        .await
        .unwrap();
    let local = fixture
        .bound_request_with_scopes(&a.idms, &client, "read openid", duration_from_epoch_now())
        .await;
    let response = a
        .post(
            &local,
            &key.proof(
                &endpoint(),
                duration_from_epoch_now(),
                "large-direct-local",
                Some(&nonce),
            ),
        )
        .await;
    assert_eq!(response.status(), 200);
    assert!(
        response.bytes().await.unwrap().len() > crate::https::oauth2::RELAY_TOKEN_BODY_MAX_BYTES
    );
    assert_eq!(a.attempts(), 0);
}

#[tokio::test]
async fn metadata_nonce_is_routing_evidence_and_original_proof_gets_ordinary_challenge() {
    let Pair { a, b, request, .. } = pair().await;
    let before = sessions(&a.idms).await;
    assert!(!before.is_empty());
    let key = TestKey::new();
    let proof = key
        .proof(
            &endpoint(),
            duration_from_epoch_now(),
            "foreign-proof-nonce",
            Some("foreign-process-nonce"),
        )
        .into_bytes();
    let mut connection = open(&b, &a).await;
    let mut receiver = metadata(&mut connection).await;
    // Nonce equality is owned by the public DPoP validator. It is separate from
    // the receiver's domain/server/approval-incarnation identity fence.
    receiver.dpop_nonce = Some("metadata-nonce-is-not-an-identity-fence".to_string());
    write_frame(
        &mut connection,
        &Request::TokenOnce {
            receiver,
            public_request: PublicRequest::from_request(&request, &[proof])
                .unwrap()
                .into(),
            audit_event: Uuid::new_v4(),
        },
    )
    .await
    .unwrap();
    let Response::Executed(response) = read_frame(&mut connection).await.unwrap() else {
        panic!("expected ordinary token execution")
    };
    assert_eq!(response.status, 400);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&response.body).unwrap()["error"],
        "use_dpop_nonce"
    );
    assert!(response.dpop_nonce.is_some());
    assert_ne!(
        response.dpop_nonce.as_deref(),
        Some("foreign-process-nonce")
    );
    assert_eq!(a.executions(), 1);
    assert_eq!(sessions(&a.idms).await, before);
}

#[tokio::test]
async fn lost_response_after_token_write_is_ambiguous_even_before_receiver_execution() {
    let Pair { a, b, request, .. } = pair().await;
    let before = sessions(&a.idms).await;
    assert!(!before.is_empty());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let tls = acceptor(
        &a.credentials,
        std::slice::from_ref(&b.credentials.cert),
        true,
    );
    let identity = ReceiverIdentity::from(a.idms.oauth2_relay_identity().await.unwrap());
    let seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let observed = seen.clone();
    let task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut stream = tls.accept(stream).await.unwrap();
        assert!(matches!(
            read_frame::<Request>(&mut stream).await.unwrap(),
            Request::Metadata { version: VERSION }
        ));
        write_frame(
            &mut stream,
            &Response::Metadata {
                version: VERSION,
                receiver: identity,
            },
        )
        .await
        .unwrap();
        assert!(matches!(
            read_frame::<Request>(&mut stream).await.unwrap(),
            Request::TokenOnce { .. }
        ));
        observed.fetch_add(1, Ordering::SeqCst);
        // The ingress cannot distinguish this from execution followed by a lost
        // response. Do not call the executor or return an authoritative outcome.
    });
    let config = Oauth2RelayConfig {
        peers: vec![Oauth2RelayPeer {
            endpoint: url::Url::parse(&format!("repl://localhost:{}", address.port())).unwrap(),
            peer_cert: a.credentials.configured.clone(),
        }],
    };
    b.actor
        .oauth_relay
        .configure(&config, &b.credentials.key, &b.credentials.cert)
        .await;
    let key = TestKey::new();
    let response = b
        .post(
            &request,
            &key.proof(
                &endpoint(),
                duration_from_epoch_now(),
                "lost-before-execution",
                None,
            ),
        )
        .await;
    assert_eq!(response.status(), 500);
    assert!(response.headers().get("retry-after").is_none());
    assert!(response.headers().get("dpop-nonce").is_none());
    assert_eq!(
        (b.attempts(), a.executions(), seen.load(Ordering::SeqCst)),
        (1, 0, 1)
    );
    assert_eq!(sessions(&a.idms).await, before);
    assert_eq!(sessions(&b.idms).await, before);
    timeout(Duration::from_secs(2), task)
        .await
        .unwrap()
        .unwrap();
}

async fn ordinary_tls(from: &Node, to: &Node, relay_alpn: bool) -> TlsStream<TcpStream> {
    ordinary_tls_at(&from.credentials, &to.credentials, to.address, relay_alpn).await
}

async fn ordinary_tls_at(
    from: &Credentials,
    to: &Credentials,
    address: SocketAddr,
    relay_alpn: bool,
) -> TlsStream<TcpStream> {
    let mut roots = RootCertStore::empty();
    roots.add(to.cert.clone()).unwrap();
    let mut config =
        ClientConfig::builder_with_provider(rustls::crypto::aws_lc_rs::default_provider().into())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_client_auth_cert(vec![from.cert.clone()], from.key.clone_key())
            .unwrap();
    if relay_alpn {
        config.alpn_protocols = vec![ALPN.to_vec()];
    }
    TlsConnector::from(Arc::new(config))
        .connect(
            ServerName::try_from("localhost").unwrap(),
            TcpStream::connect(address).await.unwrap(),
        )
        .await
        .unwrap()
}

fn replication_config(
    node: &Node,
    consumers: &[&Node],
    supplier: Option<&Node>,
) -> ReplicationConfiguration {
    let mut manual = std::collections::BTreeMap::new();
    for consumer in consumers {
        manual.insert(
            url::Url::parse(&format!("repl://localhost:{}", consumer.address.port())).unwrap(),
            RepNodeConfig::AllowPull {
                consumer_cert: consumer.credentials.configured.clone(),
            },
        );
    }
    if let Some(supplier) = supplier {
        manual.insert(
            url::Url::parse(&format!("repl://localhost:{}", supplier.address.port())).unwrap(),
            RepNodeConfig::Pull {
                supplier_cert: supplier.credentials.configured.clone(),
                automatic_refresh: false,
            },
        );
    }
    ReplicationConfiguration {
        origin: url::Url::parse(&format!("repl://localhost:{}", node.address.port())).unwrap(),
        bindaddress: node.address,
        task_poll_interval: Some(1),
        manual,
    }
}

#[tokio::test]
async fn supervisor_keeps_relay_replication_and_dual_role_leaf_authority_separate() {
    use super::super::codec::{ConsumerCodec, ConsumerRequest, SupplierResponse};
    use futures_util::{SinkExt, StreamExt};
    use tokio_util::codec::Framed;
    let idms = fixture_server().await;
    let _fixture = Fixture::initialise(&idms, duration_from_epoch_now()).await;
    let mut a = Node::new(idms).await;
    let b = Node::new(fixture_server().await).await;
    let c = Node::new(fixture_server().await).await;
    let d = Node::new(fixture_server().await).await;
    let before = sessions(&a.idms).await;
    let replication = replication_config(&a, &[&c, &d], None);
    let relay = a.config(&[&b, &d]);
    a.start_supervisor(replication, Some(relay)).await;
    for request in [
        ConsumerRequest::Refresh,
        ConsumerRequest::Incremental(kanidmd_lib::repl::proto::ReplRuvRange::V1 {
            domain_uuid: Uuid::nil(),
            ranges: Default::default(),
        }),
    ] {
        let tls = ordinary_tls(&b, &a, false).await;
        let mut conn = Framed::new(tls, ConsumerCodec::new(268435456));
        let _ = conn.send(request).await;
        assert!(!matches!(
            timeout(Duration::from_secs(2), conn.next()).await.unwrap(),
            Some(Ok(_))
        ));
    }
    // Send only a maximum-sized legacy frame header, never its body. Denial
    // precedes decoding/allocation, rather than waiting for a complete request.
    let mut tls = ordinary_tls(&b, &a, false).await;
    let _ = tls.write_u64(268435456).await;
    assert!(!matches!(
        timeout(Duration::from_secs(2), tls.read_u8())
            .await
            .unwrap(),
        Ok(_)
    ));
    let mut tls = ordinary_tls(&c, &a, true).await;
    let _ = write_frame(&mut tls, &Request::Metadata { version: VERSION }).await;
    assert!(read_frame::<Response>(&mut tls).await.is_err());
    for consumer in [&c, &d] {
        let mut conn = Framed::new(
            ordinary_tls(consumer, &a, false).await,
            ConsumerCodec::new(268435456),
        );
        conn.send(ConsumerRequest::Ping).await.unwrap();
        assert!(matches!(
            conn.next().await.unwrap().unwrap(),
            SupplierResponse::Pong
        ));
        conn.send(ConsumerRequest::Incremental(
            kanidmd_lib::repl::proto::ReplRuvRange::V1 {
                domain_uuid: Uuid::nil(),
                ranges: Default::default(),
            },
        ))
        .await
        .unwrap();
        assert!(matches!(
            conn.next().await.unwrap().unwrap(),
            SupplierResponse::Incremental(_)
        ));
        conn.send(ConsumerRequest::Refresh).await.unwrap();
        assert!(matches!(
            conn.next().await.unwrap().unwrap(),
            SupplierResponse::Refresh(_)
        ));
    }
    let mut tls = ordinary_tls(&d, &a, true).await;
    let _ = metadata(&mut tls).await;
    assert_eq!(a.executions(), 0);
    assert_eq!(sessions(&a.idms).await, before);
}

#[tokio::test]
async fn supervisor_reload_retains_file_snapshot_restart_applies_removal_and_shutdown_withdraws() {
    let mut a = Node::new(fixture_server().await).await;
    let b = Node::new(fixture_server().await).await;
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("server.toml");
    let base = format!("domain = \"example.com\"\norigin = \"https://idm.example.com\"\ntls_key = \"/synthetic/key.pem\"\ntls_chain = \"/synthetic/chain.pem\"\n[replication]\norigin = \"repl://localhost:{}\"\nbindaddress = \"{}\"\n", a.address.port(), a.address);
    let load = || {
        let raw = crate::config::ServerConfigUntagged::new(&path).unwrap();
        let mut config = crate::config::Configuration::build()
            .add_opt_toml_config(Some(raw))
            .finish()
            .unwrap();
        config.validate_oauth2_relay().unwrap();
        config
    };
    let text = format!(
        "{base}[[oauth2_relay.peers]]\nendpoint = \"repl://localhost:{}\"\npeer_cert = \"{}\"\n",
        b.address.port(),
        crypto_glue::x509::x509b64::cert_to_string(&b.credentials.configured).unwrap()
    );
    std::fs::write(&path, text).unwrap();
    let snapshot = load();
    a.start_configured(&snapshot).await;
    assert_eq!(
        a.actor
            .oauth_relay
            .current
            .read()
            .await
            .as_ref()
            .unwrap()
            .peers
            .len(),
        1
    );
    let mut old_connection = ordinary_tls(&b, &a, true).await;
    let old_identity = metadata(&mut old_connection).await;
    std::fs::write(&path, &base).unwrap();
    a.reload().await;
    assert_eq!(
        a.actor
            .oauth_relay
            .current
            .read()
            .await
            .as_ref()
            .unwrap()
            .peers
            .len(),
        1
    );
    // A connection authenticated before rebuild cannot execute in the new generation.
    write_frame(
        &mut old_connection,
        &Request::TokenOnce {
            receiver: old_identity,
            public_request: Box::new(PublicRequest {
                client_id: "dcr~invalid".to_string(),
                grant: PublicGrant::Refresh {
                    refresh_token: "synthetic".to_string(),
                    scope: None,
                    resource: vec![],
                },
                proof: vec![],
            }),
            audit_event: Uuid::new_v4(),
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        read_frame::<Response>(&mut old_connection).await.unwrap(),
        Response::NotExecuted(NotExecuted::Unavailable)
    ));
    a.control
        .as_ref()
        .unwrap()
        .send(crate::CoreAction::Shutdown)
        .unwrap();
    // start_configured appends the supervisor after the HTTP task. Join it
    // before rebinding: withdrawal alone does not prove its listener is closed.
    timeout(Duration::from_secs(10), a.tasks.last_mut().unwrap())
        .await
        .unwrap()
        .unwrap();
    assert!(a.actor.oauth_relay.current.read().await.is_none());
    // Restart from the edited file, with the same database and newly bound transport.
    let idms = a.idms.clone();
    drop(a);
    let mut restarted = Node::new(idms).await;
    let snapshot = load();
    restarted.start_configured(&snapshot).await;
    assert!(restarted.actor.oauth_relay.current.read().await.is_none());
}

#[tokio::test]
async fn runtime_self_leaf_rebuild_failure_keeps_ordinary_replication_running() {
    use super::super::codec::{ConsumerCodec, ConsumerRequest, SupplierResponse};
    use futures_util::{SinkExt, StreamExt};
    let idms = Arc::new(setup_idm_test(TestConfiguration::default()).await.0);
    let mut a = Node::new(idms).await;
    let b = Node::new(fixture_server().await).await;
    // A distinct configured endpoint can still accidentally carry our own leaf.
    let relay = Oauth2RelayConfig {
        peers: vec![Oauth2RelayPeer {
            endpoint: url::Url::parse(&format!("repl://localhost:{}", b.address.port())).unwrap(),
            peer_cert: a.credentials.configured.clone(),
        }],
    };
    let replication = replication_config(&a, &[&b], None);
    a.start_supervisor(replication, Some(relay)).await;
    for _ in 0..2 {
        assert!(a.actor.oauth_relay.current.read().await.is_none());
        let mut conn = tokio_util::codec::Framed::new(
            ordinary_tls(&b, &a, false).await,
            ConsumerCodec::new(268435456),
        );
        conn.send(ConsumerRequest::Refresh).await.unwrap();
        assert!(matches!(
            conn.next().await.unwrap().unwrap(),
            SupplierResponse::Refresh(_)
        ));
        a.control
            .as_ref()
            .unwrap()
            .send(crate::CoreAction::Reload)
            .unwrap();
        tokio::time::sleep(Duration::from_millis(1200)).await;
    }
}

#[tokio::test]
async fn relay_configuration_alone_does_not_enable_registration() {
    let idms = Arc::new(setup_idm_test(TestConfiguration::default()).await.0);
    let mut normal = Node::new(idms).await;
    let peer = Node::new(fixture_server().await).await;
    normal.start(&[&peer]).await;
    assert!(normal.actor.oauth_relay.current.read().await.is_some());
    let mut tls = ordinary_tls(&peer, &normal, true).await;
    let _ = metadata(&mut tls).await;
    let mut tx = normal
        .idms
        .proxy_write(duration_from_epoch_now())
        .await
        .unwrap();
    assert!(matches!(
        fixtures::reset_after_import(&mut tx.qs_write),
        Err(kanidm_proto::internal::OperationError::AccessDenied)
    ));
    drop(tx);
    assert!(matches!(
        normal.idms.proxy_read().await.unwrap().oauth2_register(
            "mail",
            &kanidm_proto::oauth2_registration::RegistrationRequest::default(),
            duration_from_epoch_now()
        ),
        Err(kanidmd_lib::idm::oauth2::dynamic::RegistrationError::Unavailable)
    ));
}

async fn wait_for_sessions(
    node: &Node,
    expected: &std::collections::BTreeMap<Uuid, kanidmd_lib::value::OAuth2Session>,
) {
    timeout(Duration::from_secs(15), async {
        while sessions(&node.idms).await != *expected {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn explicit_supervisor_relay_serves_code_and_refresh_over_one_way_entry_replication_ring() {
    let a = fixture_server().await;
    let fixture = Fixture::initialise(&a, duration_from_epoch_now()).await;
    let b = fixture_server().await;
    let c = fixture_server().await;
    // Only the initial synthetic domain base is imported directly. Every later
    // client, approval and token-session change travels over the actual ring:
    // B pulls A, C pulls B, A pulls C. There is no entry full mesh.
    import_synthetic_fixture_base(&a, &b).await;
    import_synthetic_fixture_base(&a, &c).await;
    let mut a = Node::new(a).await;
    let mut b = Node::new(b).await;
    let mut c = Node::new(c).await;
    let a_repl = replication_config(&a, &[&b], Some(&c));
    let b_repl = replication_config(&b, &[&c], Some(&a));
    let c_repl = replication_config(&c, &[&a], Some(&b));
    let a_relay = a.config(&[&b, &c]);
    let b_relay = b.config(&[&a, &c]);
    let c_relay = c.config(&[&a, &b]);
    a.start_supervisor(a_repl, Some(a_relay)).await;
    b.start_supervisor(b_repl, Some(b_relay)).await;
    c.start_supervisor(c_repl, Some(c_relay)).await;
    let client = fixture
        .enable_and_register(&c.idms, duration_from_epoch_now())
        .await;
    let code = fixture
        .bound_request(&c.idms, &client, duration_from_epoch_now())
        .await;
    let pending = sessions(&c.idms).await;
    assert!(!pending.is_empty());
    wait_for_sessions(&a, &pending).await;
    wait_for_sessions(&b, &pending).await;
    let key = TestKey::new();
    // B's HTTP ingress reaches approving C directly through relay-only trust;
    // C allows A, not B, to read entries from its listener.
    let (tokens, _) = settle(&b, &code, &key).await;
    assert_eq!(c.executions(), 2);
    let settled = sessions(&c.idms).await;
    wait_for_sessions(&a, &settled).await;
    wait_for_sessions(&b, &settled).await;
    let request = refresh(&code, &tokens);
    let challenge = a
        .post(
            &request,
            &key.proof(
                &endpoint(),
                duration_from_epoch_now(),
                "ring-a-nonce",
                Some("unknown"),
            ),
        )
        .await;
    assert_eq!(challenge.status(), 400);
    let nonce = challenge
        .headers()
        .get("dpop-nonce")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let response = b
        .post(
            &request,
            &key.proof(
                &endpoint(),
                duration_from_epoch_now(),
                "ring-refresh-a-via-b",
                Some(&nonce),
            ),
        )
        .await;
    assert_eq!(response.status(), 200);
    assert_eq!(a.executions(), 1);
    assert_eq!(b.attempts(), 3);
    let refreshed = sessions(&a.idms).await;
    wait_for_sessions(&b, &refreshed).await;
    wait_for_sessions(&c, &refreshed).await;
}

#[tokio::test]
async fn supervisor_reload_during_metadata_prevents_consuming_dispatch() {
    let owner = fixture_server().await;
    let fixture = Fixture::initialise(&owner, duration_from_epoch_now()).await;
    let ingress = fixture_server().await;
    import_synthetic_fixture_base(&owner, &ingress).await;
    let client = fixture
        .enable_and_register(&owner, duration_from_epoch_now())
        .await;
    let request = fixture
        .bound_request(&owner, &client, duration_from_epoch_now())
        .await;
    replicate(&owner, &ingress).await;
    let mut a = Node::new(owner).await;
    let mut b = Node::new(ingress).await;
    b.start(&[&a]).await;
    let before = sessions(&a.idms).await;
    let tls = acceptor(
        &a.credentials,
        std::slice::from_ref(&b.credentials.cert),
        true,
    );
    let identity = ReceiverIdentity::from(a.idms.oauth2_relay_identity().await.unwrap());
    let listener = a.listener.take().unwrap();
    let (seen, observed) = tokio::sync::oneshot::channel();
    let (release, released) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut stream = tls.accept(stream).await.unwrap();
        assert!(matches!(
            read_frame::<Request>(&mut stream).await.unwrap(),
            Request::Metadata { version: VERSION }
        ));
        seen.send(()).unwrap();
        released.await.unwrap();
        write_frame(
            &mut stream,
            &Response::Metadata {
                version: VERSION,
                receiver: identity,
            },
        )
        .await
        .unwrap();
        assert!(read_frame::<Request>(&mut stream).await.is_err());
    });
    let proof = TestKey::new().proof(
        &endpoint(),
        duration_from_epoch_now(),
        "reload-metadata",
        None,
    );
    let http = b.http.clone();
    let form = form(&request);
    let http = tokio::spawn(async move {
        reqwest::Client::new()
            .post(format!("{http}/oauth2/token"))
            .header("DPoP", proof)
            .form(&form)
            .send()
            .await
            .unwrap()
    });
    timeout(Duration::from_secs(5), observed)
        .await
        .unwrap()
        .unwrap();
    b.control
        .as_ref()
        .unwrap()
        .send(crate::CoreAction::Reload)
        .unwrap();
    timeout(Duration::from_millis(500), async {
        while b.actor.oauth_relay.current.read().await.is_some() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    release.send(()).unwrap();
    assert_eq!(http.await.unwrap().status(), 500);
    timeout(Duration::from_secs(2), task)
        .await
        .unwrap()
        .unwrap();
    assert_eq!((b.attempts(), a.executions()), (0, 0));
    assert_eq!(sessions(&a.idms).await, before);
    assert_eq!(sessions(&b.idms).await, before);
}

#[tokio::test]
async fn supervisor_explicit_directory_rejects_duplicate_live_identity_before_consuming() {
    let owner = fixture_server().await;
    let fixture = Fixture::initialise(&owner, duration_from_epoch_now()).await;
    let ingress = fixture_server().await;
    import_synthetic_fixture_base(&owner, &ingress).await;
    let client = fixture
        .enable_and_register(&owner, duration_from_epoch_now())
        .await;
    let request = fixture
        .bound_request(&owner, &client, duration_from_epoch_now())
        .await;
    replicate(&owner, &ingress).await;
    let mut ingress = Node::new(ingress).await;
    let identity = ReceiverIdentity::from(owner.oauth2_relay_identity().await.unwrap());
    let mut config = Oauth2RelayConfig::default();
    let mut tasks = Vec::new();
    for _ in 0..2 {
        // Renewed leaves have distinct DER, while metadata reports the same
        // running server identity. Operator pins cannot make that unambiguous.
        let credentials = credentials(&owner).await;
        let tls = acceptor(
            &credentials,
            std::slice::from_ref(&ingress.credentials.cert),
            true,
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        config.peers.push(Oauth2RelayPeer {
            endpoint: url::Url::parse(&format!(
                "repl://localhost:{}",
                listener.local_addr().unwrap().port()
            ))
            .unwrap(),
            peer_cert: credentials.configured,
        });
        let receiver = identity.clone();
        tasks.push(tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut stream = tls.accept(stream).await.unwrap();
            assert!(matches!(
                read_frame::<Request>(&mut stream).await.unwrap(),
                Request::Metadata { version: VERSION }
            ));
            write_frame(
                &mut stream,
                &Response::Metadata {
                    version: VERSION,
                    receiver,
                },
            )
            .await
            .unwrap();
            assert!(read_frame::<Request>(&mut stream).await.is_err());
        }));
    }
    let replication = replication_config(&ingress, &[], None);
    ingress.start_supervisor(replication, Some(config)).await;
    let before = sessions(&owner).await;
    let proof = TestKey::new().proof(
        &endpoint(),
        duration_from_epoch_now(),
        "duplicate-owner",
        None,
    );
    assert_eq!(ingress.post(&request, &proof).await.status(), 500);
    assert_eq!(ingress.attempts(), 0);
    assert_eq!(sessions(&owner).await, before);
    assert_eq!(sessions(&ingress.idms).await, before);
    for task in tasks {
        timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap();
    }
}

fn child_credentials(issuer: &Credentials) -> Credentials {
    use crypto_glue::{
        ecdsa_p256::{
            self, EcdsaP256DerSignature, EcdsaP256PrivateKey, EcdsaP256SigningKey,
            EcdsaP256VerifyingKey,
        },
        traits::{Pkcs8DecodePrivateKey, Pkcs8EncodePrivateKey},
        x509::{
            profile::cabf::tls::{CertificateType, Subscriber},
            Builder, CertificateBuilder, GeneralName, Ia5String, Name, SubjectAltName,
            SubjectPublicKeyInfoOwned,
        },
    };
    let issuer_key = EcdsaP256PrivateKey::from_pkcs8_der(issuer.key.secret_der()).unwrap();
    let signer = EcdsaP256SigningKey::from(&issuer_key);
    let key = ecdsa_p256::new_key();
    let verifying = EcdsaP256VerifyingKey::from(&EcdsaP256SigningKey::from(&key));
    let names = vec![GeneralName::DnsName(Ia5String::new("localhost").unwrap())];
    let subject: Name = "CN=synthetic-relay-child".parse().unwrap();
    let profile = Subscriber {
        certificate_type: CertificateType::domain_validated(subject, names.clone()).unwrap(),
        issuer: issuer.configured.tbs_certificate().subject().clone(),
        client_auth: true,
        tls12_options: Default::default(),
        enable_data_encipherment: Default::default(),
    };
    let mut builder = CertificateBuilder::new(
        profile,
        crypto_glue::x509::uuid_to_serial(Uuid::new_v4()),
        issuer.configured.tbs_certificate().validity().clone(),
        SubjectPublicKeyInfoOwned::from_key(&verifying).unwrap(),
    )
    .unwrap();
    builder.add_extension(&SubjectAltName(names)).unwrap();
    let configured = builder
        .build::<EcdsaP256SigningKey, EcdsaP256DerSignature>(&signer)
        .unwrap();
    Credentials {
        key: PrivateKeyDer::try_from(key.to_pkcs8_der().unwrap().as_bytes().to_vec()).unwrap(),
        cert: CertificateDer::from(configured.to_der().unwrap()),
        configured,
    }
}

#[tokio::test]
async fn child_leaf_authenticated_under_relay_root_cannot_reach_ordinary_decoder() {
    use super::super::codec::{ConsumerCodec, ConsumerRequest};
    use futures_util::{SinkExt, StreamExt};
    let mut server = Node::new(fixture_server().await).await;
    let peer = Node::new(fixture_server().await).await;
    let child = child_credentials(&peer.credentials);
    assert_ne!(child.cert, peer.credentials.cert);
    // Establish that the production root-union acceptor really authenticates
    // this different child leaf, rather than mistaking TLS rejection for gating.
    let acceptor = super::super::replication_acceptor(
        &server.credentials.key,
        &server.credentials.cert,
        &[],
        std::slice::from_ref(&peer.credentials.cert),
    )
    .unwrap()
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let expected_leaf = child.cert.clone();
    let accepted = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut stream = acceptor.accept(stream).await.unwrap();
        assert_eq!(
            super::super::AuthenticatedPeer::from_tls(&stream)
                .unwrap()
                .leaf_certificate,
            expected_leaf
        );
        stream.write_u8(1).await.unwrap();
    });
    let mut tls = ordinary_tls_at(&child, &server.credentials, address, false).await;
    assert_eq!(tls.read_u8().await.unwrap(), 1);
    accepted.await.unwrap();
    server.start(&[&peer]).await;
    let tls = ordinary_tls_at(&child, &server.credentials, server.address, false).await;
    let mut connection = tokio_util::codec::Framed::new(tls, ConsumerCodec::new(268435456));
    let _ = connection.send(ConsumerRequest::Ping).await;
    assert!(!matches!(
        timeout(Duration::from_secs(2), connection.next())
            .await
            .unwrap(),
        Some(Ok(_))
    ));
    let mut tls = ordinary_tls_at(&child, &server.credentials, server.address, false).await;
    let _ = tls.write_u64(268435456).await;
    assert!(timeout(Duration::from_secs(2), tls.read_u8())
        .await
        .unwrap()
        .is_err());
    assert_eq!(server.executions(), 0);
}
