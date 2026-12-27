//! Many endpoints receive credentials, which must not be in the server log.

use crate::testkit::{authorise::setup, oauth2_test::get_reqwest_client};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine as _,
};
use kanidm_client::{KanidmClient, StatusCode};
use kanidm_proto::{
    constants::{
        uri::{
            OAUTH2_AUTHORISE, OAUTH2_AUTHORISE_PERMIT, OAUTH2_TOKEN_ENDPOINT,
            OAUTH2_TOKEN_INTROSPECT_ENDPOINT, OAUTH2_TOKEN_REVOKE_ENDPOINT,
        },
        KSESSIONID,
    },
    oauth2::{AccessTokenResponse, AuthorisationResponse},
    scim_v1::{SCIM_SCHEMA_SYNC_ACCOUNT, SCIM_SCHEMA_SYNC_PERSON},
};
use kanidmd_core::config::Configuration;
use kanidmd_lib::idm::oauth2::PkceS256Secret;
use kanidmd_testkit::{
    setup_async_test, AsyncTestEnvironment, ADMIN_TEST_PASSWORD, ADMIN_TEST_USER,
    NOT_ADMIN_TEST_PASSWORD, NOT_ADMIN_TEST_USERNAME, PORT_ALLOC, TEST_INTEGRATION_RS_ID,
    TEST_INTEGRATION_RS_REDIRECT_URL,
};
use ldap3_client::LdapClientBuilder;
use reqwest::Response;
use serde_json::json;
use sketching::{
    tracing_forest::{printer::Printer, tag::NoTag, ForestLayer},
    tracing_subscriber::{prelude::*, EnvFilter, Registry},
};
use std::{
    env,
    io::{self, Write},
    process::Command,
    sync::{atomic::Ordering, Arc, Mutex},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};
use url::Url;

/// Set in the process that has only this test.
const OWN_PROCESS: &str = "TESTKIT_CREDENTIAL_LOG_OWN_PROCESS";

const COMPARED_PASSWORD: &str = "synthetic-compared-password";

#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);

impl Write for Log {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        Write::write(&mut *self.0.lock().expect("Poisoned log"), buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Log {
    fn clear(&self) {
        self.0.lock().expect("Poisoned log").clear();
    }

    fn text(&self) -> String {
        String::from_utf8(self.0.lock().expect("Poisoned log").clone()).expect("Invalid log")
    }
}

async fn post_form(client: &reqwest::Client, url: Url, form: &[(&str, &str)]) -> Response {
    client
        .post(url)
        .form(form)
        .send()
        .await
        .expect("Failed to send request")
}

async fn tokens(response: Response) -> AccessTokenResponse {
    assert_eq!(response.status(), StatusCode::OK);
    response.json().await.expect("Invalid token response")
}

/// The filters of a subscriber have state that all subscribers of a process share, so that a second
/// one disturbs the tests that run at the same time. This test runs again in a process of its own.
#[test]
fn test_credentials_are_not_logged() {
    if env::var_os(OWN_PROCESS).is_none() {
        let output = Command::new(env::current_exe().expect("Unknown test executable"))
            .args([
                "--exact",
                "testkit::credential_log::test_credentials_are_not_logged",
            ])
            .env(OWN_PROCESS, "1")
            .output()
            .expect("Failed to run the test");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "{stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }

    // Away from the ports of the tests in the other process.
    PORT_ALLOC.store(28080, Ordering::SeqCst);

    // The library is at the debug level, as its trace events have the content of issued tokens. The
    // spans that receive a new password are at the trace level.
    let log = Log::default();
    let writer = log.clone();
    Registry::default()
        .with(
            ForestLayer::new(Printer::new().writer(move || writer.clone()), NoTag).with_filter(
                EnvFilter::new(
                    "off,kanidmd_core=trace,kanidmd_lib=debug,\
                    kanidmd_lib[check_password_quality]=trace,\
                    kanidmd_lib[credential_check_password_quality]=trace,\
                    kanidmd_lib[credential_primary_set_password]=trace,\
                    kanidmd_lib[credential_unix_set_password]=trace",
                ),
            ),
        )
        .init();

    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("Failed to build the runtime")
        .block_on(async {
            let AsyncTestEnvironment {
                rsclient,
                mut core_handle,
                ldap_url,
                ..
            } = setup_async_test(Configuration {
                ldapbindaddress: Some(vec!["on".to_string()]),
                ..Configuration::new_for_test()
            })
            .await;
            setup(&rsclient).await;
            log.clear();
            let mut credentials = use_oauth2_credentials(&rsclient).await;
            credentials.extend(use_account_credentials(&rsclient).await);
            let ldap_url = ldap_url.expect("No LDAP address");
            use_ldap_token(&rsclient, &ldap_url).await;
            compare_ldap_password(&ldap_url).await;
            // This ends all requests, so that the log is complete.
            core_handle.shutdown().await;
            assert_not_logged(&log.text(), &credentials);
        });
}

/// The debug format of a signed token has its payload, but not its signature.
fn payload(token: &str) -> String {
    let payload = token.split('.').nth(1).expect("Not a signed token");
    payload.to_string()
}

/// Send credentials to the OAuth2 endpoints. Returns their names and values.
async fn use_oauth2_credentials(rsclient: &KanidmClient) -> Vec<(&'static str, String)> {
    let admin_token = rsclient.get_token().await.expect("No session token");

    let client = get_reqwest_client();
    let token_url = rsclient.make_url(OAUTH2_TOKEN_ENDPOINT);
    let pkce_secret = PkceS256Secret::default();
    let code_challenge = URL_SAFE_NO_PAD.encode(pkce_secret.to_challenge());
    let code_verifier = pkce_secret.to_verifier();

    let client_secret = rsclient
        .idm_oauth2_rs_get_basic_secret(TEST_INTEGRATION_RS_ID)
        .await
        .expect("Failed to get client secret")
        .expect("No client secret");
    rsclient
        .auth_simple_password(NOT_ADMIN_TEST_USERNAME, NOT_ADMIN_TEST_PASSWORD)
        .await
        .expect("Failed to log in");
    let session_token = rsclient.get_token().await.expect("No session token");

    let auth_request = [
        ("response_type", "code"),
        ("client_id", TEST_INTEGRATION_RS_ID),
        ("code_challenge", code_challenge.as_str()),
        ("code_challenge_method", "S256"),
        ("redirect_uri", TEST_INTEGRATION_RS_REDIRECT_URL),
        ("scope", "openid"),
        ("state", "synthetic-state"),
        ("nonce", "synthetic-nonce"),
        ("id_token_hint", "synthetic-id-token-hint"),
        ("unknown", "synthetic-unknown-parameter"),
    ];

    // A client that authenticates at the wrong endpoint.
    let response = client
        .get(rsclient.make_url(OAUTH2_AUTHORISE))
        .basic_auth(TEST_INTEGRATION_RS_ID, Some(&client_secret))
        .query(&auth_request)
        .send()
        .await
        .expect("Failed to send request");
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    let response = client
        .post(rsclient.make_url(OAUTH2_AUTHORISE))
        .bearer_auth(&session_token)
        .json(&serde_json::Map::from_iter(
            auth_request.map(|(key, value)| (key.to_string(), value.into())),
        ))
        .send()
        .await
        .expect("Failed to send request");
    assert_eq!(response.status(), StatusCode::OK);

    let response = client
        .get(rsclient.make_url(OAUTH2_AUTHORISE))
        .bearer_auth(&session_token)
        .query(&auth_request)
        .send()
        .await
        .expect("Failed to send request");
    assert_eq!(response.status(), StatusCode::OK);
    let AuthorisationResponse::ConsentRequested { consent_token, .. } =
        response.json().await.expect("Invalid response")
    else {
        panic!("Consent was not requested");
    };

    let response = client
        .get(rsclient.make_url(OAUTH2_AUTHORISE_PERMIT))
        .bearer_auth(&session_token)
        .query(&[("token", &consent_token)])
        .send()
        .await
        .expect("Failed to send request");
    assert_eq!(response.status(), StatusCode::FOUND);
    let location = response.headers()["location"]
        .to_str()
        .expect("Invalid location");
    let code = Url::parse(location)
        .expect("Invalid location")
        .query_pairs()
        .find_map(|(key, value)| (key == "code").then(|| value.to_string()))
        .expect("No code");

    let issued = tokens(
        post_form(
            &client,
            token_url.clone(),
            &[
                ("grant_type", "authorization_code"),
                ("code", &code),
                ("redirect_uri", TEST_INTEGRATION_RS_REDIRECT_URL),
                ("code_verifier", &code_verifier),
                ("client_id", TEST_INTEGRATION_RS_ID),
                ("client_secret", &client_secret),
            ],
        )
        .await,
    )
    .await;
    let refresh_token = issued.refresh_token.expect("No refresh token");

    let refreshed = tokens(
        post_form(
            &client,
            token_url.clone(),
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", &refresh_token),
                ("client_id", TEST_INTEGRATION_RS_ID),
                ("client_secret", &client_secret),
            ],
        )
        .await,
    )
    .await;

    // The server doesn't accept these, and must not log them either.
    let response = post_form(
        &client,
        token_url.clone(),
        &[
            (
                "grant_type",
                "urn:ietf:params:oauth:grant-type:token-exchange",
            ),
            ("subject_token", "synthetic-subject-token"),
            (
                "subject_token_type",
                "urn:ietf:params:oauth:token-type:access_token",
            ),
            ("actor_token", "synthetic-actor-token"),
            ("client_id", TEST_INTEGRATION_RS_ID),
        ],
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    let response = post_form(
        &client,
        token_url,
        &[
            ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
            ("device_code", "synthetic-device-code"),
            ("client_id", TEST_INTEGRATION_RS_ID),
            ("client_secret", &client_secret),
        ],
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    for endpoint in [
        OAUTH2_TOKEN_INTROSPECT_ENDPOINT,
        OAUTH2_TOKEN_REVOKE_ENDPOINT,
    ] {
        let response = post_form(
            &client,
            rsclient.make_url(endpoint),
            &[
                ("token", &refreshed.access_token),
                ("client_id", TEST_INTEGRATION_RS_ID),
                ("client_secret", &client_secret),
            ],
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
    }

    let basic_authz = STANDARD.encode(format!("{TEST_INTEGRATION_RS_ID}:{client_secret}"));
    let refreshed_refresh_token = refreshed.refresh_token.expect("No refresh token");
    let id_token = issued.id_token.expect("No ID token");

    vec![
        ("state", "synthetic-state".to_string()),
        ("nonce", "synthetic-nonce".to_string()),
        ("ID token hint", "synthetic-id-token-hint".to_string()),
        (
            "unknown parameter",
            "synthetic-unknown-parameter".to_string(),
        ),
        ("administrator session token", payload(&admin_token)),
        ("session token", payload(&session_token)),
        ("basic authorisation", basic_authz),
        ("client secret", client_secret),
        ("consent token", consent_token),
        ("code", code),
        ("code verifier", code_verifier),
        ("access token", issued.access_token),
        ("refresh token", refresh_token),
        ("ID token", id_token),
        ("refreshed access token", refreshed.access_token),
        ("refreshed refresh token", refreshed_refresh_token),
        ("subject token", "synthetic-subject-token".to_string()),
        ("actor token", "synthetic-actor-token".to_string()),
        ("device code", "synthetic-device-code".to_string()),
    ]
}

/// As [use_oauth2_credentials], with the endpoints for logins, accounts and their credentials.
async fn use_account_credentials(rsclient: &KanidmClient) -> Vec<(&'static str, String)> {
    const PERSON: &str = NOT_ADMIN_TEST_USERNAME;
    const PASSWORD: &str = "synthetic new password";
    const TOTP: u32 = 4_018_273_645;

    let client = get_reqwest_client();
    let auth_url = rsclient.make_url("/v1/auth");
    let response = client
        .post(auth_url.clone())
        .json(&json!({ "step": { "init": PERSON } }))
        .send()
        .await
        .expect("Failed to send request");
    let login_token = response.headers()[KSESSIONID]
        .to_str()
        .expect("Invalid login token")
        .to_string();
    let response = client
        .post(auth_url)
        .header(KSESSIONID, &login_token)
        .json(&json!({ "step": { "begin": "password" } }))
        .send()
        .await
        .expect("Failed to send request");
    assert_eq!(response.status(), StatusCode::OK);

    rsclient
        .auth_simple_password(ADMIN_TEST_USER, ADMIN_TEST_PASSWORD)
        .await
        .expect("Failed to log in");
    let session_token = rsclient.get_token().await.expect("No session token");

    rsclient
        .idm_person_account_list()
        .await
        .expect("Failed to list persons");
    rsclient
        .idm_person_account_unix_extend(PERSON, None, None)
        .await
        .expect("Failed to extend person");
    rsclient
        .idm_service_account_create("test_service", "Test Service", ADMIN_TEST_USER)
        .await
        .expect("Failed to create service account");
    rsclient
        .idm_service_account_unix_extend("test_service", None, None)
        .await
        .expect("Failed to extend service account");
    // The person has no address, but the server has the request.
    client
        .post(rsclient.make_url(&format!(
            "/v1/person/{PERSON}/_credential/_update_intent_send"
        )))
        .bearer_auth(&session_token)
        .json(&json!({}))
        .send()
        .await
        .expect("Failed to send request");
    rsclient
        .idm_person_account_credential_update_intent(PERSON, None)
        .await
        .expect("Failed to create intent token");
    let intent_token = rsclient
        .idm_person_account_credential_update_intent(PERSON, Some(1234))
        .await
        .expect("Failed to create intent token")
        .token;

    let (update_token, _) = rsclient
        .idm_account_credential_update_exchange(intent_token.clone())
        .await
        .expect("Failed to begin update");
    let update_url = rsclient.make_url("/v1/credential/_update");
    for request in [
        json!([{ "passwordqualitycheck": PASSWORD }, update_token]),
        json!([{ "password": PASSWORD }, update_token]),
        json!([{ "unixpassword": PASSWORD }, update_token]),
        json!(["totpgenerate", update_token]),
        json!([{ "totpverify": [TOTP, "phone"] }, update_token]),
    ] {
        let response = client
            .post(update_url.clone())
            .json(&request)
            .send()
            .await
            .expect("Failed to send request");
        assert_eq!(response.status(), StatusCode::OK);
    }
    // Malformed, and the error quotes the value.
    for request in [
        json!(["synthetic-misplaced-password", update_token]),
        json!(["totpgenerate", "synthetic-misplaced-token"]),
    ] {
        let response = client
            .post(update_url.clone())
            .json(&request)
            .send()
            .await
            .expect("Failed to send request");
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }
    let response = client
        .post(rsclient.make_url("/scim/v1/Sync"))
        .json(&json!({ "from_state": "synthetic-sync-value" }))
        .send()
        .await
        .expect("Failed to send request");
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // Accepted as JSON, but the secrets do not have the types of these attributes.
    rsclient
        .idm_sync_account_create("test_sync", None)
        .await
        .expect("Failed to create sync account");
    let sync_token = rsclient
        .idm_sync_account_generate_token("test_sync", "token")
        .await
        .expect("Failed to generate sync token");
    for (attribute, value) in [
        ("password_import", json!(["synthetic-sync-password"])),
        ("totp_import", json!({ "secret": "synthetic-sync-totp" })),
    ] {
        let response = client
            .post(rsclient.make_url("/scim/v1/Sync"))
            .bearer_auth(&sync_token)
            .json(&json!({
                "from_state": "Refresh",
                "to_state": { "Active": { "cookie": "AQ" } },
                "entries": [{
                    "schemas": [
                        SCIM_SCHEMA_SYNC_PERSON,
                        SCIM_SCHEMA_SYNC_ACCOUNT,
                    ],
                    "id": "0f4b7f0b-6a0c-4a53-8a4e-0f6f0c1c7b01",
                    "externalId": "cn=sync_person",
                    "name": "sync_person",
                    "displayname": "Sync Person",
                    attribute: value,
                }],
                "retain": "Ignore",
            }))
            .send()
            .await
            .expect("Failed to send request");
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    vec![
        ("login password", NOT_ADMIN_TEST_PASSWORD.to_string()),
        (
            "administrator login password",
            ADMIN_TEST_PASSWORD.to_string(),
        ),
        ("sync token", payload(&sync_token)),
        ("sync password", "synthetic-sync-password".to_string()),
        ("sync TOTP", "synthetic-sync-totp".to_string()),
        ("compared password", COMPARED_PASSWORD.to_string()),
        ("login token", login_token),
        ("account session token", payload(&session_token)),
        ("intent token", intent_token),
        ("credential update token", update_token.token),
        ("new password", PASSWORD.to_string()),
        ("TOTP", TOTP.to_string()),
        (
            "misplaced password",
            "synthetic-misplaced-password".to_string(),
        ),
        ("misplaced token", "synthetic-misplaced-token".to_string()),
        ("sync value", "synthetic-sync-value".to_string()),
    ]
}

/// Use the session token of the client for LDAP.
async fn use_ldap_token(rsclient: &KanidmClient, ldap_url: &Url) {
    let token = rsclient.get_token().await.expect("No session token");
    let mut ldap_client = LdapClientBuilder::new(ldap_url)
        .build()
        .await
        .expect("Failed to connect");
    ldap_client
        .bind("dn=token".to_string(), token)
        .await
        .expect("Failed to bind");
    assert_eq!(
        ldap_client.whoami().await.expect("Failed to get identity"),
        Some(format!("u: {ADMIN_TEST_USER}@localhost"))
    );
}

/// Some clients send the password of a user in a comparison to check it.
async fn compare_ldap_password(ldap_url: &Url) {
    fn element(tag: u8, content: &[&[u8]]) -> Vec<u8> {
        let content = content.concat();
        let length = u8::try_from(content.len()).expect("Content is too long");
        assert!(length < 128, "Content is too long");
        [&[tag, length], content.as_slice()].concat()
    }

    let address = ldap_url
        .socket_addrs(|| None)
        .expect("Invalid LDAP address");
    for attribute in ["userPassword", "name"] {
        // With a connection for each request, any content is a response to this request.
        let mut stream = TcpStream::connect(&*address)
            .await
            .expect("Failed to connect");
        let dn = format!("name={ADMIN_TEST_USER},dc=localhost");
        let assertion = element(
            0x30,
            &[
                &element(0x04, &[attribute.as_bytes()]),
                &element(0x04, &[COMPARED_PASSWORD.as_bytes()]),
            ],
        );
        let request = element(0x6e, &[&element(0x04, &[dn.as_bytes()]), &assertion]);
        let message = element(0x30, &[&element(0x02, &[&[1]]), &request]);
        stream.write_all(&message).await.expect("Failed to send");
        let mut response = [0; 512];
        let length = stream.read(&mut response).await.expect("Failed to read");
        assert_ne!(length, 0, "The connection was closed");
    }
}

fn assert_not_logged(log: &str, credentials: &[(&str, String)]) {
    let exposed: Vec<&str> = credentials
        .iter()
        .filter(|(_, value)| {
            // Decrypted content is logged as a list of bytes.
            let bytes = format!("{:?}", value.as_bytes());
            log.contains(value) || log.contains(bytes.trim_matches(['[', ']']))
        })
        .map(|(name, _)| *name)
        .collect();
    assert!(exposed.is_empty(), "The log has: {exposed:?}");

    // The log has the requests, with the client if its ID was not among the credentials.
    for (handler, detail) in [
        ("oauth2_authorise_get", TEST_INTEGRATION_RS_ID),
        ("oauth2_authorise_post", TEST_INTEGRATION_RS_ID),
        ("oauth2_token_post", ""),
        ("oauth2_id_get_basic_secret", TEST_INTEGRATION_RS_ID),
    ] {
        assert!(
            log.lines()
                .any(|line| line.contains(&format!("{handler} [")) && line.contains(detail)),
            "{handler} is not in the log"
        );
    }

    for handler in [
        "json_rest_event_get",
        "person_id_credential_update_intent_get",
        "person_id_credential_update_intent_ttl_get",
        "person_id_credential_update_intent_send_post",
        "credential_update_update",
        "account_post_id_unix",
        "service_account_id_unix_post",
        "check_password_quality",
        "credential_check_password_quality",
        "credential_primary_set_password",
        "credential_unix_set_password",
        "ldap-request",
    ] {
        assert!(
            log.contains(&format!("{handler} [")),
            "{handler} is not in the log"
        );
    }

    for message in [
        "LDAP Compare Filter",
        "Unsupported scim attribute conversion",
    ] {
        assert!(log.contains(message), "{message} is not in the log");
    }

    // The claims of a session.
    assert!(!log.contains("UserAuthToken {"));
}
