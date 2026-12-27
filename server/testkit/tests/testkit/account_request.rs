//! Tests of the endpoints with which people request accounts and set their credentials without a
//! session, and of the errors of credential updates.

use crate::testkit::session::{
    cookie_pair, create_person, find_cookie, has_attribute, recorded_sessions, set_cookies,
    Browser, CROSS_SITE, SAME_ORIGIN,
};
use crypto_glue::{
    hex,
    hmac_s256::HmacSha256,
    traits::{KeyInit, Mac},
};
use kanidm_client::{KanidmClient, StatusCode};
use kanidm_proto::{
    internal::{CUIntentToken, CURequest, CUSessionToken, CUStatus, ImageType, ImageValue},
    v1::{Entry, OutboundMessage},
};
use kanidmd_core::config::ServerRole;
use kanidmd_testkit::{
    assert_no_cache, ADMIN_TEST_PASSWORD, ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD,
    IDM_ADMIN_TEST_USER, NOT_ADMIN_TEST_EMAIL, NOT_ADMIN_TEST_PASSWORD, NOT_ADMIN_TEST_USERNAME,
    TEST_INTEGRATION_RS_ID, TEST_INTEGRATION_RS_URL,
};
use reqwest::{Method, Response};
use serde_json::{json, Value};
use std::time::{Duration, Instant};

const SIGNUP: &str = "/v1/account_request/_signup";
const RECOVER: &str = "/v1/account_request/_recover";
const VERIFY_INFO: &str = "/v1/account_request/_verify_info";
const VERIFY: &str = "/v1/account_request/_verify";
const EXCHANGE: &str = "/v1/credential/_exchange_intent";
const REVOKE: &str = "/v1/credential/_revoke_intent";

const NEW_USERNAME: &str = "lena.fischer";
const NEW_EMAIL: &str = "lena@example.com";
const NEW_PASSWORD: &str = "ahGh5ohYoo8Aeng6ieTh";

async fn login_idm_admin(rsclient: &KanidmClient) {
    rsclient
        .auth_simple_password(IDM_ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD)
        .await
        .expect("Failed to log in");
}

/// Enable the features, and allow the client to read the messages that would be sent.
async fn setup(rsclient: &KanidmClient) {
    create_person(rsclient).await;
    rsclient
        .idm_person_account_set_attr(NOT_ADMIN_TEST_USERNAME, "mail", &[NOT_ADMIN_TEST_EMAIL])
        .await
        .expect("Failed to set mail");
    rsclient
        .idm_group_add_members("idm_message_senders", &[IDM_ADMIN_TEST_USER])
        .await
        .expect("Failed to allow reading messages");
    rsclient
        .auth_simple_password(ADMIN_TEST_USER, ADMIN_TEST_PASSWORD)
        .await
        .expect("Failed to log in");
    rsclient
        .idm_set_domain_allow_account_recovery(true)
        .await
        .expect("Failed to enable recovery");
    let features = rsclient
        .idm_feature_list(None)
        .await
        .expect("Failed to list features");
    for feature in features.resources {
        rsclient
            .idm_feature_enable(feature.header.id.to_string())
            .await
            .expect("Failed to enable feature");
    }
    login_idm_admin(rsclient).await;
}

async fn messages(rsclient: &KanidmClient) -> Vec<(String, OutboundMessage)> {
    rsclient
        .idm_message_list_ready()
        .await
        .expect("Failed to read messages")
        .resources
        .into_iter()
        .map(|message| {
            let mail = message.mail_destination.first().expect("No address");
            (mail.value.clone(), message.message_template)
        })
        .collect()
}

/// A challenge that a visitor received.
struct Challenge {
    cookie: String,
    nonce: Vec<u8>,
    mask: u32,
    timestamp_hex: String,
}

impl Challenge {
    async fn new(browser: &Browser<'_>) -> Self {
        let response = browser
            .send(Method::POST, "/v1/account_request/_challenge", None)
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_no_cache!(response);
        let cookies = set_cookies(&response);
        let cookie = find_cookie(&cookies, "csrf-nonce");
        assert!(has_attribute(cookie, "HttpOnly"));
        assert!(has_attribute(cookie, "SameSite=Strict"));

        let body: Value = response.json().await.expect("Invalid challenge");
        let field = |name: &str| body[name].as_str().expect("Missing value").to_string();
        let mask = hex::decode(field("mask_hex")).expect("Invalid mask");
        Challenge {
            cookie: cookie_pair(cookie).to_string(),
            nonce: hex::decode(field("nonce_hex")).expect("Invalid nonce"),
            mask: u32::from_be_bytes(mask.try_into().expect("Invalid mask")),
            timestamp_hex: field("timestamp_hex"),
        }
    }

    fn solve(&self, email: &str) -> Value {
        let timestamp = hex::decode(&self.timestamp_hex).expect("Invalid timestamp");
        let mut mac = HmacSha256::new_from_slice(&self.nonce).expect("Invalid nonce");
        mac.update(email.as_bytes());

        let solution = (0..u32::MAX)
            .map(u32::to_be_bytes)
            .find(|solution| {
                let mut mac = mac.clone();
                mac.update(solution);
                mac.update(&timestamp);
                let hash = mac.finalize().into_bytes();
                u32::from_be_bytes([hash[0], hash[1], hash[2], hash[3]]) & self.mask == 0
            })
            .expect("No solution");
        json!({ "timestamp_hex": self.timestamp_hex, "solution_hex": hex::encode(solution) })
    }
}

async fn post(browser: &Browser<'_>, path: &str, cookie: Option<&str>, body: &Value) -> Response {
    browser
        .bare(Method::POST, path, cookie)
        .header(SAME_ORIGIN.0, SAME_ORIGIN.1)
        .json(body)
        .send()
        .await
        .expect("Failed to send request")
}

async fn assert_error(response: Response, status: StatusCode, error: &str) {
    assert_eq!(response.status(), status);
    let body: Value = response.json().await.expect("Invalid error");
    assert_eq!(body, error);
}

/// Everything in a response that could tell one request from another.
async fn visible(response: Response) -> (StatusCode, Vec<String>, String) {
    let mut headers: Vec<_> = response
        .headers()
        .iter()
        .filter(|(name, _)| !["date", "x-kanidm-opid"].contains(&name.as_str()))
        .map(|(name, value)| format!("{name}: {value:?}"))
        .collect();
    headers.sort();
    let status = response.status();
    (status, headers, response.text().await.expect("No body"))
}

/// Send a request with a solution. The response must be the one that every such request receives.
async fn request(browser: &Browser<'_>, path: &str, cookie: Option<&str>, body: &Value) {
    let started = Instant::now();
    let response = post(browser, path, cookie, body).await;
    assert!(started.elapsed() >= Duration::from_millis(500));
    assert_no_cache!(response);

    let (status, headers, text) = visible(response).await;
    assert_eq!((status, text.as_str()), (StatusCode::OK, "null"));
    assert!(!headers.iter().any(|h| h.starts_with("set-cookie")));

    // One that can't have done anything.
    let nothing = json!({
        "email": "nobody@example.com",
        "solution": { "timestamp_hex": "", "solution_hex": "" }
    });
    assert_eq!(
        visible(post(browser, RECOVER, None, &nothing).await).await,
        (status, headers, text)
    );
}

fn signup(username: &str, email: &str, solution: Value) -> Value {
    json!({
        "username": username,
        "display_name": "Lena Fischer",
        "email": email,
        "solution": solution,
    })
}

/// Request an account, and return the token from the email.
async fn signup_token(rsclient: &KanidmClient, browser: &Browser<'_>) -> Value {
    let challenge = Challenge::new(browser).await;
    let body = signup(NEW_USERNAME, NEW_EMAIL, challenge.solve(NEW_EMAIL));
    request(browser, SIGNUP, Some(&challenge.cookie), &body).await;

    let mut messages = messages(rsclient).await;
    assert_eq!(messages.len(), 1);
    match messages.pop() {
        Some((
            mail,
            OutboundMessage::AccountSignupRequestV1 {
                username,
                intent_id,
                ..
            },
        )) => {
            assert_eq!(
                (mail.as_str(), username.as_str()),
                (NEW_EMAIL, NEW_USERNAME)
            );
            json!(intent_id)
        }
        message => panic!("Wrong message: {message:?}"),
    }
}

/// Set a password with a credential reset token.
async fn set_credentials(browser: &Browser<'_>, token: &str, password: &str) {
    let (session, status) = exchange(browser, token).await;
    assert!(!status.dirty);
    let request = json!([CURequest::Password(password.to_string()), session]);
    let response = post(browser, "/v1/credential/_update", None, &request).await;
    assert_eq!(response.status(), StatusCode::OK);
    let response = post(browser, "/v1/credential/_commit", None, &json!(session)).await;
    assert_eq!(response.status(), StatusCode::OK);
}

async fn exchange(browser: &Browser<'_>, token: &str) -> (CUSessionToken, CUStatus) {
    let response = post(browser, EXCHANGE, None, &json!(token)).await;
    assert_eq!(response.status(), StatusCode::OK);
    response.json().await.expect("Invalid credential session")
}

#[kanidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_account_request_disabled(rsclient: &KanidmClient) {
    let browser = Browser::new(rsclient);
    let solution = json!({ "timestamp_hex": "", "solution_hex": "" });

    for (path, body) in [
        ("/v1/account_request/_challenge", Value::Null),
        (SIGNUP, signup("name", NEW_EMAIL, solution.clone())),
        (RECOVER, json!({ "email": NEW_EMAIL, "solution": solution })),
        (VERIFY_INFO, json!("token")),
        (VERIFY, json!("token")),
    ] {
        let response = post(&browser, path, None, &body).await;
        assert!(set_cookies(&response).is_empty());
        assert_error(response, StatusCode::FORBIDDEN, "accessdenied").await;
    }
}

#[kanidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_account_request_signup(rsclient: &KanidmClient) {
    setup(rsclient).await;
    let browser = Browser::new(rsclient);
    let challenge = Challenge::new(&browser).await;
    let cookie = Some(challenge.cookie.as_str());
    let solution = challenge.solve(NEW_EMAIL);

    // None of these send an email, and none of the responses say so.
    let mut other_time = solution.clone();
    other_time["timestamp_hex"] = json!("0000000000000000");
    let expired = Challenge {
        timestamp_hex: hex::encode(
            u64::from_str_radix(&challenge.timestamp_hex, 16)
                .map(|time| time - 60_000)
                .expect("Invalid timestamp")
                .to_be_bytes(),
        ),
        cookie: challenge.cookie.clone(),
        nonce: challenge.nonce.clone(),
        ..challenge
    }
    .solve(NEW_EMAIL);
    for (cookie, body) in [
        // Without the cookie, for another address or time, or without a solution.
        (None, signup(NEW_USERNAME, NEW_EMAIL, solution.clone())),
        (
            cookie,
            signup(NEW_USERNAME, "b@example.com", solution.clone()),
        ),
        (cookie, signup(NEW_USERNAME, NEW_EMAIL, other_time)),
        // Correct, but a minute old.
        (cookie, signup(NEW_USERNAME, NEW_EMAIL, expired)),
        // Details that can't be used.
        (cookie, signup("Not A Name", NEW_EMAIL, solution.clone())),
        (
            cookie,
            signup(NOT_ADMIN_TEST_USERNAME, NEW_EMAIL, solution.clone()),
        ),
    ] {
        request(&browser, SIGNUP, cookie, &body).await;
    }
    assert!(messages(rsclient).await.is_empty());

    // A request from another site is refused, as it has the cookie.
    let response = browser
        .bare(Method::POST, SIGNUP, cookie)
        .header(CROSS_SITE.0, CROSS_SITE.1)
        .json(&signup(NEW_USERNAME, NEW_EMAIL, solution))
        .send()
        .await
        .expect("Failed to send request");
    assert_error(response, StatusCode::FORBIDDEN, "accessdenied").await;

    let token = signup_token(rsclient, &browser).await;

    // Reading the details can be repeated, and creates nothing.
    for _ in 0..2 {
        let response = post(&browser, VERIFY_INFO, None, &token).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_no_cache!(response);
        let info: Value = response.json().await.expect("Invalid details");
        assert_eq!(
            info,
            json!({ "username": NEW_USERNAME, "display_name": "Lena Fischer" })
        );
    }
    let person = rsclient.idm_person_account_get(NEW_USERNAME).await;
    assert_eq!(person.expect("Failed to search"), None);

    // Nobody else can take the username in the meantime.
    let create = rsclient.idm_person_account_create(NEW_USERNAME, "Other");
    assert!(create.await.is_err());

    let response = post(&browser, VERIFY, None, &token).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_no_cache!(response);
    let reset: CUIntentToken = response.json().await.expect("Invalid token");
    set_credentials(&browser, &reset.token, NEW_PASSWORD).await;
    browser.cookie_login(NEW_USERNAME, NEW_PASSWORD).await;

    for (path, token) in [
        (VERIFY_INFO, &token),
        (VERIFY, &token),
        (VERIFY_INFO, &json!("unknown")),
        (VERIFY, &json!("unknown")),
    ] {
        let response = post(&browser, path, None, token).await;
        assert_error(response, StatusCode::NOT_FOUND, "nomatchingentries").await;
    }
}

#[kanidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_account_request_recover(rsclient: &KanidmClient) {
    setup(rsclient).await;
    let browser = Browser::new(rsclient);

    let challenge = Challenge::new(&browser).await;
    let body = |email: &str| json!({ "email": email, "solution": challenge.solve(email) });
    let cookie = Some(challenge.cookie.as_str());

    // An address that no account has, and one that an account has without a valid solution.
    request(&browser, RECOVER, cookie, &body("nobody@example.com")).await;
    request(&browser, RECOVER, None, &body(NOT_ADMIN_TEST_EMAIL)).await;
    assert!(messages(rsclient).await.is_empty());

    request(&browser, RECOVER, cookie, &body(NOT_ADMIN_TEST_EMAIL)).await;
    let messages = messages(rsclient).await;
    let [(mail, OutboundMessage::CredentialResetV1 { intent_id, .. })] = messages.as_slice() else {
        panic!("Wrong messages: {messages:?}");
    };
    assert_eq!(mail, NOT_ADMIN_TEST_EMAIL);
    set_credentials(&browser, intent_id, NEW_PASSWORD).await;
    browser
        .cookie_login(NOT_ADMIN_TEST_USERNAME, NEW_PASSWORD)
        .await;
}

#[kanidmd_testkit::test]
async fn test_credential_revoke_intent(rsclient: &KanidmClient) {
    create_person(rsclient).await;
    let browser = Browser::new(rsclient);
    let intent = || async {
        let intent = rsclient
            .idm_person_account_credential_update_intent(NOT_ADMIN_TEST_USERNAME, None)
            .await;
        intent.expect("Failed to create link").token
    };
    let revoke = |token: String| {
        let browser = &browser;
        async move { post(browser, REVOKE, None, &json!(token)).await }
    };

    // An unused link, and one that somebody has opened but not saved.
    for opened in [false, true] {
        let token = intent().await;
        let session = if opened {
            Some(exchange(&browser, &token).await.0)
        } else {
            None
        };
        let response = revoke(token.clone()).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_no_cache!(response);

        let response = post(&browser, EXCHANGE, None, &json!(token)).await;
        assert_error(response, StatusCode::UNAUTHORIZED, "sessionexpired").await;
        if let Some(session) = session {
            let request = json!([CURequest::Password(NEW_PASSWORD.to_string()), session]);
            post(&browser, "/v1/credential/_update", None, &request).await;
            let response = post(&browser, "/v1/credential/_commit", None, &json!(session)).await;
            assert_error(
                response,
                StatusCode::CONFLICT,
                "cu0006intenttokeninvalidated",
            )
            .await;
        }
        assert_error(
            revoke(token).await,
            StatusCode::NOT_FOUND,
            "nomatchingentries",
        )
        .await;
    }
    browser
        .cookie_login(NOT_ADMIN_TEST_USERNAME, NOT_ADMIN_TEST_PASSWORD)
        .await;

    // Revoking a link that was used must not look like a success.
    let token = intent().await;
    set_credentials(&browser, &token, NEW_PASSWORD).await;
    for token in [token, "unknown".to_string()] {
        assert_error(
            revoke(token).await,
            StatusCode::NOT_FOUND,
            "nomatchingentries",
        )
        .await;
    }

    let response = post(&browser, EXCHANGE, None, &json!("unknown")).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let error: Value = response.json().await.expect("Invalid error");
    assert!(error.get("wait").is_some());
}

#[kanidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_credential_update_errors(rsclient: &KanidmClient) {
    const KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJItJ5A8zTJIkQ6PpFSTMMEA0l32kobypCHLbAVKzLcy";
    const OTHER_KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPbmaQ+Pyd3sx079WsoL1Ve9j00cRG/SIEDoebzt//+k";

    create_person(rsclient).await;
    rsclient
        .idm_person_account_unix_extend(NOT_ADMIN_TEST_USERNAME, None, None)
        .await
        .expect("Failed to allow SSH keys");
    let browser = Browser::new(rsclient);
    let bearer = browser
        .cookie_login(NOT_ADMIN_TEST_USERNAME, NOT_ADMIN_TEST_PASSWORD)
        .await;
    recorded_sessions(&browser, &bearer, 1).await;
    let path = format!("/v1/person/{NOT_ADMIN_TEST_USERNAME}/_credential/_update");

    // This needs an elevated session.
    let response = browser.send(Method::GET, &path, Some(&bearer)).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let bearer = browser
        .cookie_reauth(&bearer, NOT_ADMIN_TEST_PASSWORD)
        .await;
    let response = browser.send(Method::GET, &path, Some(&bearer)).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_no_cache!(response);
    let (session, _): (CUSessionToken, CUStatus) =
        response.json().await.expect("Invalid credential session");
    let update = |request: Value| {
        let (browser, session) = (&browser, &session);
        async move {
            let body = json!([request, session]);
            post(browser, "/v1/credential/_update", None, &body).await
        }
    };
    let ssh_key = |label: &str, key: &str| json!({ "sshpublickey": [label, key] });

    assert_eq!(
        update(ssh_key("laptop", KEY)).await.status(),
        StatusCode::OK
    );
    for (request, status, error) in [
        (
            ssh_key("laptop", OTHER_KEY),
            StatusCode::CONFLICT,
            "duplicatelabel",
        ),
        (
            ssh_key("desktop", KEY),
            StatusCode::CONFLICT,
            "duplicatekey",
        ),
        (
            ssh_key("", OTHER_KEY),
            StatusCode::BAD_REQUEST,
            "invalidlabel",
        ),
        // There are no backup codes.
        (
            json!("backupcoderemove"),
            StatusCode::CONFLICT,
            "invalidstate",
        ),
    ] {
        assert_error(update(request).await, status, error).await;
    }

    let response = post(&browser, "/v1/credential/_cancel", None, &json!(session)).await;
    assert_eq!(response.status(), StatusCode::OK);

    // The session has ended.
    assert_error(
        update(json!("primaryremove")).await,
        StatusCode::CONFLICT,
        "invalidstate",
    )
    .await;
    for path in ["/v1/credential/_status", "/v1/credential/_commit"] {
        let response = post(&browser, path, None, &json!(session)).await;
        assert_error(response, StatusCode::CONFLICT, "invalidstate").await;
    }

    // Two pages that change the credentials at the same time. The second must not undo the first.
    let open = || async {
        let response = browser.send(Method::GET, &path, Some(&bearer)).await;
        let (session, _): (CUSessionToken, CUStatus) =
            response.json().await.expect("Invalid credential session");
        session
    };
    let (first, second) = (open().await, open().await);
    let save = |session: CUSessionToken, request: Value| {
        let browser = &browser;
        async move {
            let body = json!([request, session]);
            let response = post(browser, "/v1/credential/_update", None, &body).await;
            assert_eq!(response.status(), StatusCode::OK);
            post(browser, "/v1/credential/_commit", None, &json!(session)).await
        }
    };
    let response = save(first, ssh_key("laptop", KEY)).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_error(
        save(second, ssh_key("desktop", OTHER_KEY)).await,
        StatusCode::CONFLICT,
        "cu0011credentialschanged",
    )
    .await;
    let (_, status): (CUSessionToken, CUStatus) = browser
        .send(Method::GET, &path, Some(&bearer))
        .await
        .json()
        .await
        .expect("Invalid credential session");
    assert_eq!(status.sshkeys.keys().collect::<Vec<_>>(), ["laptop"]);
}

#[kanidmd_testkit::test]
async fn test_oauth2_client_image(rsclient: &KanidmClient) {
    create_person(rsclient).await;
    let browser = Browser::new(rsclient);
    let bearer = browser
        .cookie_login(NOT_ADMIN_TEST_USERNAME, NOT_ADMIN_TEST_PASSWORD)
        .await;
    let path = format!("/v1/oauth2/{TEST_INTEGRATION_RS_ID}/_image");
    let get = |cookie| browser.send(Method::GET, &path, cookie);

    rsclient
        .idm_oauth2_rs_basic_create(TEST_INTEGRATION_RS_ID, "App", TEST_INTEGRATION_RS_URL)
        .await
        .expect("Failed to create application");
    let contents =
        include_bytes!("../../../../server/lib/src/valueset/image/test_images/ok.svg").to_vec();
    let image = ImageValue::new("logo.svg".to_string(), ImageType::Svg, contents.clone());
    rsclient
        .idm_oauth2_rs_update_image(TEST_INTEGRATION_RS_ID, image)
        .await
        .expect("Failed to set image");

    // Only those who can use the application can see it.
    assert_eq!(get(None).await.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(get(Some(&bearer)).await.status(), StatusCode::NOT_FOUND);

    // Access to the application is not access to its image.
    let profile: Entry = serde_json::from_value(json!({
        "attrs": {
            "class": [
                "access_control_profile", "access_control_search",
                "access_control_receiver_group", "access_control_target_scope"
            ],
            "name": ["applications_without_images"],
            "description": ["Read the names of applications"],
            "acp_receiver_group": ["test_group"],
            "acp_targetscope": ["{\"eq\":[\"class\",\"oauth2_resource_server\"]}"],
            "acp_search_attr": ["class", "name", "uuid"],
        }
    }))
    .expect("Invalid access profile");
    rsclient
        .auth_simple_password(ADMIN_TEST_USER, ADMIN_TEST_PASSWORD)
        .await
        .expect("Failed to log in");
    rsclient
        .create(vec![profile])
        .await
        .expect("Failed to allow reading names");
    let application = format!("/v1/oauth2/{TEST_INTEGRATION_RS_ID}");
    let response = browser.send(Method::GET, &application, Some(&bearer)).await;
    let application: Value = response.json().await.expect("Invalid application");
    assert_eq!(
        application["attrs"]["name"],
        json!([TEST_INTEGRATION_RS_ID])
    );
    assert_eq!(get(Some(&bearer)).await.status(), StatusCode::NOT_FOUND);
    login_idm_admin(rsclient).await;

    rsclient
        .idm_oauth2_rs_update_scope_map(TEST_INTEGRATION_RS_ID, "test_group", vec!["openid"])
        .await
        .expect("Failed to set scopes");
    let response = get(Some(&bearer)).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["content-type"], "image/svg+xml");
    // It can't run scripts, or be a page of this site, if somebody opens its address.
    let policy = response.headers()["content-security-policy"]
        .to_str()
        .expect("Invalid policy");
    assert!(policy.contains("default-src 'none'") && policy.ends_with("; sandbox"));
    assert_eq!(response.bytes().await.expect("No image"), contents);
}
