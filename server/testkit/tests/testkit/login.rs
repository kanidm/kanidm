//! Tests of logins with a cookie through the JSON API, and of external login providers.

use crate::testkit::session::{
    assert_cookie_issued, assert_login_ended, assert_login_started, assert_session_cookies_cleared,
    assert_session_issued, cookie_pair, create_person, find_cookie, recorded_sessions, set_cookies,
    Browser, CROSS_SITE, SAME_ORIGIN,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use http_body_util::{BodyExt, Full};
use hyper::{
    body::{Bytes, Incoming},
    server::conn::http1,
    service::service_fn,
    Request,
};
use hyper_util::rt::TokioIo;
use kanidm_client::{ClientError, KanidmClient, StatusCode};
use kanidm_proto::{
    backup::BackupCompression,
    constants::KSESSIONID,
    internal::{CURegState, Filter, Modify, ModifyList, OperationError, COOKIE_LOGIN},
    v1::{
        AuthAllowed, AuthCredential, AuthIssueSession, AuthMech, AuthRequest, AuthResponse,
        AuthState, AuthStep, Entry,
    },
};
use kanidmd_core::config::{Configuration, OnlineBackup, ServerRole};
use kanidmd_lib::{credential::totp::Totp, prelude::duration_from_epoch_now};
use kanidmd_testkit::{
    assert_no_cache, create_user, login_put_admin_idm_admins, setup_account_passkey,
    setup_async_test, IDM_ADMIN_TEST_PASSWORD, IDM_ADMIN_TEST_USER, NOT_ADMIN_TEST_PASSWORD,
    NOT_ADMIN_TEST_USERNAME,
};
use reqwest::{header, Method, Response};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    convert::Infallible,
    sync::{Arc, Mutex},
};
use tokio::net::TcpListener;
use url::Url;
use webauthn_authenticator_rs::{softpasskey::SoftPasskey, WebauthnAuthenticator};

const PROVIDER_CLIENT_ID: &str = "kanidm";
const PROVIDER_SECRET: &str = "synthetic client secret";
const PROVIDER_SUBJECT: &str = "provider-subject";
pub(crate) const EXTERNAL_USER: &str = "external_user";
const FAILED_PATH: &str = "/ui/login/external-failed";

/// The steps of a login, sending only the cookies that the server set.
pub(crate) struct Login<'a> {
    browser: &'a Browser<'a>,
    /// Cookies that the browser has apart from the login cookie.
    other_cookies: String,
    pub(crate) cookie: String,
}

impl<'a> Login<'a> {
    /// Begin at `/v1/auth`.
    async fn begin(browser: &'a Browser<'a>, username: &str) -> (Self, Vec<AuthMech>) {
        Self::begin_to(browser, username, "", "").await
    }

    pub(crate) async fn begin_to(
        browser: &'a Browser<'a>,
        username: &str,
        query: &str,
        other_cookies: &str,
    ) -> (Self, Vec<AuthMech>) {
        let body = json!(AuthRequest {
            step: AuthStep::Init2 {
                username: username.to_string(),
                issue: AuthIssueSession::Cookie,
                privileged: false,
            }
        });
        let path = format!("/v1/auth{query}");
        let (login, state) = Self::start(browser, &path, body, other_cookies).await;
        let AuthState::Choose(mechs) = state else {
            panic!("Login did not begin: {state:?}");
        };
        (login, mechs)
    }

    async fn start(
        browser: &'a Browser<'a>,
        path: &str,
        body: Value,
        other_cookies: &str,
    ) -> (Self, AuthState) {
        let response = post(browser, path, other_cookies, &body).await;
        let cookies = set_cookies(&response);
        let cookie = assert_login_started(&cookies, AuthIssueSession::Cookie).to_string();
        let login = Login {
            browser,
            other_cookies: other_cookies.to_string(),
            cookie,
        };
        (login, state_of(response).await)
    }

    pub(crate) fn cookies(&self) -> String {
        format!("{}; {}", self.other_cookies, self.cookie)
    }

    async fn step(&self, step: AuthStep) -> (Vec<String>, AuthState) {
        let body = json!(AuthRequest { step });
        let cookies = self.cookies();
        let response = post(self.browser, &step_path(&cookies), &cookies, &body).await;
        (set_cookies(&response), state_of(response).await)
    }

    /// A step after which the login continues.
    async fn next(&self, step: AuthStep) -> AuthState {
        let (cookies, state) = self.step(step).await;
        assert!(cookies.is_empty());
        state
    }

    pub(crate) async fn begin_mech(&self, mech: AuthMech) -> AuthAllowed {
        only_allowed(self.next(AuthStep::Begin(mech)).await)
    }

    async fn next_cred(&self, cred: AuthCredential) -> AuthAllowed {
        only_allowed(self.next(AuthStep::Cred(cred)).await)
    }

    pub(crate) async fn succeed(&self, cred: AuthCredential) -> String {
        let (cookies, state) = self.step(AuthStep::Cred(cred)).await;
        assert_cookie_issued(&cookies, state)
    }

    async fn fail(&self, cred: AuthCredential) {
        let (cookies, state) = self.step(AuthStep::Cred(cred)).await;
        assert!(matches!(state, AuthState::Denied(_)), "{state:?}");
        assert_login_ended(&cookies);
    }

    /// Continue with the external provider, as far as its address.
    pub(crate) async fn external(&self) -> Url {
        match self.next(AuthStep::Begin(AuthMech::OAuth2Trust)).await {
            AuthState::External { location } => location,
            state => panic!("Not an external step: {state:?}"),
        }
    }
}

async fn post(browser: &Browser<'_>, path: &str, cookies: &str, body: &Value) -> Response {
    let response = browser
        .bare(Method::POST, path, Some(cookies))
        .header(SAME_ORIGIN.0, SAME_ORIGIN.1)
        .json(body)
        .send()
        .await
        .expect("Failed to send request");
    assert_eq!(response.status(), StatusCode::OK);
    assert_no_cache!(response);
    // The state of the login is only in the cookie.
    assert!(!response.headers().contains_key(KSESSIONID));
    response
}

async fn state_of(response: Response) -> AuthState {
    let response: AuthResponse = response.json().await.expect("Invalid auth response");
    response.state
}

fn only_allowed(state: AuthState) -> AuthAllowed {
    match state {
        AuthState::Continue(mut allowed) if allowed.len() == 1 => allowed.remove(0),
        state => panic!("Login did not continue: {state:?}"),
    }
}

pub(crate) fn password(value: &str) -> AuthCredential {
    AuthCredential::Password(value.to_string())
}

/// The content of a login cookie.
pub(crate) fn cookie_content(cookie: &str) -> Value {
    let (_, token) = cookie.split_once('=').expect("Invalid cookie");
    let content = token.split('.').nth(1).expect("Not a signed token");
    let content = URL_SAFE_NO_PAD.decode(content).expect("Invalid encoding");
    serde_json::from_slice(&content).expect("Invalid content")
}

/// The address for a step. It names the cookie-mode login that is in the cookies, if any.
pub(crate) fn step_path(cookies: &str) -> String {
    cookies
        .split("; ")
        .find(|cookie| {
            cookie
                .strip_prefix(COOKIE_LOGIN)
                .is_some_and(|rest| rest.starts_with('='))
        })
        .map(|cookie| cookie_content(cookie)["session_id"].clone())
        .map_or("/v1/auth".to_string(), |id| {
            format!("/v1/auth?sessionid={}", id.as_str().expect("Invalid ID"))
        })
}

fn current_totp(totp: &Totp) -> u32 {
    totp.do_totp_duration_from_epoch(&duration_from_epoch_now())
        .expect("Failed to calculate TOTP")
}

/// Give a person a password with TOTP and backup codes.
async fn setup_totp(rsclient: &KanidmClient, name: &str) -> (Totp, Vec<String>) {
    let intent = rsclient
        .idm_person_account_credential_update_intent(name, None)
        .await
        .expect("Failed to create intent");
    let client = rsclient.new_session().expect("Failed to create client");
    let (session, _) = client
        .idm_account_credential_update_exchange(intent.token)
        .await
        .expect("Failed to begin credential update");
    client
        .idm_account_credential_update_set_password(&session, NOT_ADMIN_TEST_PASSWORD)
        .await
        .expect("Failed to set password");
    let status = client
        .idm_account_credential_update_init_totp(&session)
        .await
        .expect("Failed to begin TOTP");
    let CURegState::TotpCheck(secret) = status.mfaregstate else {
        panic!("No TOTP secret");
    };
    let totp = Totp::try_from(secret).expect("Invalid TOTP");
    client
        .idm_account_credential_update_check_totp(&session, current_totp(&totp), "totp")
        .await
        .expect("Failed to set TOTP");
    let status = client
        .idm_account_credential_update_backup_codes_generate(&session)
        .await
        .expect("Failed to create backup codes");
    let CURegState::BackupCodes(codes) = status.mfaregstate else {
        panic!("No backup codes");
    };
    client
        .idm_account_credential_update_commit(&session)
        .await
        .expect("Failed to commit credentials");
    (totp, codes)
}

#[kanidmd_testkit::test]
async fn test_cookie_login_password(rsclient: &KanidmClient) {
    let browser = Browser::new(rsclient);
    create_person(rsclient).await;

    let (login, mechs) = Login::begin(&browser, NOT_ADMIN_TEST_USERNAME).await;
    assert_eq!(mechs, vec![AuthMech::Password]);

    // The browser can read this cookie, so it has only what the server needs to continue.
    let content = cookie_content(&login.cookie);
    let content = content.as_object().expect("Not an object");
    let keys: Vec<_> = content.keys().collect();
    assert_eq!(keys, ["created_at", "return_to", "session_id"]);
    assert_eq!(content["return_to"], "/ui/");
    let age = duration_from_epoch_now().as_secs()
        - content["created_at"].as_u64().expect("Not a timestamp");
    assert!(age < 60);

    let allowed = login.begin_mech(AuthMech::Password).await;
    assert_eq!(allowed, AuthAllowed::Password);
    let bearer = login.succeed(password(NOT_ADMIN_TEST_PASSWORD)).await;
    let session = browser.session(Some(&bearer)).await;
    assert_eq!(session["state"], "authenticated");

    // The cookie can't be used again.
    let step = json!({ "step": { "cred": { "password": NOT_ADMIN_TEST_PASSWORD } } });
    let refused = async |cookie: &str| {
        let response = browser
            .bare(Method::POST, &step_path(cookie), Some(cookie))
            .header(SAME_ORIGIN.0, SAME_ORIGIN.1)
            .json(&step)
            .send()
            .await
            .expect("Failed to send request");
        assert!(!response.status().is_success());
        assert!(!set_cookies(&response)
            .iter()
            .any(|cookie| cookie.starts_with("bearer=")));
    };
    refused(&login.cookie).await;

    // Nor can its value be used in place of the cookie of a login that issues a token, or with a
    // changed signature.
    let (login, _) = Login::begin(&browser, NOT_ADMIN_TEST_USERNAME).await;
    login.begin_mech(AuthMech::Password).await;
    let (_, value) = login.cookie.split_once('=').expect("Invalid cookie");
    refused(&format!("auth-session-id={value}")).await;
    let (unsigned, _) = value.rsplit_once('.').expect("Not a signed token");
    refused(&format!("{COOKIE_LOGIN}={unsigned}.AAAA")).await;

    login.fail(password("incorrect password")).await;
    refused(&login.cookie).await;
}

#[kanidmd_testkit::test]
async fn test_cookie_login_totp_and_backup_code(rsclient: &KanidmClient) {
    let browser = Browser::new(rsclient);
    login_put_admin_idm_admins(rsclient).await;

    // Each failure locks the credential for a short time, so each has its own person.
    let mut people = Vec::new();
    for name in ["person_a", "person_b", "person_c"] {
        create_user(rsclient, name, "test_group").await;
        people.push((name, setup_totp(rsclient, name).await));
    }
    let (name, (totp, codes)) = &people[0];

    // TOTP
    let (login, mechs) = Login::begin(&browser, name).await;
    assert!(mechs.contains(&AuthMech::PasswordTotp));
    assert!(mechs.contains(&AuthMech::PasswordBackupCode));
    let allowed = login.begin_mech(AuthMech::PasswordTotp).await;
    assert_eq!(allowed, AuthAllowed::Totp);
    let allowed = login
        .next_cred(AuthCredential::Totp(current_totp(totp)))
        .await;
    assert_eq!(allowed, AuthAllowed::Password);
    login.succeed(password(NOT_ADMIN_TEST_PASSWORD)).await;

    // Backup code
    let code = AuthCredential::BackupCode(codes[0].clone());
    let (login, _) = Login::begin(&browser, name).await;
    let allowed = login.begin_mech(AuthMech::PasswordBackupCode).await;
    assert_eq!(allowed, AuthAllowed::BackupCode);
    assert_eq!(login.next_cred(code).await, AuthAllowed::Password);
    login.succeed(password(NOT_ADMIN_TEST_PASSWORD)).await;

    // The password fails after a correct TOTP.
    let (login, _) = Login::begin(&browser, name).await;
    login.begin_mech(AuthMech::PasswordTotp).await;
    login
        .next_cred(AuthCredential::Totp(current_totp(totp)))
        .await;
    login.fail(password("incorrect password")).await;

    let (name, _) = &people[1];
    let (login, _) = Login::begin(&browser, name).await;
    login.begin_mech(AuthMech::PasswordTotp).await;
    login.fail(AuthCredential::Totp(0)).await;

    let (name, _) = &people[2];
    let (login, _) = Login::begin(&browser, name).await;
    login.begin_mech(AuthMech::PasswordBackupCode).await;
    login
        .fail(AuthCredential::BackupCode("incorrect".to_string()))
        .await;
}

fn sign_challenge(
    rsclient: &KanidmClient,
    passkey: &mut SoftPasskey,
    allowed: AuthAllowed,
) -> Box<webauthn_authenticator_rs::prelude::PublicKeyCredential> {
    let (AuthAllowed::Passkey(challenge) | AuthAllowed::SecurityKey(challenge)) = allowed else {
        panic!("Not a challenge");
    };
    passkey
        .do_authentication(rsclient.get_origin().clone(), challenge)
        .map(Box::new)
        .expect("Failed to sign challenge")
}

#[kanidmd_testkit::test]
async fn test_cookie_login_passkey(rsclient: &KanidmClient) {
    let browser = Browser::new(rsclient);
    login_put_admin_idm_admins(rsclient).await;
    create_user(rsclient, NOT_ADMIN_TEST_USERNAME, "test_group").await;
    let mut passkey = setup_account_passkey(rsclient, NOT_ADMIN_TEST_USERNAME).await;

    let (login, mechs) = Login::begin(&browser, NOT_ADMIN_TEST_USERNAME).await;
    assert_eq!(mechs, vec![AuthMech::Passkey]);
    let allowed = login.begin_mech(AuthMech::Passkey).await;
    let answer = sign_challenge(rsclient, &mut passkey, allowed);
    login.succeed(AuthCredential::Passkey(answer.clone())).await;

    // The answer to another challenge is refused.
    let (login, _) = Login::begin(&browser, NOT_ADMIN_TEST_USERNAME).await;
    login.begin_mech(AuthMech::Passkey).await;
    login.fail(AuthCredential::Passkey(answer)).await;
}

/// New security keys can no longer be registered, but existing ones continue to work. This turns a
/// passkey into a security key in a backup, as they have the same content.
#[tokio::test]
async fn test_cookie_login_security_key() {
    let dir = tempfile::tempdir().expect("Failed to create directory");
    let backup = dir.path().join("backup.json");
    let config = |name: &str| {
        let mut config = Configuration::new_for_test();
        config.db_path = Some(dir.path().join(name));
        config
    };

    let mut env = setup_async_test(config("first.db")).await;
    create_person(&env.rsclient).await;
    let mut passkey = setup_account_passkey(&env.rsclient, NOT_ADMIN_TEST_USERNAME).await;
    env.core_handle.shutdown().await;

    let origin = env.rsclient.get_origin().clone();
    let mut first = config("first.db");
    first.online_backup = Some(OnlineBackup {
        compression: BackupCompression::NoCompression,
        ..Default::default()
    });
    kanidmd_core::backup_server_core(&first, Some(&backup));
    let content = std::fs::read(&backup).expect("Failed to read backup");
    let mut content: Value = serde_json::from_slice(&content).expect("Invalid backup");
    let moved = passkey_to_security_key(&mut content);
    assert_eq!(moved, 1);
    std::fs::write(&backup, content.to_string()).expect("Failed to write backup");

    let mut second = config("second.db");
    second.domain = "localhost".to_string();
    second.origin = origin;
    kanidmd_core::restore_server_core(&second, &backup)
        .await
        .unwrap();
    let mut env = setup_async_test(second).await;
    let rsclient = &env.rsclient;
    let browser = Browser::new(rsclient);

    let mut answers = Vec::new();
    for _ in 0..2 {
        let (login, mechs) = Login::begin(&browser, NOT_ADMIN_TEST_USERNAME).await;
        assert_eq!(mechs, vec![AuthMech::PasswordSecurityKey]);
        let allowed = login.begin_mech(AuthMech::PasswordSecurityKey).await;
        assert!(matches!(allowed, AuthAllowed::SecurityKey(_)));
        let answer = sign_challenge(rsclient, &mut passkey, allowed);
        answers.push((login, answer));
    }

    let (login, answer) = answers.remove(1);
    let cred = AuthCredential::SecurityKey(answer.clone());
    assert_eq!(login.next_cred(cred).await, AuthAllowed::Password);
    login.succeed(password(NOT_ADMIN_TEST_PASSWORD)).await;

    // The answer to another challenge is refused.
    let (login, _) = answers.remove(0);
    login.fail(AuthCredential::SecurityKey(answer)).await;

    env.core_handle.shutdown().await;
}

/// Move the passkey of each person in a backup to their password. Returns the number of people.
fn passkey_to_security_key(backup: &mut Value) -> usize {
    let mut moved = 0;
    for entry in backup["entries"].as_array_mut().expect("No entries") {
        let Some(attrs) = entry.pointer_mut("/ent/V3/attrs") else {
            continue;
        };
        let attrs = attrs.as_object_mut().expect("Invalid entry");
        let Some(passkeys) = attrs.remove("passkeys") else {
            continue;
        };
        let mut passkey = passkeys["PK"][0]["V4"].clone();
        // Security keys do not have to verify the user, as the password is the other factor.
        passkey["k"]["cred"]["user_verified"] = json!(false);
        passkey["k"]["cred"]["registration_policy"] = json!("preferred");
        let password = &mut attrs["primary_credential"]["CR"][0]["d"];
        password["type_"] = json!("V2PwMfa");
        password["webauthn"] = json!([[passkey["t"], passkey["k"]]]);
        moved += 1;
    }
    moved
}

#[kanidmd_testkit::test]
async fn test_cookie_reauth(rsclient: &KanidmClient) {
    let browser = Browser::new(rsclient);
    create_person(rsclient).await;
    let bearer = browser
        .cookie_login(NOT_ADMIN_TEST_USERNAME, NOT_ADMIN_TEST_PASSWORD)
        .await;
    recorded_sessions(&browser, &bearer, 1).await;
    let privilege = async |bearer: &str| {
        let session = browser.session(Some(bearer)).await;
        session["privilege"]["state"].clone()
    };
    assert_eq!(privilege(&bearer).await, "reauth_required");

    // Confirming the credentials does not elevate the session.
    let verified = browser
        .cookie_reauth_with("/v1/reauth/_verify", &bearer, NOT_ADMIN_TEST_PASSWORD)
        .await;
    assert_eq!(privilege(&verified).await, "reauth_required");
    let change = async |bearer: &str| {
        browser
            .bare(
                Method::POST,
                &format!("/v1/person/{NOT_ADMIN_TEST_USERNAME}/_ssh_pubkeys"),
                Some(bearer),
            )
            .header(SAME_ORIGIN.0, SAME_ORIGIN.1)
            .json(&json!(["test", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAeGW1P6Pc2rPq0XqbRaDKBcXZUPRklo0L1EyR30CwoP test"]))
            .send()
            .await
            .expect("Failed to send request")
            .status()
    };
    assert_eq!(change(&verified).await, StatusCode::FORBIDDEN);

    let elevated = browser
        .cookie_reauth(&verified, NOT_ADMIN_TEST_PASSWORD)
        .await;
    assert_eq!(privilege(&elevated).await, "active");
    assert_eq!(change(&elevated).await, StatusCode::OK);

    // This is so even if the session was elevated before.
    let verified = browser
        .cookie_reauth_with("/v1/reauth/_verify", &elevated, NOT_ADMIN_TEST_PASSWORD)
        .await;
    assert_eq!(privilege(&verified).await, "reauth_required");

    // It is the same session throughout.
    assert_eq!(recorded_sessions(&browser, &verified, 1).await.len(), 1);

    // Neither begins without a session, or for another site.
    for path in ["/v1/reauth", "/v1/reauth/_verify"] {
        for (cookie, site, status) in [
            (None, SAME_ORIGIN, StatusCode::UNAUTHORIZED),
            (Some(&bearer), CROSS_SITE, StatusCode::FORBIDDEN),
        ] {
            let response = browser
                .bare(Method::POST, path, cookie.map(String::as_str))
                .header(site.0, site.1)
                .json(&AuthIssueSession::Cookie)
                .send()
                .await
                .expect("Failed to send request");
            assert_eq!(response.status(), status);
            assert!(set_cookies(&response).is_empty());
        }
    }

    // A failure ends the reauthentication but not the session.
    for path in ["/v1/reauth", "/v1/reauth/_verify"] {
        let body = json!(AuthIssueSession::Cookie);
        let (login, state) = Login::start(&browser, path, body, &elevated).await;
        assert_eq!(only_allowed(state), AuthAllowed::Password);
        login.fail(password("incorrect password")).await;
        assert_eq!(privilege(&elevated).await, "active");
        // The credential is locked for a short time.
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    }

    // Token mode of the new endpoint has the token in its body, and its existing cookie.
    let (_, token) = elevated.split_once('=').expect("Invalid cookie");
    let response = browser
        .bare(Method::POST, "/v1/reauth/_verify", None)
        .bearer_auth(token)
        .json(&AuthIssueSession::Token)
        .send()
        .await
        .expect("Failed to send request");
    assert_eq!(response.status(), StatusCode::OK);
    assert!(response.headers().contains_key(KSESSIONID));
    let cookies = set_cookies(&response);
    let cookie = assert_login_started(&cookies, AuthIssueSession::Token);
    let cred = AuthStep::Cred(password(NOT_ADMIN_TEST_PASSWORD));
    let (cookies, state) = browser.auth_step(cred, Some(cookie)).await;
    assert!(cookies.is_empty());
    let AuthState::Success(token) = state else {
        panic!("Not verified: {state:?}");
    };
    assert_eq!(
        privilege(&format!("bearer={token}")).await,
        "reauth_required"
    );
}

/// The two types of login have different cookies, and one must not continue the other.
#[kanidmd_testkit::test]
async fn test_login_modes_are_separate(rsclient: &KanidmClient) {
    let browser = Browser::new(rsclient);
    let begin = |issue| AuthStep::Init2 {
        username: IDM_ADMIN_TEST_USER.to_string(),
        issue,
        privileged: false,
    };
    let (login, _) = Login::begin(&browser, IDM_ADMIN_TEST_USER).await;

    // Beginning a login that issues a token abandons the other.
    let (cookies, _) = browser
        .auth_step(begin(AuthIssueSession::Token), Some(&login.cookie))
        .await;
    assert_eq!(cookies.len(), 2);
    crate::testkit::session::assert_removed(find_cookie(&cookies, COOKIE_LOGIN));
    let token_cookie = cookie_pair(find_cookie(&cookies, "auth-session-id"));

    // While both are present, the cookie mode login has its own state.
    let (cookies, _) = browser
        .auth_step(begin(AuthIssueSession::Cookie), Some(token_cookie))
        .await;
    let login_cookie = assert_login_started(&cookies, AuthIssueSession::Cookie);
    let both = format!("{token_cookie}; {login_cookie}");
    let begin_password = || AuthStep::Begin(AuthMech::Password);
    let cred = || AuthStep::Cred(password(IDM_ADMIN_TEST_PASSWORD));
    browser.auth_step(begin_password(), Some(&both)).await;
    let (cookies, state) = browser.auth_step(cred(), Some(&both)).await;
    assert_cookie_issued(&cookies, state);

    // The other login was not affected.
    browser
        .auth_step(begin_password(), Some(token_cookie))
        .await;
    let (cookies, state) = browser.auth_step(cred(), Some(token_cookie)).await;
    assert!(cookies.is_empty());
    assert!(matches!(state, AuthState::Success(token) if !token.is_empty()));
}

/// Tabs share the cookie. A step of a login that was replaced in another tab must not reach the new
/// one, where it could be a failed credential of another account.
#[kanidmd_testkit::test]
async fn test_login_replaced_in_another_tab(rsclient: &KanidmClient) {
    let browser = Browser::new(rsclient);
    create_person(rsclient).await;
    let (replaced, _) = Login::begin(&browser, NOT_ADMIN_TEST_USERNAME).await;
    replaced.begin_mech(AuthMech::Password).await;
    let (login, _) = Login::begin(&browser, IDM_ADMIN_TEST_USER).await;
    login.begin_mech(AuthMech::Password).await;
    let begin_token = AuthStep::Init2 {
        username: IDM_ADMIN_TEST_USER.to_string(),
        issue: AuthIssueSession::Token,
        privileged: false,
    };
    let (token_cookies, _) = browser.auth_step(begin_token, None).await;
    let token_cookie = cookie_pair(find_cookie(&token_cookies, "auth-session-id"));

    let body = json!(AuthRequest {
        step: AuthStep::Cred(password(NOT_ADMIN_TEST_PASSWORD))
    });
    let replaced_path = step_path(&replaced.cookies());
    for (path, cookies) in [
        (replaced_path.as_str(), login.cookies()),
        // A step has to name its login.
        ("/v1/auth", login.cookies()),
        // Nor does it continue a login that issues a token.
        (replaced_path.as_str(), token_cookie.to_string()),
        (replaced_path.as_str(), String::new()),
    ] {
        let response = browser
            .bare(Method::POST, path, Some(&cookies))
            .header(SAME_ORIGIN.0, SAME_ORIGIN.1)
            .json(&body)
            .send()
            .await
            .expect("Failed to send request");
        assert!(!response.status().is_success());
        assert!(set_cookies(&response).is_empty());
        let error: Value = response.json().await.expect("Invalid error");
        assert_eq!(error, "invalidsessionstate");
    }

    // The new login was not affected.
    login.succeed(password(IDM_ADMIN_TEST_PASSWORD)).await;
}

#[kanidmd_testkit::test]
async fn test_return_destination(rsclient: &KanidmClient) {
    let browser = Browser::new(rsclient);
    create_person(rsclient).await;
    let bearer = browser
        .cookie_login(NOT_ADMIN_TEST_USERNAME, NOT_ADMIN_TEST_PASSWORD)
        .await;
    recorded_sessions(&browser, &bearer, 1).await;

    let begin = async |path: &str, body: &Value, query: &[(&str, &str)]| {
        browser
            .bare(Method::POST, path, Some(&bearer))
            .header(SAME_ORIGIN.0, SAME_ORIGIN.1)
            .query(query)
            .json(body)
            .send()
            .await
            .expect("Failed to send request")
    };
    let stored = |response: &Response| {
        assert_eq!(response.status(), StatusCode::OK);
        let cookies = set_cookies(response);
        let cookie = assert_login_started(&cookies, AuthIssueSession::Cookie);
        cookie_content(cookie)["return_to"].clone()
    };
    let init = json!({
        "step": { "init2": { "username": NOT_ADMIN_TEST_USERNAME, "issue": "cookie" } }
    });

    for invalid in [
        "",
        "/",
        "/v1/logout",
        "https://example.com/ui/",
        "//example.com/ui/",
        "/\\example.com/ui/",
        "/ui/../v1/logout",
        "/ui/%2e%2e/v1/logout",
        "/ui/a\r\nb",
    ] {
        let response = begin("/v1/auth", &init, &[("return_to", invalid)]).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{invalid}");
        assert!(set_cookies(&response).is_empty());
    }
    let repeated = [("return_to", "/ui/a"), ("return_to", "/ui/b")];
    let response = begin("/v1/auth", &init, &repeated).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    let response = begin("/v1/auth", &init, &[]).await;
    assert_eq!(stored(&response), "/ui/");
    let valid = [("return_to", "/ui/a?b=%20c")];
    let response = begin("/v1/auth", &init, &valid).await;
    assert_eq!(stored(&response), "/ui/a?b=%20c");

    // A reauthentication never leaves the web client, so it has no destination.
    for path in ["/v1/reauth", "/v1/reauth/_verify"] {
        let response = begin(path, &json!("cookie"), &valid).await;
        assert_eq!(stored(&response), "/ui/");
    }
}

/// How the fake provider answers.
#[derive(Clone)]
struct ProviderAnswers {
    token_status: StatusCode,
    introspection: Value,
}

impl Default for ProviderAnswers {
    fn default() -> Self {
        ProviderAnswers {
            token_status: StatusCode::OK,
            introspection: introspection(true, PROVIDER_SUBJECT),
        }
    }
}

fn introspection(active: bool, subject: &str) -> Value {
    json!({
        "active": active,
        "scope": "openid",
        "sub": subject,
        "jti": "5a0c1f0e-6d5c-4c0f-9d0b-3f6f0f2f7a11",
    })
}

#[derive(Default)]
struct ProviderState {
    answers: ProviderAnswers,
    /// The path and form of each request.
    requests: Vec<(String, BTreeMap<String, String>)>,
}

/// A local OAuth2 provider, which has only the endpoints that the server calls.
pub(crate) struct Provider {
    origin: String,
    state: Arc<Mutex<ProviderState>>,
}

impl Provider {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("Failed to bind provider");
        let address = listener.local_addr().expect("No address");
        let state = Arc::new(Mutex::new(ProviderState::default()));

        let provider = Provider {
            origin: format!("http://{address}"),
            state: state.clone(),
        };
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let state = state.clone();
                tokio::spawn(http1::Builder::new().serve_connection(
                    TokioIo::new(stream),
                    service_fn(move |request| Self::respond(state.clone(), request)),
                ));
            }
        });
        provider
    }

    async fn respond(
        state: Arc<Mutex<ProviderState>>,
        request: Request<Incoming>,
    ) -> Result<hyper::Response<Full<Bytes>>, Infallible> {
        let path = request.uri().path().to_string();
        assert!(request.headers().contains_key(header::AUTHORIZATION));
        let body = request.into_body().collect().await.expect("No body");
        let form = url::form_urlencoded::parse(&body.to_bytes())
            .into_owned()
            .collect();

        let mut state = state.lock().expect("Provider failed");
        state.requests.push((path.clone(), form));
        let (status, body) = match path.as_str() {
            "/token" => (
                state.answers.token_status,
                json!({
                    "access_token": "provider access token",
                    "token_type": "Bearer",
                    "expires_in": 300,
                    "scope": "openid",
                }),
            ),
            "/introspect" => (StatusCode::OK, state.answers.introspection.clone()),
            _ => (StatusCode::NOT_FOUND, Value::Null),
        };
        Ok(hyper::Response::builder()
            .status(status)
            .header(header::CONTENT_TYPE, "application/json")
            // Only used with the status of a redirect.
            .header(header::LOCATION, "/moved")
            .body(Full::from(body.to_string()))
            .expect("Invalid response"))
    }

    fn set_answers(&self, answers: ProviderAnswers) {
        self.state.lock().expect("Provider failed").answers = answers;
    }

    fn take_requests(&self) -> Vec<(String, BTreeMap<String, String>)> {
        std::mem::take(&mut self.state.lock().expect("Provider failed").requests)
    }

    /// Configure the server to use this provider, with a person who logs in through it.
    pub(crate) async fn setup(rsclient: &KanidmClient) -> Self {
        let provider = Self::start().await;
        login_put_admin_idm_admins(rsclient).await;
        create_user(rsclient, EXTERNAL_USER, "test_group").await;

        let attrs = [
            ("class", vec!["oauth2_client"]),
            ("name", vec!["test_provider"]),
            ("oauth2_client_id", vec![PROVIDER_CLIENT_ID]),
            ("oauth2_client_secret", vec![PROVIDER_SECRET]),
            ("oauth2_request_scopes", vec!["openid"]),
        ]
        .into_iter()
        .map(|(name, values)| {
            let values = values.into_iter().map(str::to_string).collect();
            (name.to_string(), values)
        })
        .chain(
            [
                ("oauth2_authorisation_endpoint", "authorise"),
                ("oauth2_token_endpoint", "token"),
                ("oauth2_token_introspect_endpoint", "introspect"),
            ]
            .into_iter()
            .map(|(name, path)| {
                let url = format!("{}/{path}", provider.origin);
                (name.to_string(), vec![url])
            }),
        )
        .collect();
        rsclient
            .create(vec![Entry { attrs }])
            .await
            .expect("Failed to create provider");

        let present = |attr: &str, value: &str| Modify::Present(attr.into(), value.into());
        rsclient
            .modify(
                Filter::Eq("name".to_string(), EXTERNAL_USER.to_string()),
                ModifyList::new_list(vec![
                    present("class", "oauth2_account"),
                    present("oauth2_account_provider", "test_provider"),
                    present("oauth2_account_unique_user_id", EXTERNAL_USER),
                    present("oauth2_account_unique_user_sub", PROVIDER_SUBJECT),
                ]),
            )
            .await
            .expect("Failed to link person");
        provider
    }
}

/// Open an address as the browser does when the provider redirects it.
pub(crate) async fn navigate(browser: &Browser<'_>, path: &str, cookies: &str) -> Response {
    let response = browser
        .bare(Method::GET, path, Some(cookies))
        .header(CROSS_SITE.0, CROSS_SITE.1)
        .header("sec-fetch-mode", "navigate")
        .send()
        .await
        .expect("Failed to send request");
    assert_no_cache!(response);
    response
}

/// The callback of the provider for an authorisation request.
pub(crate) fn callback(location: &Url, code: &str) -> String {
    format!(
        "/oauth2/callback?code={code}&state={}",
        query(location, "state")
    )
}

pub(crate) fn query(location: &Url, name: &str) -> String {
    let mut values = location.query_pairs().filter(|(key, _)| key == name);
    let (_, value) = values.next().expect("Missing parameter");
    assert!(values.next().is_none());
    value.to_string()
}

pub(crate) fn location(response: &Response) -> &str {
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    response.headers()[header::LOCATION]
        .to_str()
        .expect("Invalid location")
}

/// Check a failed callback. The browser may have a session, which must not change.
fn assert_external_failed(response: &Response) {
    let opid = response.headers()["x-kanidm-opid"]
        .to_str()
        .expect("Invalid operation ID");
    assert_eq!(location(response), format!("{FAILED_PATH}?opid={opid}"));
    assert_login_ended(&set_cookies(response));
}

#[kanidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_external_login(rsclient: &KanidmClient) {
    let browser = Browser::new(rsclient);
    let provider = Provider::setup(rsclient).await;
    let callback_url = rsclient.make_url("/oauth2/callback").to_string();

    for (start, end) in [("", "/ui/"), ("?return_to=/ui/a%3Fb=c", "/ui/a?b=c")] {
        let (login, mechs) = Login::begin_to(&browser, EXTERNAL_USER, start, "").await;
        assert_eq!(mechs, vec![AuthMech::OAuth2Trust]);
        let external = login.external().await;
        assert_eq!(external.origin().ascii_serialization(), provider.origin);
        assert_eq!(external.path(), "/authorise");
        assert_eq!(query(&external, "client_id"), PROVIDER_CLIENT_ID);
        assert_eq!(query(&external, "redirect_uri"), callback_url);
        assert_eq!(query(&external, "code_challenge_method"), "S256");
        assert!(provider.take_requests().is_empty());

        let response = navigate(&browser, &callback(&external, "code1"), &login.cookies()).await;
        assert_eq!(location(&response), end);
        let bearer = assert_session_issued(&set_cookies(&response));
        let session = browser.session(Some(&bearer)).await;
        assert_eq!(session["spn"], format!("{EXTERNAL_USER}@localhost"));

        // The address in the exchange is the one of the authorisation request.
        let requests = provider.take_requests();
        assert_eq!(requests.len(), 2);
        let (path, form) = &requests[0];
        assert_eq!(path, "/token");
        assert_eq!(form["code"], "code1");
        assert_eq!(form["redirect_uri"], callback_url);
        assert!(!form["code_verifier"].is_empty());
        assert_eq!(requests[1].0, "/introspect");

        // The same callback has no further effect.
        for cookies in [login.cookies(), bearer.clone(), String::new()] {
            let response = navigate(&browser, &callback(&external, "code1"), &cookies).await;
            assert_external_failed(&response);
        }
        assert!(provider.take_requests().is_empty());
        let session = browser.session(Some(&bearer)).await;
        assert_eq!(session["state"], "authenticated");
    }
}

/// External providers are only for logging in. Their sessions can't be elevated.
#[kanidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_external_login_is_read_only(rsclient: &KanidmClient) {
    let browser = Browser::new(rsclient);
    let provider = Provider::setup(rsclient).await;
    let (login, _) = Login::begin(&browser, EXTERNAL_USER).await;
    let external = login.external().await;
    let path = callback(&external, "code1");
    let response = navigate(&browser, &path, &login.cookies()).await;
    let bearer = assert_session_issued(&set_cookies(&response));
    provider.take_requests();

    let read_only = json!({ "state": "read_only" });
    let session = browser.session(Some(&bearer)).await;
    assert_eq!(session["state"], "authenticated");
    assert_eq!(session["privilege"], read_only);

    for path in ["/v1/reauth", "/v1/reauth/_verify"] {
        for issue in [AuthIssueSession::Cookie, AuthIssueSession::Token] {
            // Until the session is recorded, this fails for that reason instead.
            let mut error = Value::Null;
            for _ in 0..50 {
                let response = browser
                    .bare(Method::POST, path, Some(&bearer))
                    .header(SAME_ORIGIN.0, SAME_ORIGIN.1)
                    .json(&issue)
                    .send()
                    .await
                    .expect("Failed to send request");
                assert!(!response.status().is_success());
                assert!(set_cookies(&response).is_empty());
                error = response.json().await.expect("Invalid error");
                if error == "sessionmaynotreauth" {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
            assert_eq!(error, "sessionmaynotreauth");
        }
    }

    // The session is as it was, and the provider was not involved.
    assert_eq!(browser.session(Some(&bearer)).await["privilege"], read_only);
    assert!(provider.take_requests().is_empty());
}

#[kanidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_external_login_failures(rsclient: &KanidmClient) {
    let browser = Browser::new(rsclient);
    let provider = Provider::setup(rsclient).await;
    // The browser already has a session.
    let bearer = browser
        .cookie_login(IDM_ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD)
        .await;
    let begin = async || {
        let (login, _) = Login::begin_to(&browser, EXTERNAL_USER, "", &bearer).await;
        let external = login.external().await;
        (login, external)
    };

    // The provider returns an error, or a response that is not valid.
    for response in [
        "error=access_denied&error_description=Provider+text&state=STATE",
        "error=access_denied&code=code1&state=STATE",
        "error=%3Cscript%3E%0a",
        "",
        "state=STATE",
        "code=code1",
        "code=code1&state=",
        "code=code1&state=incorrect",
        "code=code1&state=STATE&state=incorrect",
        "code=code1&code=code2&state=STATE",
    ] {
        let (login, external) = begin().await;
        let response = response.replace("STATE", &query(&external, "state"));
        let path = format!("/oauth2/callback?{response}");
        let response = navigate(&browser, &path, &login.cookies()).await;
        assert_external_failed(&response);
        assert!(provider.take_requests().is_empty(), "{path}");
    }

    // The exchange fails.
    for (answers, requests) in [
        (
            ProviderAnswers {
                token_status: StatusCode::BAD_REQUEST,
                ..Default::default()
            },
            1,
        ),
        // This server does not send the code to another address.
        (
            ProviderAnswers {
                token_status: StatusCode::TEMPORARY_REDIRECT,
                ..Default::default()
            },
            1,
        ),
        (
            ProviderAnswers {
                introspection: introspection(false, PROVIDER_SUBJECT),
                ..Default::default()
            },
            2,
        ),
        (
            ProviderAnswers {
                introspection: introspection(true, "someone else"),
                ..Default::default()
            },
            2,
        ),
        (
            ProviderAnswers {
                introspection: json!("invalid"),
                ..Default::default()
            },
            2,
        ),
    ] {
        provider.set_answers(answers);
        let (login, external) = begin().await;
        let path = callback(&external, "code1");
        let response = navigate(&browser, &path, &login.cookies()).await;
        assert_external_failed(&response);
        assert_eq!(provider.take_requests().len(), requests);

        // The login can't be completed later.
        provider.set_answers(ProviderAnswers::default());
        let response = navigate(&browser, &path, &login.cookies()).await;
        assert_external_failed(&response);
        assert!(provider.take_requests().is_empty());
    }

    // The callback has no effect without the cookie, which also has to be valid.
    let (login, external) = begin().await;
    let path = callback(&external, "code1");
    let (_, value) = login.cookie.split_once('=').expect("Invalid cookie");
    let (unsigned, _) = value.rsplit_once('.').expect("Not a signed token");
    for cookies in [
        String::new(),
        bearer.clone(),
        format!("{COOKIE_LOGIN}={unsigned}.AAAA"),
        format!("{COOKIE_LOGIN}=invalid"),
        format!("auth-session-id={value}"),
    ] {
        let response = navigate(&browser, &path, &cookies).await;
        assert_external_failed(&response);
    }
    assert!(provider.take_requests().is_empty());
    // This did not affect the login itself.
    let response = navigate(&browser, &path, &login.cookies()).await;
    assert_session_issued(&set_cookies(&response));

    assert_eq!(
        browser.session(Some(&bearer)).await["spn"],
        format!("{IDM_ADMIN_TEST_USER}@localhost")
    );
}

/// Another person must not be able to log a browser in to their own account, by sending it the
/// callback of a login that they began.
#[kanidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_external_login_swapped(rsclient: &KanidmClient) {
    let browser = Browser::new(rsclient);
    let provider = Provider::setup(rsclient).await;

    let (attacker, attacker_external) = {
        let (login, _) = Login::begin(&browser, EXTERNAL_USER).await;
        let external = login.external().await;
        (login, external)
    };
    let path = callback(&attacker_external, "attacker");

    // The browser has no login in progress.
    assert_external_failed(&navigate(&browser, &path, "").await);

    // The browser is waiting for the provider.
    let (login, _) = Login::begin(&browser, EXTERNAL_USER).await;
    let external = login.external().await;
    assert_ne!(
        query(&external, "state"),
        query(&attacker_external, "state")
    );
    assert_external_failed(&navigate(&browser, &path, &login.cookies()).await);

    // The browser is waiting for the choice of a method.
    let (login, _) = Login::begin(&browser, EXTERNAL_USER).await;
    assert_external_failed(&navigate(&browser, &path, &login.cookies()).await);

    assert!(provider.take_requests().is_empty());

    // The browser is waiting for a password. This does not count as an incorrect one.
    let (login, _) = Login::begin(&browser, IDM_ADMIN_TEST_USER).await;
    login.begin_mech(AuthMech::Password).await;
    assert_external_failed(&navigate(&browser, &path, &login.cookies()).await);
    login.succeed(password(IDM_ADMIN_TEST_PASSWORD)).await;

    // The provider was never asked, and the first login is still valid where it began.
    assert!(provider.take_requests().is_empty());
    let response = navigate(&browser, &path, &attacker.cookies()).await;
    assert_session_issued(&set_cookies(&response));
}

#[kanidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_logout_during_login(rsclient: &KanidmClient) {
    let browser = Browser::new(rsclient);
    let provider = Provider::setup(rsclient).await;
    let (login, _) = Login::begin(&browser, EXTERNAL_USER).await;
    let external = login.external().await;

    // For example, in another tab.
    let response = browser
        .send(Method::POST, "/v1/logout", Some(&login.cookies()))
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_session_cookies_cleared(&response);

    // The browser no longer has the cookie.
    let response = navigate(&browser, &callback(&external, "code1"), "").await;
    assert_external_failed(&response);
    assert!(provider.take_requests().is_empty());
}

/// Logins that issue a token do not receive the address of the provider.
#[kanidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_external_login_token_mode(rsclient: &KanidmClient) {
    let browser = Browser::new(rsclient);
    let provider = Provider::setup(rsclient).await;

    for issue in [Some("token"), None] {
        let step = match issue {
            Some(issue) => json!({ "init2": { "username": EXTERNAL_USER, "issue": issue } }),
            None => json!({ "init": EXTERNAL_USER }),
        };
        let response = browser
            .bare(Method::POST, "/v1/auth", None)
            .json(&json!({ "step": step }))
            .send()
            .await
            .expect("Failed to send request");
        assert_eq!(response.status(), StatusCode::OK);
        let cookies = set_cookies(&response);
        let cookie = assert_login_started(&cookies, AuthIssueSession::Token);
        let begin = AuthStep::Begin(AuthMech::OAuth2Trust);
        let (cookies, state) = browser.auth_step(begin, Some(cookie)).await;
        assert!(cookies.is_empty());
        assert!(matches!(state, AuthState::Denied(_)));
    }

    // Including through kanidm_client, which the CLI uses.
    let client = rsclient.new_session().expect("Failed to create client");
    let mechs = client
        .auth_step_init(EXTERNAL_USER)
        .await
        .expect("Failed to begin");
    assert!(mechs.contains(&AuthMech::OAuth2Trust));
    client
        .auth_step_begin(AuthMech::OAuth2Trust)
        .await
        .expect_err("Login must be denied");
    assert!(provider.take_requests().is_empty());
}

/// A server without a web UI has nowhere to return the user to.
#[kanidmd_testkit::test(role = ServerRole::WriteReplicaNoUI)]
async fn test_callback_without_web_ui(rsclient: &KanidmClient) {
    let browser = Browser::new(rsclient);
    let response = browser
        .send(Method::GET, "/oauth2/callback?code=a&state=b", None)
        .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

/// The address only finds the account. Nothing before the end of the login says whose it is.
#[kanidmd_testkit::test]
async fn test_login_with_email_address(rsclient: &KanidmClient) {
    const ADDRESS: &str = "Maya.Okafor@mail.example.org";
    const ENTERED: &str = "maya.okafor@mail.example.org";
    const UNIX_PASSWORD: &str = "synthetic unix password of Maya";
    let browser = Browser::new(rsclient);
    create_person(rsclient).await;
    rsclient
        .idm_person_account_set_attr(NOT_ADMIN_TEST_USERNAME, "mail", &[ADDRESS])
        .await
        .expect("Failed to set the address");
    rsclient
        .idm_person_account_unix_extend(NOT_ADMIN_TEST_USERNAME, None, None)
        .await
        .expect("Failed to extend the account");
    rsclient
        .idm_person_account_unix_cred_put(NOT_ADMIN_TEST_USERNAME, UNIX_PASSWORD)
        .await
        .expect("Failed to set the UNIX password");
    let begin = async |username: &str| {
        let init = json!({ "step": { "init2": {
            "username": username, "issue": "cookie", "privileged": false
        }}});
        let response = browser
            .bare(Method::POST, "/v1/auth", None)
            .header(SAME_ORIGIN.0, SAME_ORIGIN.1)
            .json(&init)
            .send()
            .await
            .expect("Failed to send request");
        let status = response.status();
        let cookies = set_cookies(&response);
        let mut body: Value = response.json().await.expect("Invalid answer");
        // This differs each time.
        if let Some(id) = body.get_mut("sessionid") {
            *id = Value::Null;
        }
        (status, cookies, body)
    };

    for is_on in [false, true, false] {
        rsclient
            .idm_set_domain_allow_email_login(is_on)
            .await
            .expect("Failed to change the setting");

        // An address that is not found gets the same answer as a username that is not found.
        let unknown = begin("nobody").await;
        assert_eq!(unknown.0, StatusCode::NOT_FOUND);
        assert_eq!(begin("nobody@mail.example.org").await, unknown);

        let (status, cookies, body) = begin(ENTERED).await;
        if is_on {
            let (_, _, expected) = begin(NOT_ADMIN_TEST_USERNAME).await;
            assert_eq!((status, &body), (StatusCode::OK, &expected));
            let cookie = assert_login_started(&cookies, AuthIssueSession::Cookie);
            let sent = format!("{body} {}", cookie_content(cookie));
            assert!(!sent.contains(NOT_ADMIN_TEST_USERNAME), "{sent}");

            let bearer = browser.cookie_login(ENTERED, NOT_ADMIN_TEST_PASSWORD).await;
            let session = browser.session(Some(&bearer)).await;
            assert_eq!(
                session["spn"],
                format!("{NOT_ADMIN_TEST_USERNAME}@localhost")
            );
        } else {
            assert_eq!((status, cookies, body), unknown);
        }

        // A UNIX login needs the username.
        let verify = |name| rsclient.idm_account_unix_cred_verify(name, UNIX_PASSWORD);
        assert!(matches!(verify(NOT_ADMIN_TEST_USERNAME).await, Ok(Some(_))));
        for address in [ADDRESS, ENTERED] {
            assert!(matches!(
                verify(address).await,
                Err(ClientError::Http(
                    StatusCode::NOT_FOUND,
                    Some(OperationError::NoMatchingEntries),
                    _
                ))
            ));
        }
    }
}

/// The address of an external provider can have a hint for whom to sign in. It is in the browser
/// before the login succeeds, so it must not have the username of somebody who entered an address.
#[kanidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_external_login_with_email_address(rsclient: &KanidmClient) {
    const ADDRESS: &str = "maya.okafor@mail.example.org";
    let browser = Browser::new(rsclient);
    let _provider = Provider::setup(rsclient).await;
    rsclient
        .idm_person_account_set_attr(EXTERNAL_USER, "mail", &[ADDRESS])
        .await
        .expect("Failed to set the address");
    rsclient
        .idm_set_domain_allow_email_login(true)
        .await
        .expect("Failed to change the setting");

    for entered in [EXTERNAL_USER, ADDRESS] {
        let (login, _) = Login::begin(&browser, entered).await;
        let external = login.external().await;
        assert_eq!(query(&external, "login_hint"), entered);
        assert!(entered == EXTERNAL_USER || !external.as_str().contains(EXTERNAL_USER));

        let response = navigate(&browser, &callback(&external, "code1"), &login.cookies()).await;
        let bearer = assert_session_issued(&set_cookies(&response));
        let session = browser.session(Some(&bearer)).await;
        assert_eq!(session["spn"], format!("{EXTERNAL_USER}@localhost"));
    }
}
