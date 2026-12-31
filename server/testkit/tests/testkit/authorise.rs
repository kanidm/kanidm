//! Tests of OAuth2 authorisation requests that a browser completes through the JSON API.

use crate::testkit::{
    login::{
        callback, cookie_content, location, navigate, password, query, step_path, Login, Provider,
        EXTERNAL_USER,
    },
    session::{
        assert_authorise_cookie, assert_removed, assert_session_cookies_cleared, cookie_pair,
        create_person, find_cookie, has_attribute, recorded_sessions, set_cookies, Browser,
        CROSS_SITE, SAME_ORIGIN, SAME_SITE,
    },
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use kanidm_client::{ClientError, KanidmClient, StatusCode};
use kanidm_proto::{
    constants::uri::OAUTH2_AUTHORISE,
    internal::{
        Filter, Modify, ModifyList, OperationError, COOKIE_AUTHORISE, COOKIE_BEARER_TOKEN,
        COOKIE_LOGIN,
    },
    v1::{AuthCredential, AuthIssueSession, AuthMech, AuthStep},
};
use kanidmd_core::config::ServerRole;
use kanidmd_lib::{idm::oauth2::PkceS256Secret, prelude::duration_from_epoch_now};
use kanidmd_testkit::{
    assert_no_cache, IDM_ADMIN_TEST_PASSWORD, IDM_ADMIN_TEST_USER, NOT_ADMIN_TEST_EMAIL,
    NOT_ADMIN_TEST_PASSWORD, NOT_ADMIN_TEST_USERNAME, TEST_INTEGRATION_RS_DISPLAY,
    TEST_INTEGRATION_RS_GROUP_ALL, TEST_INTEGRATION_RS_ID, TEST_INTEGRATION_RS_REDIRECT_URL,
    TEST_INTEGRATION_RS_URL,
};
use reqwest::{Method, Response};
use serde_json::{json, Value};
use std::{collections::BTreeMap, time::Duration};
use tokio::time::sleep;
use url::Url;
use uuid::Uuid;

const OTHER_RS_ID: &str = "other_integration";
const OTHER_RS_DISPLAY: &str = "Other Integration";
const APP_REDIRECT_URL: &str = "com.example.app:/callback";
const STATE: &str = "application state";
/// Start again from the application.
const ENDED: &str = "ui0003invalidoauth2resume";
/// Ask for the next step again.
const ASK_AGAIN: &str = "invalidsessionstate";

/// Create an application that members of `test_group` can use.
async fn create_application(rsclient: &KanidmClient, id: &str, display: &str) {
    rsclient
        .idm_oauth2_rs_basic_create(id, display, TEST_INTEGRATION_RS_URL)
        .await
        .expect("Failed to create application");
    for url in [TEST_INTEGRATION_RS_REDIRECT_URL, APP_REDIRECT_URL] {
        rsclient
            .idm_oauth2_client_add_origin(id, &Url::parse(url).expect("Invalid URL"))
            .await
            .expect("Failed to add redirect address");
    }
    rsclient
        .idm_oauth2_rs_update_scope_map(id, "test_group", vec!["openid"])
        .await
        .expect("Failed to set scopes");
}

pub(crate) async fn setup(rsclient: &KanidmClient) {
    create_person(rsclient).await;
    create_application(
        rsclient,
        TEST_INTEGRATION_RS_ID,
        TEST_INTEGRATION_RS_DISPLAY,
    )
    .await;
}

/// A browser that keeps its cookies.
pub(crate) struct Window<'a> {
    browser: &'a Browser<'a>,
    cookies: BTreeMap<String, String>,
}

impl<'a> Window<'a> {
    fn new(browser: &'a Browser<'a>) -> Self {
        Window {
            browser,
            cookies: BTreeMap::new(),
        }
    }

    /// With a session that was issued as a token.
    pub(crate) fn with_token(browser: &'a Browser<'a>, token: &str) -> Self {
        let mut window = Window::new(browser);
        window.keep(&format!("{COOKIE_BEARER_TOKEN}={token}"));
        window
    }

    /// With a session of the test person, which has been recorded.
    pub(crate) async fn with_person(browser: &'a Browser<'a>) -> Self {
        let bearer = browser
            .cookie_login(NOT_ADMIN_TEST_USERNAME, NOT_ADMIN_TEST_PASSWORD)
            .await;
        recorded_sessions(browser, &bearer, 1).await;
        let mut window = Window::new(browser);
        window.keep(&bearer);
        window
    }

    /// Keep a cookie in the form `name=value`.
    fn keep(&mut self, pair: &str) {
        let (name, value) = pair.split_once('=').expect("Invalid cookie");
        self.cookies.insert(name.to_string(), value.to_string());
    }

    pub(crate) fn receive(&mut self, cookies: &[String]) {
        for cookie in cookies {
            let pair = cookie_pair(cookie);
            if has_attribute(cookie, "Max-Age=0") {
                let (name, _) = pair.split_once('=').expect("Invalid cookie");
                self.cookies.remove(name);
            } else {
                self.keep(pair);
            }
        }
    }

    pub(crate) fn cookies(&self) -> String {
        self.cookies
            .iter()
            .map(|(name, value)| format!("{name}={value}"))
            .collect::<Vec<_>>()
            .join("; ")
    }

    /// The account of the session, as a step names it.
    async fn account(&self) -> Value {
        let session = self.browser.session(Some(&self.cookies())).await;
        assert_eq!(session["state"], "authenticated");
        json!({ "uuid": session["uuid"], "spn": session["spn"] })
    }

    fn cookie(&self, name: &str) -> String {
        format!("{name}={}", self.cookies[name])
    }

    /// An application sends the browser to the server.
    async fn open(&mut self, request: &AuthRequest) -> Response {
        self.open_with(&request.0.iter().collect::<Vec<_>>()).await
    }

    pub(crate) async fn open_path(&mut self, path: &str) -> Response {
        let response = navigate(self.browser, path, &self.cookies()).await;
        self.receive(&set_cookies(&response));
        response
    }

    pub(crate) async fn open_with(
        &mut self,
        parameters: &[(impl AsRef<str>, impl AsRef<str>)],
    ) -> Response {
        self.open_path(&authorise_path(parameters)).await
    }

    /// As [Self::open], where the user then has to do something.
    async fn begin(&mut self, request: &AuthRequest) -> Uuid {
        self.begin_with(&request.0.iter().collect::<Vec<_>>()).await
    }

    pub(crate) async fn begin_with(
        &mut self,
        parameters: &[(impl AsRef<str>, impl AsRef<str>)],
    ) -> Uuid {
        let response = self.open_with(parameters).await;
        Self::begun(&response)
    }

    /// The transaction that a response began.
    pub(crate) fn begun(response: &Response) -> Uuid {
        let cookies = set_cookies(response);
        assert_eq!(cookies.len(), 1);
        let cookie = find_cookie(&cookies, COOKIE_AUTHORISE);
        assert_authorise_cookie(cookie);
        assert!(has_attribute(cookie, "Max-Age=900"));

        // The address has only the transaction.
        let id = cookie_content(cookie_pair(cookie))["id"]
            .as_str()
            .expect("Not an ID")
            .to_string();
        assert_eq!(location(response), format!("/ui/authorise?tx={id}"));
        id.parse().expect("Not an ID")
    }

    /// As [Self::open], where the browser returns to the application without a page.
    async fn complete(&mut self, request: &AuthRequest) -> Url {
        let response = self.open(request).await;
        assert!(set_cookies(&response).is_empty());
        returned(location(&response))
    }

    /// As [Self::open], where the request is not valid.
    async fn fail(&mut self, path: &str) {
        let response = navigate(self.browser, path, &self.cookies()).await;
        assert!(set_cookies(&response).is_empty());
        let opid = response.headers()["x-kanidm-opid"]
            .to_str()
            .expect("Invalid operation ID");
        assert_eq!(
            location(&response),
            format!("/ui/authorise/failed?opid={opid}"),
            "{path}"
        );
    }

    async fn post(&mut self, tx: impl ToString, action: &str, body: Option<Value>) -> Response {
        let path = format!("/v1/authorise/{}/{action}", tx.to_string());
        let mut request = self
            .browser
            .bare(Method::POST, &path, Some(&self.cookies()))
            .header(SAME_ORIGIN.0, SAME_ORIGIN.1);
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await.expect("Failed to send request");
        assert_no_cache!(response);
        self.receive(&set_cookies(&response));
        response
    }

    pub(crate) async fn next(&mut self, tx: Uuid) -> Value {
        let response = self.post(tx, "_next", None).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert!(set_cookies(&response).is_empty());
        response.json().await.expect("Invalid step")
    }

    async fn consent_token(&mut self, tx: Uuid) -> String {
        let step = self.next(tx).await;
        assert_eq!(step["step"], "consent", "{step}");
        step["consent_token"]
            .as_str()
            .expect("Not a consent token")
            .to_string()
    }

    pub(crate) async fn decide(&mut self, tx: Uuid, action: &str, consent_token: &str) -> Response {
        let body = json!({ "consent_token": consent_token });
        self.post(tx, action, Some(body)).await
    }

    /// A decision that succeeds. This ends the transaction.
    async fn end(&mut self, tx: Uuid, action: &str, consent_token: &str) -> Url {
        returned(self.end_anywhere(tx, action, consent_token).await.as_str())
    }

    /// As [Self::end], for an application with any address.
    async fn end_anywhere(&mut self, tx: Uuid, action: &str, consent_token: &str) -> Url {
        let response = self.decide(tx, action, consent_token).await;
        assert_eq!(response.status(), StatusCode::OK);
        let cookies = set_cookies(&response);
        assert_eq!(cookies.len(), 1);
        let cookie = find_cookie(&cookies, COOKIE_AUTHORISE);
        assert_authorise_cookie(cookie);
        assert_removed(cookie);
        redirect_step(&response.json().await.expect("Invalid step"))
    }

    /// Give an application access that needs consent. Returns what the user was asked, and the
    /// address that the browser returns to.
    pub(crate) async fn give_consent(
        &mut self,
        parameters: &[(impl AsRef<str>, impl AsRef<str>)],
    ) -> (Value, Url) {
        let tx = self.begin_with(parameters).await;
        self.consent_to(tx).await
    }

    /// As [Self::give_consent], for a transaction that has begun.
    pub(crate) async fn consent_to(&mut self, tx: Uuid) -> (Value, Url) {
        let step = self.next(tx).await;
        let consent_token = step["consent_token"].as_str().expect("Not a consent step");
        let url = self.end_anywhere(tx, "_permit", consent_token).await;
        (step, url)
    }

    /// Every endpoint refuses the transaction, and the cookies remain as they are.
    async fn assert_refused(&mut self, tx: impl ToString, consent_token: &str) {
        let tx = tx.to_string();
        let before = self.cookies.clone();
        for action in ["_next", "_permit", "_reject"] {
            let body = json!({ "consent_token": consent_token });
            let response = self.post(&tx, action, Some(body)).await;
            assert_error(response, StatusCode::BAD_REQUEST, ENDED).await;
        }
        assert_eq!(self.cookies, before);
    }

    /// The test person has not consented. This uses `prompt=none`, so it has no other effect.
    async fn assert_no_consent(&mut self) {
        let url = self
            .complete(&AuthRequest::new().set("prompt", "none"))
            .await;
        assert_rejected(&url, "interaction_required");
    }

    /// Verify the current session with a password.
    async fn verify(&mut self) {
        let bearer = self
            .browser
            .cookie_reauth_with(
                "/v1/reauth/_verify",
                &self.cookie("bearer"),
                NOT_ADMIN_TEST_PASSWORD,
            )
            .await;
        self.keep(&bearer);
    }
}

/// A browser that stores cookies by name, domain and path, so that it can have both the host-only
/// bearer cookie and the domain-wide one of earlier versions.
struct ScopedWindow<'a> {
    browser: &'a Browser<'a>,
    /// The name, domain, path and value of each cookie, with the most recent last. The domain of a
    /// host-only cookie is empty.
    cookies: Vec<([String; 3], String)>,
    /// Chromium sends the oldest of several cookies with the same name first, and WebKit the newest.
    newest_first: bool,
}

impl ScopedWindow<'_> {
    fn receive(&mut self, cookies: &[String]) {
        for cookie in cookies {
            let (name, value) = cookie_pair(cookie).split_once('=').expect("Invalid cookie");
            let attribute = |name: &str| {
                let value = cookie.split("; ").find_map(|a| a.strip_prefix(name));
                value.unwrap_or_default().to_string()
            };
            let id = [name.to_string(), attribute("Domain="), attribute("Path=")];
            self.cookies.retain(|(other, _)| *other != id);
            if !has_attribute(cookie, "Max-Age=0") {
                self.cookies.push((id, value.to_string()));
            }
        }
    }

    fn cookies(&self) -> String {
        let mut pairs: Vec<_> = self
            .cookies
            .iter()
            .map(|([name, ..], value)| format!("{name}={value}"))
            .collect();
        if self.newest_first {
            pairs.reverse();
        }
        pairs.join("; ")
    }

    /// The domain of every bearer cookie.
    fn bearer_domains(&self) -> Vec<&str> {
        self.cookies
            .iter()
            .filter(|([name, ..], _)| name == COOKIE_BEARER_TOKEN)
            .map(|([_, domain, _], _)| domain.as_str())
            .collect()
    }

    async fn post(&mut self, path: &str, body: Value) -> Value {
        let response = self
            .browser
            .bare(Method::POST, path, Some(&self.cookies()))
            .header(SAME_ORIGIN.0, SAME_ORIGIN.1)
            .json(&body)
            .send()
            .await
            .expect("Failed to send request");
        assert_eq!(response.status(), StatusCode::OK);
        self.receive(&set_cookies(&response));
        response.json().await.expect("Invalid response")
    }

    async fn auth_step(&mut self, step: AuthStep) {
        let path = step_path(&self.cookies());
        self.post(&path, json!({ "step": step })).await;
    }

    async fn login(&mut self) {
        self.auth_step(AuthStep::Init2 {
            username: NOT_ADMIN_TEST_USERNAME.to_string(),
            issue: AuthIssueSession::Cookie,
            privileged: false,
        })
        .await;
        self.auth_step(AuthStep::Begin(AuthMech::Password)).await;
        self.auth_step(AuthStep::Cred(password(NOT_ADMIN_TEST_PASSWORD)))
            .await;
    }

    async fn reauth(&mut self, path: &str) {
        self.post(path, json!(AuthIssueSession::Cookie)).await;
        self.auth_step(AuthStep::Cred(password(NOT_ADMIN_TEST_PASSWORD)))
            .await;
    }

    async fn session(&self) -> Value {
        self.browser.session(Some(&self.cookies())).await
    }
}

async fn assert_error(response: Response, status: StatusCode, error: &str) {
    assert_eq!(response.status(), status);
    assert!(set_cookies(&response).is_empty());
    let body: Value = response.json().await.expect("Invalid error");
    assert_eq!(body, error);
}

fn returned(location: &str) -> Url {
    let url = Url::parse(location).expect("Invalid location");
    let mut address = url.clone();
    address.set_query(None);
    assert_eq!(address.as_str(), TEST_INTEGRATION_RS_REDIRECT_URL);
    url
}

fn redirect_step(step: &Value) -> Url {
    let location = step["location"].as_str().expect("Not a redirect");
    // Nothing else is in the step.
    assert_eq!(step, &json!({ "step": "redirect", "location": location }));
    Url::parse(location).expect("Invalid location")
}

fn assert_permitted(url: &Url) {
    assert!(!query(url, "code").is_empty());
    assert_eq!(query(url, "state"), STATE);
}

fn assert_rejected(url: &Url, error: &str) {
    assert_eq!(query(url, "error"), error);
    assert_eq!(query(url, "state"), STATE);
    assert!(!url.query_pairs().any(|(name, _)| name == "code"));
}

fn authorise_path(parameters: &[(impl AsRef<str>, impl AsRef<str>)]) -> String {
    let query = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(parameters)
        .finish();
    format!("{OAUTH2_AUTHORISE}?{query}")
}

#[derive(Clone)]
struct AuthRequest(BTreeMap<&'static str, String>);

impl AuthRequest {
    fn new() -> Self {
        Self::with_secret(&PkceS256Secret::default())
    }

    fn with_secret(secret: &PkceS256Secret) -> Self {
        let challenge = URL_SAFE_NO_PAD.encode(secret.to_challenge());
        AuthRequest(
            [
                ("response_type", "code"),
                ("client_id", TEST_INTEGRATION_RS_ID),
                ("code_challenge", &challenge),
                ("code_challenge_method", "S256"),
                ("redirect_uri", TEST_INTEGRATION_RS_REDIRECT_URL),
                ("scope", "openid"),
                ("state", STATE),
                ("nonce", "application nonce"),
            ]
            .map(|(name, value)| (name, value.to_string()))
            .into(),
        )
    }

    fn set(mut self, name: &'static str, value: &str) -> Self {
        self.0.insert(name, value.to_string());
        self
    }

    fn without(mut self, name: &str) -> Self {
        self.0.remove(name);
        self
    }

    fn path(&self) -> String {
        authorise_path(&self.0.iter().collect::<Vec<_>>())
    }
}

/// Only an issuer with dynamic registration names itself, as older applications may not expect it.
#[kanidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_authorise_manual_rejection_has_no_issuer(rsclient: &KanidmClient) {
    let browser = Browser::new(rsclient);
    setup(rsclient).await;
    let mut window = Window::with_person(&browser).await;
    let request = AuthRequest::new();
    let tx = window.begin(&request).await;
    let consent_token = window.consent_token(tx).await;
    let rejected = window.end(tx, "_reject", &consent_token).await;
    let silent = window.complete(&request.set("prompt", "none")).await;
    for (url, error) in [
        (rejected, "access_denied"),
        (silent, "interaction_required"),
    ] {
        assert_rejected(&url, error);
        assert!(!url.query_pairs().any(|(name, _)| name == "iss"));
    }
}

/// The question only comes back when somebody withdraws the consent.
#[kanidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_authorise_remembered_consent(rsclient: &KanidmClient) {
    const RESOURCE: &str = "https://mail.example.com/jmap";
    const CONSENT: &str = "oauth2_consent";

    setup(rsclient).await;
    rsclient
        .idm_oauth2_client_add_resource(TEST_INTEGRATION_RS_ID, RESOURCE)
        .await
        .expect("Failed to allow the resource");
    let browser = Browser::new(rsclient);
    let mut window = Window::with_person(&browser).await;
    let request = AuthRequest::new().set("resource", RESOURCE);

    let tx = window.begin(&request).await;
    let consent_token = window.consent_token(tx).await;
    window.end(tx, "_permit", &consent_token).await;
    for request in [&request, &request.clone().set("prompt", "none")] {
        let url = window.complete(request).await;
        assert!(url.query_pairs().any(|(name, _)| name == "code"));
    }

    // It is also remembered after the person logs out and in again.
    let response = browser
        .send(Method::POST, "/v1/logout", Some(&window.cookies()))
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let mut window = Window::with_person(&browser).await;
    // The list also has the session that ended.
    recorded_sessions(&browser, &window.cookies(), 2).await;
    assert_permitted(&window.complete(&request).await);

    let approvals = rsclient
        .idm_person_account_get_attr(NOT_ADMIN_TEST_USERNAME, CONSENT)
        .await
        .expect("Failed to read consent")
        .expect("Missing consent");
    assert_eq!(approvals.len(), 1);
    assert!(approvals[0].contains(RESOURCE));

    // Nobody can give consent in the name of a person.
    let refused = rsclient
        .idm_person_account_add_attr(NOT_ADMIN_TEST_USERNAME, CONSENT, &[TEST_INTEGRATION_RS_ID])
        .await
        .expect_err("Consent was given for a person");
    assert!(
        matches!(
            refused,
            ClientError::Http(
                StatusCode::BAD_REQUEST,
                Some(OperationError::InvalidAttribute(_)),
                _
            )
        ),
        "{refused:?}"
    );

    // The person can withdraw it, but as for other changes, only after they unlocked their account.
    for status in [StatusCode::FORBIDDEN, StatusCode::OK] {
        let response = browser
            .bare(
                Method::DELETE,
                &format!("/v1/person/{NOT_ADMIN_TEST_USERNAME}/_attr/{CONSENT}"),
                Some(&window.cookies()),
            )
            .header(SAME_ORIGIN.0, SAME_ORIGIN.1)
            .send()
            .await
            .expect("Failed to send request");
        assert_eq!(response.status(), status);
        if status == StatusCode::FORBIDDEN {
            assert_permitted(&window.complete(&request).await);
            let unlocked = browser
                .cookie_reauth(&window.cookie("bearer"), NOT_ADMIN_TEST_PASSWORD)
                .await;
            window.keep(&unlocked);
        }
    }
    let tx = window.begin(&request).await;
    let consent_token = window.consent_token(tx).await;

    // An administrator can withdraw everything.
    window.end(tx, "_permit", &consent_token).await;
    assert_permitted(&window.complete(&request).await);
    rsclient
        .idm_person_account_purge_attr(NOT_ADMIN_TEST_USERNAME, CONSENT)
        .await
        .expect("Failed to withdraw consent");
    let tx = window.begin(&request).await;
    window.consent_token(tx).await;
}

/// A person who ends the access of an application is asked again. One who ends another login isn't,
/// also if that ends the access.
#[kanidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_authorise_after_ending_access(rsclient: &KanidmClient) {
    setup(rsclient).await;
    let client_secret = rsclient
        .idm_oauth2_rs_get_basic_secret(TEST_INTEGRATION_RS_ID)
        .await
        .expect("Failed to read the secret")
        .expect("Missing secret");
    let applications = format!("/v1/person/{NOT_ADMIN_TEST_USERNAME}/_oauth2_sessions");
    let logins = format!("/v1/account/{NOT_ADMIN_TEST_USERNAME}/_user_auth_token");
    let browser = Browser::new(rsclient);
    let mut window = Window::with_person(&browser).await;
    let mut other = Window::with_person(&browser).await;
    recorded_sessions(&browser, &window.cookies(), 2).await;

    let tx = window.begin(&AuthRequest::new()).await;
    let consent_token = window.consent_token(tx).await;
    window.end(tx, "_permit", &consent_token).await;
    for ends_login in [true, false] {
        let secret = PkceS256Secret::default();
        let url = other.complete(&AuthRequest::with_secret(&secret)).await;
        let response = browser
            .bare(Method::POST, "/oauth2/token", None)
            .basic_auth(TEST_INTEGRATION_RS_ID, Some(&client_secret))
            .form(&[
                ("grant_type", "authorization_code"),
                ("code", &query(&url, "code")),
                ("redirect_uri", TEST_INTEGRATION_RS_REDIRECT_URL),
                ("code_verifier", &secret.to_verifier()),
            ])
            .send()
            .await
            .expect("Failed to send request");
        assert_eq!(response.status(), StatusCode::OK);

        let list = async |window: &Window<'_>| -> Vec<Value> {
            let response = browser
                .send(Method::GET, &applications, Some(&window.cookies()))
                .await;
            assert_eq!(response.status(), StatusCode::OK);
            response.json().await.expect("Invalid sessions")
        };
        let sessions = list(&window).await;
        assert_eq!(sessions.len(), 1);
        let ended = if ends_login {
            format!("{logins}/{}", sessions[0]["parent"].as_str().unwrap())
        } else {
            format!("{applications}/{}", sessions[0]["id"].as_str().unwrap())
        };
        let response = browser
            .bare(Method::DELETE, &ended, Some(&window.cookies()))
            .header(SAME_ORIGIN.0, SAME_ORIGIN.1)
            .send()
            .await
            .expect("Failed to send request");
        assert_eq!(response.status(), StatusCode::OK);
        assert!(list(&window).await.is_empty());
        if ends_login {
            assert_permitted(&window.complete(&AuthRequest::new()).await);
            other = Window::with_person(&browser).await;
            recorded_sessions(&browser, &other.cookies(), 3).await;
        } else {
            window.assert_no_consent().await;
        }
    }
}

#[kanidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_authorise_consent_email(rsclient: &KanidmClient) {
    setup(rsclient).await;
    rsclient
        .idm_oauth2_rs_update_scope_map(
            TEST_INTEGRATION_RS_ID,
            TEST_INTEGRATION_RS_GROUP_ALL,
            vec!["openid", "email"],
        )
        .await
        .expect("Failed to allow the email scope");
    let browser = Browser::new(rsclient);
    let mut window = Window::with_person(&browser).await;
    let request = AuthRequest::new().set("scope", "openid email");

    // There is no address.
    let tx = window.begin(&request).await;
    let step = window.next(tx).await;
    assert_eq!(step["step"], "consent", "{step}");
    assert_eq!(step["pii_scopes"], json!(["email", "email_verified"]));
    assert_eq!(step["email"], Value::Null);

    // The first address is the primary one.
    rsclient
        .idm_person_account_set_attr(
            NOT_ADMIN_TEST_USERNAME,
            "mail",
            &[NOT_ADMIN_TEST_EMAIL, "alias@example.com"],
        )
        .await
        .expect("Failed to set mail");
    assert_eq!(window.next(tx).await["email"], NOT_ADMIN_TEST_EMAIL);

    // An access token for this scope discloses it, even if the request is not for OpenID Connect.
    let tx = window
        .begin(&AuthRequest::new().set("scope", "email"))
        .await;
    let step = window.next(tx).await;
    assert_eq!(step["step"], "consent", "{step}");
    assert_eq!(step["email"], NOT_ADMIN_TEST_EMAIL);

    // An application that doesn't ask for the address doesn't receive it.
    let tx = window.begin(&AuthRequest::new()).await;
    let step = window.next(tx).await;
    assert_eq!(step["step"], "consent", "{step}");
    assert_eq!(step["email"], Value::Null);
}

#[kanidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_authorise_permit(rsclient: &KanidmClient) {
    let browser = Browser::new(rsclient);
    setup(rsclient).await;
    let client_secret = rsclient
        .idm_oauth2_rs_get_basic_secret(TEST_INTEGRATION_RS_ID)
        .await
        .expect("Failed to get secret");
    let pkce_secret = PkceS256Secret::default();
    let request = AuthRequest::with_secret(&pkce_secret);

    // Without a session.
    let mut window = Window::new(&browser);
    let tx = window
        .begin(&request.clone().set("login_hint", NOT_ADMIN_TEST_USERNAME))
        .await;
    let login = json!({
        "step": "login",
        "client_name": TEST_INTEGRATION_RS_DISPLAY,
        "login_hint": NOT_ADMIN_TEST_USERNAME,
    });
    assert_eq!(window.next(tx).await, login);
    assert_eq!(window.next(tx).await, login);
    let tx = window.begin(&request).await;
    let login = json!({
        "step": "login",
        "client_name": TEST_INTEGRATION_RS_DISPLAY,
        "login_hint": null,
    });
    assert_eq!(window.next(tx).await, login);

    // The login returns to this transaction, whose cookie remains.
    let return_to = format!("/ui/authorise?tx={tx}");
    let start = format!("?return_to={return_to}");
    let (login, _) =
        Login::begin_to(&browser, NOT_ADMIN_TEST_USERNAME, &start, &window.cookies()).await;
    assert_eq!(cookie_content(&login.cookie)["return_to"], return_to);
    login.begin_mech(AuthMech::Password).await;
    window.keep(&login.succeed(password(NOT_ADMIN_TEST_PASSWORD)).await);

    // This can be repeated, and each answer is valid.
    let step = window.next(tx).await;
    let consent_token = step["consent_token"].as_str().expect("Not a consent token");
    assert_eq!(
        step,
        json!({
            "step": "consent",
            "client_name": TEST_INTEGRATION_RS_DISPLAY,
            "account": window.account().await,
            "scopes": ["openid"],
            "pii_scopes": [],
            "email": null,
            "resources": [],
            "consent_token": consent_token,
        })
    );
    window.consent_token(tx).await;
    window.assert_no_consent().await;

    let earlier = window.cookies.clone();
    let url = window.end(tx, "_permit", consent_token).await;
    assert_permitted(&url);
    window.assert_refused(tx, consent_token).await;

    // A browser that kept the cookie can't use it again.
    window.cookies = earlier;
    window.assert_refused(tx, consent_token).await;

    // The application can use the code.
    let response = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("Failed to build client")
        .post(rsclient.make_url("/oauth2/token"))
        // An unsupported extension remains ignored for this manually configured
        // client, including duplicate and non-UTF-8 proof fields.
        .header("DPoP", "invalid-proof")
        .header(
            "dpop",
            reqwest::header::HeaderValue::from_bytes(&[0xff]).unwrap(),
        )
        .basic_auth(TEST_INTEGRATION_RS_ID, client_secret)
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", &query(&url, "code")),
            ("redirect_uri", TEST_INTEGRATION_RS_REDIRECT_URL),
            ("code_verifier", &pkce_secret.to_verifier()),
        ])
        .send()
        .await
        .expect("Failed to send request");
    assert_eq!(response.status(), StatusCode::OK);
    let tokens: Value = response.json().await.expect("Invalid tokens");
    let id_token = cookie_content(&format!(
        "id_token={}",
        tokens["id_token"].as_str().expect("No token")
    ));
    assert_eq!(id_token["nonce"], "application nonce");

    // The consent is recorded, so the user does not see a page again.
    assert_permitted(&window.complete(&AuthRequest::new()).await);
    let silent = AuthRequest::new().set("prompt", "none");
    assert_permitted(&window.complete(&silent).await);

    // It is only for this application.
    create_application(rsclient, OTHER_RS_ID, OTHER_RS_DISPLAY).await;
    let tx = window
        .begin(&AuthRequest::new().set("client_id", OTHER_RS_ID))
        .await;
    let step = window.next(tx).await;
    assert_eq!(step["step"], "consent");
    assert_eq!(step["client_name"], OTHER_RS_DISPLAY);
}

#[kanidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_authorise_reject(rsclient: &KanidmClient) {
    let browser = Browser::new(rsclient);
    setup(rsclient).await;
    let mut window = Window::with_person(&browser).await;

    let tx = window.begin(&AuthRequest::new()).await;
    let consent_token = window.consent_token(tx).await;
    let earlier = window.cookies.clone();
    let url = window.end(tx, "_reject", &consent_token).await;
    assert_rejected(&url, "access_denied");

    // The user can't change this decision.
    window.assert_refused(tx, &consent_token).await;
    window.cookies = earlier;
    window.assert_refused(tx, &consent_token).await;
    window.assert_no_consent().await;
}

/// Earlier versions set the bearer cookie for the whole domain. A browser can have that cookie as
/// well as the host-only one, and must not continue to use it after the user logs in.
#[kanidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_authorise_bearer_of_earlier_version(rsclient: &KanidmClient) {
    const DOMAIN_WIDE: &str = "Domain=localhost";
    const HOST_ONLY: &str = "HttpOnly";

    setup(rsclient).await;
    let browser = Browser::new(rsclient);

    let login = || browser.cookie_login(NOT_ADMIN_TEST_USERNAME, NOT_ADMIN_TEST_PASSWORD);
    let set_expiry = async |seconds| {
        rsclient
            .group_account_policy_authsession_expiry_set("idm_all_accounts", seconds)
            .await
            .expect("Failed to set session expiry");
    };
    let valid = login().await;
    // It can only be verified once it is recorded.
    recorded_sessions(&browser, &valid, 1).await;
    set_expiry(1).await;
    let expired = login().await;
    set_expiry(3600).await;
    sleep(Duration::from_secs(2)).await;
    assert_eq!(browser.session(Some(&expired)).await["state"], "expired");

    let window_with = |stored: &[(&str, &str)], newest_first| {
        let mut window = ScopedWindow {
            browser: &browser,
            cookies: Vec::new(),
            newest_first,
        };
        for (pair, attribute) in stored {
            window.receive(&[format!("{pair}; Path=/; {attribute}")]);
        }
        assert_eq!(window.bearer_domains().len(), stored.len());
        window
    };

    // From the oldest to the most recent.
    let stored: [&[(&str, &str)]; 5] = [
        &[],
        &[(&expired, DOMAIN_WIDE)],
        &[(&valid, DOMAIN_WIDE)],
        &[(&expired, DOMAIN_WIDE), (&valid, HOST_ONLY)],
        &[(&valid, DOMAIN_WIDE), (&expired, HOST_ONLY)],
    ];
    let request = AuthRequest::new().set("prompt", "login").path();
    for stored in stored {
        for newest_first in [true, false] {
            let mut window = window_with(stored, newest_first);
            // The server uses the cookie that is sent last, and never tries the other.
            let used = if newest_first {
                stored.first()
            } else {
                stored.last()
            };
            let state = match used {
                None => "anonymous",
                Some((pair, _)) if *pair == valid => "authenticated",
                Some(_) => "expired",
            };
            assert_eq!(window.session().await["state"], state);

            let response = navigate(&browser, &request, &window.cookies()).await;
            window.receive(&set_cookies(&response));
            let tx = query(&rsclient.make_url(location(&response)), "tx");
            let next = format!("/v1/authorise/{tx}/_next");

            let step = window.post(&next, Value::Null).await;
            if state == "authenticated" {
                assert_eq!(step["step"], "verify", "{step}");
                window.reauth("/v1/reauth/_verify").await;
            } else {
                assert_eq!(step["step"], "login", "{step}");
                window.login().await;
            }

            // The user only has to do this once, whichever cookie the browser sends last.
            let step = window.post(&next, Value::Null).await;
            assert_eq!(step["step"], "consent", "{step}");
            assert_eq!(window.bearer_domains(), [""]);
        }
    }

    for newest_first in [true, false] {
        // Elevating the session of the domain-wide cookie replaces that cookie.
        let mut window = window_with(&[(&valid, DOMAIN_WIDE)], newest_first);
        window.reauth("/v1/reauth").await;
        assert_eq!(window.session().await["privilege"]["state"], "active");
        assert_eq!(window.bearer_domains(), [""]);

        // Logging out removes both cookies, and the user can then log in again.
        let both = [(expired.as_str(), DOMAIN_WIDE), (&expired, HOST_ONLY)];
        let mut window = window_with(&both, newest_first);
        window.post("/v1/logout", Value::Null).await;
        assert!(window.bearer_domains().is_empty());
        window.login().await;
        assert_eq!(window.session().await["state"], "authenticated");
    }
}

/// Returning to the transaction is not evidence of a login. Only a later verification is.
#[kanidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_authorise_new_login(rsclient: &KanidmClient) {
    let browser = Browser::new(rsclient);
    setup(rsclient).await;
    let mut window = Window::with_person(&browser).await;
    let verify = json!({
        "step": "verify",
        "client_name": TEST_INTEGRATION_RS_DISPLAY,
        "account": window.account().await,
    });

    let first = AuthRequest::new().set("prompt", "login");
    let second = AuthRequest::new().set("max_age", "0");
    for request in [&first, &second] {
        // The session was verified immediately before the request, often in the same second.
        window.verify().await;
        let tx = window.begin(request).await;
        for _ in 0..3 {
            assert_eq!(window.next(tx).await, verify);
        }

        // The user is as fast as possible, and only has to verify once.
        let unverified = window.cookie("bearer");
        window.verify().await;
        let consent_token = window.consent_token(tx).await;

        // The session ID is the same before and after, so this could otherwise be exchanged.
        let verified = window.cookie("bearer");
        window.keep(&unverified);
        assert_eq!(window.next(tx).await, verify);
        let response = window.decide(tx, "_permit", &consent_token).await;
        assert_error(response, StatusCode::BAD_REQUEST, ASK_AGAIN).await;
        window.assert_no_consent().await;

        // That did not end the transaction.
        window.keep(&verified);
        let url = window.end(tx, "_reject", &consent_token).await;
        assert_rejected(&url, "access_denied");
    }

    // An earlier login is recent enough.
    let tx = window
        .begin(&AuthRequest::new().set("max_age", "600"))
        .await;
    let consent_token = window.consent_token(tx).await;
    assert_permitted(&window.end(tx, "_permit", &consent_token).await);

    // Consent that is already given does not replace the login.
    let recent = AuthRequest::new().set("max_age", "600");
    assert_permitted(&window.complete(&recent).await);
    for request in [&first, &second] {
        let tx = window.begin(request).await;
        assert_eq!(window.next(tx).await, verify);
        window.verify().await;
        // This issues a code each time, so it is safe if the response is lost.
        for _ in 0..2 {
            assert_permitted(&redirect_step(&window.next(tx).await));
        }
    }

    // A session that is not recent does not become so by logging out and in to the same page.
    let tx = window.begin(&first).await;
    window.cookies.remove("bearer");
    assert_eq!(window.next(tx).await["step"], "login");
    let bearer = browser
        .cookie_login(NOT_ADMIN_TEST_USERNAME, NOT_ADMIN_TEST_PASSWORD)
        .await;
    window.keep(&bearer);
    assert_permitted(&redirect_step(&window.next(tx).await));
}

/// With `prompt=none` the user never sees a page, and the browser stores nothing.
#[kanidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_authorise_silent(rsclient: &KanidmClient) {
    let browser = Browser::new(rsclient);
    setup(rsclient).await;
    let silent = AuthRequest::new().set("prompt", "none");
    let new_login = silent.clone().set("max_age", "0");

    let mut window = Window::new(&browser);
    let url = window.complete(&silent).await;
    assert_rejected(&url, "login_required");

    // This account does not have access.
    let bearer = browser
        .cookie_login(IDM_ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD)
        .await;
    window.keep(&bearer);
    let url = window.complete(&silent).await;
    assert_rejected(&url, "access_denied");

    let mut window = Window::with_person(&browser).await;
    let url = window.complete(&silent).await;
    assert_rejected(&url, "interaction_required");
    let url = window.complete(&new_login).await;
    assert_rejected(&url, "login_required");

    let tx = window.begin(&AuthRequest::new()).await;
    let consent_token = window.consent_token(tx).await;
    window.end(tx, "_permit", &consent_token).await;
    assert_permitted(&window.complete(&silent).await);
    let url = window.complete(&new_login).await;
    assert_rejected(&url, "login_required");
}

#[kanidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_authorise_transaction_cookie(rsclient: &KanidmClient) {
    let browser = Browser::new(rsclient);
    setup(rsclient).await;
    let mut window = Window::with_person(&browser).await;
    let tx = window.begin(&AuthRequest::new()).await;
    let consent_token = window.consent_token(tx).await;
    let value = window.cookies[COOKIE_AUTHORISE].clone();

    // The browser can read this, so it has only the request.
    let content = cookie_content(&window.cookie(COOKIE_AUTHORISE));
    let keys: Vec<_> = content.as_object().expect("Not an object").keys().collect();
    assert_eq!(keys, ["created_at", "id", "request"]);
    let created_at = content["created_at"].as_u64().expect("Not a timestamp");
    assert!(duration_from_epoch_now().as_secs() - created_at < 60);

    // The address names another transaction, or none.
    window.assert_refused(Uuid::new_v4(), &consent_token).await;
    window.assert_refused("invalid", &consent_token).await;

    // The cookie is missing, altered, or another value that the server signed.
    window.cookies.remove(COOKIE_AUTHORISE);
    window.assert_refused(tx, &consent_token).await;
    let (signed, signature) = value.rsplit_once('.').expect("Not a signed token");
    let (header, _) = signed.split_once('.').expect("Not a signed token");
    let mut altered = content.clone();
    altered["request"]["redirect_uri"] = json!("https://attacker.example.com/");
    let altered = URL_SAFE_NO_PAD.encode(altered.to_string());
    let (login, _) = Login::begin_to(&browser, NOT_ADMIN_TEST_USERNAME, "", "").await;
    let (_, login_value) = login.cookie.split_once('=').expect("Invalid cookie");
    for other in [
        "",
        "invalid",
        &format!("{signed}.AAAA"),
        &format!("{signed}."),
        &format!("{header}.{altered}.{signature}"),
        login_value,
    ] {
        window
            .cookies
            .insert(COOKIE_AUTHORISE.to_string(), other.to_string());
        window.assert_refused(tx, &consent_token).await;
    }

    // Nor can this be used as another cookie.
    let as_login = format!("{COOKIE_LOGIN}={value}");
    let response = browser
        .bare(
            Method::POST,
            &format!("/v1/auth?sessionid={tx}"),
            Some(&as_login),
        )
        .header(SAME_ORIGIN.0, SAME_ORIGIN.1)
        .json(&json!({ "step": { "begin": "password" } }))
        .send()
        .await
        .expect("Failed to send request");
    assert!(!response.status().is_success());

    // The transaction itself was not affected.
    window.keep(&format!("{COOKIE_AUTHORISE}={value}"));
    window.assert_no_consent().await;
    assert_permitted(&window.end(tx, "_permit", &consent_token).await);
}

/// Two tabs share their cookies. Only the application that the browser opened last can be approved,
/// and only by a decision about that application.
#[kanidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_authorise_tabs(rsclient: &KanidmClient) {
    let browser = Browser::new(rsclient);
    setup(rsclient).await;
    create_application(rsclient, OTHER_RS_ID, OTHER_RS_DISPLAY).await;
    let mut window = Window::with_person(&browser).await;

    let first_tx = window.begin(&AuthRequest::new()).await;
    let first_token = window.consent_token(first_tx).await;
    let second_tx = window
        .begin(&AuthRequest::new().set("client_id", OTHER_RS_ID))
        .await;
    assert_ne!(first_tx, second_tx);

    // The first tab.
    window.assert_refused(first_tx, &first_token).await;
    // The token of the first tab with the transaction of the second.
    for action in ["_permit", "_reject"] {
        let response = window.decide(second_tx, action, &first_token).await;
        assert_error(response, StatusCode::BAD_REQUEST, ASK_AGAIN).await;
    }
    window.assert_no_consent().await;

    // Requests that do not need a page leave the transaction as it is.
    window
        .fail(&AuthRequest::new().set("client_id", "missing").path())
        .await;

    // The second tab is not affected.
    let second_token = window.consent_token(second_tx).await;
    assert_permitted(&window.end(second_tx, "_permit", &second_token).await);
    window.assert_no_consent().await;
}

/// Only one of several decisions that are made at the same time has an effect.
#[kanidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_authorise_simultaneous_decisions(rsclient: &KanidmClient) {
    let browser = Browser::new(rsclient);
    setup(rsclient).await;
    let mut window = Window::with_person(&browser).await;

    create_application(rsclient, OTHER_RS_ID, OTHER_RS_DISPLAY).await;

    // Consent is only asked for once, so each has its own application.
    for (application, actions) in [
        (TEST_INTEGRATION_RS_ID, ["_permit", "_permit"]),
        (OTHER_RS_ID, ["_permit", "_reject"]),
    ] {
        let tx = window
            .begin(&AuthRequest::new().set("client_id", application))
            .await;
        let consent_token = window.consent_token(tx).await;

        let cookies = window.cookies();
        let requests = actions.into_iter().cycle().take(8).map(|action| {
            browser
                .bare(
                    Method::POST,
                    &format!("/v1/authorise/{tx}/{action}"),
                    Some(&cookies),
                )
                .header(SAME_ORIGIN.0, SAME_ORIGIN.1)
                .json(&json!({ "consent_token": consent_token }))
                .send()
        });
        let mut succeeded = 0;
        for response in futures::future::join_all(requests).await {
            let response = response.expect("Failed to send request");
            if response.status().is_success() {
                succeeded += 1;
            } else {
                assert_error(response, StatusCode::BAD_REQUEST, ENDED).await;
            }
        }
        assert_eq!(succeeded, 1);
    }
}

#[kanidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_authorise_consent_token(rsclient: &KanidmClient) {
    let browser = Browser::new(rsclient);
    setup(rsclient).await;
    let mut window = Window::with_person(&browser).await;
    let tx = window.begin(&AuthRequest::new()).await;
    let consent_token = window.consent_token(tx).await;
    let bearer = window.cookie("bearer");

    // Another session of the same person, and another person.
    let other_session = browser
        .cookie_login(NOT_ADMIN_TEST_USERNAME, NOT_ADMIN_TEST_PASSWORD)
        .await;
    let other_person = browser
        .cookie_login(IDM_ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD)
        .await;
    for other in [other_session, other_person] {
        window.keep(&other);
        for action in ["_permit", "_reject"] {
            let response = window.decide(tx, action, &consent_token).await;
            assert_error(response, StatusCode::BAD_REQUEST, ASK_AGAIN).await;
        }
    }

    // No session.
    window.cookies.remove("bearer");
    for action in ["_permit", "_reject"] {
        let response = window.decide(tx, action, &consent_token).await;
        assert_error(response, StatusCode::UNAUTHORIZED, "notauthenticated").await;
    }
    window.keep(&bearer);

    // Not a token.
    for token in ["", "invalid", &format!("{consent_token}A")] {
        for action in ["_permit", "_reject"] {
            let response = window.decide(tx, action, token).await;
            assert_error(response, StatusCode::BAD_REQUEST, ASK_AGAIN).await;
        }
    }
    for body in [
        None,
        Some(json!({})),
        Some(json!({ "consent_token": consent_token, "other": 1 })),
    ] {
        for action in ["_permit", "_reject"] {
            let response = window.post(tx, action, body.clone()).await;
            assert!(response.status().is_client_error());
        }
    }

    window.assert_no_consent().await;
    assert_permitted(&window.end(tx, "_permit", &consent_token).await);
}

#[kanidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_authorise_denied(rsclient: &KanidmClient) {
    let browser = Browser::new(rsclient);
    setup(rsclient).await;
    create_application(rsclient, OTHER_RS_ID, OTHER_RS_DISPLAY).await;
    let denied = async |window: &Window| {
        json!({
            "step": "denied",
            "client_name": TEST_INTEGRATION_RS_DISPLAY,
            "account": window.account().await,
        })
    };

    // An account without access, and anonymous.
    let admin = browser
        .cookie_login(IDM_ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD)
        .await;
    let anonymous = {
        let (login, _) = Login::begin_to(&browser, "anonymous", "", "").await;
        login.begin_mech(AuthMech::Anonymous).await;
        login.succeed(AuthCredential::Anonymous).await
    };
    for bearer in [&admin, &anonymous] {
        let mut window = Window::new(&browser);
        window.keep(bearer);
        let tx = window.begin(&AuthRequest::new()).await;
        assert_eq!(window.next(tx).await, denied(&window).await);
        assert_eq!(window.next(tx).await, denied(&window).await);
        let response = window.decide(tx, "_permit", "").await;
        assert_error(response, StatusCode::BAD_REQUEST, ASK_AGAIN).await;
    }

    // Anonymous can't log in again, so it must not be asked to.
    let mut window = Window::new(&browser);
    window.keep(&anonymous);
    let new_login = AuthRequest::new().set("prompt", "login");
    let tx = window.begin(&new_login).await;
    assert_eq!(window.next(tx).await, denied(&window).await);

    // The user can continue as somebody else.
    window
        .cookies
        .extend(Window::with_person(&browser).await.cookies);
    assert_eq!(window.next(tx).await["step"], "consent");

    // Access was removed between the question and the answer.
    let tx = window.begin(&AuthRequest::new()).await;
    let consent_token = window.consent_token(tx).await;
    rsclient
        .idm_oauth2_rs_delete_scope_map(TEST_INTEGRATION_RS_ID, "test_group")
        .await
        .expect("Failed to remove scopes");
    assert_eq!(window.next(tx).await, denied(&window).await);
    let response = window.decide(tx, "_permit", &consent_token).await;
    assert_error(response, StatusCode::BAD_REQUEST, ASK_AGAIN).await;
    // This doesn't need access.
    window.end(tx, "_reject", &consent_token).await;

    // The user consented to other scopes than those that the application would receive now.
    rsclient
        .idm_oauth2_rs_update_scope_map(TEST_INTEGRATION_RS_ID, "test_group", vec!["openid"])
        .await
        .expect("Failed to set scopes");
    let tx = window.begin(&AuthRequest::new()).await;
    let consent_token = window.consent_token(tx).await;
    rsclient
        .idm_oauth2_rs_update_sup_scope_map(TEST_INTEGRATION_RS_ID, "test_group", vec!["added"])
        .await
        .expect("Failed to set scopes");
    let response = window.decide(tx, "_permit", &consent_token).await;
    assert_error(response, StatusCode::BAD_REQUEST, ASK_AGAIN).await;
    window.assert_no_consent().await;
    let consent_token = window.consent_token(tx).await;
    assert_permitted(&window.end(tx, "_permit", &consent_token).await);

    // The application was removed.
    let tx = window
        .begin(&AuthRequest::new().set("client_id", OTHER_RS_ID))
        .await;
    let consent_token = window.consent_token(tx).await;
    rsclient
        .idm_oauth2_rs_delete(OTHER_RS_ID)
        .await
        .expect("Failed to remove application");
    window.assert_refused(tx, &consent_token).await;
}

/// The user can choose another account at any step, without logging out first.
#[kanidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_authorise_other_account(rsclient: &KanidmClient) {
    let browser = Browser::new(rsclient);
    setup(rsclient).await;
    rsclient
        .idm_oauth2_rs_update_sup_scope_map(TEST_INTEGRATION_RS_ID, "test_group", vec!["added"])
        .await
        .expect("Failed to set scopes");
    let mut window = Window::with_person(&browser).await;
    let person = window.cookie("bearer");
    let tx = window.begin(&AuthRequest::new()).await;

    // This has every scope, and a new token each time.
    let step = window.next(tx).await;
    assert_eq!(step["scopes"], json!(["added", "openid"]));
    let person_token = window.consent_token(tx).await;
    assert_ne!(step["consent_token"], person_token.as_str());

    // The browser sends the cookies of the session and the transaction with the new login.
    let start = format!("?return_to=/ui/authorise?tx={tx}");
    let log_in = async |window: &mut Window, name: &str, value: &str| {
        let (login, _) = Login::begin_to(&browser, name, &start, &window.cookies()).await;
        login.begin_mech(AuthMech::Password).await;
        window.keep(&login.succeed(password(value)).await);
    };
    log_in(&mut window, IDM_ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD).await;
    assert_ne!(window.cookie("bearer"), person);

    // This account has no access, and can't use the consent token of the other.
    assert_eq!(window.next(tx).await["step"], "denied");
    let response = window.decide(tx, "_permit", &person_token).await;
    assert_error(response, StatusCode::BAD_REQUEST, ASK_AGAIN).await;

    // From there, the user can return to the first account, which has a new session.
    log_in(
        &mut window,
        NOT_ADMIN_TEST_USERNAME,
        NOT_ADMIN_TEST_PASSWORD,
    )
    .await;
    let response = window.decide(tx, "_permit", &person_token).await;
    assert_error(response, StatusCode::BAD_REQUEST, ASK_AGAIN).await;
    window.assert_no_consent().await;
    let consent_token = window.consent_token(tx).await;
    assert_permitted(&window.end(tx, "_permit", &consent_token).await);
}

/// A session of an external provider can't be verified, so it has to be replaced by another login.
#[kanidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_authorise_external_provider(rsclient: &KanidmClient) {
    let browser = Browser::new(rsclient);
    let _provider = Provider::setup(rsclient).await;
    create_application(
        rsclient,
        TEST_INTEGRATION_RS_ID,
        TEST_INTEGRATION_RS_DISPLAY,
    )
    .await;
    let mut window = Window::new(&browser);

    let external_login = async |window: &mut Window, tx: Uuid| {
        let return_to = format!("/ui/authorise?tx={tx}");
        let start = format!("?return_to={return_to}");
        let (login, _) = Login::begin_to(&browser, EXTERNAL_USER, &start, &window.cookies()).await;
        let external = login.external().await;

        // Another site sends the browser back, so this cookie is not in the request. The callback
        // must not need or remove it.
        let mut sent = window.cookies.clone();
        sent.remove(COOKIE_AUTHORISE);
        let sent = Window {
            browser: &browser,
            cookies: sent,
        }
        .cookies();
        let response = navigate(
            &browser,
            &callback(&external, "code1"),
            &format!("{sent}; {}", login.cookie),
        )
        .await;
        assert_eq!(location(&response), return_to);
        window.receive(&set_cookies(&response));
        assert!(window.cookies.contains_key(COOKIE_AUTHORISE));
    };

    let new_login = AuthRequest::new().set("prompt", "login");
    let tx = window.begin(&new_login).await;
    assert_eq!(window.next(tx).await["login_hint"], Value::Null);
    external_login(&mut window, tx).await;
    let consent_token = window.consent_token(tx).await;
    window.end(tx, "_reject", &consent_token).await;

    // Now there is a session. The same request asks for another login, with the current name.
    let tx = window.begin(&new_login).await;
    let login = json!({
        "step": "login",
        "client_name": TEST_INTEGRATION_RS_DISPLAY,
        "login_hint": EXTERNAL_USER,
    });
    for _ in 0..2 {
        assert_eq!(window.next(tx).await, login);
    }
    window.assert_no_consent().await;
    external_login(&mut window, tx).await;
    let consent_token = window.consent_token(tx).await;
    assert_permitted(&window.end(tx, "_permit", &consent_token).await);
}

#[kanidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_authorise_invalid_requests(rsclient: &KanidmClient) {
    let browser = Browser::new(rsclient);
    setup(rsclient).await;

    // An administrator registered an address that would run a script.
    let script = "javascript:alert(1)";
    let data = "data:text/html,content";
    let refused = [script, data]
        .map(|url| Modify::Present("oauth2_rs_origin".into(), url.into()))
        .to_vec();
    rsclient
        .modify(
            Filter::Eq("name".to_string(), TEST_INTEGRATION_RS_ID.to_string()),
            ModifyList::new_list(refused),
        )
        .await
        .expect("Failed to add redirect address");

    let request = AuthRequest::new;
    let too_long = "a".repeat(4096);
    let invalid = [
        request().set("client_id", "missing"),
        request().set("redirect_uri", script),
        request().set("redirect_uri", data),
        request().set("redirect_uri", "https://attacker.example.com/"),
        request().set("redirect_uri", "https://demo.example.com/oauth2/flow/other"),
        request().set("redirect_uri", "com.example.other:/callback"),
        request().set("redirect_uri", "invalid"),
        request().set("response_type", "token"),
        request().set("response_type", "invalid"),
        request().set("scope", ""),
        request().set("scope", "not/a/scope"),
        request().set("prompt", "invalid"),
        request().set("prompt", "none login"),
        request().set("max_age", "invalid"),
        request().set("code_challenge_method", "plain"),
        request().without("client_id"),
        request().without("redirect_uri"),
        request().without("response_type"),
        request().without("scope"),
        request().without("code_challenge"),
    ];
    let mut without_session = Window::new(&browser);
    let mut window = Window::with_person(&browser).await;
    for request in &invalid {
        without_session.fail(&request.path()).await;
        window.fail(&request.path()).await;
        // This is not a reason to return to the application either.
        if !request.0.contains_key("prompt") {
            window
                .fail(&request.clone().set("prompt", "none").path())
                .await;
        }
    }
    window.fail(OAUTH2_AUTHORISE).await;
    let duplicate = format!("{}&client_id=other", request().path());
    window.fail(&duplicate).await;

    // The request has to be stored, but a browser would ignore the cookie.
    for name in ["state", "nonce"] {
        window.fail(&request().set(name, &too_long).path()).await;
    }
    // The limit is exact.
    let tx = window.begin(&request().set("state", "")).await;
    let value = window.cookies[COOKIE_AUTHORISE].len();
    let attributes = "; HttpOnly; SameSite=Strict; Path=/; Max-Age=900".len();
    let spare = 4096 - COOKIE_AUTHORISE.len() - 1 - value - attributes;
    window.assert_no_consent().await;
    assert_eq!(window.next(tx).await["step"], "consent");
    let fits = "a".repeat(spare * 3 / 4 - 2);
    let tx = window.begin(&request().set("state", &fits)).await;
    let consent_token = window.consent_token(tx).await;
    let does_not_fit = "a".repeat(spare * 3 / 4 + 3);
    window
        .fail(&request().set("state", &does_not_fit).path())
        .await;
    let url = window.end(tx, "_permit", &consent_token).await;
    assert_eq!(query(&url, "state"), fits);
    // Parameters that are not used do not count.
    window.complete(&request().set("claims", &too_long)).await;

    // The scheme of an application continues to work.
    let request = request().set("redirect_uri", APP_REDIRECT_URL);
    window
        .give_consent(&request.0.iter().collect::<Vec<_>>())
        .await;
    let response = window.open(&request).await;
    assert!(location(&response).starts_with("com.example.app:/callback?"));
    let tx = window.begin(&request.set("prompt", "login")).await;
    assert_eq!(window.next(tx).await["step"], "verify");
    window.verify().await;
    let step = window.next(tx).await;
    assert!(step["location"]
        .as_str()
        .expect("Not a redirect")
        .starts_with("com.example.app:/callback?"));
}

/// Other sites can send the browser to the first address, but can't make requests to the others.
#[kanidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_authorise_origin_check(rsclient: &KanidmClient) {
    let browser = Browser::new(rsclient);
    setup(rsclient).await;
    let mut window = Window::with_person(&browser).await;
    let tx = window.begin(&AuthRequest::new()).await;
    let consent_token = window.consent_token(tx).await;

    let transaction = window.cookie(COOKIE_AUTHORISE);
    for cookies in [window.cookies(), transaction] {
        for action in ["_next", "_permit", "_reject"] {
            for header in [
                Some(CROSS_SITE),
                Some(SAME_SITE),
                Some(("origin", "https://attacker.example.com")),
                Some(("origin", "null")),
                None,
            ] {
                let path = format!("/v1/authorise/{tx}/{action}");
                let mut request = browser
                    .bare(Method::POST, &path, Some(&cookies))
                    .json(&json!({ "consent_token": consent_token }));
                if let Some((name, value)) = header {
                    request = request.header(name, value);
                }
                let response = request.send().await.expect("Failed to send request");
                assert_eq!(response.status(), StatusCode::FORBIDDEN);
                assert!(set_cookies(&response).is_empty());
            }
        }
    }

    // A decision can't be made by opening an address.
    for action in ["_next", "_permit", "_reject"] {
        let response = browser
            .send(
                Method::GET,
                &format!("/v1/authorise/{tx}/{action}"),
                Some(&window.cookies()),
            )
            .await;
        assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
    }

    window.assert_no_consent().await;
    assert_permitted(&window.end(tx, "_permit", &consent_token).await);
}

#[kanidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_authorise_logout(rsclient: &KanidmClient) {
    let browser = Browser::new(rsclient);
    setup(rsclient).await;
    let mut window = Window::with_person(&browser).await;
    let tx = window.begin(&AuthRequest::new()).await;
    let consent_token = window.consent_token(tx).await;
    let earlier = window.cookies.clone();

    // For example, in another tab.
    let response = browser
        .send(Method::POST, "/v1/logout", Some(&window.cookies()))
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_session_cookies_cleared(&response);
    window.receive(&set_cookies(&response));
    assert!(window.cookies.is_empty());
    window.assert_refused(tx, &consent_token).await;

    // The session has ended, even if its cookie is used again.
    window.cookies = earlier;
    for action in ["_permit", "_reject"] {
        let response = window.decide(tx, action, &consent_token).await;
        assert_error(response, StatusCode::UNAUTHORIZED, "sessionexpired").await;
    }
    assert_eq!(window.next(tx).await["step"], "login");

    let mut window = Window::with_person(&browser).await;
    window.assert_no_consent().await;
}

/// Every request is from a browser. An `Authorization` header has no other response, and the
/// endpoints that gave consent without a transaction are gone.
#[kanidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_authorise_has_only_the_browser_flow(rsclient: &KanidmClient) {
    let browser = Browser::new(rsclient);
    setup(rsclient).await;
    let mut window = Window::with_person(&browser).await;
    let token = window.cookies[COOKIE_BEARER_TOKEN].clone();
    let request = AuthRequest::new();

    for token in [&token, "invalid"] {
        let response = browser
            .bare(Method::GET, &request.path(), None)
            .bearer_auth(token)
            .send()
            .await
            .expect("Failed to send request");
        assert!(location(&response).starts_with("/ui/authorise?tx="));
        assert_no_cache!(response);
    }

    let tx = window.begin(&request).await;
    let consent_token = window.consent_token(tx).await;
    for (method, path, status) in [
        (
            Method::POST,
            OAUTH2_AUTHORISE,
            StatusCode::METHOD_NOT_ALLOWED,
        ),
        (
            Method::GET,
            "/oauth2/authorise/permit",
            StatusCode::NOT_FOUND,
        ),
        (
            Method::POST,
            "/oauth2/authorise/permit",
            StatusCode::NOT_FOUND,
        ),
        (
            Method::GET,
            "/oauth2/authorise/reject",
            StatusCode::NOT_FOUND,
        ),
        (
            Method::POST,
            "/oauth2/authorise/reject",
            StatusCode::NOT_FOUND,
        ),
    ] {
        let response = browser
            .bare(method.clone(), path, None)
            .bearer_auth(&token)
            .query(&[("token", &consent_token)])
            .send()
            .await
            .expect("Failed to send request");
        assert_eq!(response.status(), status, "{method} {path}");
        assert!(!response.headers().contains_key("location"));
    }
    window.assert_no_consent().await;

    // The header still identifies the user.
    assert_permitted(&window.end(tx, "_permit", &consent_token).await);
    let silent = request.set("prompt", "none").path();
    for (token, is_user) in [(token.as_str(), true), ("invalid", false)] {
        let response = browser
            .bare(Method::GET, &silent, None)
            .bearer_auth(token)
            .send()
            .await
            .expect("Failed to send request");
        let url = returned(location(&response));
        if is_user {
            assert_permitted(&url);
        } else {
            assert_rejected(&url, "login_required");
        }
    }
}

/// A server without a UI has none of this.
#[kanidmd_testkit::test(role = ServerRole::WriteReplicaNoUI)]
async fn test_authorise_without_ui(rsclient: &KanidmClient) {
    let browser = Browser::new(rsclient);
    setup(rsclient).await;
    let bearer = browser
        .cookie_login(NOT_ADMIN_TEST_USERNAME, NOT_ADMIN_TEST_PASSWORD)
        .await;
    let token = &bearer["bearer=".len()..];

    let mut requests = vec![
        (Method::GET, AuthRequest::new().path()),
        (Method::POST, OAUTH2_AUTHORISE.to_string()),
        (Method::GET, "/oauth2/authorise/permit".to_string()),
    ];
    for action in ["_next", "_permit", "_reject"] {
        let path = format!("/v1/authorise/{}/{action}", Uuid::new_v4());
        requests.push((Method::POST, path));
    }
    for (method, path) in requests {
        for request in [
            browser.bare(method.clone(), &path, None),
            browser.bare(method.clone(), &path, None).bearer_auth(token),
        ] {
            let response = request.send().await.expect("Failed to send request");
            assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
            assert!(set_cookies(&response).is_empty());
        }
    }
}

/// A certificate identifies the user, but it can't show that they logged in again. A login would not
/// help either, as the certificate has precedence.
pub(crate) async fn test_authorise_client_certificate(
    rsclient: &KanidmClient,
    with_cert: &Browser<'_>,
) {
    create_application(
        rsclient,
        TEST_INTEGRATION_RS_ID,
        TEST_INTEGRATION_RS_DISPLAY,
    )
    .await;
    let mut window = Window::new(with_cert);
    for request in [
        AuthRequest::new().set("prompt", "login"),
        AuthRequest::new().set("max_age", "0"),
    ] {
        window.fail(&request.path()).await;
    }
    let silent = AuthRequest::new().set("prompt", "none").set("max_age", "0");
    let url = window.complete(&silent).await;
    assert_rejected(&url, "login_required");

    let response = window.open(&AuthRequest::new()).await;
    let cookies = set_cookies(&response);
    assert!(has_attribute(
        find_cookie(&cookies, COOKIE_AUTHORISE),
        "Secure"
    ));
    let tx = window.begin(&AuthRequest::new()).await;
    let consent_token = window.consent_token(tx).await;
    assert_permitted(&window.end(tx, "_permit", &consent_token).await);
}
