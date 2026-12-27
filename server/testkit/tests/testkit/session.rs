//! Tests of the session endpoints, cookies and origin check that the web client relies on.
//!
//! These use a plain HTTP client that sends cookies explicitly, so that each test controls
//! exactly what a browser would have sent.

use crate::testkit::{authorise::test_authorise_client_certificate, login::step_path};
use crypto_glue::{
    ecdsa_p256::{EcdsaP256DerSignature, EcdsaP256SigningKey, EcdsaP256VerifyingKey},
    traits::{EncodePem, Generate, Pkcs8EncodePrivateKey},
    x509::{
        profile::cabf::tls::{CertificateType, Subscriber},
        uuid_to_serial, Builder, CertificateBuilder, GeneralName, Ia5String, Name,
        SubjectPublicKeyInfoOwned, Time, Validity,
    },
};
use kanidm_client::{ClientError, KanidmClient, StatusCode};
use kanidm_proto::{
    constants::KSESSIONID,
    internal::{ImageValue, COOKIE_AUTHORISE, COOKIE_LOGIN},
    v1::{
        AuthCredential, AuthIssueSession, AuthMech, AuthRequest, AuthResponse, AuthState, AuthStep,
        Entry, UatStatus,
    },
};
use kanidmd_core::config::{Configuration, ServerRole, TlsConfiguration};
use kanidmd_lib::{constants::NAME_IDM_ADMINS, prelude::duration_from_epoch_now};
use kanidmd_testkit::{
    assert_no_cache, create_user, login_put_admin_idm_admins, setup_async_test, ADMIN_TEST_USER,
    IDM_ADMIN_TEST_PASSWORD, IDM_ADMIN_TEST_USER, NOT_ADMIN_TEST_PASSWORD, NOT_ADMIN_TEST_USERNAME,
};
use reqwest::{header, Identity, Method, RequestBuilder, Response};
use serde_json::{json, Value};
use std::{
    str::FromStr,
    time::{Duration, SystemTime},
};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use tokio::time::sleep;
use uuid::Uuid;

pub(crate) const SAME_ORIGIN: (&str, &str) = ("sec-fetch-site", "same-origin");
pub(crate) const SAME_SITE: (&str, &str) = ("sec-fetch-site", "same-site");
pub(crate) const CROSS_SITE: (&str, &str) = ("sec-fetch-site", "cross-site");

const PRIVILEGE_GROUP: &str = "idm_all_accounts";

pub(crate) struct Browser<'a> {
    rsclient: &'a KanidmClient,
    http: reqwest::Client,
}

impl<'a> Browser<'a> {
    pub(crate) fn new(rsclient: &'a KanidmClient) -> Self {
        let http = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            // Test certificates are self-signed.
            .tls_danger_accept_invalid_certs(true)
            .build()
            .expect("Failed to build client");
        Browser { rsclient, http }
    }

    /// A request without any headers from the browser.
    pub(crate) fn bare(&self, method: Method, path: &str, cookie: Option<&str>) -> RequestBuilder {
        let request = self.http.request(method, self.rsclient.make_url(path));
        match cookie {
            Some(cookie) => request.header(header::COOKIE, cookie),
            None => request,
        }
    }

    pub(crate) async fn send(&self, method: Method, path: &str, cookie: Option<&str>) -> Response {
        self.bare(method, path, cookie)
            .header(SAME_ORIGIN.0, SAME_ORIGIN.1)
            .send()
            .await
            .expect("Failed to send request")
    }

    pub(crate) async fn session(&self, cookie: Option<&str>) -> Value {
        let response = self.send(Method::GET, "/v1/session", cookie).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_no_cache!(response);
        response.json().await.expect("Invalid session")
    }

    pub(crate) async fn auth_step(
        &self,
        step: AuthStep,
        cookie: Option<&str>,
    ) -> (Vec<String>, AuthState) {
        let response = self
            .bare(Method::POST, &step_path(cookie.unwrap_or_default()), cookie)
            .header(SAME_ORIGIN.0, SAME_ORIGIN.1)
            .json(&AuthRequest { step })
            .send()
            .await
            .expect("Failed to send auth step");
        assert_eq!(response.status(), StatusCode::OK);
        let cookies = set_cookies(&response);
        let response: AuthResponse = response.json().await.expect("Invalid auth response");
        (cookies, response.state)
    }

    /// Log in with a password, returning the result of the final step.
    async fn login(
        &self,
        username: &str,
        cred: AuthCredential,
        issue: AuthIssueSession,
    ) -> (Vec<String>, AuthState) {
        let (cookies, _) = self
            .auth_step(
                AuthStep::Init2 {
                    username: username.to_string(),
                    issue,
                    privileged: false,
                },
                None,
            )
            .await;
        let login_cookie = Some(assert_login_started(&cookies, issue));

        let mech = match cred {
            AuthCredential::Anonymous => AuthMech::Anonymous,
            _ => AuthMech::Password,
        };
        self.auth_step(AuthStep::Begin(mech), login_cookie).await;
        self.auth_step(AuthStep::Cred(cred), login_cookie).await
    }

    /// Log in as a browser does, returning the bearer cookie.
    pub(crate) async fn cookie_login(&self, username: &str, password: &str) -> String {
        let cred = AuthCredential::Password(password.to_string());
        let (cookies, state) = self.login(username, cred, AuthIssueSession::Cookie).await;
        assert_cookie_issued(&cookies, state)
    }

    /// Elevate the session, returning the new bearer cookie.
    pub(crate) async fn cookie_reauth(&self, bearer: &str, password: &str) -> String {
        self.cookie_reauth_with("/v1/reauth", bearer, password)
            .await
    }

    /// As with [Self::cookie_reauth], beginning at the path.
    pub(crate) async fn cookie_reauth_with(
        &self,
        path: &str,
        bearer: &str,
        password: &str,
    ) -> String {
        let response = self
            .bare(Method::POST, path, Some(bearer))
            .header(SAME_ORIGIN.0, SAME_ORIGIN.1)
            .json(&AuthIssueSession::Cookie)
            .send()
            .await
            .expect("Failed to send reauth");
        assert_eq!(response.status(), StatusCode::OK);
        assert!(!response.headers().contains_key(KSESSIONID));
        let cookies = set_cookies(&response);
        let login_cookie = assert_login_started(&cookies, AuthIssueSession::Cookie);

        let (cookies, state) = self
            .auth_step(
                AuthStep::Cred(AuthCredential::Password(password.to_string())),
                // A browser sends both.
                Some(&format!("{bearer}; {login_cookie}")),
            )
            .await;
        assert_cookie_issued(&cookies, state)
    }
}

pub(crate) fn set_cookies(response: &Response) -> Vec<String> {
    response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|value| value.to_str().expect("Invalid cookie").to_string())
        .collect()
}

pub(crate) fn find_cookie<'a>(cookies: &'a [String], name: &str) -> &'a str {
    let prefix = format!("{name}=");
    let mut found = cookies.iter().filter(|c| c.starts_with(&prefix));
    let cookie = found.next().expect("Cookie not set");
    assert!(found.next().is_none(), "Cookie set more than once");
    cookie
}

pub(crate) fn cookie_pair(cookie: &str) -> &str {
    cookie.split(';').next().expect("Invalid cookie")
}

pub(crate) fn has_attribute(cookie: &str, attribute: &str) -> bool {
    cookie.split("; ").skip(1).any(|a| a == attribute)
}

fn is_host_only(cookie: &str) -> bool {
    !cookie.to_lowercase().contains("domain=")
}

/// Check that the first step of a login set the one cookie of its type, and return it.
pub(crate) fn assert_login_started(cookies: &[String], issue: AuthIssueSession) -> &str {
    assert_eq!(cookies.len(), 1);
    match issue {
        AuthIssueSession::Token => {
            let cookie = find_cookie(cookies, "auth-session-id");
            assert!(has_attribute(cookie, "HttpOnly"));
            assert!(has_attribute(cookie, "SameSite=Strict"));
            assert!(has_attribute(cookie, "Path=/v1"));
            assert!(is_host_only(cookie));
            cookie_pair(cookie)
        }
        AuthIssueSession::Cookie => {
            let cookie = find_cookie(cookies, COOKIE_LOGIN);
            assert_login_cookie(cookie);
            assert!(has_attribute(cookie, "Max-Age=300"));
            cookie_pair(cookie)
        }
    }
}

fn assert_login_cookie(cookie: &str) {
    assert!(has_attribute(cookie, "HttpOnly"));
    assert!(has_attribute(cookie, "SameSite=Lax"));
    assert!(has_attribute(cookie, "Path=/"));
    assert!(is_host_only(cookie));
}

pub(crate) fn assert_authorise_cookie(cookie: &str) {
    assert!(has_attribute(cookie, "HttpOnly"));
    assert!(has_attribute(cookie, "SameSite=Strict"));
    assert!(has_attribute(cookie, "Path=/"));
    assert!(is_host_only(cookie));
}

/// Check that a login has ended without a session.
pub(crate) fn assert_login_ended(cookies: &[String]) {
    assert_eq!(cookies.len(), 1);
    let cookie = find_cookie(cookies, COOKIE_LOGIN);
    assert_login_cookie(cookie);
    assert_removed(cookie);
}

/// Check the final step of a cookie mode login, and return the bearer cookie.
pub(crate) fn assert_cookie_issued(cookies: &[String], state: AuthState) -> String {
    // The token must not be in the body.
    assert!(matches!(state, AuthState::Success(token) if token.is_empty()));

    assert_session_issued(cookies)
}

/// Check that a login has ended with a session, and return the bearer cookie.
pub(crate) fn assert_session_issued(cookies: &[String]) -> String {
    assert_eq!(cookies.len(), 2);
    let bearer = find_cookie(cookies, "bearer");
    assert!(has_attribute(bearer, "HttpOnly"));
    assert!(has_attribute(bearer, "SameSite=Lax"));
    assert!(has_attribute(bearer, "Path=/"));
    assert!(is_host_only(bearer));
    // Persistent, and not a removal.
    assert!(bearer.contains("Max-Age="));
    assert!(!has_attribute(bearer, "Max-Age=0"));

    // The removal must match the cookie that was set.
    let login_cookie = find_cookie(cookies, COOKIE_LOGIN);
    assert_login_cookie(login_cookie);
    assert_removed(login_cookie);

    cookie_pair(bearer).to_string()
}

pub(crate) fn assert_removed(cookie: &str) {
    assert!(cookie_pair(cookie).ends_with('='), "Cookie has a value");
    assert!(has_attribute(cookie, "Max-Age=0"));
}

pub(crate) fn assert_session_cookies_cleared(response: &Response) {
    let cookies = set_cookies(response);
    cookies.iter().for_each(|cookie| assert_removed(cookie));

    // Including the domain-wide cookie of earlier versions.
    let bearer: Vec<_> = cookies
        .iter()
        .filter(|c| c.starts_with("bearer="))
        .collect();
    assert_eq!(bearer.len(), 2);
    assert!(bearer.iter().all(|c| has_attribute(c, "Path=/")));
    assert!(bearer.iter().any(|c| is_host_only(c)));
    assert!(bearer.iter().any(|c| has_attribute(c, "Domain=localhost")));

    for name in ["o2-authreq", "cu-session-token"] {
        let cookie = find_cookie(&cookies, name);
        assert!(has_attribute(cookie, "Path=/"));
        assert!(has_attribute(cookie, "Domain=localhost"));
    }

    assert_login_cookie(find_cookie(&cookies, COOKIE_LOGIN));
    assert_authorise_cookie(find_cookie(&cookies, COOKIE_AUTHORISE));

    // API clients that receive a token and the web UI each have their own.
    let login: Vec<_> = cookies
        .iter()
        .filter(|c| c.starts_with("auth-session-id="))
        .collect();
    assert_eq!(login.len(), 2);
    assert!(login
        .iter()
        .any(|c| has_attribute(c, "Path=/v1") && is_host_only(c)));
    assert!(login
        .iter()
        .any(|c| has_attribute(c, "Path=/") && has_attribute(c, "Domain=localhost")));
}

/// Create a person, whose sessions must be elevated to make changes. The built-in administrators
/// always have active privileges.
pub(crate) async fn create_person(rsclient: &KanidmClient) {
    login_put_admin_idm_admins(rsclient).await;
    create_user(rsclient, NOT_ADMIN_TEST_USERNAME, "test_group").await;
    rsclient
        .idm_person_account_primary_credential_set_password(
            NOT_ADMIN_TEST_USERNAME,
            NOT_ADMIN_TEST_PASSWORD,
        )
        .await
        .expect("Failed to set password");
}

/// The IDs of all recorded sessions of the test person, using one of those sessions. Sessions are
/// recorded shortly after they are issued, so this waits for the expected number. A session can
/// only be elevated once it is recorded.
pub(crate) async fn recorded_sessions(
    browser: &Browser<'_>,
    bearer: &str,
    count: usize,
) -> Vec<String> {
    let path = format!("/v1/account/{NOT_ADMIN_TEST_USERNAME}/_user_auth_token");
    for _ in 0..50 {
        let response = browser.send(Method::GET, &path, Some(bearer)).await;
        assert_eq!(response.status(), StatusCode::OK);
        let sessions: Vec<UatStatus> = response.json().await.expect("Invalid sessions");
        if sessions.len() >= count {
            return sessions
                .iter()
                .map(|session| session.session_id.to_string())
                .collect();
        }
        sleep(Duration::from_millis(100)).await;
    }
    panic!("Sessions were not recorded");
}

fn now() -> OffsetDateTime {
    OffsetDateTime::UNIX_EPOCH + duration_from_epoch_now()
}

fn parse_time(value: &Value) -> OffsetDateTime {
    OffsetDateTime::parse(value.as_str().expect("Not a string"), &Rfc3339)
        .expect("Not an RFC 3339 time")
}

#[kanidmd_testkit::test]
async fn test_session_states(rsclient: &KanidmClient) {
    let browser = Browser::new(rsclient);
    create_person(rsclient).await;

    // Without a session, or with a token we did not issue.
    let anonymous = json!({ "state": "anonymous" });
    assert_eq!(browser.session(None).await, anonymous);
    assert_eq!(browser.session(Some("bearer=invalid")).await, anonymous);

    let person = rsclient
        .idm_person_account_get(NOT_ADMIN_TEST_USERNAME)
        .await
        .expect("Failed to get person")
        .expect("Person not found");
    let person_uuid = &person.attrs["uuid"][0];

    // Before elevation.
    let bearer = browser
        .cookie_login(NOT_ADMIN_TEST_USERNAME, NOT_ADMIN_TEST_PASSWORD)
        .await;
    let session = browser.session(Some(&bearer)).await;
    assert!(parse_time(&session["expires_at"]) > now());
    assert_eq!(
        session,
        json!({
            "state": "authenticated",
            "uuid": person_uuid,
            "spn": "krab_test_user@localhost",
            "display_name": "krab_test_user",
            "ui_hints": ["credentialupdate"],
            "expires_at": session["expires_at"],
            "privilege": { "state": "reauth_required" },
        })
    );

    // After elevation. This does not extend the session.
    recorded_sessions(&browser, &bearer, 1).await;
    let elevated = browser
        .cookie_reauth(&bearer, NOT_ADMIN_TEST_PASSWORD)
        .await;
    let elevated_session = browser.session(Some(&elevated)).await;
    assert_eq!(elevated_session["expires_at"], session["expires_at"]);
    let privilege = &elevated_session["privilege"];
    assert_eq!(privilege["state"], "active");
    assert!(parse_time(&privilege["expires_at"]) > now());

    // An anonymous login is a session that can never have privileges.
    let (cookies, state) = browser
        .login(
            "anonymous",
            AuthCredential::Anonymous,
            AuthIssueSession::Cookie,
        )
        .await;
    let bearer = assert_cookie_issued(&cookies, state);
    let session = browser.session(Some(&bearer)).await;
    assert_eq!(session["state"], "authenticated");
    assert_eq!(session["privilege"], json!({ "state": "read_only" }));
}

#[kanidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_session_expiry_and_revocation(rsclient: &KanidmClient) {
    let browser = Browser::new(rsclient);
    let expired = json!({ "state": "expired" });
    create_person(rsclient).await;

    // A session that is revoked before it expires.
    let bearer = browser
        .cookie_login(NOT_ADMIN_TEST_USERNAME, NOT_ADMIN_TEST_PASSWORD)
        .await;
    assert_eq!(
        browser.session(Some(&bearer)).await["state"],
        "authenticated"
    );
    for session_id in recorded_sessions(&browser, &bearer, 1).await {
        let path = format!("/v1/account/{NOT_ADMIN_TEST_USERNAME}/_user_auth_token/{session_id}");
        let response = browser.send(Method::DELETE, &path, Some(&bearer)).await;
        assert_eq!(response.status(), StatusCode::OK);
    }
    assert_eq!(browser.session(Some(&bearer)).await, expired);

    // An elevation that expires within a session that does not.
    rsclient
        .group_account_policy_privilege_expiry_set(PRIVILEGE_GROUP, 5)
        .await
        .expect("Failed to set privilege expiry");
    let bearer = browser
        .cookie_login(NOT_ADMIN_TEST_USERNAME, NOT_ADMIN_TEST_PASSWORD)
        .await;
    // Including the revoked session.
    recorded_sessions(&browser, &bearer, 2).await;
    let bearer = browser
        .cookie_reauth(&bearer, NOT_ADMIN_TEST_PASSWORD)
        .await;
    assert_eq!(
        browser.session(Some(&bearer)).await["privilege"]["state"],
        "active"
    );
    sleep(Duration::from_secs(6)).await;
    assert_eq!(
        browser.session(Some(&bearer)).await["privilege"],
        json!({ "state": "reauth_required" })
    );

    // A session that expires. Logging out must still clear its cookies.
    rsclient
        .group_account_policy_authsession_expiry_set(PRIVILEGE_GROUP, 1)
        .await
        .expect("Failed to set session expiry");
    let bearer = browser
        .cookie_login(NOT_ADMIN_TEST_USERNAME, NOT_ADMIN_TEST_PASSWORD)
        .await;
    sleep(Duration::from_secs(3)).await;
    assert_eq!(browser.session(Some(&bearer)).await, expired);

    // The profile page leads to the login page.
    let response = browser
        .send(Method::GET, "/ui/profile", Some(&bearer))
        .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(response.headers()[header::LOCATION], "/ui");

    for (method, path, status) in [
        (Method::POST, "/v1/logout", StatusCode::OK),
        (Method::GET, "/v1/logout", StatusCode::OK),
        (Method::GET, "/ui/logout", StatusCode::SEE_OTHER),
    ] {
        let response = browser.send(method, path, Some(&bearer)).await;
        assert_eq!(response.status(), status);
        assert_session_cookies_cleared(&response);
    }
}

#[kanidmd_testkit::test]
async fn test_session_refuses_api_tokens(rsclient: &KanidmClient) {
    let browser = Browser::new(rsclient);
    login_put_admin_idm_admins(rsclient).await;

    rsclient
        .idm_service_account_create("test_service", "Test Service", NAME_IDM_ADMINS)
        .await
        .expect("Failed to create service account");

    for compact in [false, true] {
        let token = rsclient
            .idm_service_account_generate_api_token("test_service", "test", None, false, compact)
            .await
            .expect("Failed to create api token");

        // The token is valid, but it is not an interactive session.
        for path in ["/v1/auth/valid", "/v1/session"] {
            let expect = if path == "/v1/session" {
                StatusCode::UNAUTHORIZED
            } else {
                StatusCode::OK
            };
            let response = browser
                .bare(Method::GET, path, None)
                .bearer_auth(&token)
                .send()
                .await
                .expect("Failed to send request");
            assert_eq!(response.status(), expect);
        }

        let cookie = format!("bearer={token}");
        let response = browser
            .send(Method::GET, "/v1/session", Some(&cookie))
            .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        // Once it is not valid, there is no way to tell that it was an api token.
        let expired = rsclient
            .idm_service_account_generate_api_token(
                "test_service",
                "expired",
                Some(now() - Duration::from_secs(60)),
                false,
                compact,
            )
            .await
            .expect("Failed to create api token");
        assert_eq!(
            browser.session(Some(&format!("bearer={expired}"))).await,
            json!({ "state": "expired" })
        );
    }
}

#[kanidmd_testkit::test]
async fn test_token_mode_unchanged(rsclient: &KanidmClient) {
    let browser = Browser::new(rsclient);

    let (cookies, state) = browser
        .login(
            IDM_ADMIN_TEST_USER,
            AuthCredential::Password(IDM_ADMIN_TEST_PASSWORD.to_string()),
            AuthIssueSession::Token,
        )
        .await;
    let AuthState::Success(token) = state else {
        panic!("Login failed");
    };
    assert!(cookies.is_empty());

    // Bearer tokens work without browser headers, whatever else is present.
    for (index, (name, value)) in [
        ("x-unused", ""),
        CROSS_SITE,
        ("origin", "https://example.com"),
    ]
    .into_iter()
    .enumerate()
    {
        let response = browser
            .bare(Method::POST, "/v1/group", Some("bearer=invalid"))
            .bearer_auth(&token)
            .header(name, value)
            .json(&json!({ "attrs": { "name": [format!("test_{index}")] } }))
            .send()
            .await
            .expect("Failed to send request");
        assert_eq!(response.status(), StatusCode::OK);
    }
}

#[kanidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_site_info(rsclient: &KanidmClient) {
    let browser = Browser::new(rsclient);
    login_put_admin_idm_admins(rsclient).await;

    let site = async || {
        let response = browser.send(Method::GET, "/v1/site", None).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_no_cache!(response);
        response.json::<Value>().await.expect("Invalid site")
    };

    rsclient
        .idm_domain_set_display_name("Example")
        .await
        .expect("Failed to set display name");

    assert_eq!(
        site().await,
        json!({
            "display_name": "Example",
            "has_image": false,
            "signup_enabled": false,
            "recovery_enabled": false,
        })
    );
    let response = browser.send(Method::GET, "/v1/site/image", None).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    let image = std::fs::read("../../server/lib/src/valueset/image/test_images/ok.png")
        .expect("Failed to read image");
    rsclient
        .idm_domain_update_image(ImageValue::new(
            "test".to_string(),
            kanidm_proto::internal::ImageType::Png,
            image.clone(),
        ))
        .await
        .expect("Failed to set image");
    rsclient
        .idm_set_domain_allow_account_recovery(true)
        .await
        .expect("Failed to enable recovery");

    assert_eq!(
        site().await,
        json!({
            "display_name": "Example",
            "has_image": true,
            "signup_enabled": false,
            "recovery_enabled": true,
        })
    );

    // The current UI continues to use the existing address.
    for path in ["/v1/site/image", "/ui/images/domain"] {
        let response = browser.send(Method::GET, path, None).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CONTENT_TYPE], "image/png");
        assert_eq!(response.bytes().await.expect("No image"), image);
    }
}

#[kanidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_logout(rsclient: &KanidmClient) {
    let browser = Browser::new(rsclient);
    create_person(rsclient).await;

    let mut ended = Vec::new();
    for (method, path) in [
        (Method::POST, "/v1/logout"),
        (Method::GET, "/v1/logout"),
        (Method::GET, "/ui/logout"),
    ] {
        let bearer = browser
            .cookie_login(NOT_ADMIN_TEST_USERNAME, NOT_ADMIN_TEST_PASSWORD)
            .await;

        // This is safe to repeat, and to call without a session.
        for cookie in [Some(bearer.as_str()), Some(bearer.as_str()), None] {
            let response = browser.send(method.clone(), path, cookie).await;
            assert_session_cookies_cleared(&response);
            if path == "/v1/logout" {
                assert_eq!(response.status(), StatusCode::OK);
                assert_eq!(response.text().await.expect("No body"), "null");
            } else {
                assert_eq!(response.status(), StatusCode::SEE_OTHER);
            }
        }

        // The server ended the session. It did not only clear the cookie.
        assert_eq!(
            browser.session(Some(&bearer)).await,
            json!({ "state": "expired" })
        );
        ended.push(bearer);
    }

    // Sessions are recorded after they are issued. Each of these logged out right away, so check
    // that the records did not bring any of them back.
    let bearer = browser
        .cookie_login(NOT_ADMIN_TEST_USERNAME, NOT_ADMIN_TEST_PASSWORD)
        .await;
    recorded_sessions(&browser, &bearer, 4).await;
    for ended in ended {
        assert_eq!(
            browser.session(Some(&ended)).await,
            json!({ "state": "expired" })
        );
    }
}

#[kanidmd_testkit::test]
async fn test_origin_check_api(rsclient: &KanidmClient) {
    let browser = Browser::new(rsclient);
    login_put_admin_idm_admins(rsclient).await;

    let bearer = browser
        .cookie_login(IDM_ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD)
        .await;

    let create_group = async |name: &str, site: Option<(&str, &str)>| {
        let mut request = browser
            .bare(Method::POST, "/v1/group", Some(&bearer))
            .json(&json!({ "attrs": { "name": [name] } }));
        if let Some((name, value)) = site {
            request = request.header(name, value);
        }
        let status = request.send().await.expect("Failed to send").status();
        let created = rsclient
            .idm_group_get(name)
            .await
            .expect("Failed to get group")
            .is_some();
        (status, created)
    };

    let origin = rsclient.get_origin().origin().ascii_serialization();
    let rejected = (StatusCode::FORBIDDEN, false);
    let created = (StatusCode::OK, true);

    for site in [
        None,
        Some(SAME_SITE),
        Some(CROSS_SITE),
        Some(("sec-fetch-site", "none")),
        Some(("origin", "http://sibling.localhost")),
        Some(("origin", "null")),
    ] {
        assert_eq!(create_group("test_rejected", site).await, rejected);
    }
    assert_eq!(create_group("test_a", Some(SAME_ORIGIN)).await, created);
    assert_eq!(
        create_group("test_b", Some(("origin", &origin))).await,
        created
    );

    // A rejection must not be cached.
    let response = browser
        .bare(Method::GET, "/v1/session", Some(&bearer))
        .header(CROSS_SITE.0, CROSS_SITE.1)
        .send()
        .await
        .expect("Failed to send request");
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_no_cache!(response);

    // Neither another site nor a sibling can end the session. This includes when the browser
    // withheld the cookies, as the response would still clear them.
    for method in [Method::GET, Method::POST] {
        for site in [SAME_SITE, CROSS_SITE] {
            for cookie in [Some(bearer.as_str()), None] {
                let response = browser
                    .bare(method.clone(), "/v1/logout", cookie)
                    .header(site.0, site.1)
                    .send()
                    .await
                    .expect("Failed to send request");
                assert_eq!(response.status(), StatusCode::FORBIDDEN);
                assert!(set_cookies(&response).is_empty());
                assert!(response.headers().contains_key("x-kanidm-opid"));
            }
        }
    }
    assert_eq!(
        browser.session(Some(&bearer)).await["state"],
        "authenticated"
    );

    // Nor can they log the browser in.
    for site in [SAME_SITE, CROSS_SITE] {
        let response = browser
            .bare(Method::POST, "/v1/auth", None)
            .header(site.0, site.1)
            .json(&AuthRequest {
                step: AuthStep::Init(ADMIN_TEST_USER.to_string()),
            })
            .send()
            .await
            .expect("Failed to send request");
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert!(set_cookies(&response).is_empty());
    }
}

/// Log in and make a change with the current UI, as a browser does.
#[kanidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_origin_check_web_ui(rsclient: &KanidmClient) {
    let browser = Browser::new(rsclient);
    login_put_admin_idm_admins(rsclient).await;

    let post = async |path: &str, form: Value, cookie: Option<&str>, site: (&str, &str)| {
        browser
            .bare(Method::POST, path, cookie)
            .header(site.0, site.1)
            .header("hx-request", "true")
            .form(&form)
            .send()
            .await
            .expect("Failed to send form")
    };

    let begin = json!({ "username": IDM_ADMIN_TEST_USER });
    for site in [SAME_SITE, CROSS_SITE] {
        let response = post("/ui/login/begin", begin.clone(), None, site).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert!(set_cookies(&response).is_empty());
    }

    let response = post("/ui/login/begin", begin, None, SAME_ORIGIN).await;
    assert_eq!(response.status(), StatusCode::OK);
    let cookies = set_cookies(&response);
    let login_cookie = cookie_pair(find_cookie(&cookies, "auth-session-id"));

    let response = post(
        "/ui/login/pw",
        json!({ "password": IDM_ADMIN_TEST_PASSWORD }),
        Some(login_cookie),
        SAME_ORIGIN,
    )
    .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(response.headers()[header::LOCATION], "/ui/apps");

    // The same cookie that the JSON API sets.
    let cookies = set_cookies(&response);
    let bearer = find_cookie(&cookies, "bearer");
    assert!(has_attribute(bearer, "HttpOnly"));
    assert!(has_attribute(bearer, "SameSite=Lax"));
    assert!(has_attribute(bearer, "Path=/"));
    assert!(bearer.contains("Max-Age="));
    assert!(is_host_only(bearer));
    let bearer = cookie_pair(bearer);

    // Links from other sites continue to work.
    let response = browser
        .bare(Method::GET, "/ui/apps", Some(bearer))
        .header(CROSS_SITE.0, CROSS_SITE.1)
        .send()
        .await
        .expect("Failed to send request");
    assert_eq!(response.status(), StatusCode::OK);

    for (site, status) in [
        (SAME_SITE, StatusCode::FORBIDDEN),
        (CROSS_SITE, StatusCode::FORBIDDEN),
        (SAME_ORIGIN, StatusCode::OK),
    ] {
        let form = json!({ "name": "test_ui_group" });
        let response = post("/ui/api/admin/group/create", form, Some(bearer), site).await;
        assert_eq!(response.status(), status);
        assert_eq!(
            rsclient
                .idm_group_get("test_ui_group")
                .await
                .expect("Failed to get group")
                .is_some(),
            status == StatusCode::OK
        );
    }

    let response = browser
        .bare(Method::GET, "/ui/logout", Some(bearer))
        .header(CROSS_SITE.0, CROSS_SITE.1)
        .send()
        .await
        .expect("Failed to send request");
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(set_cookies(&response).is_empty());
}

/// These pages begin a credential change when they are opened, so a link from another site goes to
/// the profile page instead.
#[kanidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_origin_check_credential_pages(rsclient: &KanidmClient) {
    let browser = Browser::new(rsclient);
    create_person(rsclient).await;
    let bearer = browser
        .cookie_login(NOT_ADMIN_TEST_USERNAME, NOT_ADMIN_TEST_PASSWORD)
        .await;
    recorded_sessions(&browser, &bearer, 1).await;
    let bearer = browser
        .cookie_reauth(&bearer, NOT_ADMIN_TEST_PASSWORD)
        .await;

    for path in ["/ui/enrol", "/ui/update_credentials"] {
        for site in [SAME_SITE, CROSS_SITE] {
            let response = browser
                .bare(Method::GET, path, Some(&bearer))
                .header(site.0, site.1)
                .send()
                .await
                .expect("Failed to send request");
            assert_eq!(response.status(), StatusCode::SEE_OTHER);
            assert_eq!(response.headers()[header::LOCATION], "/ui/profile");
            assert!(set_cookies(&response).is_empty());
        }
        let response = browser.send(Method::GET, path, Some(&bearer)).await;
        assert_eq!(response.status(), StatusCode::OK);
    }

    // The user can continue from there.
    let response = browser
        .bare(Method::GET, "/ui/profile", Some(&bearer))
        .header(CROSS_SITE.0, CROSS_SITE.1)
        .send()
        .await
        .expect("Failed to send request");
    assert_eq!(response.status(), StatusCode::OK);
    let body = response.text().await.expect("No body");
    assert!(body.contains("/ui/enrol") && body.contains("/ui/update_credentials"));

    // If the session has ended, it leads to the login page.
    let response = browser
        .send(Method::POST, "/v1/logout", Some(&bearer))
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let response = browser
        .send(Method::GET, "/ui/profile", Some(&bearer))
        .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(response.headers()[header::LOCATION], "/ui");
}

/// kanidm_client stores the in-progress login cookie. This must not affect the requests that
/// it makes without a token.
#[kanidmd_testkit::test]
async fn test_kanidm_client_after_failed_login(rsclient: &KanidmClient) {
    rsclient
        .auth_simple_password(ADMIN_TEST_USER, "incorrect password")
        .await
        .expect_err("Login must fail");

    let error = rsclient
        .idm_account_credential_update_exchange("invalid".to_string())
        .await
        .expect_err("Exchange must fail");
    // It reached the handler.
    assert!(matches!(
        error,
        ClientError::Http(status, _, _) if status != StatusCode::FORBIDDEN
    ));

    // The client can continue to log in and out. The failed account is temporarily locked.
    for _ in 0..2 {
        rsclient
            .auth_simple_password(IDM_ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD)
            .await
            .expect("Failed to log in");
        rsclient.logout().await.expect("Failed to log out");
    }
}

/// Create a self-signed client certificate and its key, as PEM.
fn client_certificate() -> (String, String) {
    let subject = Name::from_str("CN=Test Client").expect("Invalid subject");
    let key = EcdsaP256SigningKey::generate();
    let public_key = SubjectPublicKeyInfoOwned::from_key(&EcdsaP256VerifyingKey::from(&key))
        .expect("Invalid public key");
    let names = vec![GeneralName::DnsName(
        Ia5String::new("client.localhost").expect("Invalid name"),
    )];
    let profile = Subscriber {
        certificate_type: CertificateType::domain_validated(subject.clone(), names)
            .expect("Invalid certificate type"),
        issuer: subject,
        client_auth: true,
        tls12_options: Default::default(),
        enable_data_encipherment: Default::default(),
    };
    let not_before = SystemTime::now() - Duration::from_secs(60);
    let validity = Validity::new(
        Time::try_from(not_before).expect("Invalid time"),
        Time::try_from(not_before + Duration::from_secs(86400)).expect("Invalid time"),
    );
    let certificate = CertificateBuilder::new(
        profile,
        uuid_to_serial(Uuid::new_v4()),
        validity,
        public_key,
    )
    .expect("Invalid certificate")
    .build::<EcdsaP256SigningKey, EcdsaP256DerSignature>(&key)
    .expect("Failed to sign certificate");

    (
        certificate
            .to_pem(Default::default())
            .expect("Failed to encode certificate"),
        key.to_pkcs8_pem(Default::default())
            .expect("Failed to encode key")
            .to_string(),
    )
}

/// Client certificates must continue to work for requests that aren't from a browser.
#[tokio::test]
async fn test_client_certificate() {
    let dir = tempfile::tempdir().expect("Failed to create directory");
    let (certificate, key) = client_certificate();
    std::fs::write(dir.path().join("client.0"), &certificate).expect("Failed to write certificate");

    let mut config = Configuration::new_for_test();
    config.role = ServerRole::WriteReplica;
    config.origin = "https://localhost".parse().expect("Invalid origin");
    config.tls_config = Some(TlsConfiguration {
        chain: dir.path().join("chain.pem"),
        key: dir.path().join("key.pem"),
        client_ca: Some(dir.path().to_path_buf()),
    });
    kanidmd_core::cert_generate_core(&config);

    let mut env = setup_async_test(config).await;
    let rsclient = &env.rsclient;
    create_person(rsclient).await;
    let person = rsclient
        .idm_person_account_get(NOT_ADMIN_TEST_USERNAME)
        .await
        .expect("Failed to get person")
        .expect("Person not found");
    let person_uuid = &person.attrs["uuid"][0];

    // Map the certificate to the person.
    rsclient
        .create(vec![Entry {
            attrs: [
                (
                    "class".to_string(),
                    vec!["object".to_string(), "client_certificate".to_string()],
                ),
                ("refers".to_string(), vec![person_uuid.clone()]),
                ("certificate".to_string(), vec![certificate.clone()]),
            ]
            .into(),
        }])
        .await
        .expect("Failed to create client certificate");

    let client = |identity: Option<Identity>| {
        let mut builder = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .tls_danger_accept_invalid_certs(true);
        if let Some(identity) = identity {
            builder = builder.identity(identity);
        }
        Browser {
            rsclient,
            http: builder.build().expect("Failed to build client"),
        }
    };
    let with_cert = client(Some(
        Identity::from_pem(format!("{certificate}{key}").as_bytes()).expect("Invalid identity"),
    ));

    // Without browser headers, this has access as the person.
    let response = with_cert
        .bare(Method::GET, "/v1/self", None)
        .send()
        .await
        .expect("Failed to send request");
    assert_eq!(response.status(), StatusCode::OK);
    let response: Value = response.json().await.expect("Invalid response");
    assert_eq!(&response["youare"]["attrs"]["uuid"][0], person_uuid);

    // This includes methods other than GET. The request reaches the handler.
    let search = json!({ "filter": { "eq": ["name", NOT_ADMIN_TEST_USERNAME] } });
    let send_search = async |site: Option<(&str, &str)>| {
        let mut request = with_cert
            .bare(Method::POST, "/v1/raw/search", None)
            .json(&search);
        if let Some((name, value)) = site {
            request = request.header(name, value);
        }
        request
            .send()
            .await
            .expect("Failed to send request")
            .status()
    };
    assert_eq!(send_search(None).await, StatusCode::OK);
    assert_eq!(send_search(Some(SAME_ORIGIN)).await, StatusCode::OK);
    assert_eq!(send_search(Some(CROSS_SITE)).await, StatusCode::FORBIDDEN);

    // The certificate has precedence over a bearer token, and has no privileges.
    let without_cert = client(None);
    let cred = AuthCredential::Password(IDM_ADMIN_TEST_PASSWORD.to_string());
    let (cookies, state) = without_cert
        .login(IDM_ADMIN_TEST_USER, cred, AuthIssueSession::Cookie)
        .await;
    assert!(cookies.iter().all(|cookie| has_attribute(cookie, "Secure")));
    let bearer = assert_cookie_issued(&cookies, state);
    let session = with_cert.session(Some(&bearer)).await;
    assert_eq!(&session["uuid"], person_uuid);
    assert_eq!(session["privilege"], json!({ "state": "read_only" }));

    // Logging out ends the session of the bearer token, and does not affect the certificate.
    for cookie in [Some(bearer.as_str()), None] {
        let response = with_cert.send(Method::POST, "/v1/logout", cookie).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_session_cookies_cleared(&response);
    }
    assert_eq!(
        without_cert.session(Some(&bearer)).await,
        json!({ "state": "expired" })
    );
    assert_eq!(&with_cert.session(None).await["uuid"], person_uuid);

    test_authorise_client_certificate(rsclient, &with_cert).await;

    env.core_handle.shutdown().await;
}
