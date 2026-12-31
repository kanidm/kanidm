//! Tests of the endpoints for mail clients that use OAuth2 for Exchange.

use crate::testkit::{
    authorise::{setup, Window},
    login::{location, query},
    session::{find_cookie, has_attribute, set_cookies, Browser, CROSS_SITE},
};
use base64::{engine::general_purpose::URL_SAFE, Engine as _};
use compact_jwt::{
    crypto::{JwsEs256Verifier, JwsRs256Verifier},
    JwkKeySet, JwsCompact, JwsVerifier,
};
use kanidm_client::{KanidmClient, StatusCode};
use kanidm_proto::constants::uri::{
    ADFS_AUTHORISE, ADFS_COMMON_OPENID_CONFIGURATION, ADFS_FORM_RESPONSE, ADFS_KEYS,
    ADFS_OAUTH2_OPENID_CONFIGURATION, ADFS_OPENID_CONFIGURATION, ADFS_TOKEN_ENDPOINT,
    ADFS_V2_AUTHORISE, ADFS_V2_OPENID_CONFIGURATION, ADFS_V2_TOKEN_ENDPOINT, OAUTH2_TOKEN_ENDPOINT,
    OAUTH2_TOKEN_INTROSPECT_ENDPOINT, OAUTH2_TOKEN_REVOKE_ENDPOINT,
};
use kanidm_proto::internal::COOKIE_AUTHORISE_RESPONSE;
use kanidm_proto::oauth2_registration::{Command, Reply};
use kanidmd_core::config::ServerRole;
use kanidmd_lib::idm::oauth2::PkceS256Secret;
use kanidmd_testkit::{assert_no_cache, NOT_ADMIN_TEST_EMAIL, NOT_ADMIN_TEST_USERNAME};
use reqwest::{Method, Response};
use serde_json::{json, Value};
use std::str::FromStr;
use url::{form_urlencoded, Url};
use uuid::{uuid, Uuid};

pub(crate) const CLIENT: &str = "stalwart_mail";
pub(crate) const RESOURCE: &str = "https://mail.example.com";
const OUTLOOK: Uuid = uuid!("d3590ed6-52b3-4102-aeff-aad2292ab01c");
const OUTLOOK_REDIRECT: &str = "msauth.com.microsoft.Outlook://auth";
const OUTLOOK_SCOPE: &str = "profile offline_access openid https://mail.example.com//openid";
pub(crate) const APPLE_MAIL: Uuid = uuid!("f8d98a96-0999-43f5-8af3-69971c7bb423");
pub(crate) const APPLE_REDIRECT: &str = "com.apple.Preferences://oauth-redirect";

/// Use the client library, as the command line tools do.
pub(crate) async fn setup_mail(rsclient: &KanidmClient) {
    setup(rsclient).await;
    rsclient
        .idm_person_account_set_attr(NOT_ADMIN_TEST_USERNAME, "mail", &[NOT_ADMIN_TEST_EMAIL])
        .await
        .unwrap();
    rsclient
        .idm_oauth2_rs_public_create(CLIENT, "Mail", "https://stalwart.example.com")
        .await
        .unwrap();
    for redirect in [OUTLOOK_REDIRECT, APPLE_REDIRECT] {
        rsclient
            .idm_oauth2_client_add_origin(CLIENT, &Url::parse(redirect).unwrap())
            .await
            .unwrap();
    }
    rsclient
        .idm_oauth2_rs_update_scope_map(CLIENT, "test_group", vec!["openid", "mail"])
        .await
        .unwrap();
    rsclient
        .idm_oauth2_client_add_resource(CLIENT, RESOURCE)
        .await
        .unwrap();
    for id in [OUTLOOK, APPLE_MAIL] {
        rsclient
            .idm_oauth2_client_add_adfs_client_id(CLIENT, id)
            .await
            .unwrap();
    }
}

pub(crate) fn encode(parameters: &[(&str, &str)]) -> String {
    form_urlencoded::Serializer::new(String::new())
        .extend_pairs(parameters)
        .finish()
}

pub(crate) async fn post(browser: &Browser<'_>, path: &str, form: &[(&str, &str)]) -> Response {
    let response = browser
        .bare(Method::POST, path, None)
        .form(form)
        .send()
        .await
        .unwrap();
    assert_no_cache!(response);
    response
}

pub(crate) async fn tokens(browser: &Browser<'_>, form: &[(&str, &str)]) -> Value {
    let response = post(browser, ADFS_TOKEN_ENDPOINT, form).await;
    assert_eq!(response.status(), StatusCode::OK);
    response.json().await.unwrap()
}

async fn get(browser: &Browser<'_>, path: &str) -> Response {
    let response = browser.bare(Method::GET, path, None).send().await.unwrap();
    assert_no_cache!(response);
    response
}

async fn claims(browser: &Browser<'_>, token: &Value) -> Value {
    let keys: JwkKeySet = get(browser, ADFS_KEYS).await.json().await.unwrap();
    let token = JwsCompact::from_str(token.as_str().unwrap()).unwrap();
    keys.keys
        .iter()
        .find_map(|key| JwsRs256Verifier::try_from(key).unwrap().verify(&token).ok())
        .unwrap()
        .from_json()
        .unwrap()
}

#[kanidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_adfs_mail_clients(rsclient: &KanidmClient) {
    setup_mail(rsclient).await;
    let browser = Browser::new(rsclient);
    let mut window = Window::with_person(&browser).await;
    let outlook = OUTLOOK.to_string();
    let apple_mail = APPLE_MAIL.to_string();
    let apple_request = [
        ("response_type", "code"),
        ("client_id", apple_mail.as_str()),
        ("redirect_uri", APPLE_REDIRECT),
        ("resource", RESOURCE),
    ];
    let apple_path = format!("{ADFS_AUTHORISE}?{}", encode(&apple_request));

    // An administrator has to enable this.
    for path in [
        ADFS_OPENID_CONFIGURATION,
        ADFS_OAUTH2_OPENID_CONFIGURATION,
        ADFS_V2_OPENID_CONFIGURATION,
        ADFS_COMMON_OPENID_CONFIGURATION,
        ADFS_KEYS,
    ] {
        assert_eq!(get(&browser, path).await.status(), StatusCode::NOT_FOUND);
    }
    let response = window.open_path(&apple_path).await;
    assert!(set_cookies(&response).is_empty());
    assert!(location(&response).starts_with("/ui/authorise/failed?opid="));
    let response = post(
        &browser,
        ADFS_TOKEN_ENDPOINT,
        &[
            ("grant_type", "authorization_code"),
            ("client_id", &apple_mail),
            ("redirect_uri", APPLE_REDIRECT),
            ("code", "code"),
        ],
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    rsclient
        .idm_oauth2_client_set_adfs_compat(CLIENT, true)
        .await
        .unwrap();
    for path in [
        ADFS_OPENID_CONFIGURATION,
        ADFS_OAUTH2_OPENID_CONFIGURATION,
        ADFS_V2_OPENID_CONFIGURATION,
        ADFS_COMMON_OPENID_CONFIGURATION,
    ] {
        let response = get(&browser, path).await;
        assert_eq!(response.status(), StatusCode::OK);
        let metadata: Value = response.json().await.unwrap();
        for (name, path) in [
            ("issuer", "/adfs"),
            ("authorization_endpoint", ADFS_AUTHORISE),
            ("token_endpoint", ADFS_TOKEN_ENDPOINT),
            ("jwks_uri", ADFS_KEYS),
        ] {
            assert_eq!(metadata[name], rsclient.make_url(path).as_str(), "{name}");
        }
        assert_eq!(
            metadata["id_token_signing_alg_values_supported"],
            json!(["RS256"])
        );
    }

    // Outlook, with a verifier and its own parameters.
    let secret = PkceS256Secret::default();
    let challenge = URL_SAFE.encode(secret.to_challenge());
    let verifier = secret.to_verifier();
    let request = [
        ("response_type", "code"),
        ("client_id", outlook.as_str()),
        ("redirect_uri", OUTLOOK_REDIRECT),
        ("scope", OUTLOOK_SCOPE),
        ("state", "outlook state"),
        ("code_challenge", &challenge),
        ("code_challenge_method", "S256"),
        ("x-client-SKU", "MSAL.OSX"),
        ("x-client-CPU", "arm64"),
        ("client-request-id", "b9f3a1de-58a5-4bd7-a6a4-37e0a4b7ac5d"),
        ("haschrome", "1"),
    ];
    let response = window
        .open_path(&format!("{ADFS_AUTHORISE}?{}", encode(&request)))
        .await;
    let (step, url) = window.consent_to(Window::begun(&response)).await;
    assert_eq!(step["resources"], json!([RESOURCE]));
    assert_eq!(query(&url, "state"), "outlook state");
    let answer = tokens(
        &browser,
        &[
            ("grant_type", "authorization_code"),
            ("client_id", &outlook),
            ("redirect_uri", OUTLOOK_REDIRECT),
            ("code", &query(&url, "code")),
            ("code_verifier", &verifier),
            ("scope", OUTLOOK_SCOPE),
            ("client_info", "1"),
            ("x-client-SKU", "MSAL.OSX"),
        ],
    )
    .await;
    assert_eq!(answer["token_type"], "Bearer");
    let resource_scope = format!("{RESOURCE}//openid");
    assert!(answer["scope"]
        .as_str()
        .unwrap()
        .split(' ')
        .any(|scope| scope == resource_scope));
    assert!(answer["refresh_token_expires_in"].is_u64());
    let access = claims(&browser, &answer["access_token"]).await;
    let id = claims(&browser, &answer["id_token"]).await;
    assert_eq!(access["aud"], RESOURCE);
    assert_eq!(id["aud"], outlook);
    assert_eq!(id["uid"], id["sub"]);
    assert!(id["sid"].as_str().unwrap().starts_with("S-1-12-1-"));
    for claims in [access, id] {
        assert_eq!(claims["iss"], rsclient.make_url("/adfs").as_str());
        assert_eq!(claims["upn"], NOT_ADMIN_TEST_EMAIL);
        assert_eq!(claims["email"], NOT_ADMIN_TEST_EMAIL);
    }

    // Apple Mail, without a challenge and scopes, from a form.
    let response = browser
        .bare(Method::POST, ADFS_AUTHORISE, Some(&window.cookies()))
        .header(CROSS_SITE.0, CROSS_SITE.1)
        .header("sec-fetch-mode", "navigate")
        .form(&apple_request)
        .send()
        .await
        .unwrap();
    assert_no_cache!(response);
    window.receive(&set_cookies(&response));
    let (_, url) = window.consent_to(Window::begun(&response)).await;
    let form = [
        ("grant_type", "authorization_code"),
        ("client_id", apple_mail.as_str()),
        ("redirect_uri", APPLE_REDIRECT),
        ("code", &query(&url, "code")),
        // iOS sends this without an earlier challenge.
        ("code_verifier", &verifier),
    ];
    // The standard endpoint has no use for this code.
    let mut standard_form = form;
    standard_form[1].1 = CLIENT;
    for path in [OAUTH2_TOKEN_ENDPOINT, ADFS_TOKEN_ENDPOINT] {
        let response = post(&browser, path, &standard_form).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body: Value = response.json().await.unwrap();
        assert_eq!(body["error"], "invalid_grant");
    }
    let first = tokens(&browser, &form).await;
    assert!(first["id_token"].is_string());

    // Two processes refresh at the same time.
    let refresh = |token: &Value| {
        let form = [
            ("grant_type", "refresh_token".to_string()),
            ("client_id", apple_mail.clone()),
            ("refresh_token", token.as_str().unwrap().to_string()),
        ];
        browser
            .bare(Method::POST, ADFS_TOKEN_ENDPOINT, None)
            .form(&form)
            .send()
    };
    let (one, two) = tokio::join!(
        refresh(&first["refresh_token"]),
        refresh(&first["refresh_token"])
    );
    for response in [one.unwrap(), two.unwrap()] {
        assert_eq!(response.status(), StatusCode::OK);
        let answer: Value = response.json().await.unwrap();
        // Neither of the requests revoked the grant.
        let response = post(
            &browser,
            OAUTH2_TOKEN_INTROSPECT_ENDPOINT,
            &[("token", answer["access_token"].as_str().unwrap())],
        )
        .await;
        let body: Value = response.json().await.unwrap();
        assert_eq!(body["active"], true, "{body}");
    }

    rsclient
        .idm_oauth2_client_set_adfs_compat(CLIENT, false)
        .await
        .unwrap();
    let response = refresh(&first["refresh_token"]).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let response = window.open_path(&apple_path).await;
    assert!(location(&response).starts_with("/ui/authorise/failed?opid="));
    rsclient
        .idm_oauth2_client_remove_adfs_client_id(CLIENT, OUTLOOK)
        .await
        .unwrap();
}

/// Apple Mail names the resource only in the scope, and uses the addresses of version 2.
#[kanidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_adfs_version_2(rsclient: &KanidmClient) {
    setup_mail(rsclient).await;
    rsclient
        .idm_oauth2_rs_update_scope_map(
            CLIENT,
            "test_group",
            vec!["EAS.AccessAsUser.All", "EWS.AccessAsUser.All"],
        )
        .await
        .unwrap();
    rsclient
        .idm_oauth2_client_set_adfs_compat(CLIENT, true)
        .await
        .unwrap();
    let browser = Browser::new(rsclient);
    let mut window = Window::with_person(&browser).await;
    let apple_mail = APPLE_MAIL.to_string();
    let secret = PkceS256Secret::default();
    let challenge = URL_SAFE.encode(secret.to_challenge());
    let scope = format!("{RESOURCE}/EAS.AccessAsUser.All offline_access");
    let request = [
        ("response_type", "code"),
        ("client_id", apple_mail.as_str()),
        ("redirect_uri", APPLE_REDIRECT),
        ("scope", &scope),
        ("state", "apple"),
        ("code_challenge", challenge.trim_end_matches('=')),
        ("code_challenge_method", "S256"),
        ("login_hint", NOT_ADMIN_TEST_EMAIL),
    ];
    let response = window
        .open_path(&format!("{ADFS_V2_AUTHORISE}?{}", encode(&request)))
        .await;
    let (step, url) = window.consent_to(Window::begun(&response)).await;
    assert_eq!(step["resources"], json!([RESOURCE]));
    let response = post(
        &browser,
        ADFS_V2_TOKEN_ENDPOINT,
        &[
            ("grant_type", "authorization_code"),
            ("client_id", &apple_mail),
            ("redirect_uri", APPLE_REDIRECT),
            ("code", &query(&url, "code")),
            ("code_verifier", &secret.to_verifier()),
            ("scope", &scope),
        ],
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let answer: Value = response.json().await.unwrap();
    assert!(answer.get("resource").is_none());
    let access = claims(&browser, &answer["access_token"]).await;
    assert_eq!(access["aud"], RESOURCE);
    let scopes = access["scope"].to_string();
    assert!(scopes.contains("EAS.AccessAsUser.All"), "{scopes}");
    assert!(!scopes.contains("EWS.AccessAsUser.All"), "{scopes}");
}

/// Outlook on Windows reads the response from a form.
#[kanidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_adfs_form_post(rsclient: &KanidmClient) {
    setup_mail(rsclient).await;
    rsclient
        .idm_oauth2_client_set_adfs_compat(CLIENT, true)
        .await
        .unwrap();
    let redirect = "ms-appx-web://Microsoft.AAD.BrokerPlugin/d3590ed6-52b3-4102-aeff-aad2292ab01c";
    rsclient
        .idm_oauth2_client_add_origin(CLIENT, &Url::parse(redirect).unwrap())
        .await
        .unwrap();
    let browser = Browser::new(rsclient);
    let mut window = Window::with_person(&browser).await;
    let outlook = OUTLOOK.to_string();
    let request = |resource| {
        let parameters = [
            ("response_type", "code"),
            ("response_mode", "form_post"),
            ("client_id", outlook.as_str()),
            ("redirect_uri", redirect),
            ("resource", resource),
            ("state", "\"><script>"),
        ];
        format!("{ADFS_AUTHORISE}?{}", encode(&parameters))
    };

    let response = window.open_path(&request(RESOURCE)).await;
    let tx = Window::begun(&response);
    let step = window.next(tx).await;
    let response = window
        .decide(tx, "_permit", step["consent_token"].as_str().unwrap())
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(set_cookies(&response).len(), 2);
    // The code is not in the address.
    let step: Value = response.json().await.unwrap();
    let page = format!("{ADFS_FORM_RESPONSE}?tx={tx}");
    let address = format!("{}?tx={tx}", rsclient.make_url(ADFS_FORM_RESPONSE));
    assert_eq!(step, json!({ "step": "redirect", "location": address }));

    // Another transaction doesn't get it, and doesn't remove it.
    for path in [
        ADFS_FORM_RESPONSE.to_string(),
        format!("{ADFS_FORM_RESPONSE}?tx={}", Uuid::new_v4()),
    ] {
        let response = window.open_path(&path).await;
        assert!(location(&response).starts_with("/ui/authorise/failed?opid="));
        assert!(set_cookies(&response).is_empty());
    }

    let response = window.open_path(&page).await;
    assert_no_cache!(response);
    assert_eq!(response.status(), StatusCode::OK);
    let policy = response.headers()["content-security-policy"]
        .to_str()
        .unwrap();
    for directive in [
        "default-src 'none'",
        "script-src 'sha256-",
        "form-action ms-appx-web:;",
        "frame-ancestors 'none'",
    ] {
        assert!(policy.contains(directive), "{policy}");
    }
    let removal = set_cookies(&response);
    assert!(has_attribute(
        find_cookie(&removal, COOKIE_AUTHORISE_RESPONSE),
        "Max-Age=0"
    ));
    let html = response.text().await.unwrap();
    let form = format!(
        r#"<form name="hiddenform" method="post" action="{}">"#,
        Url::parse(redirect).unwrap()
    );
    assert!(html.contains(&form), "{html}");
    assert!(
        html.contains(r#"name="state" value="&quot;&gt;&lt;script&gt;""#),
        "{html}"
    );
    let code = html
        .split_once(r#"name="code" value=""#)
        .and_then(|(_, rest)| rest.split_once('"'))
        .unwrap()
        .0;
    let answer = tokens(
        &browser,
        &[
            ("grant_type", "authorization_code"),
            ("client_id", &outlook),
            ("redirect_uri", redirect),
            ("code", code),
        ],
    )
    .await;
    let id = claims(&browser, &answer["id_token"]).await;
    assert_eq!(id["unique_name"], NOT_ADMIN_TEST_EMAIL);
    assert!(id["oid"].is_string() && id["tid"].is_string());

    // This only works once.
    let response = window.open_path(&page).await;
    assert!(location(&response).starts_with("/ui/authorise/failed?opid="));

    // An error that needs nothing from the user also goes there.
    let response = window
        .open_path(&request("https://other.example.com"))
        .await;
    let page = location(&response);
    let tx = page
        .strip_prefix(rsclient.make_url(ADFS_FORM_RESPONSE).as_str())
        .and_then(|query| query.strip_prefix("?tx="))
        .unwrap();
    let page = format!("{ADFS_FORM_RESPONSE}?tx={tx}");
    let cookies = set_cookies(&response);
    let cookie = find_cookie(&cookies, COOKIE_AUTHORISE_RESPONSE);
    for attribute in ["HttpOnly", "SameSite=Lax", "Path=/", "Max-Age=60"] {
        assert!(has_attribute(cookie, attribute), "{cookie}");
    }
    let html = window.open_path(&page).await.text().await.unwrap();
    assert!(
        html.contains(r#"name="error" value="invalid_target""#),
        "{html}"
    );

    // The longest state that the server accepts, with everything else that Outlook can send. The
    // code still fits in the cookie.
    let secret = PkceS256Secret::default();
    let challenge = URL_SAFE.encode(secret.to_challenge());
    let long_request = |state: &str, nonce: usize| {
        let parameters = [
            ("response_type", "code"),
            ("response_mode", "form_post"),
            ("client_id", outlook.as_str()),
            ("redirect_uri", redirect),
            ("resource", RESOURCE),
            ("state", state),
            ("nonce", &"n".repeat(nonce)),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
        ];
        format!("{ADFS_AUTHORISE}?{}", encode(&parameters))
    };
    for state in ["a".repeat(1022), "\"".repeat(511)] {
        let response = window.open_path(&long_request(&state, 254)).await;
        let tx = Window::begun(&response);
        let step = window.next(tx).await;
        let response = window
            .decide(tx, "_permit", step["consent_token"].as_str().unwrap())
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        // A browser ignores a longer one.
        let cookies = set_cookies(&response);
        assert!(find_cookie(&cookies, COOKIE_AUTHORISE_RESPONSE).len() <= 4096);
        let page = format!("{ADFS_FORM_RESPONSE}?tx={tx}");
        let html = window.open_path(&page).await.text().await.unwrap();
        let value = state.replace('"', "&quot;");
        assert!(html.contains(&format!(r#"name="state" value="{value}""#)));
        assert!(html.contains(r#"name="code" value=""#));
    }
    // It is refused before the user is asked, and not once they have consented.
    for (state, nonce) in [
        ("a".repeat(1023), 1),
        ("\"".repeat(512), 1),
        ("a\0b".to_string(), 1),
        ("a\nb".to_string(), 1),
        ("a".to_string(), 255),
    ] {
        let response = window.open_path(&long_request(&state, nonce)).await;
        assert!(location(&response).starts_with("/ui/authorise/failed?opid="));
    }
}

/// Anybody can send these, whether or not a client has this enabled.
#[kanidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_adfs_long_requests(rsclient: &KanidmClient) {
    setup_mail(rsclient).await;
    rsclient
        .idm_oauth2_client_set_adfs_compat(CLIENT, true)
        .await
        .unwrap();
    let browser = Browser::new(rsclient);
    let apple_mail = APPLE_MAIL.to_string();
    for (length, is_accepted) in [(1024, true), (64 * 1024, false)] {
        let padding = "a".repeat(length);
        let form = [
            ("response_type", "code"),
            ("client_id", apple_mail.as_str()),
            ("redirect_uri", APPLE_REDIRECT),
            ("resource", RESOURCE),
            ("x-client-padding", &padding),
        ];
        for path in [ADFS_AUTHORISE, ADFS_V2_AUTHORISE] {
            let response = post(&browser, path, &form).await;
            let start = if is_accepted {
                "/ui/authorise?tx="
            } else {
                "/ui/authorise/failed?opid="
            };
            assert!(location(&response).starts_with(start), "{path}");
        }
        for path in [ADFS_TOKEN_ENDPOINT, ADFS_V2_TOKEN_ENDPOINT] {
            let response = post(&browser, path, &form).await;
            assert_eq!(
                response.status() == StatusCode::PAYLOAD_TOO_LARGE,
                !is_accepted,
                "{path}"
            );
        }
    }
}

/// A service that only trusts another client accepts the access tokens of these applications.
#[kanidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_adfs_token_client(rsclient: &KanidmClient) {
    const SERVICE: &str = "webmail";
    const GROUP: &str = "webmail_users";
    setup_mail(rsclient).await;
    rsclient
        .idm_oauth2_rs_basic_create(SERVICE, "Webmail", "https://webmail.example.com")
        .await
        .unwrap();
    rsclient
        .idm_oauth2_client_add_resource(SERVICE, RESOURCE)
        .await
        .unwrap();
    rsclient.idm_group_create(GROUP, None).await.unwrap();
    rsclient
        .idm_group_add_members(GROUP, &[NOT_ADMIN_TEST_USERNAME])
        .await
        .unwrap();
    rsclient
        .idm_oauth2_rs_update_scope_map(SERVICE, GROUP, vec!["openid", "mail", "admin"])
        .await
        .unwrap();
    rsclient
        .idm_oauth2_client_set_adfs_compat(CLIENT, true)
        .await
        .unwrap();
    rsclient
        .idm_oauth2_client_set_adfs_token_client(CLIENT, Some(SERVICE))
        .await
        .unwrap();
    let client = rsclient.idm_oauth2_rs_get(CLIENT).await.unwrap().unwrap();
    let service = rsclient.idm_oauth2_rs_get(SERVICE).await.unwrap().unwrap();
    assert_eq!(
        client.attrs["oauth2_rs_adfs_token_client"],
        service.attrs["uuid"]
    );

    let mut credentials = Vec::new();
    for client in [SERVICE, CLIENT] {
        let response = reqwest::Client::new()
            .post(rsclient.make_url(&format!("/v1/oauth2/{client}/_registration")))
            .bearer_auth(rsclient.get_token().await.unwrap())
            .json(&Command::IssueIntrospectionCredential)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let Reply::IntrospectionCredential { client_id, secret } = response.json().await.unwrap()
        else {
            panic!("Expected a credential");
        };
        credentials.push((client_id, secret));
    }

    let browser = Browser::new(rsclient);
    let mut window = Window::with_person(&browser).await;
    let apple_mail = APPLE_MAIL.to_string();
    let request = [
        ("response_type", "code"),
        ("client_id", apple_mail.as_str()),
        ("redirect_uri", APPLE_REDIRECT),
        ("resource", RESOURCE),
        ("state", "apple"),
    ];
    let path = format!("{ADFS_AUTHORISE}?{}", encode(&request));
    let response = window.open_path(&path).await;
    let (_, url) = window.consent_to(Window::begun(&response)).await;
    let first = tokens(
        &browser,
        &[
            ("grant_type", "authorization_code"),
            ("client_id", &apple_mail),
            ("redirect_uri", APPLE_REDIRECT),
            ("code", &query(&url, "code")),
        ],
    )
    .await;

    let issuer = format!("/oauth2/openid/{SERVICE}");
    let service_claims = async |token: &Value| -> Value {
        let keys: JwkKeySet = browser
            .send(Method::GET, &format!("{issuer}/public_key.jwk"), None)
            .await
            .json()
            .await
            .unwrap();
        let token = JwsCompact::from_str(token.as_str().unwrap()).unwrap();
        keys.keys
            .iter()
            .find_map(|key| JwsEs256Verifier::try_from(key).ok()?.verify(&token).ok())
            .unwrap()
            .from_json()
            .unwrap()
    };
    let access = service_claims(&first["access_token"]).await;
    assert_eq!(access["iss"], rsclient.make_url(&issuer).as_str());
    assert_eq!(access["aud"], RESOURCE);
    assert_eq!(access["client_id"], apple_mail);
    assert_eq!(access["scope"], "mail openid");
    assert_eq!(access["adfs_client"], client.attrs["uuid"][0]);
    assert!(access.get("upn").is_none() && access.get("email").is_none());
    let id = claims(&browser, &first["id_token"]).await;
    assert_eq!(id["iss"], rsclient.make_url("/adfs").as_str());
    assert_eq!(id["upn"], NOT_ADMIN_TEST_EMAIL);

    let introspect = async |answer: &Value, credential: Option<&(String, String)>| {
        let mut request = browser
            .bare(Method::POST, OAUTH2_TOKEN_INTROSPECT_ENDPOINT, None)
            .form(&[("token", answer["access_token"].as_str().unwrap())]);
        if let Some((id, secret)) = credential {
            request = request.basic_auth(id, Some(secret));
        }
        let response = request.send().await.unwrap();
        let status = response.status();
        (status, response.json::<Value>().await.unwrap_or_default())
    };
    let (status, body) = introspect(&first, Some(&credentials[0])).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["active"], true);
    assert_eq!(body["client_id"], apple_mail);
    assert_eq!(body["iss"], access["iss"]);
    assert_eq!(body["scope"], access["scope"]);
    let (status, body) = introspect(&first, Some(&credentials[1])).await;
    assert_eq!((status, body), (StatusCode::OK, json!({ "active": false })));
    let (status, _) = introspect(&first, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let response = browser
        .bare(Method::GET, &format!("{issuer}/userinfo"), None)
        .bearer_auth(first["access_token"].as_str().unwrap())
        .send()
        .await
        .unwrap();
    assert!(response.status().is_client_error());

    // The person loses the access to the service, and gets it back.
    let refresh = async |answer: &Value| {
        let form = [
            ("grant_type", "refresh_token"),
            ("client_id", apple_mail.as_str()),
            ("refresh_token", answer["refresh_token"].as_str().unwrap()),
        ];
        post(&browser, ADFS_TOKEN_ENDPOINT, &form).await
    };
    rsclient
        .idm_group_remove_members(GROUP, &[NOT_ADMIN_TEST_USERNAME])
        .await
        .unwrap();
    let (_, body) = introspect(&first, Some(&credentials[0])).await;
    assert_eq!(body, json!({ "active": false }));
    for _ in 0..2 {
        let response = refresh(&first).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body: Value = response.json().await.unwrap();
        assert_eq!(body["error"], "invalid_grant");
    }
    let response = window.open_path(&path).await;
    let step = window.next(Window::begun(&response)).await;
    assert_eq!(step["step"], "denied");
    rsclient
        .idm_group_add_members(GROUP, &[NOT_ADMIN_TEST_USERNAME])
        .await
        .unwrap();
    let response = refresh(&first).await;
    assert_eq!(response.status(), StatusCode::OK);
    let second: Value = response.json().await.unwrap();
    assert_eq!(
        service_claims(&second["access_token"]).await["iss"],
        access["iss"]
    );

    // The application learns that the service isn't available with this.
    rsclient
        .idm_oauth2_client_remove_resource(SERVICE, RESOURCE)
        .await
        .unwrap();
    let response = window.open_path(&path).await;
    let url = Url::parse(&location(&response)).unwrap();
    let redirect = Url::parse(APPLE_REDIRECT).unwrap();
    assert!(url.as_str().starts_with(redirect.as_str()));
    assert_eq!(query(&url, "error"), "invalid_target");
    assert_eq!(query(&url, "state"), "apple");
    rsclient
        .idm_oauth2_client_add_resource(SERVICE, RESOURCE)
        .await
        .unwrap();

    // An access token also ends the grant.
    let response = post(
        &browser,
        OAUTH2_TOKEN_REVOKE_ENDPOINT,
        &[("token", second["access_token"].as_str().unwrap())],
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let (_, body) = introspect(&second, Some(&credentials[0])).await;
    assert_eq!(body, json!({ "active": false }));
    assert_eq!(refresh(&second).await.status(), StatusCode::BAD_REQUEST);

    rsclient
        .idm_oauth2_client_set_adfs_token_client(CLIENT, None)
        .await
        .unwrap();
    let client = rsclient.idm_oauth2_rs_get(CLIENT).await.unwrap().unwrap();
    assert!(!client.attrs.contains_key("oauth2_rs_adfs_token_client"));
}
