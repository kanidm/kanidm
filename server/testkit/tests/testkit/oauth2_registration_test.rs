//! Dynamic client registration on a normally initialised server, before and after administrator opt-in.
use super::{
    https_middleware::WEB_CLIENT,
    login::{location, navigate, query},
    oauth2_test::get_reqwest_client,
    session::{
        assert_authorise_cookie, cookie_pair, create_person, find_cookie, recorded_sessions,
        set_cookies, Browser, CROSS_SITE, SAME_ORIGIN,
    },
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use compact_jwt::{jws::JwsBuilder, JwsEs256Signer, JwsSigner};
use kanidm_client::{ClientError, KanidmClient, StatusCode};
use kanidm_proto::{
    constants::uri::{
        OAUTH2_AUTHORISE, OAUTH2_AUTHORISE_PERMIT, OAUTH2_TOKEN_ENDPOINT,
        OAUTH2_TOKEN_INTROSPECT_ENDPOINT,
    },
    internal::{COOKIE_AUTHORISE, COOKIE_OAUTH2_REQ},
    oauth2::{
        AccessTokenIntrospectResponse, AccessTokenResponse, AuthorisationResponse,
        OidcDiscoveryResponse,
    },
    oauth2_registration::{
        Command, DynamicProfile, GrantState, RegistrationRequest, RegistrationResponse, Reply,
    },
};
use kanidmd_core::config::{Configuration, ServerRole, TlsConfiguration};
use kanidmd_lib::{
    constants::NAME_IDM_ALL_ACCOUNTS, idm::oauth2::PkceS256Secret, prelude::duration_from_epoch_now,
};
use kanidmd_testkit::{
    assert_no_cache, setup_async_test, ADMIN_TEST_PASSWORD, ADMIN_TEST_USER,
    NOT_ADMIN_TEST_PASSWORD, NOT_ADMIN_TEST_USERNAME,
};
use reqwest::{
    header::{CONTENT_TYPE, LOCATION, RETRY_AFTER},
    Method,
};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use url::Url;
use uuid::Uuid;

const SERVICE: &str = "service";
const REGISTER: &str = "/oauth2/openid/service/register";
const DISCOVERY: &str = "/oauth2/openid/service/.well-known/openid-configuration";
const CALLBACK: &str = "com.example.mail:/callback";
const DYNAMIC_ID: &str = "dcr~e30.e30.e30";
const MAIL_SCOPE: &str = "urn:ietf:params:oauth:scope:mail";
const MAIL_RESOURCE: &str = "imaps://mail.example.com";
const OTHER_RESOURCE: &str = "https://mail.example.com/jmap/";
const INVALID_RESOURCES: &[&[&str]] = &[
    &["relative/mail"],
    &["mail.example.com"],
    &["imaps://mail.example.com#fragment"],
    &["imaps://mail.example.com/%ZZ"],
    &["imaps://unconfigured.example.com"],
    &["imaps://MAIL.example.com"],
    &[MAIL_RESOURCE, MAIL_RESOURCE],
    &[MAIL_RESOURCE, OTHER_RESOURCE],
];

async fn setup(rsclient: &KanidmClient) {
    rsclient
        .auth_simple_password(ADMIN_TEST_USER, ADMIN_TEST_PASSWORD)
        .await
        .expect("Failed to authenticate");
    rsclient
        .idm_oauth2_rs_public_create(SERVICE, "Service", "https://service.example.com/cb")
        .await
        .expect("Failed to create the resource server");
}

#[kanidmd_testkit::test]
async fn registration_is_unavailable_before_opt_in(rsclient: &KanidmClient) {
    setup(rsclient).await;
    let client = get_reqwest_client();
    let register = |body: String| {
        client
            .post(rsclient.make_url(REGISTER))
            .header(CONTENT_TYPE, "application/json")
            .body(body)
            .send()
    };
    let valid = r#"{"redirect_uris":["com.example.mail:/callback"]}"#;

    let response = register(valid.to_string()).await.unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    // An invalid request has the standard error, and never a decoder message.
    let response = register("{".to_string()).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let error: serde_json::Value = response.json().await.unwrap();
    assert_eq!(error["error"], "invalid_client_metadata");
    assert_eq!(error["error_description"], "The request isn't valid");
    let response = register(" ".repeat(17 * 1024)).await.unwrap();
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // Those were three of the thirty requests that one address can make.
    for _ in 3..30 {
        let response = register(valid.to_string()).await.unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }
    let response = register(valid.to_string()).await.unwrap();
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(response.headers().contains_key(RETRY_AFTER));

    // That doesn't limit anything else.
    let discovery: OidcDiscoveryResponse = client
        .get(rsclient.make_url(DISCOVERY))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(discovery.registration_endpoint.is_none());

    let status = rsclient
        .idm_oauth2_registration_status(SERVICE)
        .await
        .unwrap();
    assert!(status.policy.is_none());
}

#[tokio::test]
async fn registration_enable_authorise_and_refresh() {
    registration_authorise_and_refresh(false).await;
}

#[tokio::test]
async fn registration_mail_resource_indicator() {
    registration_authorise_and_refresh(true).await;
}

async fn registration_authorise_and_refresh(configure_resources: bool) {
    let dir = tempfile::tempdir().unwrap();
    let mut config = Configuration::new_for_test();
    config.origin = "https://localhost".parse().unwrap();
    config.tls_config = Some(TlsConfiguration {
        chain: dir.path().join("chain.pem"),
        key: dir.path().join("key.pem"),
        client_ca: None,
    });
    kanidmd_core::cert_generate_core(&config);
    let mut env = setup_async_test(config).await;
    let rsclient = &env.rsclient;
    setup(rsclient).await;

    let scopes = if configure_resources {
        vec!["read", MAIL_SCOPE]
    } else {
        vec!["read"]
    };
    let scope_parameter = scopes.join(" ");
    let expected_scopes: BTreeSet<String> =
        scopes.iter().map(|scope| (*scope).to_string()).collect();
    rsclient
        .idm_oauth2_rs_update_scope_map(SERVICE, NAME_IDM_ALL_ACCOUNTS, scopes)
        .await
        .unwrap();
    rsclient
        .idm_person_account_create(NOT_ADMIN_TEST_USERNAME, "Eligible person")
        .await
        .unwrap();
    rsclient
        .idm_person_account_primary_credential_set_password(
            NOT_ADMIN_TEST_USERNAME,
            NOT_ADMIN_TEST_PASSWORD,
        )
        .await
        .unwrap();
    let entry = rsclient
        .idm_person_account_get(NOT_ADMIN_TEST_USERNAME)
        .await
        .unwrap()
        .unwrap();
    let eligible = entry.attrs["uuid"][0].parse::<Uuid>().unwrap();
    let person = rsclient.new_session().unwrap();
    person
        .auth_simple_password(NOT_ADMIN_TEST_USERNAME, NOT_ADMIN_TEST_PASSWORD)
        .await
        .unwrap();
    let enable = async |client: &KanidmClient| {
        client
            .idm_oauth2_registration_enable(
                SERVICE,
                BTreeSet::from([DynamicProfile::BackgroundDpop]),
                expected_scopes.clone(),
                BTreeSet::from([eligible]),
            )
            .await
    };
    assert!(matches!(
        enable(&person).await,
        Err(ClientError::Http(StatusCode::FORBIDDEN, _, _))
    ));
    let status = rsclient
        .idm_oauth2_registration_status(SERVICE)
        .await
        .unwrap();
    assert!(status.policy.is_none());
    enable(rsclient).await.unwrap();

    let client = get_reqwest_client();
    let admin_token = rsclient.get_token().await.unwrap();
    let introspection = if configure_resources {
        for resource in [MAIL_RESOURCE, OTHER_RESOURCE] {
            rsclient
                .idm_oauth2_client_add_resource(SERVICE, resource)
                .await
                .unwrap();
        }
        let response = client
            .post(rsclient.make_url("/v1/oauth2/service/_registration"))
            .bearer_auth(&admin_token)
            .json(&Command::IssueIntrospectionCredential)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let Reply::IntrospectionCredential { client_id, secret } = response.json().await.unwrap()
        else {
            panic!("Expected a dedicated introspection credential");
        };
        Some((client_id, secret))
    } else {
        None
    };
    let discovery: OidcDiscoveryResponse = client
        .get(rsclient.make_url(DISCOVERY))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let registration_endpoint = discovery.registration_endpoint.unwrap();
    assert_eq!(registration_endpoint, rsclient.make_url(REGISTER));
    let response = client
        .post(registration_endpoint)
        .json(&RegistrationRequest {
            redirect_uris: vec![CALLBACK.to_string()],
            scope: Some(scope_parameter.clone()),
            grant_types: Some(vec![
                "authorization_code".to_string(),
                "refresh_token".to_string(),
            ]),
            dpop_bound_access_tokens: Some(true),
            ..Default::default()
        })
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    let registration: RegistrationResponse = response.json().await.unwrap();
    assert!(registration.dpop_bound_access_tokens);

    let authorise = |token: &str, challenge: &str, resources: &[&str]| {
        let mut query = vec![
            ("response_type", "code"),
            ("client_id", registration.client_id.as_str()),
            ("redirect_uri", CALLBACK),
            ("scope", scope_parameter.as_str()),
            ("code_challenge", challenge),
            ("code_challenge_method", "S256"),
        ];
        query.extend(resources.iter().map(|&resource| ("resource", resource)));
        client
            .get(rsclient.make_url(OAUTH2_AUTHORISE))
            .bearer_auth(token)
            .query(&query)
            .send()
    };
    let challenge = URL_SAFE_NO_PAD.encode(PkceS256Secret::default().to_challenge());
    let denied = authorise(&admin_token, &challenge, &[]).await.unwrap();
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    assert!(!denied.headers().contains_key(LOCATION));

    let person_token = person.get_token().await.unwrap();
    let denied_authorisation_resources = if configure_resources {
        INVALID_RESOURCES
    } else {
        &[&[MAIL_RESOURCE][..]]
    };
    for resources in denied_authorisation_resources {
        let response = authorise(&person_token, &challenge, resources)
            .await
            .unwrap();
        assert_oauth_error(response, "invalid_target").await;
    }

    let approve = async |challenge: &str, resources: &[&str]| {
        let response = authorise(&person_token, challenge, resources)
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let AuthorisationResponse::DynamicConsentRequested {
            consent_token,
            background_access,
            scopes,
            ..
        } = response.json().await.unwrap()
        else {
            panic!("Expected dynamic client consent");
        };
        assert!(background_access);
        assert_eq!(scopes, expected_scopes);
        let response = client
            .post(rsclient.make_url(OAUTH2_AUTHORISE_PERMIT))
            .bearer_auth(&person_token)
            .json(&consent_token)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let callback = Url::parse(response.headers()[LOCATION].to_str().unwrap()).unwrap();
        assert!(callback
            .query_pairs()
            .any(|(key, value)| key == "iss" && value == discovery.issuer.as_str()));
        callback
            .query_pairs()
            .find(|(key, _)| key == "code")
            .unwrap()
            .1
            .into_owned()
    };

    let token_endpoint = &discovery.token_endpoint;
    let signer = JwsEs256Signer::generate_es256()
        .unwrap()
        .set_sign_option_embed_jwk(true);
    let send_token = |grant: &[(&str, &str)], resources: &[&str], nonce: Option<&str>| {
        let mut claims = json!({
            "htm": "POST",
            "htu": token_endpoint,
            "iat": duration_from_epoch_now().as_secs(),
            "jti": Uuid::new_v4(),
        });
        if let Some(nonce) = nonce {
            claims["nonce"] = json!(nonce);
        }
        let proof = JwsBuilder::into_json(&claims)
            .unwrap()
            .set_typ(Some("dpop+jwt"))
            .build();
        let proof = signer.sign(&proof).unwrap().to_string();
        let mut form = grant.to_vec();
        form.extend(resources.iter().map(|&resource| ("resource", resource)));
        client
            .post(token_endpoint.clone())
            .header("dpop", proof)
            .form(&form)
            .send()
    };
    let introspect = |access_token: &str| {
        let request = client
            .post(rsclient.make_url(OAUTH2_TOKEN_INTROSPECT_ENDPOINT))
            .form(&[("token", access_token)]);
        if let Some((id, secret)) = introspection.as_ref() {
            request.basic_auth(id, Some(secret)).send()
        } else {
            request.send()
        }
    };
    let inventory = async |include_inactive| {
        rsclient
            .idm_oauth2_registration_grants(
                SERVICE,
                None,
                Some(eligible),
                include_inactive,
                None,
                10,
            )
            .await
            .unwrap()
            .grants
    };
    let grant_resources: &[(Option<&str>, Option<&str>)] = if configure_resources {
        &[
            (Some(MAIL_RESOURCE), Some(MAIL_RESOURCE)),
            (None, None),
            (Some(MAIL_RESOURCE), None),
        ]
    } else {
        &[(None, None)]
    };
    for &(authorised_resource, exchange_resource) in grant_resources {
        let pkce = PkceS256Secret::default();
        let challenge = URL_SAFE_NO_PAD.encode(pkce.to_challenge());
        // Empty resource parameters are omitted even alongside a real target.
        let authorisation_selectors = match (configure_resources, authorised_resource) {
            (true, Some(resource)) => vec!["", resource],
            (true, None) => vec![""],
            (false, _) => Vec::new(),
        };
        let code = approve(&challenge, &authorisation_selectors).await;
        let verifier = pkce.to_verifier();
        let code_grant = [
            ("grant_type", "authorization_code"),
            ("client_id", registration.client_id.as_str()),
            ("code", code.as_str()),
            ("redirect_uri", CALLBACK),
            ("code_verifier", verifier.as_str()),
        ];
        let exchange_selectors = match (authorised_resource, exchange_resource) {
            (_, Some(resource)) => vec!["", resource],
            (Some(_), None) => vec![""],
            (None, None) => Vec::new(),
        };
        let response = send_token(&code_grant, &exchange_selectors, None)
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let nonce = response.headers()["dpop-nonce"]
            .to_str()
            .unwrap()
            .to_string();
        assert_oauth_error(response, "use_dpop_nonce").await;

        let denied_resources: Vec<&[&str]> = if exchange_resource.is_some() {
            INVALID_RESOURCES
                .iter()
                .copied()
                .chain([&[OTHER_RESOURCE][..]])
                .collect()
        } else if authorised_resource.is_none() {
            vec![&[MAIL_RESOURCE]]
        } else {
            Vec::new()
        };
        for resources in &denied_resources {
            let response = send_token(&code_grant, resources, Some(&nonce))
                .await
                .unwrap();
            assert_oauth_error(response, "invalid_target").await;
        }
        // A rejected resource value should leave the authorization code usable.
        let response = send_token(&code_grant, &exchange_selectors, Some(&nonce))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let tokens: AccessTokenResponse = response.json().await.unwrap();
        assert_eq!(tokens.scope, expected_scopes);

        let audience = authorised_resource.unwrap_or(SERVICE);
        if exchange_resource.is_some() {
            let response = client
                .post(rsclient.make_url(OAUTH2_TOKEN_INTROSPECT_ENDPOINT))
                .form(&[("token", &tokens.access_token)])
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
            assert_eq!(
                response.json::<Value>().await.unwrap()["error"],
                "invalid_client"
            );
        }
        let response = introspect(&tokens.access_token).await.unwrap();
        let grant_id = assert_introspection(
            response,
            audience,
            &registration.client_id,
            &expected_scopes,
        )
        .await;

        let refresh = tokens
            .refresh_token
            .expect("Expected a background refresh token");
        let mut refresh_grant = vec![
            ("grant_type", "refresh_token"),
            ("client_id", registration.client_id.as_str()),
            ("refresh_token", refresh.as_str()),
        ];
        for resources in &denied_resources {
            let response = send_token(&refresh_grant, resources, Some(&nonce))
                .await
                .unwrap();
            assert_oauth_error(response, "invalid_target").await;
        }
        let refreshed_scopes = if exchange_resource.is_some() {
            refresh_grant.push(("scope", MAIL_SCOPE));
            BTreeSet::from([MAIL_SCOPE.to_string()])
        } else {
            expected_scopes.clone()
        };
        // One flow omits the resource at refresh, while the other repeats the selected URI.
        let refresh_resource = if exchange_resource.is_none() {
            authorised_resource
        } else {
            None
        };
        let response = send_token(&refresh_grant, refresh_resource.as_slice(), Some(&nonce))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let refreshed: AccessTokenResponse = response.json().await.unwrap();
        assert!(refreshed.refresh_token.as_deref() == Some(refresh.as_str()));
        assert!(!refreshed.access_token.is_empty());
        assert_eq!(refreshed.scope, refreshed_scopes);
        let response = introspect(&refreshed.access_token).await.unwrap();
        let refreshed_grant_id = assert_introspection(
            response,
            audience,
            &registration.client_id,
            &refreshed_scopes,
        )
        .await;
        assert_eq!(refreshed_grant_id, grant_id);
        let current = inventory(false).await;
        let grant = current.iter().find(|row| row.grant == grant_id).unwrap();
        assert_eq!(grant.resource.as_deref(), authorised_resource);
        assert_eq!(grant.state, GrantState::Active);

        if authorised_resource.is_some() && exchange_resource.is_none() {
            rsclient
                .idm_oauth2_client_remove_resource(SERVICE, MAIL_RESOURCE)
                .await
                .unwrap();
            let response = introspect(&refreshed.access_token).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(
                response.json::<Value>().await.unwrap(),
                json!({"active": false})
            );

            // Inheriting the earlier audience cannot revive a grant for a removed resource.
            for resources in [&[][..], &[MAIL_RESOURCE][..]] {
                let response = send_token(&refresh_grant, resources, Some(&nonce))
                    .await
                    .unwrap();
                assert_oauth_error(response, "invalid_target").await;
            }

            let current = inventory(false).await;
            assert!(
                matches!(current.as_slice(), [row] if row.resource.is_none() && row.state == GrantState::Active)
            );
            let all = inventory(true).await;
            let blocked: Vec<_> = all
                .iter()
                .filter(|row| row.state == GrantState::Blocked)
                .collect();
            assert_eq!(all.len(), 3);
            assert_eq!(blocked.len(), 2);
            assert!(blocked.iter().any(|row| row.grant == grant_id));
            assert!(blocked
                .iter()
                .all(|row| row.resource.as_deref() == Some(MAIL_RESOURCE)));

            rsclient
                .idm_oauth2_client_add_resource(SERVICE, MAIL_RESOURCE)
                .await
                .unwrap();
            let restored = inventory(false).await;
            assert_eq!(restored.len(), all.len());
            for previous in all {
                assert!(restored.iter().any(|row| row.grant == previous.grant
                    && row.resource == previous.resource
                    && row.state == GrantState::Active));
            }
        }
    }
    env.core_handle.shutdown().await;
}

/// An application that only knows what discovery says can register, and a browser that it sends to
/// the discovered address reaches the login and consent, and returns to the registered callback.
async fn discovered_client_completes_in_a_browser(role: ServerRole) {
    const LOOPBACK: &str = "http://127.0.0.1/callback";
    const STATE: &str = "application state";

    let dir = tempfile::tempdir().unwrap();
    let mut config = Configuration::new_for_test();
    config.role = role;
    config.origin = "https://localhost".parse().unwrap();
    config.tls_config = Some(TlsConfiguration {
        chain: dir.path().join("chain.pem"),
        key: dir.path().join("key.pem"),
        client_ca: None,
    });
    kanidmd_core::cert_generate_core(&config);
    let mut env = setup_async_test(config).await;
    let rsclient = &env.rsclient;
    setup(rsclient).await;
    create_person(rsclient).await;
    rsclient
        .idm_oauth2_rs_update_scope_map(SERVICE, NAME_IDM_ALL_ACCOUNTS, vec!["read"])
        .await
        .unwrap();
    let entry = rsclient
        .idm_person_account_get(NOT_ADMIN_TEST_USERNAME)
        .await
        .unwrap()
        .unwrap();
    let person = entry.attrs["uuid"][0].parse::<Uuid>().unwrap();
    rsclient
        .idm_oauth2_registration_enable(
            SERVICE,
            BTreeSet::from([DynamicProfile::Interactive]),
            BTreeSet::from(["read".to_string()]),
            BTreeSet::from([person]),
        )
        .await
        .unwrap();
    let grants = async || {
        rsclient
            .idm_oauth2_registration_grants(SERVICE, None, None, true, None, 10)
            .await
            .unwrap()
            .grants
            .len()
    };

    // Both documents have the same address.
    let browser = Browser::new(rsclient);
    let mut documents = Vec::new();
    for path in [
        DISCOVERY,
        "/.well-known/oauth-authorization-server/oauth2/openid/service",
    ] {
        let response = browser.bare(Method::GET, path, None).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let document: Value = response.json().await.unwrap();
        assert_eq!(
            document["authorization_response_iss_parameter_supported"],
            true
        );
        documents.push(
            [
                "issuer",
                "authorization_endpoint",
                "registration_endpoint",
                "token_endpoint",
            ]
            .map(|name| document[name].as_str().unwrap().to_string()),
        );
    }
    assert_eq!(documents[0], documents[1]);
    let [issuer, authorise, register, token] = &documents[0];
    let authorise = Url::parse(authorise).unwrap();
    assert_eq!(authorise.origin(), rsclient.make_url("/").origin());

    let response = get_reqwest_client()
        .post(register)
        .json(&RegistrationRequest {
            redirect_uris: vec![LOOPBACK.to_string()],
            scope: Some("read".to_string()),
            ..Default::default()
        })
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    let registration: RegistrationResponse = response.json().await.unwrap();

    let pkce = PkceS256Secret::default();
    let challenge = URL_SAFE_NO_PAD.encode(pkce.to_challenge());
    let request = |client: &str, callback: &str| {
        let mut url = authorise.clone();
        url.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", client)
            .append_pair("redirect_uri", callback)
            .append_pair("scope", "read")
            .append_pair("state", STATE)
            .append_pair("code_challenge", &challenge)
            .append_pair("code_challenge_method", "S256");
        format!("{}?{}", url.path(), url.query().unwrap())
    };
    // A page of the web client, which another site or the server sent the browser to.
    let open = async |path: &str| {
        let response = browser
            .bare(Method::GET, path, None)
            .header(CROSS_SITE.0, CROSS_SITE.1)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.text().await.unwrap(), WEB_CLIENT);
    };
    let post = async |tx: &str, action: &str, cookies: &str, body: Value| -> Value {
        let path = format!("/v1/authorise/{tx}/{action}");
        let response = browser
            .bare(Method::POST, &path, Some(cookies))
            .header(SAME_ORIGIN.0, SAME_ORIGIN.1)
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        response.json().await.unwrap()
    };

    let mut bearer = String::new();
    let mut code = String::new();
    for action in ["_reject", "_permit"] {
        // Another site sends the browser here.
        let path = request(&registration.client_id, LOOPBACK);
        let response = navigate(&browser, &path, &bearer).await;
        let page = location(&response).to_string();
        let tx = page.strip_prefix("/ui/authorise?tx=").unwrap();
        let cookies = set_cookies(&response);
        assert_eq!(cookies.len(), 1);
        let cookie = find_cookie(&cookies, COOKIE_AUTHORISE);
        assert_authorise_cookie(cookie);
        let cookie = cookie_pair(cookie);
        open(&page).await;

        if bearer.is_empty() {
            let step = post(tx, "_next", cookie, Value::Null).await;
            assert_eq!(step["step"], "login");
            bearer = browser
                .cookie_login(NOT_ADMIN_TEST_USERNAME, NOT_ADMIN_TEST_PASSWORD)
                .await;
            recorded_sessions(&browser, &bearer, 1).await;
        }
        let cookies = format!("{cookie}; {bearer}");
        let step = post(tx, "_next", &cookies, Value::Null).await;
        assert_eq!(step["step"], "dynamic_consent");
        assert_eq!(step["account"]["uuid"], person.to_string());
        assert_eq!(grants().await, 0);

        let decision = json!({ "consent_token": step["consent_token"] });
        let step = post(tx, action, &cookies, decision).await;
        assert_eq!(step["step"], "redirect");
        let mut callback = Url::parse(step["location"].as_str().unwrap()).unwrap();
        assert_eq!(query(&callback, "state"), STATE);
        assert_eq!(&query(&callback, "iss"), issuer);
        if action == "_reject" {
            assert_eq!(query(&callback, "error"), "access_denied");
            assert!(!callback.query_pairs().any(|(name, _)| name == "code"));
            assert_eq!(grants().await, 0);
        } else {
            assert!(!callback.query_pairs().any(|(name, _)| name == "error"));
            code = query(&callback, "code");
        }
        callback.set_query(None);
        assert_eq!(callback.as_str(), LOOPBACK);
    }

    let response = get_reqwest_client()
        .post(token)
        .form(&[
            ("grant_type", "authorization_code"),
            ("client_id", &registration.client_id),
            ("code", &code),
            ("redirect_uri", LOOPBACK),
            ("code_verifier", &pkce.to_verifier()),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(grants().await, 1);

    // Only the registered address is ever used, and an invalid request stays here.
    let duplicate = format!(
        "{}&client_id={SERVICE}",
        request(&registration.client_id, LOOPBACK)
    );
    for path in [
        request(&registration.client_id, "http://127.0.0.1/other"),
        request(&registration.client_id, "https://service.example.com/cb"),
        duplicate,
    ] {
        let response = navigate(&browser, &path, &bearer).await;
        let page = location(&response);
        assert!(page.starts_with("/ui/authorise/failed?opid="));
        assert!(set_cookies(&response).is_empty());
        open(page).await;
    }

    // The manual client of the same resource server still has the current pages.
    let response = browser
        .bare(
            Method::GET,
            &request(SERVICE, "https://service.example.com/cb"),
            None,
        )
        .header(CROSS_SITE.0, CROSS_SITE.1)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let cookies = set_cookies(&response);
    find_cookie(&cookies, COOKIE_OAUTH2_REQ);
    assert!(!cookies
        .iter()
        .any(|cookie| cookie.starts_with(COOKIE_AUTHORISE)));
    assert!(response
        .text()
        .await
        .unwrap()
        .contains(r#"action="/ui/login/begin""#));

    env.core_handle.shutdown().await;
}

#[tokio::test]
async fn discovered_client_completes_on_write_replica() {
    discovered_client_completes_in_a_browser(ServerRole::WriteReplica).await;
}

#[tokio::test]
async fn discovered_client_completes_on_read_only_replica() {
    discovered_client_completes_in_a_browser(ServerRole::ReadOnlyReplica).await;
}

async fn assert_oauth_error(response: reqwest::Response, error: &str) {
    assert_eq!(
        response.status(),
        StatusCode::BAD_REQUEST,
        "expected {error}"
    );
    assert!(!response.headers().contains_key(LOCATION));
    assert_eq!(response.json::<Value>().await.unwrap()["error"], error);
}

async fn assert_introspection(
    response: reqwest::Response,
    audience: &str,
    client_id: &str,
    scopes: &BTreeSet<String>,
) -> Uuid {
    assert_eq!(response.status(), StatusCode::OK);
    let inspected: AccessTokenIntrospectResponse = response.json().await.unwrap();
    assert!(inspected.active);
    assert_eq!(inspected.aud.as_deref(), Some(audience));
    assert_eq!(inspected.client_id.as_deref(), Some(client_id));
    assert_eq!(&inspected.scope, scopes);
    inspected.jti
}

#[kanidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn unresolved_dynamic_clients_are_refused(rsclient: &KanidmClient) {
    setup(rsclient).await;
    let client = get_reqwest_client();
    let token = rsclient.get_token().await.expect("No token");
    let request = [
        ("response_type", "code"),
        ("client_id", DYNAMIC_ID),
        ("redirect_uri", "com.example.mail:/callback"),
        ("scope", "read"),
        ("state", "123"),
        (
            "code_challenge",
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
        ),
        ("code_challenge_method", "S256"),
    ];

    // The browser flow must reject an unresolved client before beginning a transaction.
    let response = client
        .get(rsclient.make_url(OAUTH2_AUTHORISE))
        .query(&request)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert!(response.headers()["location"]
        .to_str()
        .unwrap()
        .starts_with("/ui/authorise/failed?opid="));
    assert!(!response.headers().contains_key("set-cookie"));

    // The same applies to the address in discovery documents, with or without a session. The old web
    // interface can't show who is asking, so it never asks for consent.
    let discovered = client.get(rsclient.make_url("/ui/oauth2")).query(&request);
    for request in [
        discovered.try_clone().unwrap(),
        discovered.bearer_auth(&token),
    ] {
        let response = request.send().await.unwrap();
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        assert!(response.headers()[LOCATION]
            .to_str()
            .unwrap()
            .starts_with("/ui/authorise/failed?opid="));
        assert!(!response.headers().contains_key("set-cookie"));
        assert_no_cache!(&response);
    }

    let response = client
        .get(rsclient.make_url(OAUTH2_AUTHORISE))
        .bearer_auth(&token)
        .query(&request)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    // Following a link can't give consent.
    let response = client
        .get(rsclient.make_url(OAUTH2_AUTHORISE_PERMIT))
        .bearer_auth(&token)
        .query(&[("token", DYNAMIC_ID)])
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);

    let response = client
        .post(rsclient.make_url(OAUTH2_TOKEN_ENDPOINT))
        .form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", "invalid"),
            ("client_id", DYNAMIC_ID),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[kanidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn capture_does_not_replace_unresolved_client_errors(rsclient: &KanidmClient) {
    setup(rsclient).await;
    let client = get_reqwest_client();
    let token = rsclient.get_token().await.expect("No token");
    let request = serde_json::json!({
        "response_type":"code", "client_id":DYNAMIC_ID,
        "redirect_uri":"com.example.mail:/callback", "scope":"read",
        "code_challenge":"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
        "code_challenge_method":"S256"
    });
    let mut address = rsclient.make_url(OAUTH2_AUTHORISE);
    address.query_pairs_mut().extend_pairs(
        request
            .as_object()
            .unwrap()
            .iter()
            .map(|(key, value)| (key, value.as_str().unwrap())),
    );
    let query = address.query().unwrap();
    let baseline = client
        .get(format!("{}?{query}", rsclient.make_url(OAUTH2_AUTHORISE)))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(baseline.status(), StatusCode::BAD_REQUEST);
    let baseline = baseline.text().await.unwrap();
    for extension in ["&dpop_jkt=", "&dpop_jkt=bad", "&dpop_jkt=x&dpop_jkt=x"] {
        let response = client
            .get(format!(
                "{}?{query}{extension}",
                rsclient.make_url(OAUTH2_AUTHORISE)
            ))
            .bearer_auth(&token)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert!(response.text().await.unwrap() == baseline);
    }
    let baseline = client
        .post(rsclient.make_url(OAUTH2_AUTHORISE))
        .bearer_auth(&token)
        .json(&request)
        .send()
        .await
        .unwrap();
    assert_eq!(baseline.status(), StatusCode::BAD_REQUEST);
    let baseline = baseline.text().await.unwrap();
    for members in [
        r#", "dpop_jkt":null"#,
        r#", "dpop_jkt":{}"#,
        r#", "dpop_jkt":"x", "dpop_jkt":"x""#,
    ] {
        let mut body = request.to_string();
        body.pop();
        body.push_str(members);
        body.push('}');
        let response = client
            .post(rsclient.make_url(OAUTH2_AUTHORISE))
            .bearer_auth(&token)
            .header(CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert!(response.text().await.unwrap() == baseline);
    }
}

// Unresolved clients receive the same authentication error regardless of the resource form.
#[kanidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn resource_indicators_do_not_change_unresolved_client_errors(rsclient: &KanidmClient) {
    let client = get_reqwest_client();
    for grant in ["authorization_code", "refresh_token"] {
        for resources in [
            vec!["imaps://mail.example.com"],
            vec!["imaps://mail.example.com", "https://mail.example.com/jmap/"],
            vec![""],
            vec!["relative#fragment", "not a URI"],
        ] {
            let mut form = vec![
                ("grant_type", grant),
                ("client_id", DYNAMIC_ID),
                ("code", "invalid"),
                ("redirect_uri", "com.example.mail:/callback"),
                ("refresh_token", "invalid"),
            ];
            form.extend(resources.into_iter().map(|value| ("resource", value)));
            let response = client
                .post(rsclient.make_url(OAUTH2_TOKEN_ENDPOINT))
                .form(&form)
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
            assert!(!response.headers().contains_key(LOCATION));
            assert!(response.bytes().await.unwrap().is_empty());
        }
    }
}

// Exercise the actual router and token actor with an unresolved dynamic client.
// Opaque proof fields preserve its existing error. This cannot establish that a
// bound client's proof values reach its validator or that installed() denies it.
#[kanidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn proof_headers_do_not_change_unresolved_dynamic_client_errors(rsclient: &KanidmClient) {
    let client = get_reqwest_client();
    let response = client
        .request(
            reqwest::Method::OPTIONS,
            rsclient.make_url(OAUTH2_TOKEN_ENDPOINT),
        )
        .header("Origin", "https://client.example.com")
        .header("Access-Control-Request-Method", "POST")
        .header("Access-Control-Request-Headers", "DPoP")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(response.headers()["access-control-allow-headers"]
        .to_str()
        .unwrap()
        .split(',')
        .any(|name| name.trim().eq_ignore_ascii_case("dpop")));
    use reqwest::header::{HeaderMap, HeaderValue};
    let mut duplicate = HeaderMap::new();
    duplicate.append("DPoP", HeaderValue::from_static("first"));
    duplicate.append("dpop", HeaderValue::from_static("second"));
    let mut binary = HeaderMap::new();
    binary.append("dpop", HeaderValue::from_bytes(&[0xff]).unwrap());
    for headers in [
        HeaderMap::new(),
        HeaderMap::from_iter([(
            "dpop".parse().unwrap(),
            HeaderValue::from_static("invalid-proof"),
        )]),
        duplicate,
        binary,
    ] {
        let response = client
            .post(rsclient.make_url(OAUTH2_TOKEN_ENDPOINT))
            .headers(headers)
            .form(&[
                ("grant_type", "refresh_token"),
                ("refresh_token", "invalid"),
                ("client_id", DYNAMIC_ID),
            ])
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert!(!response.headers().contains_key("dpop-nonce"));
        assert_no_cache!(&response);
        assert!(response.bytes().await.unwrap().is_empty());
    }
}
