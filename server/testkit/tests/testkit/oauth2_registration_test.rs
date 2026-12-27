//! Dynamic client registration on a normally initialised server, before and after administrator opt-in.
use super::oauth2_test::get_reqwest_client;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use compact_jwt::{jws::JwsBuilder, JwsEs256Signer, JwsSigner};
use kanidm_client::{ClientError, KanidmClient, StatusCode};
use kanidm_proto::{
    constants::uri::{OAUTH2_AUTHORISE, OAUTH2_AUTHORISE_PERMIT, OAUTH2_TOKEN_ENDPOINT},
    oauth2::{AccessTokenResponse, AuthorisationResponse, OidcDiscoveryResponse},
    oauth2_registration::{DynamicProfile, RegistrationRequest, RegistrationResponse},
};
use kanidmd_core::config::{Configuration, ServerRole, TlsConfiguration};
use kanidmd_lib::{
    constants::NAME_IDM_ALL_ACCOUNTS, idm::oauth2::PkceS256Secret, prelude::duration_from_epoch_now,
};
use kanidmd_testkit::{
    assert_no_cache, setup_async_test, ADMIN_TEST_PASSWORD, ADMIN_TEST_USER,
    NOT_ADMIN_TEST_PASSWORD, NOT_ADMIN_TEST_USERNAME,
};
use reqwest::header::{CONTENT_TYPE, LOCATION, RETRY_AFTER};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use url::Url;
use uuid::Uuid;

const SERVICE: &str = "service";
const REGISTER: &str = "/oauth2/openid/service/register";
const DISCOVERY: &str = "/oauth2/openid/service/.well-known/openid-configuration";
const CALLBACK: &str = "com.example.mail:/callback";
const DYNAMIC_ID: &str = "dcr~e30.e30.e30";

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

    rsclient
        .idm_oauth2_rs_update_scope_map(SERVICE, NAME_IDM_ALL_ACCOUNTS, vec!["read"])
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
                BTreeSet::from(["read".to_string()]),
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
            scope: Some("read".to_string()),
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

    let pkce = PkceS256Secret::default();
    let challenge = URL_SAFE_NO_PAD.encode(pkce.to_challenge());
    let authorise = |token: &str| {
        client
            .get(rsclient.make_url(OAUTH2_AUTHORISE))
            .bearer_auth(token)
            .query(&[
                ("response_type", "code"),
                ("client_id", &registration.client_id),
                ("redirect_uri", CALLBACK),
                ("scope", "read"),
                ("code_challenge", &challenge),
                ("code_challenge_method", "S256"),
            ])
            .send()
    };
    let admin_token = rsclient.get_token().await.unwrap();
    let denied = authorise(&admin_token).await.unwrap();
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    assert!(!denied.headers().contains_key(LOCATION));

    let person_token = person.get_token().await.unwrap();
    let response = authorise(&person_token).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let AuthorisationResponse::DynamicConsentRequested {
        consent_token,
        background_access,
        ..
    } = response.json().await.unwrap()
    else {
        panic!("Expected dynamic client consent");
    };
    assert!(background_access);
    let response = client
        .post(rsclient.make_url(OAUTH2_AUTHORISE_PERMIT))
        .bearer_auth(&person_token)
        .json(&consent_token)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let callback = Url::parse(response.headers()[LOCATION].to_str().unwrap()).unwrap();
    let code = callback
        .query_pairs()
        .find(|(key, _)| key == "code")
        .unwrap()
        .1;
    assert!(callback
        .query_pairs()
        .any(|(key, value)| key == "iss" && value == discovery.issuer.as_str()));

    let token_endpoint = discovery.token_endpoint;
    let signer = JwsEs256Signer::generate_es256()
        .unwrap()
        .set_sign_option_embed_jwk(true);
    let send_token = |grant: &[(&str, &str)], nonce: Option<&str>| {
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
        client
            .post(token_endpoint.clone())
            .header("dpop", proof)
            .form(grant)
            .send()
    };
    let verifier = pkce.to_verifier();
    let code_grant = [
        ("grant_type", "authorization_code"),
        ("client_id", &registration.client_id),
        ("code", &code),
        ("redirect_uri", CALLBACK),
        ("code_verifier", &verifier),
    ];
    let response = send_token(&code_grant, None).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let nonce = response.headers()["dpop-nonce"]
        .to_str()
        .unwrap()
        .to_string();
    assert_eq!(
        response.json::<Value>().await.unwrap()["error"],
        "use_dpop_nonce"
    );
    let response = send_token(&code_grant, Some(&nonce)).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let tokens: AccessTokenResponse = response.json().await.unwrap();
    let refresh = tokens
        .refresh_token
        .expect("Expected a background refresh token");
    let refresh_grant = [
        ("grant_type", "refresh_token"),
        ("client_id", &registration.client_id),
        ("refresh_token", &refresh),
    ];
    let response = send_token(&refresh_grant, Some(&nonce)).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let refreshed: AccessTokenResponse = response.json().await.unwrap();
    assert!(refreshed.refresh_token.as_deref() == Some(refresh.as_str()));
    assert!(!refreshed.access_token.is_empty());
    assert_eq!(refreshed.scope, BTreeSet::from(["read".to_string()]));
    env.core_handle.shutdown().await;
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

    // The old web interface can't show who is asking, so it never redirects or asks for consent.
    let response = client
        .get(rsclient.make_url("/ui/oauth2"))
        .bearer_auth(&token)
        .query(&request)
        .send()
        .await
        .unwrap();
    assert!(!response.status().is_redirection());
    let page = response.text().await.unwrap();
    assert!(!page.contains("consent_token") && !page.contains("com.example.mail"));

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

// Exercise the real form extractor, token handler, actor and dynamic dispatch
// without enabling a registration policy.
#[kanidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn dynamic_resource_indicators_are_refused(rsclient: &KanidmClient) {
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
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            let error: serde_json::Value = response.json().await.unwrap();
            assert_eq!(error["error"], "invalid_target");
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
