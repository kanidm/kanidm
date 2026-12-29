#![deny(warnings)]
use crate::testkit::{authorise::Window, session::Browser};
use base64::{engine::general_purpose, Engine as _};
use compact_jwt::{
    JwkKeySet, JwsCompact, JwsEs256Verifier, JwsVerifier, OidcToken, OidcUnverified,
};
use kanidm_client::{http::header, ClientError, KanidmClient, StatusCode};
use kanidm_proto::{
    constants::{uri::OAUTH2_AUTHORISE, *},
    internal::Oauth2ClaimMapJoin,
    oauth2::{
        AccessTokenIntrospectRequest, AccessTokenIntrospectResponse, AccessTokenRequest,
        AccessTokenResponse, AccessTokenType, Audience, ClientPostAuth, GrantTypeReq,
        OAuth2RFC9068Token, OAuth2RFC9068TokenExtensions, OidcDiscoveryResponse,
        TokenRevokeRequest,
    },
};
use kanidmd_core::config::ServerRole;
use kanidmd_lib::{
    constants::NAME_IDM_ALL_ACCOUNTS, idm::oauth2::PkceS256Secret, prelude::Attribute,
};
use kanidmd_testkit::{
    assert_no_cache, ADMIN_TEST_PASSWORD, ADMIN_TEST_USER, NOT_ADMIN_TEST_EMAIL,
    NOT_ADMIN_TEST_PASSWORD, NOT_ADMIN_TEST_USERNAME, TEST_INTEGRATION_RS_DISPLAY,
    TEST_INTEGRATION_RS_GROUP_ALL, TEST_INTEGRATION_RS_ID, TEST_INTEGRATION_RS_REDIRECT_URL,
    TEST_INTEGRATION_RS_URL, TEST_INTEGRATION_STATE_VALUE,
};
use reqwest::header::{HeaderValue, CONTENT_TYPE};
use std::{
    collections::{BTreeMap, BTreeSet},
    convert::TryFrom,
    str::FromStr,
};
use time::OffsetDateTime;
use uri::{OAUTH2_TOKEN_ENDPOINT, OAUTH2_TOKEN_INTROSPECT_ENDPOINT, OAUTH2_TOKEN_REVOKE_ENDPOINT};
use url::{form_urlencoded, Url};

enum AuthMethod {
    Basic,
    ClientSecretPost,
}

pub(crate) fn get_reqwest_client() -> reqwest::Client {
    reqwest::Client::builder()
        .tls_danger_accept_invalid_certs(true)
        .tls_danger_accept_invalid_hostnames(true)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .build()
        .expect("Failed to create client.")
}

/// Tests an OAuth 2.0 / OpenID confidential client Authorisation Client flow.
///
/// ## Arguments
///
/// * `response_mode`: If `Some`, the `response_mode` parameter to pass in the
///   `/oauth2/authorise` request.
///
/// * `response_in_fragment`: If `false`, use the `code` passed in the
///   callback URI's query parameter, and require the fragment to be empty.
///
///   If `true`, use the `code` passed in the callback URI's fragment, and
///   require the query parameter to be empty.
async fn test_oauth2_openid_basic_flow_impl(
    rsclient: &KanidmClient,
    response_mode: Option<&str>,
    response_in_fragment: bool,
    state: Option<&str>,
    auth_method: AuthMethod,
) {
    let client = get_reqwest_client();
    let res = rsclient
        .auth_simple_password(ADMIN_TEST_USER, ADMIN_TEST_PASSWORD)
        .await;
    assert!(res.is_ok());

    // Create an oauth2 application integration.
    rsclient
        .idm_oauth2_rs_basic_create(
            TEST_INTEGRATION_RS_ID,
            TEST_INTEGRATION_RS_DISPLAY,
            TEST_INTEGRATION_RS_URL,
        )
        .await
        .expect("Failed to create oauth2 config");

    rsclient
        .idm_oauth2_client_add_origin(
            TEST_INTEGRATION_RS_ID,
            &Url::parse(TEST_INTEGRATION_RS_REDIRECT_URL).expect("Invalid URL"),
        )
        .await
        .expect("Failed to update oauth2 config");

    // Extend the admin account with extended details for openid claims.
    rsclient
        .idm_person_account_create(NOT_ADMIN_TEST_USERNAME, NOT_ADMIN_TEST_USERNAME)
        .await
        .expect("Failed to create account details");

    rsclient
        .idm_person_account_set_attr(
            NOT_ADMIN_TEST_USERNAME,
            Attribute::Mail.as_ref(),
            &[NOT_ADMIN_TEST_EMAIL],
        )
        .await
        .expect("Failed to create account mail");

    rsclient
        .idm_person_account_primary_credential_set_password(
            NOT_ADMIN_TEST_USERNAME,
            NOT_ADMIN_TEST_PASSWORD,
        )
        .await
        .expect("Failed to configure account password");

    rsclient
        .idm_oauth2_rs_update(TEST_INTEGRATION_RS_ID, None, None, None, true)
        .await
        .expect("Failed to update oauth2 config");
    #[allow(clippy::disallowed_methods)]
    rsclient
        .idm_oauth2_rs_rotate_keys(TEST_INTEGRATION_RS_ID, OffsetDateTime::now_utc())
        .await
        .expect("Failed to rotate oauth2 keys");

    rsclient
        .idm_oauth2_rs_update_scope_map(
            TEST_INTEGRATION_RS_ID,
            NAME_IDM_ALL_ACCOUNTS,
            vec![OAUTH2_SCOPE_READ, OAUTH2_SCOPE_EMAIL, OAUTH2_SCOPE_OPENID],
        )
        .await
        .expect("Failed to update oauth2 scopes");

    rsclient
        .idm_oauth2_rs_update_sup_scope_map(
            TEST_INTEGRATION_RS_ID,
            NAME_IDM_ALL_ACCOUNTS,
            vec![ADMIN_TEST_USER],
        )
        .await
        .expect("Failed to update oauth2 scopes");

    let client_secret = rsclient
        .idm_oauth2_rs_get_basic_secret(TEST_INTEGRATION_RS_ID)
        .await
        .ok()
        .flatten()
        .expect("Failed to retrieve test_integration basic secret");

    // Get our admin's auth token for our new client.
    // We have to re-auth to update the mail field.
    let res = rsclient
        .auth_simple_password(NOT_ADMIN_TEST_USERNAME, NOT_ADMIN_TEST_PASSWORD)
        .await;
    assert!(res.is_ok());
    let oauth_test_uat = rsclient
        .get_token()
        .await
        .expect("No user auth token found");

    // We need a new reqwest client here.

    // from here, we can now begin what would be a "interaction" to the oauth server.
    // Create a new reqwest client - we'll be using this manually.

    // Step 0 - get the openid discovery details and the public key.
    let response = client
        .request(
            reqwest::Method::OPTIONS,
            rsclient.make_url(&format!(
                "/oauth2/openid/{TEST_INTEGRATION_RS_ID}/.well-known/openid-configuration",
            )),
        )
        .send()
        .await
        .expect("Failed to send discovery preflight request.");

    assert_eq!(response.status(), StatusCode::OK);

    let cors_header: &str = response
        .headers()
        .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
        .expect("missing access-control-allow-origin header")
        .to_str()
        .expect("invalid access-control-allow-origin header");
    assert!(cors_header.eq("*"));

    let response = client
        .get(rsclient.make_url(&format!(
            "/oauth2/openid/{TEST_INTEGRATION_RS_ID}/.well-known/openid-configuration"
        )))
        .send()
        .await
        .expect("Failed to send request.");

    assert_eq!(response.status(), StatusCode::OK);

    // Assert CORS on the GET too.
    let cors_header: &str = response
        .headers()
        .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
        .expect("missing access-control-allow-origin header")
        .to_str()
        .expect("invalid access-control-allow-origin header");
    assert!(cors_header.eq("*"));

    assert_no_cache!(response);

    let discovery: OidcDiscoveryResponse = response
        .json()
        .await
        .expect("Failed to access response body");

    tracing::trace!(?discovery);

    // Most values are checked in idm/oauth2.rs, but we want to sanity check
    // the urls here as an extended function smoke test.
    assert_eq!(
        discovery.issuer,
        rsclient.make_url(&format!("/oauth2/openid/{TEST_INTEGRATION_RS_ID}"))
    );

    assert_eq!(
        discovery.authorization_endpoint,
        rsclient.make_url(OAUTH2_AUTHORISE)
    );

    assert_eq!(
        discovery.token_endpoint,
        rsclient.make_url(OAUTH2_TOKEN_ENDPOINT)
    );

    assert!(
        discovery.userinfo_endpoint
            == Some(
                rsclient.make_url(&format!("/oauth2/openid/{TEST_INTEGRATION_RS_ID}/userinfo"))
            )
    );

    assert!(
        discovery.jwks_uri
            == rsclient.make_url(&format!(
                "/oauth2/openid/{TEST_INTEGRATION_RS_ID}/public_key.jwk"
            ))
    );

    // Step 0 - get the jwks public key.
    let response = client
        .get(rsclient.make_url(&format!(
            "/oauth2/openid/{TEST_INTEGRATION_RS_ID}/public_key.jwk"
        )))
        .send()
        .await
        .expect("Failed to send request.");

    assert_eq!(response.status(), StatusCode::OK);
    assert_no_cache!(response);

    let jwk_set: JwkKeySet = response
        .json()
        .await
        .expect("Failed to access response body");

    let public_jwk = jwk_set.keys.first().expect("No public key in set!");

    let jws_validator = JwsEs256Verifier::try_from(public_jwk).expect("failed to build validator");

    // Step 1 - the Oauth2 Resource Server would send a redirect to the authorisation
    // server, where the url contains a series of authorisation request parameters.
    //
    // Since we are a client, we can just "pretend" we got the redirect, and issue the
    // get call directly.

    let pkce_secret = PkceS256Secret::default();
    let pkce_code_challenge = general_purpose::URL_SAFE_NO_PAD.encode(&pkce_secret.to_challenge());
    let pkce_code_verifier = pkce_secret.to_verifier();

    let mut query = vec![
        ("response_type", "code"),
        ("client_id", TEST_INTEGRATION_RS_ID),
        ("code_challenge", pkce_code_challenge.as_str()),
        ("code_challenge_method", "S256"),
        ("redirect_uri", TEST_INTEGRATION_RS_REDIRECT_URL),
        ("scope", "email read openid"),
        ("max_age", "15"),
    ];

    if let Some(response_mode) = response_mode {
        query.push(("response_mode", response_mode));
    }

    if let Some(state) = state {
        query.push(("state", state));
    }

    let browser = Browser::new(rsclient);
    let (consent, redir_url) = Window::with_token(&browser, &oauth_test_uat)
        .give_consent(&query)
        .await;

    // Note the supplemental scope here (admin)
    let scopes: BTreeSet<String> =
        serde_json::from_value(consent["scopes"].clone()).expect("Invalid scopes");
    assert!(scopes.contains("admin"));

    // Step 2 - with the consent of the user, the browser returns to the application with a state
    // and code. Check the address.
    let pairs: BTreeMap<_, _> = if response_in_fragment {
        assert!(redir_url.query().is_none());
        let fragment = redir_url.fragment().expect("missing URL fragment");
        form_urlencoded::parse(fragment.as_bytes()).collect()
    } else {
        // response_mode = query is default for response_type = code
        assert!(redir_url.fragment().is_none());
        redir_url.query_pairs().collect()
    };

    // We should have state and code.
    let code = pairs.get("code").expect("code not found!");
    assert_eq!(
        pairs.get("state").map(|s| s.to_string()),
        state.map(|s| s.to_string())
    );

    // Step 3 - the "resource server" then uses this state and code to directly contact
    // the authorisation server to request a token.

    let mut form_req: AccessTokenRequest = GrantTypeReq::AuthorizationCode {
        resource: Vec::new(),
        code: code.to_string(),
        redirect_uri: Url::parse(TEST_INTEGRATION_RS_REDIRECT_URL).expect("Invalid URL"),
        code_verifier: Some(pkce_code_verifier),
    }
    .into();

    let mut response = client.post(rsclient.make_url(OAUTH2_TOKEN_ENDPOINT));

    match auth_method {
        AuthMethod::ClientSecretPost => {
            form_req.client_post_auth = ClientPostAuth {
                client_id: Some(TEST_INTEGRATION_RS_ID.to_string()),
                client_secret: Some(client_secret.clone()),
            }
        }
        AuthMethod::Basic => {
            response = response.basic_auth(TEST_INTEGRATION_RS_ID, Some(client_secret.clone()));
        }
    }

    let response = response
        .form(&form_req)
        .send()
        .await
        .expect("Failed to send code exchange request.");

    assert_eq!(response.status(), StatusCode::OK);

    let cors_header: &str = response
        .headers()
        .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
        .expect("missing access-control-allow-origin header")
        .to_str()
        .expect("invalid access-control-allow-origin header");
    assert!(cors_header.eq("*"));

    assert!(
        response.headers().get(CONTENT_TYPE) == Some(&HeaderValue::from_static(APPLICATION_JSON))
    );
    assert_no_cache!(response);

    // The body is a json AccessTokenResponse

    let atr = response
        .json::<AccessTokenResponse>()
        .await
        .expect("Unable to decode AccessTokenResponse");

    // Step 4 - inspect the granted token.
    let mut intr_request = AccessTokenIntrospectRequest {
        token: atr.access_token.clone(),
        token_type_hint: None,
        client_post_auth: ClientPostAuth::default(),
    };

    let mut response = client.post(rsclient.make_url(OAUTH2_TOKEN_INTROSPECT_ENDPOINT));

    match auth_method {
        AuthMethod::Basic => {
            response = response.basic_auth(TEST_INTEGRATION_RS_ID, Some(client_secret.clone()));
        }
        AuthMethod::ClientSecretPost => {
            intr_request.client_post_auth = ClientPostAuth {
                client_id: Some(TEST_INTEGRATION_RS_ID.to_string()),
                client_secret: Some(client_secret.clone()),
            };
        }
    }

    let response = response
        .form(&intr_request)
        .send()
        .await
        .expect("Failed to send token introspect request.");

    assert_eq!(response.status(), StatusCode::OK);
    tracing::trace!("{:?}", response.headers());
    assert!(
        response.headers().get(CONTENT_TYPE) == Some(&HeaderValue::from_static(APPLICATION_JSON))
    );
    assert_no_cache!(response);

    let tir = response
        .json::<AccessTokenIntrospectResponse>()
        .await
        .expect("Unable to decode AccessTokenIntrospectResponse");

    assert!(tir.active);
    assert!(!tir.scope.is_empty());
    assert_eq!(tir.client_id.as_deref(), Some(TEST_INTEGRATION_RS_ID));
    assert_eq!(
        tir.username.as_deref(),
        Some(format!("{NOT_ADMIN_TEST_USERNAME}@localhost").as_str())
    );
    assert_eq!(tir.token_type, Some(AccessTokenType::Bearer));
    assert!(tir.exp.is_some());
    assert!(tir.iat.is_some());
    assert!(tir.nbf.is_some());
    assert!(tir.sub.is_some());
    assert_eq!(tir.aud, Some(TEST_INTEGRATION_RS_ID.into()));
    assert!(tir.iss.is_some());
    assert!(!tir.jti.to_string().is_empty());

    // Step 5 - check that the id_token (openid) matches the userinfo endpoint.
    let oidc_unverified =
        OidcUnverified::from_str(atr.id_token.as_ref().unwrap()).expect("Failed to parse id_token");

    let oidc = jws_validator
        .verify(&oidc_unverified)
        .expect("Failed to verify oidc")
        .verify_exp(0)
        .expect("Failed to check exp");

    // This is mostly checked inside of idm/oauth2.rs. This is more to check the oidc
    // token and the userinfo endpoints.
    assert_eq!(
        oidc.iss,
        rsclient.make_url(&format!("/oauth2/openid/{TEST_INTEGRATION_RS_ID}"))
    );
    eprintln!("{:?}", oidc.s_claims.email);
    assert_eq!(oidc.s_claims.email.as_deref(), Some(NOT_ADMIN_TEST_EMAIL));
    assert_eq!(oidc.s_claims.email_verified, Some(true));

    let response = client
        .get(rsclient.make_url(&format!("/oauth2/openid/{TEST_INTEGRATION_RS_ID}/userinfo")))
        .bearer_auth(atr.access_token.clone())
        .send()
        .await
        .expect("Failed to send userinfo request.");

    tracing::trace!("{:?}", response.headers());
    assert!(
        response.headers().get(CONTENT_TYPE) == Some(&HeaderValue::from_static(APPLICATION_JSON))
    );

    let userinfo = response
        .json::<OidcToken>()
        .await
        .expect("Unable to decode OidcToken from userinfo");

    eprintln!("userinfo {userinfo:?}");
    eprintln!("oidc {oidc:?}");

    assert_eq!(userinfo, oidc);

    let response = client
        .post(rsclient.make_url(&format!("/oauth2/openid/{TEST_INTEGRATION_RS_ID}/userinfo")))
        .bearer_auth(atr.access_token.clone())
        .send()
        .await
        .expect("Failed to send userinfo POST request.");

    tracing::trace!("{:?}", response.headers());
    assert!(
        response.headers().get(CONTENT_TYPE) == Some(&HeaderValue::from_static(APPLICATION_JSON))
    );
    let userinfo_post = response
        .json::<OidcToken>()
        .await
        .expect("Unable to decode OidcToken from POST userinfo");

    assert_eq!(userinfo_post, userinfo);

    // Step 6 - Show that our client can perform a client credentials grant

    let form_req: AccessTokenRequest = GrantTypeReq::ClientCredentials {
        resource: Vec::new(),
        scope: Some(BTreeSet::from([
            "email".to_string(),
            "read".to_string(),
            "openid".to_string(),
        ])),
    }
    .into();

    let response = client
        .post(rsclient.make_url(OAUTH2_TOKEN_ENDPOINT))
        .basic_auth(TEST_INTEGRATION_RS_ID, Some(client_secret.clone()))
        .form(&form_req)
        .send()
        .await
        .expect("Failed to send client credentials request.");

    assert_eq!(response.status(), StatusCode::OK);

    let atr = response
        .json::<AccessTokenResponse>()
        .await
        .expect("Unable to decode AccessTokenResponse");

    // Step 7 - inspect the granted client credentials token.
    let mut intr_request = AccessTokenIntrospectRequest {
        token: atr.access_token.clone(),
        token_type_hint: None,
        client_post_auth: ClientPostAuth::default(),
    };
    let mut response = client.post(rsclient.make_url(OAUTH2_TOKEN_INTROSPECT_ENDPOINT));

    match auth_method {
        AuthMethod::Basic => {
            response = response.basic_auth(TEST_INTEGRATION_RS_ID, Some(client_secret.clone()));
        }
        AuthMethod::ClientSecretPost => {
            intr_request.client_post_auth = ClientPostAuth::from((
                TEST_INTEGRATION_RS_ID.to_string(),
                Some(client_secret.clone()),
            ));
        }
    }

    let response = response
        .form(&intr_request)
        .send()
        .await
        .expect("Failed to send token introspect request.");

    assert_eq!(response.status(), StatusCode::OK);

    let tir = response
        .json::<AccessTokenIntrospectResponse>()
        .await
        .expect("Unable to decode AccessTokenIntrospectResponse");

    assert!(tir.active);
    assert!(!tir.scope.is_empty());
    assert_eq!(tir.client_id.as_deref(), Some(TEST_INTEGRATION_RS_ID));
    assert_eq!(tir.username.as_deref(), Some("test_integration@localhost"));
    assert_eq!(tir.token_type, Some(AccessTokenType::Bearer));

    // revoke the token!
    let mut req = TokenRevokeRequest {
        token: atr.access_token,
        token_type_hint: None,
        client_post_auth: ClientPostAuth::default(),
    };
    let mut response = client.post(rsclient.make_url(OAUTH2_TOKEN_REVOKE_ENDPOINT));

    match auth_method {
        AuthMethod::Basic => {
            response = response.basic_auth(TEST_INTEGRATION_RS_ID, Some(client_secret.clone()));
        }
        AuthMethod::ClientSecretPost => {
            req.client_post_auth =
                ClientPostAuth::from((TEST_INTEGRATION_RS_ID.to_string(), Some(client_secret)));
        }
    }

    let response = response
        .form(&req)
        .send()
        .await
        .expect("Failed to send token revocation request.");

    assert!(response.status().is_success());

    // auth back with admin so we can test deleting things
    let res = rsclient
        .auth_simple_password(ADMIN_TEST_USER, ADMIN_TEST_PASSWORD)
        .await;
    assert!(res.is_ok());
    rsclient
        .idm_oauth2_rs_delete_sup_scope_map(TEST_INTEGRATION_RS_ID, TEST_INTEGRATION_RS_GROUP_ALL)
        .await
        .expect("Failed to update oauth2 scopes");
}

#[kanidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn static_resource_indicator_restricts_access_token_audience(rsclient: &KanidmClient) {
    const RESOURCE: &str = "imaps://mail.example.com";
    const OTHER_RESOURCE: &str = "https://mail.example.com/jmap/";
    const HOST: &str = "mail.example.com";
    const MAIL_SCOPE: &str = "urn:ietf:params:oauth:scope:mail";

    rsclient
        .auth_simple_password(ADMIN_TEST_USER, ADMIN_TEST_PASSWORD)
        .await
        .unwrap();
    rsclient
        .idm_oauth2_rs_basic_create(
            TEST_INTEGRATION_RS_ID,
            TEST_INTEGRATION_RS_DISPLAY,
            TEST_INTEGRATION_RS_URL,
        )
        .await
        .unwrap();
    rsclient
        .idm_oauth2_client_add_origin(
            TEST_INTEGRATION_RS_ID,
            &Url::parse(TEST_INTEGRATION_RS_REDIRECT_URL).unwrap(),
        )
        .await
        .unwrap();
    for resource in [RESOURCE, OTHER_RESOURCE] {
        rsclient
            .idm_oauth2_client_add_resource(TEST_INTEGRATION_RS_ID, resource)
            .await
            .unwrap();
    }
    rsclient
        .idm_oauth2_rs_enable_rfc9068(TEST_INTEGRATION_RS_ID)
        .await
        .unwrap();
    rsclient
        .idm_oauth2_rs_update_scope_map(
            TEST_INTEGRATION_RS_ID,
            NAME_IDM_ALL_ACCOUNTS,
            vec![MAIL_SCOPE, OAUTH2_SCOPE_OPENID],
        )
        .await
        .unwrap();
    let secret = rsclient
        .idm_oauth2_rs_get_basic_secret(TEST_INTEGRATION_RS_ID)
        .await
        .unwrap()
        .unwrap();
    rsclient
        .idm_person_account_create(NOT_ADMIN_TEST_USERNAME, NOT_ADMIN_TEST_USERNAME)
        .await
        .unwrap();
    rsclient
        .idm_person_account_primary_credential_set_password(
            NOT_ADMIN_TEST_USERNAME,
            NOT_ADMIN_TEST_PASSWORD,
        )
        .await
        .unwrap();
    let person = rsclient.new_session().unwrap();
    person
        .auth_simple_password(NOT_ADMIN_TEST_USERNAME, NOT_ADMIN_TEST_PASSWORD)
        .await
        .unwrap();
    let person_token = person.get_token().await.unwrap();

    let client = get_reqwest_client();
    let keys: JwkKeySet = client
        .get(rsclient.make_url(&format!(
            "/oauth2/openid/{TEST_INTEGRATION_RS_ID}/public_key.jwk"
        )))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let verifier = JwsEs256Verifier::try_from(keys.keys.first().unwrap()).unwrap();

    let send_token = |form: &[(&str, &str)]| {
        client
            .post(rsclient.make_url(OAUTH2_TOKEN_ENDPOINT))
            .basic_auth(TEST_INTEGRATION_RS_ID, Some(&secret))
            .form(form)
            .send()
    };
    let introspect = async |access_token: &str| {
        client
            .post(rsclient.make_url(OAUTH2_TOKEN_INTROSPECT_ENDPOINT))
            .basic_auth(TEST_INTEGRATION_RS_ID, Some(&secret))
            .form(&[("token", access_token)])
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json::<AccessTokenIntrospectResponse>()
            .await
            .unwrap()
    };
    let inspect = async |tokens: &AccessTokenResponse, signed_access_token: bool| {
        let claims = introspect(&tokens.access_token).await;
        assert!(claims.active);
        assert_eq!(claims.aud, Some(RESOURCE.into()));
        assert_eq!(claims.client_id.as_deref(), Some(TEST_INTEGRATION_RS_ID));
        if let Some(id_token) = tokens.id_token.as_ref() {
            let unverified = OidcUnverified::from_str(id_token).unwrap();
            let verified = verifier.verify(&unverified).unwrap().verify_exp(0).unwrap();
            assert_eq!(verified.aud, TEST_INTEGRATION_RS_ID);
        } else if signed_access_token {
            let compact = JwsCompact::from_str(&tokens.access_token).unwrap();
            let verified: OAuth2RFC9068Token<OAuth2RFC9068TokenExtensions> =
                verifier.verify(&compact).unwrap().from_json().unwrap();
            assert_eq!(compact.header().typ.as_deref(), Some("at+jwt"));
            assert_eq!(verified.aud, RESOURCE.into());
            assert_eq!(verified.client_id, TEST_INTEGRATION_RS_ID);
        }
    };

    let browser = Browser::new(rsclient);
    // OpenID requests return an ID token alongside an opaque access token. The
    // OAuth-only request exercises the signed RFC 9068 access-token audience.
    for with_openid in [false, true] {
        let scope = if with_openid {
            format!("{MAIL_SCOPE} {OAUTH2_SCOPE_OPENID}")
        } else {
            MAIL_SCOPE.to_string()
        };
        let pkce = PkceS256Secret::default();
        let challenge = general_purpose::URL_SAFE_NO_PAD.encode(pkce.to_challenge());
        let code_verifier = pkce.to_verifier();
        let (consent, callback) = Window::with_token(&browser, &person_token)
            .give_consent(&[
                ("response_type", "code"),
                ("client_id", TEST_INTEGRATION_RS_ID),
                ("redirect_uri", TEST_INTEGRATION_RS_REDIRECT_URL),
                ("scope", scope.as_str()),
                ("resource", RESOURCE),
                ("code_challenge", challenge.as_str()),
                ("code_challenge_method", "S256"),
            ])
            .await;
        assert_eq!(consent["step"], "consent");
        assert_eq!(consent["resources"], serde_json::json!([RESOURCE]));
        let code = callback
            .query_pairs()
            .find(|(name, _)| name == "code")
            .unwrap()
            .1;
        let mut form = [
            ("grant_type", "authorization_code"),
            ("code", code.as_ref()),
            ("redirect_uri", TEST_INTEGRATION_RS_REDIRECT_URL),
            ("code_verifier", code_verifier.as_str()),
            ("resource", OTHER_RESOURCE),
        ];
        let response = send_token(&form).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            response.json::<serde_json::Value>().await.unwrap()["error"],
            "invalid_target"
        );
        form[4].1 = RESOURCE;
        let tokens: AccessTokenResponse = send_token(&form)
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(tokens.id_token.is_some(), with_openid);
        inspect(&tokens, !with_openid).await;

        if with_openid {
            let response = client
                .get(
                    rsclient.make_url(&format!("/oauth2/openid/{TEST_INTEGRATION_RS_ID}/userinfo")),
                )
                .bearer_auth(&tokens.access_token)
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
            assert_eq!(
                response.json::<serde_json::Value>().await.unwrap()["error"],
                "invalid_token"
            );
        }

        let refresh = tokens.refresh_token.unwrap();
        let mut form = vec![
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh.as_str()),
            ("resource", OTHER_RESOURCE),
        ];
        let response = send_token(&form).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            response.json::<serde_json::Value>().await.unwrap()["error"],
            "invalid_target"
        );

        form.pop();
        if !with_openid {
            form.push(("resource", RESOURCE));
        }
        let response = send_token(&form).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let refreshed: AccessTokenResponse = response.json().await.unwrap();
        assert_eq!(refreshed.id_token.is_some(), with_openid);
        inspect(&refreshed, !with_openid).await;

        if !with_openid {
            let access_token = refreshed.access_token.as_str();
            // Removing the URI alone only blocks this session until the URI returns.
            rsclient
                .idm_oauth2_client_remove_resource(TEST_INTEGRATION_RS_ID, RESOURCE)
                .await
                .unwrap();
            assert!(!introspect(access_token).await.active);
            rsclient
                .idm_oauth2_client_add_resource(TEST_INTEGRATION_RS_ID, RESOURCE)
                .await
                .unwrap();
            assert!(introspect(access_token).await.active);

            rsclient
                .idm_oauth2_client_remove_resource(TEST_INTEGRATION_RS_ID, RESOURCE)
                .await
                .unwrap();
            assert!(!introspect(access_token).await.active);

            let response = client
                .post(rsclient.make_url(OAUTH2_TOKEN_REVOKE_ENDPOINT))
                .basic_auth(TEST_INTEGRATION_RS_ID, Some(&secret))
                .form(&[("token", access_token)])
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);

            rsclient
                .idm_oauth2_client_add_resource(TEST_INTEGRATION_RS_ID, RESOURCE)
                .await
                .unwrap();
            assert!(!introspect(access_token).await.active);
        }
    }

    let mut form = [
        ("grant_type", "client_credentials"),
        ("scope", MAIL_SCOPE),
        ("resource", HOST),
    ];
    let response = send_token(&form).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        response.json::<serde_json::Value>().await.unwrap()["error"],
        "invalid_target"
    );

    form[2].1 = RESOURCE;
    let response = send_token(&form).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let tokens: AccessTokenResponse = response.json().await.unwrap();
    assert!(tokens.refresh_token.is_none());
    assert!(tokens.id_token.is_none());
    assert_eq!(tokens.scope, BTreeSet::from([MAIL_SCOPE.to_string()]));
    inspect(&tokens, false).await;

    // A host name only works once it is registered. In a signed token it is always in an array,
    // because a string can be the name of an OAuth2 client.
    rsclient
        .idm_oauth2_client_add_resource(TEST_INTEGRATION_RS_ID, HOST)
        .await
        .unwrap();
    let both = Audience::Many(vec![OTHER_RESOURCE.to_string(), HOST.to_string()]);
    let pkce = PkceS256Secret::default();
    let challenge = general_purpose::URL_SAFE_NO_PAD.encode(pkce.to_challenge());
    let code_verifier = pkce.to_verifier();
    let (consent, callback) = Window::with_token(&browser, &person_token)
        .give_consent(&[
            ("response_type", "code"),
            ("client_id", TEST_INTEGRATION_RS_ID),
            ("redirect_uri", TEST_INTEGRATION_RS_REDIRECT_URL),
            ("scope", MAIL_SCOPE),
            ("resource", HOST),
            ("resource", OTHER_RESOURCE),
            ("resource", HOST),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
        ])
        .await;
    assert_eq!(
        consent["resources"],
        serde_json::json!([OTHER_RESOURCE, HOST])
    );
    let code = callback
        .query_pairs()
        .find(|(name, _)| name == "code")
        .unwrap()
        .1;
    let mut tokens: AccessTokenResponse = send_token(&[
        ("grant_type", "authorization_code"),
        ("code", code.as_ref()),
        ("redirect_uri", TEST_INTEGRATION_RS_REDIRECT_URL),
        ("code_verifier", code_verifier.as_str()),
    ])
    .await
    .unwrap()
    .error_for_status()
    .unwrap()
    .json()
    .await
    .unwrap();
    for (requested, signed, introspected) in [
        (None, both.clone(), both.clone()),
        (
            Some(HOST),
            Audience::Many(vec![HOST.to_string()]),
            HOST.into(),
        ),
        (
            Some(OTHER_RESOURCE),
            OTHER_RESOURCE.into(),
            OTHER_RESOURCE.into(),
        ),
        (None, both.clone(), both),
    ] {
        let refresh = tokens.refresh_token.unwrap();
        let mut form = vec![
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh.as_str()),
        ];
        form.extend(requested.map(|resource| ("resource", resource)));
        let response = send_token(&form).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        tokens = response.json().await.unwrap();
        let compact = JwsCompact::from_str(&tokens.access_token).unwrap();
        let verified: OAuth2RFC9068Token<OAuth2RFC9068TokenExtensions> =
            verifier.verify(&compact).unwrap().from_json().unwrap();
        assert_eq!(verified.aud, signed);
        let claims = introspect(&tokens.access_token).await;
        assert!(claims.active);
        assert_eq!(claims.aud, Some(introspected));
    }

    // The rest of the audience stays when an administrator removes a part of it.
    for (resource, audience) in [(OTHER_RESOURCE, Some(HOST.into())), (HOST, None)] {
        rsclient
            .idm_oauth2_client_remove_resource(TEST_INTEGRATION_RS_ID, resource)
            .await
            .unwrap();
        let claims = introspect(&tokens.access_token).await;
        assert_eq!(claims.active, audience.is_some());
        assert_eq!(claims.aud, audience);
    }
}

/// Test an OAuth 2.0/OpenID confidential client Authorisation Code flow, with
/// `response_mode` unset.
///
/// The response should be returned as a query parameter.
#[kanidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_oauth2_openid_basic_flow_mode_unset_bearer(rsclient: &KanidmClient) {
    test_oauth2_openid_basic_flow_impl(
        rsclient,
        None,
        false,
        Some(TEST_INTEGRATION_STATE_VALUE),
        AuthMethod::Basic,
    )
    .await;
}
#[kanidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_oauth2_openid_basic_flow_mode_unset_post(rsclient: &KanidmClient) {
    test_oauth2_openid_basic_flow_impl(
        rsclient,
        None,
        false,
        Some(TEST_INTEGRATION_STATE_VALUE),
        AuthMethod::ClientSecretPost,
    )
    .await;
}

/// Test an OAuth 2.0/OpenID confidential client Authorisation Code flow, with
/// `response_mode=query`.
///
/// The response should be returned as a query parameter.
#[kanidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_oauth2_openid_basic_flow_mode_query_bearer(rsclient: &KanidmClient) {
    test_oauth2_openid_basic_flow_impl(
        rsclient,
        Some("query"),
        false,
        Some(TEST_INTEGRATION_STATE_VALUE),
        AuthMethod::Basic,
    )
    .await;
}
#[kanidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_oauth2_openid_basic_flow_mode_query_post(rsclient: &KanidmClient) {
    test_oauth2_openid_basic_flow_impl(
        rsclient,
        Some("query"),
        false,
        Some(TEST_INTEGRATION_STATE_VALUE),
        AuthMethod::ClientSecretPost,
    )
    .await;
}

/// Test an OAuth 2.0/OpenID confidential client Authorisation Code flow, with
/// `response_mode=fragment`.
///
/// The response should be returned in the URI's fragment.
#[kanidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_oauth2_openid_basic_flow_mode_fragment_bearer(rsclient: &KanidmClient) {
    test_oauth2_openid_basic_flow_impl(
        rsclient,
        Some("fragment"),
        true,
        Some(TEST_INTEGRATION_STATE_VALUE),
        AuthMethod::Basic,
    )
    .await;
}
#[kanidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_oauth2_openid_basic_flow_mode_fragment_post(rsclient: &KanidmClient) {
    test_oauth2_openid_basic_flow_impl(
        rsclient,
        Some("fragment"),
        true,
        Some(TEST_INTEGRATION_STATE_VALUE),
        AuthMethod::ClientSecretPost,
    )
    .await;
}

/// Test an OAuth 2.0/OpenID confidential client Authorisation Code flow, with
/// `response_mode=fragment` and no state in the request..
///
/// The response should be returned in the URI's fragment.
#[kanidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_oauth2_openid_basic_flow_no_state_bearer(rsclient: &KanidmClient) {
    test_oauth2_openid_basic_flow_impl(rsclient, Some("fragment"), true, None, AuthMethod::Basic)
        .await;
}
/// The response should be returned in the URI's fragment.
#[kanidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_oauth2_openid_basic_flow_no_state_post(rsclient: &KanidmClient) {
    test_oauth2_openid_basic_flow_impl(
        rsclient,
        Some("fragment"),
        true,
        None,
        AuthMethod::ClientSecretPost,
    )
    .await;
}

/// Tests an OAuth 2.0 / OpenID public client Authorisation Client flow.
///
/// ## Arguments
///
/// * `response_mode`: If `Some`, the `response_mode` parameter to pass in the
///   `/oauth2/authorise` request.
///
/// * `response_in_fragment`: If `false`, use the `code` passed in the
///   callback URI's query parameter, and require the fragment to be empty.
///
///   If `true`, use the `code` passed in the callback URI's fragment, and
///   require the query parameter to be empty.
async fn test_oauth2_openid_public_flow_impl(
    rsclient: &KanidmClient,
    response_mode: Option<&str>,
    response_in_fragment: bool,
    state: Option<&str>,
) {
    let res = rsclient
        .auth_simple_password(ADMIN_TEST_USER, ADMIN_TEST_PASSWORD)
        .await;
    assert!(res.is_ok());

    // Create an oauth2 application integration.
    rsclient
        .idm_oauth2_rs_public_create(
            TEST_INTEGRATION_RS_ID,
            TEST_INTEGRATION_RS_DISPLAY,
            TEST_INTEGRATION_RS_URL,
        )
        .await
        .expect("Failed to create oauth2 config");

    rsclient
        .idm_oauth2_client_add_origin(
            TEST_INTEGRATION_RS_ID,
            &Url::parse(TEST_INTEGRATION_RS_REDIRECT_URL).expect("Invalid URL"),
        )
        .await
        .expect("Failed to update oauth2 config");

    // Extend the admin account with extended details for openid claims.
    rsclient
        .idm_person_account_create(NOT_ADMIN_TEST_USERNAME, NOT_ADMIN_TEST_USERNAME)
        .await
        .expect("Failed to create account details");

    rsclient
        .idm_person_account_set_attr(
            NOT_ADMIN_TEST_USERNAME,
            Attribute::Mail.as_ref(),
            &[NOT_ADMIN_TEST_EMAIL],
        )
        .await
        .expect("Failed to create account mail");

    rsclient
        .idm_person_account_primary_credential_set_password(
            NOT_ADMIN_TEST_USERNAME,
            ADMIN_TEST_PASSWORD,
        )
        .await
        .expect("Failed to configure account password");

    rsclient
        .idm_oauth2_rs_update(TEST_INTEGRATION_RS_ID, None, None, None, true)
        .await
        .expect("Failed to update oauth2 config");

    rsclient
        .idm_oauth2_rs_update_scope_map(
            TEST_INTEGRATION_RS_ID,
            NAME_IDM_ALL_ACCOUNTS,
            vec![OAUTH2_SCOPE_READ, OAUTH2_SCOPE_EMAIL, OAUTH2_SCOPE_OPENID],
        )
        .await
        .expect("Failed to update oauth2 scopes");

    rsclient
        .idm_oauth2_rs_update_sup_scope_map(
            TEST_INTEGRATION_RS_ID,
            NAME_IDM_ALL_ACCOUNTS,
            vec![ADMIN_TEST_USER],
        )
        .await
        .expect("Failed to update oauth2 scopes");

    // Add a custom claim map.
    rsclient
        .idm_oauth2_rs_update_claim_map(
            TEST_INTEGRATION_RS_ID,
            "test_claim",
            NAME_IDM_ALL_ACCOUNTS,
            &["claim_a".to_string(), "claim_b".to_string()],
        )
        .await
        .expect("Failed to update oauth2 claims");

    // Set an alternate join
    rsclient
        .idm_oauth2_rs_update_claim_map_join(
            TEST_INTEGRATION_RS_ID,
            "test_claim",
            Oauth2ClaimMapJoin::Ssv,
        )
        .await
        .expect("Failed to update oauth2 claims");

    // Get our admin's auth token for our new client.
    // We have to re-auth to update the mail field.
    let res = rsclient
        .auth_simple_password(NOT_ADMIN_TEST_USERNAME, ADMIN_TEST_PASSWORD)
        .await;
    assert!(res.is_ok());
    let oauth_test_uat = rsclient
        .get_token()
        .await
        .expect("No user auth token found");

    // We need a new reqwest client here.

    // from here, we can now begin what would be a "interaction" to the oauth server.
    // Create a new reqwest client - we'll be using this manually.
    let client = get_reqwest_client();

    // Step 0 - get the jwks public key.
    let response = client
        .get(rsclient.make_url(&format!(
            "/oauth2/openid/{TEST_INTEGRATION_RS_ID}/public_key.jwk",
        )))
        .send()
        .await
        .expect("Failed to send request.");

    assert_eq!(response.status(), StatusCode::OK);
    assert_no_cache!(response);

    let jwk_set: JwkKeySet = response
        .json()
        .await
        .expect("Failed to access response body");

    let public_jwk = jwk_set.keys.first().expect("No public key in set!");

    let jws_validator = JwsEs256Verifier::try_from(public_jwk).expect("failed to build validator");

    // Step 1 - the Oauth2 Resource Server would send a redirect to the authorisation
    // server, where the url contains a series of authorisation request parameters.
    //
    // Since we are a client, we can just "pretend" we got the redirect, and issue the
    // get call directly.
    let pkce_secret = PkceS256Secret::default();
    let pkce_code_challenge = general_purpose::URL_SAFE_NO_PAD.encode(&pkce_secret.to_challenge());
    let pkce_code_verifier = pkce_secret.to_verifier();

    let mut query = vec![
        ("response_type", "code"),
        ("client_id", TEST_INTEGRATION_RS_ID),
        ("code_challenge", pkce_code_challenge.as_str()),
        ("code_challenge_method", "S256"),
        ("redirect_uri", TEST_INTEGRATION_RS_REDIRECT_URL),
        ("scope", "email read openid"),
    ];

    if let Some(response_mode) = response_mode {
        query.push(("response_mode", response_mode));
    }

    if let Some(state) = state {
        query.push(("state", state));
    }

    let browser = Browser::new(rsclient);
    let (consent, redir_url) = Window::with_token(&browser, &oauth_test_uat)
        .give_consent(&query)
        .await;

    // Note the supplemental scope here (admin)
    let scopes: BTreeSet<String> =
        serde_json::from_value(consent["scopes"].clone()).expect("Invalid scopes");
    assert!(scopes.contains(ADMIN_TEST_USER));

    // Step 2 - with the consent of the user, the browser returns to the application with a state
    // and code. Check the address.
    let pairs: BTreeMap<_, _> = if response_in_fragment {
        assert!(redir_url.query().is_none());
        let fragment = redir_url.fragment().expect("Missing URL fragment");
        form_urlencoded::parse(fragment.as_bytes()).collect()
    } else {
        // response_mode = query is default for response_type = code
        assert!(redir_url.fragment().is_none());
        redir_url.query_pairs().collect()
    };

    // We should have state and code.
    let code = pairs.get("code").expect("code not found in query params!");
    assert_eq!(
        pairs.get("state").map(|s| s.to_string()),
        state.map(|s| s.to_string()),
        "Didn't get state from query pairs {pairs:?}"
    );

    // Step 3 - the "resource server" then uses this state and code to directly contact
    // the authorisation server to request a token.

    let form_req = AccessTokenRequest {
        grant_type: GrantTypeReq::AuthorizationCode {
            resource: Vec::new(),
            code: code.to_string(),
            redirect_uri: Url::parse(TEST_INTEGRATION_RS_REDIRECT_URL).expect("Invalid URL"),
            code_verifier: Some(pkce_code_verifier),
        },
        client_post_auth: (TEST_INTEGRATION_RS_ID, None).into(),
    };

    let response = client
        .post(rsclient.make_url(OAUTH2_TOKEN_ENDPOINT))
        .form(&form_req)
        .send()
        .await
        .expect("Failed to send code exchange request.");

    assert_eq!(response.status(), StatusCode::OK);
    assert_no_cache!(response);

    // The body is a json AccessTokenResponse
    let atr = response
        .json::<AccessTokenResponse>()
        .await
        .expect("Unable to decode AccessTokenResponse");

    // Step 5 - check that the id_token (openid) matches the userinfo endpoint.
    let oidc_unverified =
        OidcUnverified::from_str(atr.id_token.as_ref().unwrap()).expect("Failed to parse id_token");

    let oidc = jws_validator
        .verify(&oidc_unverified)
        .expect("Failed to verify oidc")
        .verify_exp(0)
        .expect("Failed to check exp");

    // This is mostly checked inside of idm/oauth2.rs. This is more to check the oidc
    // token and the userinfo endpoints.
    assert_eq!(
        oidc.iss,
        rsclient.make_url(&format!("/oauth2/openid/{TEST_INTEGRATION_RS_ID}"))
    );
    eprintln!("{:?}", oidc.s_claims.email);
    assert_eq!(oidc.s_claims.email.as_deref(), Some(NOT_ADMIN_TEST_EMAIL));
    assert_eq!(oidc.s_claims.email_verified, Some(true));

    eprintln!("{:?}", oidc.claims);
    assert_eq!(
        oidc.claims.get("test_claim").and_then(|v| v.as_str()),
        Some("claim_a claim_b")
    );

    // Check the preflight works.
    let response = client
        .request(
            reqwest::Method::OPTIONS,
            rsclient.make_url(&format!("/oauth2/openid/{TEST_INTEGRATION_RS_ID}/userinfo")),
        )
        .send()
        .await
        .expect("Failed to send userinfo preflight request.");

    assert_eq!(response.status(), StatusCode::OK);
    let cors_header: &str = response
        .headers()
        .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
        .expect("missing access-control-allow-origin header")
        .to_str()
        .expect("invalid access-control-allow-origin header");
    assert!(cors_header.eq("*"));

    let response = client
        .get(rsclient.make_url(&format!("/oauth2/openid/{TEST_INTEGRATION_RS_ID}/userinfo")))
        .bearer_auth(atr.access_token.clone())
        .send()
        .await
        .expect("Failed to send userinfo request.");

    let userinfo = response
        .json::<OidcToken>()
        .await
        .expect("Unable to decode OidcToken from userinfo");

    eprintln!("userinfo {userinfo:?}");
    eprintln!("oidc {oidc:?}");

    assert_eq!(userinfo, oidc);

    // auth back with admin so we can test deleting things
    let res = rsclient
        .auth_simple_password(ADMIN_TEST_USER, ADMIN_TEST_PASSWORD)
        .await;
    assert!(res.is_ok());
    rsclient
        .idm_oauth2_rs_delete_sup_scope_map(TEST_INTEGRATION_RS_ID, TEST_INTEGRATION_RS_GROUP_ALL)
        .await
        .expect("Failed to update oauth2 scopes");
}

/// Test an OAuth 2.0/OpenID public client Authorisation Code flow, with
/// `response_mode` unset.
///
/// The response should be returned as a query parameter.
#[kanidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_oauth2_openid_public_flow_mode_unset(rsclient: &KanidmClient) {
    test_oauth2_openid_public_flow_impl(rsclient, None, false, Some(TEST_INTEGRATION_STATE_VALUE))
        .await;
}

/// Test an OAuth 2.0/OpenID public client Authorisation Code flow, with
/// `response_mode=query`.
///
/// The response should be returned as a query parameter.
#[kanidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_oauth2_openid_public_flow_mode_query(rsclient: &KanidmClient) {
    test_oauth2_openid_public_flow_impl(
        rsclient,
        Some("query"),
        false,
        Some(TEST_INTEGRATION_STATE_VALUE),
    )
    .await;
}

/// Test an OAuth 2.0/OpenID public client Authorisation Code flow, with
/// `response_mode=fragment`.
///
/// The response should be returned in the URI's fragment.
#[kanidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_oauth2_openid_public_flow_mode_fragment(rsclient: &KanidmClient) {
    test_oauth2_openid_public_flow_impl(
        rsclient,
        Some("fragment"),
        true,
        Some(TEST_INTEGRATION_STATE_VALUE),
    )
    .await;
}

/// Test an OAuth 2.0/OpenID public client Authorisation Code flow, with
/// `response_mode=fragment` and no state value in the url
///
/// The response should be returned in the URI's fragment.
#[kanidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_oauth2_openid_public_flow_no_state(rsclient: &KanidmClient) {
    test_oauth2_openid_public_flow_impl(rsclient, Some("fragment"), true, None).await;
}

#[kanidmd_testkit::test]
async fn test_oauth2_token_post_bad_bodies(rsclient: &KanidmClient) {
    let res = rsclient
        .auth_simple_password(ADMIN_TEST_USER, ADMIN_TEST_PASSWORD)
        .await;
    assert!(res.is_ok());

    let client = get_reqwest_client();

    // test for a bad-body request on token
    let response = client
        .post(rsclient.make_url(OAUTH2_TOKEN_ENDPOINT))
        .form(&serde_json::json!({}))
        // .bearer_auth(atr.access_token.clone())
        .send()
        .await
        .expect("Failed to send token request.");
    println!("{response:?}");
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // test for a bad-auth request
    let response = client
        .post(rsclient.make_url(OAUTH2_TOKEN_INTROSPECT_ENDPOINT))
        .form(&serde_json::json!({ "token": "lol" }))
        .send()
        .await
        .expect("Failed to send token introspection request.");
    println!("{response:?}");
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[kanidmd_testkit::test]
async fn test_oauth2_token_revoke_post_bearer(rsclient: &KanidmClient) {
    let res = rsclient
        .auth_simple_password(ADMIN_TEST_USER, ADMIN_TEST_PASSWORD)
        .await;
    assert!(res.is_ok());

    let client = get_reqwest_client();
    // test for a bad-body request on token
    let response = client
        .post(rsclient.make_url(OAUTH2_TOKEN_REVOKE_ENDPOINT))
        .form(&serde_json::json!({}))
        .bearer_auth("lolol")
        .send()
        .await
        .expect("Failed to send token request.");
    println!("{response:?}");
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // test for a invalid format request on token
    let response = client
        .post(rsclient.make_url(OAUTH2_TOKEN_REVOKE_ENDPOINT))
        .json("")
        .bearer_auth("lolol")
        .send()
        .await
        .expect("Failed to send token request.");
    println!("{response:?}");

    assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

    // test for a bad-body request on token
    let response = client
        .post(rsclient.make_url(OAUTH2_TOKEN_REVOKE_ENDPOINT))
        .form(&serde_json::json!({}))
        .bearer_auth("Basic lolol")
        .send()
        .await
        .expect("Failed to send token request.");
    println!("{response:?}");
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // test for a bad-body request on token
    let response = client
        .post(rsclient.make_url(OAUTH2_TOKEN_REVOKE_ENDPOINT))
        .body(serde_json::json!({}).to_string())
        .bearer_auth("Basic lolol")
        .send()
        .await
        .expect("Failed to send token request.");
    println!("{response:?}");
    assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
}

#[kanidmd_testkit::test]
async fn test_oauth2_token_revoke_post_postauth(rsclient: &KanidmClient) {
    let res = rsclient
        .auth_simple_password(ADMIN_TEST_USER, ADMIN_TEST_PASSWORD)
        .await;
    assert!(res.is_ok());

    let client = get_reqwest_client();

    let form = TokenRevokeRequest {
        token: "lolol".into(),
        token_type_hint: None,
        client_post_auth: ClientPostAuth {
            client_id: Some("invalid".to_string()),
            client_secret: Some("lolol".to_string()),
        },
    };

    // test for bad auth
    let response = client
        .post(rsclient.make_url(OAUTH2_TOKEN_REVOKE_ENDPOINT))
        .form(&form)
        .send()
        .await
        .expect("Failed to send token request.");
    println!("{response:?}");
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[kanidmd_testkit::test]
async fn test_oauth2_openid_basic_consent_can_be_disabled(rsclient: &KanidmClient) {
    let res = rsclient
        .auth_simple_password(ADMIN_TEST_USER, ADMIN_TEST_PASSWORD)
        .await;
    assert!(res.is_ok());

    // Create an oauth2 application integration.
    rsclient
        .idm_oauth2_rs_basic_create(
            TEST_INTEGRATION_RS_ID,
            TEST_INTEGRATION_RS_DISPLAY,
            TEST_INTEGRATION_RS_URL,
        )
        .await
        .expect("Failed to create oauth2 config");

    assert!(
        rsclient
            .idm_oauth2_rs_disable_consent_prompt(TEST_INTEGRATION_RS_ID)
            .await
            .is_ok(),
        "Failed to disable consent prompt on a basic RS!"
    );
}

#[kanidmd_testkit::test]
async fn test_oauth2_openid_public_consent_cant_be_disabled(rsclient: &KanidmClient) {
    let res = rsclient
        .auth_simple_password(ADMIN_TEST_USER, ADMIN_TEST_PASSWORD)
        .await;
    assert!(res.is_ok());

    // Create an oauth2 application integration.
    rsclient
        .idm_oauth2_rs_public_create(
            TEST_INTEGRATION_RS_ID,
            TEST_INTEGRATION_RS_DISPLAY,
            TEST_INTEGRATION_RS_URL,
        )
        .await
        .expect("Failed to create oauth2 config");
    let error = rsclient
        .idm_oauth2_rs_disable_consent_prompt(TEST_INTEGRATION_RS_ID)
        .await
        .expect_err("Disabled consent prompt on a public RS!");

    assert!(matches!(
        error,
        ClientError::Http(StatusCode::FORBIDDEN, _, _)
    ));
}
