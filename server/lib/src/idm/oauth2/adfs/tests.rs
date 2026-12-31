use super::{
    super::{
        tests::setup_oauth2_resource_server_public, AccessTokenIntrospectRequest, Audience,
        AuthoriseStep, AuthoriseTransaction, ClientPostAuth, OAuth2RFC9068Token,
        OAuth2RFC9068TokenExtensions, PkceS256Secret, TokenRevokeRequest,
    },
    *,
};
use crate::{
    idm::server::{IdmServer, IdmServerTransaction},
    repl::cid::Cid,
    server::scim::{ScimCreateEvent, ScimEntryPutEvent},
    value::SessionState,
    valueset::ValueSetAsymmetricAlg,
};
use compact_jwt::{crypto::JwsRs256Verifier, JwaAlg, JwsCompact, JwsVerifier};
use crypto_glue::{
    rsa::{RS256PublicKey, RS256Signature, RS256VerifyingKey},
    traits::{DecodeDer, PublicKeyParts, SpkiDecodePublicKey, Verifier},
};
use kanidm_proto::{internal::UserAuthToken, oauth2::IdTokenSignAlg, oauth2_registration::Command};
use serde_json::{json, Value as Json};
use std::str::FromStr;

mod token_client;

pub(in crate::idm::oauth2) const NOW: u64 = 6000;
const OUTLOOK: &str = "d3590ed6-52b3-4102-aeff-aad2292ab01c";
const OUTLOOK_REDIRECT: &str = "msauth.com.microsoft.Outlook://auth";
pub(in crate::idm::oauth2) const APPLE_MAIL: &str = "f8d98a96-0999-43f5-8af3-69971c7bb423";
pub(in crate::idm::oauth2) const APPLE_REDIRECT: &str = "com.apple.Preferences://oauth-redirect";
const RESOURCE: &str = "https://mail.example.com";
const EXCHANGE: &str = "00000002-0000-0ff1-ce00-000000000000";
/// This is different from the SPN, `testperson1@example.com`.
const MAIL: &str = "mailbox@example.com";

pub(in crate::idm::oauth2) fn at(seconds: u64) -> Duration {
    Duration::from_secs(seconds)
}

pub(in crate::idm::oauth2) async fn modify(idms: &IdmServer, target: Uuid, changes: Vec<Modify>) {
    let mut tx = idms.proxy_write(at(NOW)).await.unwrap();
    tx.qs_write
        .internal_modify_uuid(target, &ModifyList::new_list(changes))
        .unwrap();
    tx.commit().unwrap();
}

fn compat(enabled: bool) -> Vec<Modify> {
    vec![
        Modify::Purged(Attribute::OAuth2RsAdfsCompat),
        Modify::Present(Attribute::OAuth2RsAdfsCompat, Value::Bool(enabled)),
    ]
}

/// A public client with everything that the applications need, and a person that can use it.
pub(in crate::idm::oauth2) async fn setup(idms: &IdmServer) -> (UserAuthToken, Uuid) {
    let (uat, _, client) = setup_oauth2_resource_server_public(idms, at(NOW)).await;
    let mut changes = compat(true);
    for id in [OUTLOOK, APPLE_MAIL] {
        changes.push(Modify::Present(
            Attribute::OAuth2RsAdfsClientId,
            Value::UuidN(Uuid::parse_str(id).unwrap()),
        ));
    }
    for uri in [
        OUTLOOK_REDIRECT,
        APPLE_REDIRECT,
        "urn:ietf:wg:oauth:2.0:oob",
    ] {
        changes.push(Modify::Present(
            Attribute::OAuth2RsOrigin,
            Value::new_urln_s(uri).unwrap(),
        ));
    }
    for resource in [RESOURCE, EXCHANGE] {
        changes.push(Modify::Present(
            Attribute::OAuth2RsResourceIndicators,
            Value::ResourceIndicator(resource.to_string()),
        ));
    }
    changes.push(Modify::Present(
        Attribute::OAuth2RsScopeMap,
        Value::new_oauthscopemap(
            UUID_IDM_ALL_PERSONS,
            ["mail", "calendars", "contacts"].map(String::from).into(),
        )
        .unwrap(),
    ));
    modify(idms, client, changes).await;
    modify(
        idms,
        UUID_TESTPERSON_1,
        vec![Modify::Present(
            Attribute::Mail,
            Value::new_email_address_primary_s(MAIL).unwrap(),
        )],
    )
    .await;
    (uat, client)
}

fn encode(parameters: &[(&str, &str)]) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(parameters)
        .finish()
}

pub(in crate::idm::oauth2) async fn step(
    idms: &IdmServer,
    uat: &UserAuthToken,
    transaction: &AuthoriseTransaction,
) -> Result<AuthoriseStep, OperationError> {
    let mut tx = idms.proxy_read().await.unwrap();
    let ident = tx
        .process_uat_to_identity(uat, at(NOW), Source::Internal)
        .unwrap();
    tx.check_oauth2_transaction_ident(Some(&ident), false, transaction, at(NOW))
}

/// The user consents. Returns the scopes and resources that they saw, and the address with the code.
pub(in crate::idm::oauth2) async fn consent(
    idms: &IdmServer,
    uat: &UserAuthToken,
    transaction: &AuthoriseTransaction,
) -> (BTreeSet<String>, BTreeSet<String>, Url) {
    let Ok(AuthoriseStep::Consent {
        scopes,
        resources,
        email,
        pii_scopes,
        consent_token,
        ..
    }) = step(idms, uat, transaction).await
    else {
        panic!("expected consent");
    };
    // The user can see that the application gets their address.
    assert_eq!(email.as_deref(), Some(MAIL));
    assert!(pii_scopes.contains("email"));

    let mut tx = idms.proxy_write(at(NOW)).await.unwrap();
    let ident = tx
        .process_uat_to_identity(uat, at(NOW), Source::Internal)
        .unwrap();
    let Ok(AuthoriseStep::Redirect { location }) = tx.check_oauth2_transaction_permit_ident(
        &ident,
        false,
        transaction,
        &consent_token,
        at(NOW),
    ) else {
        panic!("expected a redirect");
    };
    tx.commit().unwrap();
    (scopes, resources, location)
}

fn parameter(url: &Url, name: &str) -> Option<String> {
    url.query_pairs()
        .find_map(|(key, value)| (key == name).then(|| value.into_owned()))
}

pub(in crate::idm::oauth2) async fn code(
    idms: &IdmServer,
    uat: &UserAuthToken,
    parameters: &[(&str, &str)],
) -> String {
    let transaction = AuthoriseTransaction::from_adfs(&encode(parameters), at(NOW)).unwrap();
    let (_, _, location) = consent(idms, uat, &transaction).await;
    parameter(&location, "code").unwrap()
}

fn request(client_id: &str, grant_type: GrantTypeReq) -> AccessTokenRequest {
    AccessTokenRequest {
        grant_type,
        client_post_auth: ClientPostAuth {
            client_id: Some(client_id.to_string()),
            client_secret: None,
        },
    }
}

pub(in crate::idm::oauth2) fn code_grant(
    code: &str,
    redirect_uri: &str,
    verifier: Option<&str>,
) -> GrantTypeReq {
    GrantTypeReq::AuthorizationCode {
        code: code.to_string(),
        redirect_uri: Url::parse(redirect_uri).unwrap(),
        code_verifier: verifier.map(str::to_string),
        resource: Vec::new(),
    }
}

pub(in crate::idm::oauth2) fn refresh_grant(tokens: &AccessTokenResponse) -> GrantTypeReq {
    GrantTypeReq::RefreshToken {
        refresh_token: tokens.refresh_token.clone().unwrap(),
        scope: None,
        resource: Vec::new(),
    }
}

/// Use the ADFS token endpoint, as the actor does.
pub(in crate::idm::oauth2) async fn exchange(
    idms: &IdmServer,
    client_id: &str,
    grant_type: GrantTypeReq,
    ct: Duration,
) -> Result<AccessTokenResponse, Oauth2Error> {
    let scope = match &grant_type {
        GrantTypeReq::RefreshToken {
            scope: Some(scope), ..
        } => Vec::from_iter(scope.iter().cloned()).join(" "),
        _ => String::new(),
    };
    exchange_with_scope(idms, client_id, grant_type, &scope, ct).await
}

/// Microsoft clients also send a scope with a code.
async fn exchange_with_scope(
    idms: &IdmServer,
    client_id: &str,
    grant_type: GrantTypeReq,
    scope: &str,
    ct: Duration,
) -> Result<AccessTokenResponse, Oauth2Error> {
    let mut tx = idms.proxy_write(ct).await.unwrap();
    let result = tx.check_oauth2_adfs_token(&request(client_id, grant_type), scope, ct);
    if matches!(result, Ok(_) | Err(Oauth2Error::InvalidGrant)) {
        tx.commit().unwrap();
    }
    result
}

/// Use the standard token endpoint, as the actor does.
pub(in crate::idm::oauth2) async fn standard_exchange(
    idms: &IdmServer,
    client_id: &str,
    grant_type: GrantTypeReq,
    ct: Duration,
) -> Result<AccessTokenResponse, Oauth2Error> {
    let mut tx = idms.proxy_write(ct).await.unwrap();
    let result = tx.check_oauth2_token_exchange(
        &ClientAuthInfo::none(),
        &request(client_id, grant_type),
        ct,
    );
    if matches!(result, Ok(_) | Err(Oauth2Error::InvalidGrant)) {
        tx.commit().unwrap();
    }
    result
}

pub(in crate::idm::oauth2) async fn is_active(
    idms: &IdmServer,
    tokens: &AccessTokenResponse,
    ct: Duration,
) -> bool {
    idms.proxy_read()
        .await
        .unwrap()
        .check_oauth2_token_introspect(
            &AccessTokenIntrospectRequest {
                token: tokens.access_token.clone(),
                token_type_hint: None,
                client_post_auth: Default::default(),
            },
            ct,
        )
        .unwrap()
        .active
}

/// Verify a token as a mail server does, with only the published keys.
async fn verify(idms: &IdmServer, token: &str) -> Json {
    let jwks = idms
        .proxy_read()
        .await
        .unwrap()
        .oauth2_adfs_publickey()
        .unwrap();
    let token = JwsCompact::from_str(token).unwrap();
    assert_eq!(token.header().alg, JwaAlg::RS256);
    jwks.keys
        .iter()
        .find_map(|key| {
            JwsRs256Verifier::try_from(&key.jwk)
                .unwrap()
                .verify(&token)
                .ok()
        })
        .unwrap()
        .from_json()
        .unwrap()
}

const APPLE_REQUEST: [(&str, &str); 4] = [
    ("response_type", "code"),
    ("client_id", APPLE_MAIL),
    ("redirect_uri", APPLE_REDIRECT),
    ("resource", RESOURCE),
];

pub(in crate::idm::oauth2) fn apple(
    extra: &[(&'static str, &'static str)],
) -> Vec<(&'static str, &'static str)> {
    [&APPLE_REQUEST, extra].concat()
}

#[idm_test]
async fn outlook_flow(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let (uat, _) = setup(idms).await;
    let secret = PkceS256Secret::default();
    // Some clients pad this.
    let challenge = general_purpose::URL_SAFE.encode(secret.to_challenge());
    assert!(challenge.ends_with('='));

    let transaction = AuthoriseTransaction::from_adfs(
        &encode(&[
            ("response_type", "code"),
            ("client_id", OUTLOOK),
            // The scheme and host don't have a case.
            ("redirect_uri", "MSAUTH.com.microsoft.outlook://AUTH"),
            ("resource", RESOURCE),
            ("scope", "openid EAS.AccessAsUser.All Mail.ReadWrite"),
            ("state", "outlook state"),
            ("nonce", "outlook nonce"),
            ("prompt", "select_account"),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
            ("client-request-id", "b9f3a1de-58a5-4bd7-a6a4-37e0a4b7ac5d"),
            ("x-client-SKU", "MSAL.OSX"),
            ("x-client-Ver", "1.2.3"),
            ("x-client-OS", "26.0"),
            ("x-client-CPU", "arm64"),
            ("haschrome", "1"),
            ("msafed", "0"),
            ("domain_hint", "example.com"),
            ("login_hint", MAIL),
        ]),
        at(NOW),
    )
    .unwrap();
    let (scopes, resources, location) = consent(idms, &uat, &transaction).await;
    // The Microsoft scopes stand for everything that this person can have.
    let expected: BTreeSet<_> = [
        "openid",
        "profile",
        "email",
        "groups",
        "mail",
        "calendars",
        "contacts",
        "supplement",
    ]
    .map(String::from)
    .into();
    assert_eq!(scopes, expected);
    assert_eq!(resources, [RESOURCE.to_string()].into());
    assert_eq!(location.scheme(), "msauth.com.microsoft.outlook");
    assert_eq!(
        parameter(&location, "state").as_deref(),
        Some("outlook state")
    );
    assert!(parameter(&location, "iss").is_none());
    let code = parameter(&location, "code").unwrap();

    // The verifier is necessary, as the request had a challenge.
    for verifier in [None, Some("another-verifier")] {
        assert_eq!(
            exchange(
                idms,
                OUTLOOK,
                code_grant(&code, OUTLOOK_REDIRECT, verifier),
                at(NOW)
            )
            .await
            .unwrap_err(),
            Oauth2Error::InvalidRequest
        );
    }
    let grant = GrantTypeReq::AuthorizationCode {
        code,
        redirect_uri: Url::parse(OUTLOOK_REDIRECT).unwrap(),
        code_verifier: Some(secret.verifier().to_string()),
        resource: vec![RESOURCE.to_string()],
    };
    let tokens = exchange(idms, OUTLOOK, grant, at(NOW)).await.unwrap();
    assert_eq!(
        tokens.refresh_token_expires_in,
        Some(OAUTH_REFRESH_TOKEN_EXPIRY)
    );
    assert_eq!(tokens.expires_in, OAUTH2_ACCESS_TOKEN_EXPIRY);
    assert_eq!(tokens.scope, expected);

    let access = verify(idms, &tokens.access_token).await;
    assert_eq!(access["iss"], "https://idm.example.com/adfs");
    assert_eq!(access["aud"], RESOURCE);
    assert_eq!(access["client_id"], OUTLOOK);
    let id = verify(idms, tokens.id_token.as_deref().unwrap()).await;
    assert_eq!(id["iss"], access["iss"]);
    // OpenID Connect requires the client here.
    assert_eq!(id["aud"], OUTLOOK);
    assert_eq!(id["nonce"], "outlook nonce");
    for claims in [&access, &id] {
        assert_eq!(claims["sub"], json!(UUID_TESTPERSON_1));
        assert_eq!(claims["upn"], MAIL);
        assert_eq!(claims["email"], MAIL);
    }
    assert_eq!(id["unique_name"], MAIL);
    assert_eq!(id["oid"], json!(UUID_TESTPERSON_1));
    assert_eq!(id["uid"], json!(UUID_TESTPERSON_1));
    assert_eq!(id["sid"], json!(security_identifier(UUID_TESTPERSON_1)));
    // Only the application needs these.
    assert!(access.get("oid").is_none());
    assert!(access.get("sid").is_none());
    assert!(access.get("uid").is_none());
    let tenant = Uuid::new_v5(&Uuid::NAMESPACE_URL, b"https://idm.example.com/adfs");
    assert_eq!(id["tid"], json!(tenant));

    // The introspection response agrees with the token.
    let response = idms
        .proxy_read()
        .await
        .unwrap()
        .check_oauth2_token_introspect(
            &AccessTokenIntrospectRequest {
                token: tokens.access_token.clone(),
                token_type_hint: None,
                client_post_auth: Default::default(),
            },
            at(NOW),
        )
        .unwrap();
    assert!(response.active);
    assert_eq!(
        response.iss.as_deref(),
        Some("https://idm.example.com/adfs")
    );
    assert_eq!(response.aud, Some(Audience::One(RESOURCE.to_string())));
    assert_eq!(response.client_id.as_deref(), Some(OUTLOOK));

    // Nothing remembers this consent, so that no other request can use it.
    let person = idms
        .proxy_read()
        .await
        .unwrap()
        .qs_read
        .internal_search_uuid(UUID_TESTPERSON_1)
        .unwrap();
    assert!(!person.attribute_pres(Attribute::OAuth2Consent));
    assert!(matches!(
        step(idms, &uat, &transaction).await,
        Ok(AuthoriseStep::Consent { .. })
    ));
}

#[idm_test]
async fn apple_mail_flows(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let (uat, _) = setup(idms).await;
    const PLAIN: &str = "synthetic-plain-verifier-0123456789-0123456789";

    // PKCE isn't necessary. iOS sends no challenge, but then a verifier.
    for verifier in [None, Some(PLAIN)] {
        let without_challenge = code(idms, &uat, &apple(&[])).await;
        let grant = || code_grant(&without_challenge, APPLE_REDIRECT, verifier);
        let tokens = exchange(idms, APPLE_MAIL, grant(), at(NOW)).await.unwrap();
        assert!(tokens.scope.contains("mail"));
        let access = verify(idms, &tokens.access_token).await;
        assert_eq!(access["upn"], MAIL);
        assert!(tokens.id_token.is_some());
        // The code still only works once.
        assert!(exchange(idms, APPLE_MAIL, grant(), at(NOW)).await.is_err());
    }

    // The method is plain by default.
    for method in [&[("code_challenge_method", "plain")][..], &[]] {
        let parameters = [&apple(&[("code_challenge", PLAIN)]), method].concat();
        let code = code(idms, &uat, &parameters).await;
        for verifier in [None, Some("another-verifier")] {
            assert_eq!(
                exchange(
                    idms,
                    APPLE_MAIL,
                    code_grant(&code, APPLE_REDIRECT, verifier),
                    at(NOW)
                )
                .await
                .unwrap_err(),
                Oauth2Error::InvalidRequest
            );
        }
        exchange(
            idms,
            APPLE_MAIL,
            code_grant(&code, APPLE_REDIRECT, Some(PLAIN)),
            at(NOW),
        )
        .await
        .unwrap();
    }

    // The GUID of a service is a resource like any other.
    let code = code(
        idms,
        &uat,
        &[
            ("response_type", "code"),
            ("client_id", APPLE_MAIL),
            ("redirect_uri", "urn:ietf:wg:oauth:2.0:oob"),
            ("resource", EXCHANGE),
        ],
    )
    .await;
    let tokens = exchange(
        idms,
        APPLE_MAIL,
        code_grant(&code, "urn:ietf:wg:oauth:2.0:oob", None),
        at(NOW),
    )
    .await
    .unwrap();
    assert_eq!(
        verify(idms, &tokens.access_token).await["aud"],
        json!(EXCHANGE)
    );
    assert!(is_active(idms, &tokens, at(NOW)).await);
    // That audience must not look like the name of a client.
    assert!(matches!(
        idms.proxy_read().await.unwrap().oauth2_openid_userinfo(
            "test_resource_server",
            &JwsCompact::from_str(&tokens.access_token).unwrap().into(),
            at(NOW)
        ),
        Err(Oauth2Error::InvalidToken)
    ));
}

async fn set_scope_map(idms: &IdmServer, client: Uuid) {
    let scopes = ["EAS.AccessAsUser.All", "EWS.AccessAsUser.All"].map(String::from);
    modify(
        idms,
        client,
        vec![
            Modify::Purged(Attribute::OAuth2RsScopeMap),
            Modify::Present(
                Attribute::OAuth2RsScopeMap,
                Value::new_oauthscopemap(UUID_IDM_ALL_PERSONS, scopes.into()).unwrap(),
            ),
        ],
    )
    .await;
}

/// These clients name the server and the permission in one scope.
#[idm_test]
async fn resource_in_the_scope(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let (uat, client) = setup(idms).await;
    set_scope_map(idms, client).await;
    const EAS: &str = "EAS.AccessAsUser.All";
    const EWS: &str = "EWS.AccessAsUser.All";
    let begin = |parameters: &[(&str, &str)]| {
        let parameters = [&APPLE_REQUEST[..3], parameters].concat();
        AuthoriseTransaction::from_adfs(&encode(&parameters), at(NOW)).unwrap()
    };
    let scopes = |permissions: &[&str]| -> BTreeSet<String> {
        permissions
            .iter()
            .chain(&["openid", "profile", "email", "supplement"])
            .map(|scope| scope.to_string())
            .collect()
    };

    let secret = PkceS256Secret::default();
    let challenge = general_purpose::URL_SAFE_NO_PAD.encode(secret.to_challenge());
    let transaction = begin(&[
        (
            "scope",
            "https://mail.example.com/EAS.AccessAsUser.All offline_access",
        ),
        ("code_challenge", &challenge),
        ("code_challenge_method", "S256"),
    ]);
    let (granted, resources, location) = consent(idms, &uat, &transaction).await;
    // It gets nothing else that this person could have.
    assert_eq!(granted, scopes(&[EAS]));
    assert_eq!(resources, [RESOURCE.to_string()].into());
    let mut tokens = exchange(
        idms,
        APPLE_MAIL,
        code_grant(
            &parameter(&location, "code").unwrap(),
            APPLE_REDIRECT,
            Some(secret.verifier()),
        ),
        at(NOW),
    )
    .await
    .unwrap();
    assert_eq!(
        verify(idms, &tokens.access_token).await["aud"],
        json!(RESOURCE)
    );

    let refresh = async |tokens: &AccessTokenResponse, scope: &str| {
        let grant = GrantTypeReq::RefreshToken {
            refresh_token: tokens.refresh_token.clone().unwrap(),
            scope: Some(scope.split_whitespace().map(str::to_string).collect()),
            resource: Vec::new(),
        };
        exchange(idms, APPLE_MAIL, grant, at(NOW)).await
    };
    for (scope, repeated) in [
        ("openid", None),
        (
            "https://mail.example.com/EAS.AccessAsUser.All offline_access",
            Some("https://mail.example.com/EAS.AccessAsUser.All"),
        ),
        (
            "https://mail.example.com//openid offline_access openid profile",
            Some("https://mail.example.com//openid"),
        ),
    ] {
        tokens = refresh(&tokens, scope).await.unwrap();
        // The answer has the scope as the client wrote it, but the token doesn't.
        let mut answer = scopes(&[EAS]);
        answer.extend(repeated.map(str::to_string));
        assert_eq!(tokens.scope, answer, "{scope}");
        let access = verify(idms, &tokens.access_token).await;
        assert_eq!(access["aud"], json!(RESOURCE));
        let token_scopes: BTreeSet<_> = access["scope"]
            .as_str()
            .unwrap()
            .split(' ')
            .map(str::to_string)
            .collect();
        assert_eq!(token_scopes, scopes(&[EAS]));
    }
    assert_eq!(
        refresh(&tokens, "https://mail.example.com/EWS.AccessAsUser.All")
            .await
            .unwrap_err(),
        Oauth2Error::InvalidScope
    );
    assert_eq!(
        refresh(&tokens, "https://demo.example.com/EAS.AccessAsUser.All")
            .await
            .unwrap_err(),
        Oauth2Error::InvalidTarget
    );

    let exchange_scope = format!("{EXCHANGE}/{EWS}");
    for (parameters, resource, permissions) in [
        // A request for no permission, or for one that the client doesn't have, is for all.
        (
            &[(
                "scope",
                "https://mail.example.com//openid offline_access openid profile",
            )][..],
            RESOURCE,
            &[EAS, EWS][..],
        ),
        (
            &[("scope", "https://mail.example.com/.default")],
            RESOURCE,
            &[EAS, EWS],
        ),
        (&[("scope", exchange_scope.as_str())], EXCHANGE, &[EWS]),
        // The two parameters agree.
        (
            &[
                ("resource", "https://mail.example.com/"),
                (
                    "scope",
                    "https://mail.example.com/EWS.AccessAsUser.All openid",
                ),
            ],
            RESOURCE,
            &[EWS],
        ),
    ] {
        let (granted, resources, _) = consent(idms, &uat, &begin(parameters)).await;
        assert_eq!(granted, scopes(permissions), "{parameters:?}");
        assert_eq!(resources, [resource.to_string()].into(), "{parameters:?}");
    }

    for parameters in [
        &[("scope", "EAS.AccessAsUser.All")][..],
        &[("scope", "https://other.example.com/EAS.AccessAsUser.All")],
        &[("scope", "https://mail.example.com/other/EAS.AccessAsUser.All")],
        &[("scope", "http://mail.example.com/EAS.AccessAsUser.All")],
        // Two resources that the client has.
        &[(
            "scope",
            "https://mail.example.com/EAS.AccessAsUser.All https://demo.example.com/EWS.AccessAsUser.All",
        )],
        &[
            ("resource", RESOURCE),
            ("scope", "https://other.example.com/EAS.AccessAsUser.All"),
        ],
    ] {
        let Ok(AuthoriseStep::Redirect { location }) = step(idms, &uat, &begin(parameters)).await
        else {
            panic!("expected a redirect for {parameters:?}");
        };
        assert_eq!(
            parameter(&location, "error").as_deref(),
            Some("invalid_target"),
            "{parameters:?}"
        );
    }
}

/// Tokens have the resource as an administrator wrote it, however the client does.
#[idm_test]
async fn resource_with_or_without_a_slash(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let (uat, client) = setup(idms).await;
    modify(
        idms,
        client,
        [
            "https://slash.example.com/",
            "https://both.example.com",
            "https://both.example.com/",
            "HTTPS://Upper.example.com/",
            // Only a slash after the host is special.
            "https://path.example.com/a/..",
            "https://path.example.com/a/../",
        ]
        .map(|resource| {
            Modify::Present(
                Attribute::OAuth2RsResourceIndicators,
                Value::ResourceIndicator(resource.to_string()),
            )
        })
        .into(),
    )
    .await;
    for (requested, issued) in [
        ("https://mail.example.com/", RESOURCE),
        ("https://slash.example.com", "https://slash.example.com/"),
        ("https://slash.example.com/", "https://slash.example.com/"),
        // The address of the home page.
        ("https://demo.example.com", "https://demo.example.com"),
        ("https://demo.example.com/", "https://demo.example.com"),
        // Both are there.
        ("https://both.example.com", "https://both.example.com"),
        ("https://both.example.com/", "https://both.example.com"),
        ("HTTPS://Upper.example.com", "HTTPS://Upper.example.com/"),
        (
            "https://path.example.com/a/..",
            "https://path.example.com/a/..",
        ),
        (
            "https://path.example.com/a/../",
            "https://path.example.com/a/../",
        ),
    ] {
        let request = [&APPLE_REQUEST[..3], &[("resource", requested)]].concat();
        let code = code(idms, &uat, &request).await;
        let grant = GrantTypeReq::AuthorizationCode {
            code,
            redirect_uri: Url::parse(APPLE_REDIRECT).unwrap(),
            code_verifier: None,
            resource: vec![requested.to_string()],
        };
        let tokens = exchange(idms, APPLE_MAIL, grant, at(NOW)).await.unwrap();
        let claims = verify(idms, &tokens.access_token).await;
        assert_eq!(claims["aud"], json!(issued), "{requested}");
        assert!(is_active(idms, &tokens, at(NOW)).await);
        let grant = GrantTypeReq::RefreshToken {
            refresh_token: tokens.refresh_token.unwrap(),
            scope: None,
            resource: vec![requested.to_string()],
        };
        exchange(idms, APPLE_MAIL, grant, at(NOW)).await.unwrap();
    }
}

/// A supplementary scope isn't what the application asked for, so it stays, even if the scope map of
/// another group also has it.
#[idm_test]
async fn supplementary_scope_of_another_map(
    idms: &IdmServer,
    _idms_delayed: &mut IdmServerDelayed,
) {
    let (uat, client) = setup(idms).await;
    modify(
        idms,
        client,
        vec![Modify::Present(
            Attribute::OAuth2RsScopeMap,
            Value::new_oauthscopemap(UUID_IDM_ADMINS, ["supplement".to_string()].into()).unwrap(),
        )],
    )
    .await;
    let code = code(idms, &uat, &apple(&[("scope", "mail")])).await;
    let tokens = exchange(
        idms,
        APPLE_MAIL,
        code_grant(&code, APPLE_REDIRECT, None),
        at(NOW),
    )
    .await
    .unwrap();
    assert!(tokens.scope.contains("supplement"));
    let grant = GrantTypeReq::RefreshToken {
        refresh_token: tokens.refresh_token.clone().unwrap(),
        scope: Some(["mail".to_string()].into()),
        resource: Vec::new(),
    };
    let next = exchange(idms, APPLE_MAIL, grant, at(NOW)).await.unwrap();
    assert_eq!(next.scope, tokens.scope);
}

/// The application only asks for one of its permissions, and no scope map has the other any more.
#[idm_test]
async fn narrower_refresh_after_a_change(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let (uat, client) = setup(idms).await;
    set_scope_map(idms, client).await;
    let code = code(idms, &uat, &apple(&[])).await;
    let grant = code_grant(&code, APPLE_REDIRECT, None);
    let tokens = exchange(idms, APPLE_MAIL, grant, at(NOW)).await.unwrap();
    assert!(tokens.scope.contains("EWS.AccessAsUser.All"));
    let eas = "EAS.AccessAsUser.All".to_string();
    modify(
        idms,
        client,
        vec![
            Modify::Purged(Attribute::OAuth2RsScopeMap),
            Modify::Present(
                Attribute::OAuth2RsScopeMap,
                Value::new_oauthscopemap(UUID_IDM_ALL_PERSONS, [eas.clone()].into()).unwrap(),
            ),
        ],
    )
    .await;
    let grant = GrantTypeReq::RefreshToken {
        refresh_token: tokens.refresh_token.clone().unwrap(),
        scope: Some([eas.clone()].into()),
        resource: Vec::new(),
    };
    let next = exchange(idms, APPLE_MAIL, grant, at(NOW)).await.unwrap();
    assert!(next.scope.contains(&eas));
    assert!(!next.scope.contains("EWS.AccessAsUser.All"));
}

/// A supplementary scope map of a group that the person isn't in has no effect.
#[idm_test]
async fn supplementary_scope_of_another_group(
    idms: &IdmServer,
    _idms_delayed: &mut IdmServerDelayed,
) {
    let (uat, client) = setup(idms).await;
    modify(
        idms,
        client,
        vec![Modify::Present(
            Attribute::OAuth2RsSupScopeMap,
            Value::new_oauthscopemap(UUID_IDM_ADMINS, ["calendars".to_string()].into()).unwrap(),
        )],
    )
    .await;
    let code = code(idms, &uat, &apple(&[("scope", "mail calendars")])).await;
    let grant = code_grant(&code, APPLE_REDIRECT, None);
    let tokens = exchange(idms, APPLE_MAIL, grant, at(NOW)).await.unwrap();
    assert!(tokens.scope.contains("calendars"));
    let grant = GrantTypeReq::RefreshToken {
        refresh_token: tokens.refresh_token.clone().unwrap(),
        scope: Some(["mail".to_string()].into()),
        resource: Vec::new(),
    };
    let next = exchange(idms, APPLE_MAIL, grant, at(NOW)).await.unwrap();
    assert!(next.scope.contains("mail"));
    assert!(!next.scope.contains("calendars"));
}

/// An administrator can change how the resource is written. That doesn't change tokens that exist.
#[idm_test]
async fn audience_of_an_earlier_spelling(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let (uat, client) = setup(idms).await;
    let code = code(idms, &uat, &apple(&[])).await;
    let grant = code_grant(&code, APPLE_REDIRECT, None);
    let tokens = exchange(idms, APPLE_MAIL, grant, at(NOW)).await.unwrap();
    let with_slash = format!("{RESOURCE}/");
    modify(
        idms,
        client,
        vec![
            Modify::Removed(
                Attribute::OAuth2RsResourceIndicators,
                PartialValue::new_utf8s(RESOURCE),
            ),
            Modify::Present(
                Attribute::OAuth2RsResourceIndicators,
                Value::ResourceIndicator(with_slash.clone()),
            ),
        ],
    )
    .await;
    let response = idms
        .proxy_read()
        .await
        .unwrap()
        .check_oauth2_token_introspect(
            &AccessTokenIntrospectRequest {
                token: tokens.access_token.clone(),
                token_type_hint: None,
                client_post_auth: Default::default(),
            },
            at(NOW),
        )
        .unwrap();
    assert!(response.active);
    assert_eq!(response.aud, Some(Audience::One(RESOURCE.to_string())));

    let next = exchange(idms, APPLE_MAIL, refresh_grant(&tokens), at(NOW))
        .await
        .unwrap();
    assert_eq!(
        verify(idms, &next.access_token).await["aud"],
        json!(with_slash)
    );
}

/// Both kinds of endpoint can have the same client and address, but anybody can name a client here.
#[idm_test]
async fn consent_is_not_shared(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    const REDIRECT: &str = "https://demo.example.com/oauth2/result";
    let (uat, client) = setup(idms).await;
    // The standard endpoints only allow what a map has, and ADFS requests always get these.
    modify(
        idms,
        client,
        vec![Modify::Present(
            Attribute::OAuth2RsScopeMap,
            Value::new_oauthscopemap(
                UUID_IDM_ALL_ACCOUNTS,
                REQUIRED_SCOPES.map(String::from).into(),
            )
            .unwrap(),
        )],
    )
    .await;
    let challenge =
        general_purpose::URL_SAFE_NO_PAD.encode(PkceS256Secret::default().to_challenge());
    let adfs = |client_id: &str| {
        let parameters = [
            ("response_type", "code"),
            ("client_id", client_id),
            ("redirect_uri", REDIRECT),
            ("resource", RESOURCE),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
        ];
        AuthoriseTransaction::from_adfs(&encode(&parameters), at(NOW)).unwrap()
    };
    let standard = AuthoriseTransaction::new(
        serde_json::from_value(json!({
            "response_type": "code",
            "client_id": "test_resource_server",
            "redirect_uri": REDIRECT,
            "resource": RESOURCE,
            "scope": "openid profile email mail",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }))
        .unwrap(),
        at(NOW),
    );
    let asks = async |transaction: &AuthoriseTransaction| match step(idms, &uat, transaction).await
    {
        Ok(AuthoriseStep::Consent { .. }) => true,
        Ok(AuthoriseStep::Redirect { location }) => {
            assert!(parameter(&location, "code").is_some());
            false
        }
        _ => panic!("unexpected step"),
    };

    // This approves everything that the person can have, so also what the standard request has.
    consent(idms, &uat, &adfs(OUTLOOK)).await;
    assert!(asks(&adfs(OUTLOOK)).await);
    assert!(asks(&standard).await);

    let Ok(AuthoriseStep::Consent { consent_token, .. }) = step(idms, &uat, &standard).await else {
        panic!("expected consent");
    };
    let mut tx = idms.proxy_write(at(NOW)).await.unwrap();
    let ident = tx
        .process_uat_to_identity(&uat, at(NOW), Source::Internal)
        .unwrap();
    assert!(matches!(
        tx.check_oauth2_transaction_permit_ident(&ident, false, &standard, &consent_token, at(NOW)),
        Ok(AuthoriseStep::Redirect { .. })
    ));
    tx.commit().unwrap();
    assert!(!asks(&standard).await);

    // A request for exactly the same still asks here.
    for client_id in [OUTLOOK, "test_resource_server"] {
        let parameters = [
            ("response_type", "code"),
            ("client_id", client_id),
            ("redirect_uri", REDIRECT),
            ("resource", RESOURCE),
            ("scope", "mail"),
        ];
        let transaction = AuthoriseTransaction::from_adfs(&encode(&parameters), at(NOW)).unwrap();
        assert!(asks(&transaction).await);
    }
}

/// This is an object ID and the SID that Entra ID gives it.
#[test]
fn security_identifier_of_an_account() {
    let account = Uuid::parse_str("73d664e4-0886-4a73-b745-c694da45ddb4").unwrap();
    assert_eq!(
        security_identifier(account),
        "S-1-12-1-1943430372-1249052806-2496021943-3034400218"
    );
}

/// Outlook for Mac sends its scopes with the code again, and only accepts an answer that has them.
#[idm_test]
async fn scope_with_a_code(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    const SCOPE: &str = "profile offline_access openid https://mail.example.com//openid";
    let (uat, client) = setup(idms).await;
    // A custom claim can't make a person look like another one.
    let claim = |name: &str| {
        Modify::Present(
            Attribute::OAuth2RsClaimMap,
            Value::OauthClaimValue(
                name.to_string(),
                UUID_IDM_ALL_PERSONS,
                ["somebody".to_string()].into(),
            ),
        )
    };
    modify(idms, client, vec![claim("uid"), claim("sid")]).await;
    let grant = async || {
        let parameters = [&APPLE_REQUEST[..3], &[("scope", SCOPE)]].concat();
        code_grant(&code(idms, &uat, &parameters).await, APPLE_REDIRECT, None)
    };

    let tokens = exchange_with_scope(idms, APPLE_MAIL, grant().await, SCOPE, at(NOW))
        .await
        .unwrap();
    assert!(tokens.scope.contains("https://mail.example.com//openid"));
    let id = verify(idms, tokens.id_token.as_deref().unwrap()).await;
    assert_eq!(id["uid"], json!(UUID_TESTPERSON_1));
    let sid = json!(security_identifier(UUID_TESTPERSON_1));
    assert_eq!(id["sid"], sid);
    let next = GrantTypeReq::RefreshToken {
        refresh_token: tokens.refresh_token.clone().unwrap(),
        scope: None,
        resource: Vec::new(),
    };
    let next = exchange_with_scope(idms, APPLE_MAIL, next, SCOPE, at(NOW))
        .await
        .unwrap();
    assert_eq!(next.scope, tokens.scope);
    let id = verify(idms, next.id_token.as_deref().unwrap()).await;
    assert_eq!(id["sid"], sid);

    // The answer never names a permission that wasn't granted.
    let scope = "https://mail.example.com/full_access_as_app openid";
    let tokens = exchange_with_scope(idms, APPLE_MAIL, grant().await, scope, at(NOW))
        .await
        .unwrap();
    assert!(!tokens.scope.iter().any(|scope| scope.contains('/')));

    // Nor a resource, whether it's registered for this client or not.
    for scope in [
        "https://other.example.com/openid".to_string(),
        format!("{EXCHANGE}/openid"),
    ] {
        assert_eq!(
            exchange_with_scope(idms, APPLE_MAIL, grant().await, &scope, at(NOW))
                .await
                .unwrap_err(),
            Oauth2Error::InvalidTarget,
            "{scope}"
        );
    }
}

/// Reading a request must not take longer than its length, as anybody can send one.
#[test]
fn many_resources() {
    let scopes: Vec<_> = (0..200_000)
        .map(|number| format!("https://{number}/a"))
        .collect();
    let mut resources = BTreeSet::new();
    let start = std::time::Instant::now();
    let permissions = split_scopes(scopes.iter().map(String::as_str), &mut resources);
    assert_eq!(permissions.len(), 1);
    assert_eq!(resources.len(), scopes.len());
    let mut request = url::form_urlencoded::Serializer::new(String::new());
    request.extend_pairs(APPLE_REQUEST);
    request.append_pair("scope", &scopes.join(" "));
    assert!(AuthoriseTransaction::from_adfs(&request.finish(), at(NOW)).is_ok());
    // This takes minutes if each is compared with all others.
    assert!(start.elapsed() < Duration::from_secs(20));
}

/// macOS sends a verifier that is shorter than RFC 7636 §4.1 allows.
#[idm_test]
async fn short_verifier(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let (uat, _) = setup(idms).await;
    let verifier = "3E1C4C2B-7D0A-4D7E-9B63-5C2F8E9A1D47";
    let challenge = general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(verifier));
    let parameters = [
        &APPLE_REQUEST[..],
        &[
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
        ],
    ]
    .concat();
    let code = code(idms, &uat, &parameters).await;
    for (verifier, is_valid) in [(&verifier[1..], false), (verifier, true)] {
        let grant = code_grant(&code, APPLE_REDIRECT, Some(verifier));
        assert_eq!(
            exchange(idms, APPLE_MAIL, grant, at(NOW)).await.is_ok(),
            is_valid
        );
    }
}

#[idm_test]
async fn key_certificates(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let (_, client) = setup(idms).await;
    let standard = async || {
        let keys = idms
            .proxy_read()
            .await
            .unwrap()
            .oauth2_openid_publickey("test_resource_server")
            .unwrap();
        serde_json::to_value(keys).unwrap()
    };
    let published = async || {
        let keys = idms
            .proxy_read()
            .await
            .unwrap()
            .oauth2_adfs_publickey()
            .unwrap();
        serde_json::to_value(keys).unwrap()["keys"]
            .as_array()
            .unwrap()
            .clone()
    };
    let keys = published().await;
    let [key] = &keys[..] else {
        panic!("expected one key");
    };
    for (name, value) in [("kty", "RSA"), ("alg", "RS256"), ("use", "sig")] {
        assert_eq!(key[name], value);
    }
    assert!(key["kid"].is_string());

    let der = general_purpose::STANDARD
        .decode(key["x5c"][0].as_str().unwrap())
        .unwrap();
    assert_eq!(key["x5c"].as_array().unwrap().len(), 1);
    assert_eq!(
        key["x5t"],
        general_purpose::URL_SAFE_NO_PAD.encode(Sha1::digest(&der))
    );
    assert_eq!(
        key["x5t#S256"],
        general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(&der))
    );
    let certificate = Certificate::from_der(&der).unwrap();
    let tbs = certificate.tbs_certificate();
    assert_eq!(tbs.subject().to_string(), "CN=idm.example.com");
    assert_eq!(tbs.issuer(), tbs.subject());

    // It has the published key, which signed it.
    let public_key =
        RS256PublicKey::from_public_key_der(&tbs.subject_public_key_info().to_der().unwrap())
            .unwrap();
    assert_eq!(
        key["n"],
        general_purpose::URL_SAFE_NO_PAD.encode(public_key.n().to_be_bytes())
    );
    // 65537.
    assert_eq!(key["e"], "AQAB");
    assert!(public_key.e().to_be_bytes().ends_with(&[0, 1, 0, 1]));
    RS256VerifyingKey::new(public_key)
        .verify(
            &tbs.to_der().unwrap(),
            &RS256Signature::try_from(certificate.signature().raw_bytes()).unwrap(),
        )
        .unwrap();

    // Other replicas create the same one, as this server does when it reads the client again.
    modify(
        idms,
        client,
        vec![Modify::Purged(Attribute::OAuth2RsScopeMap)],
    )
    .await;
    assert_eq!(published().await, keys);

    // The standard list doesn't depend on this.
    let enabled = standard().await;
    let standard_keys = enabled["keys"].as_array().unwrap();
    assert_eq!(standard_keys.len(), 1);
    assert_eq!(standard_keys[0]["alg"], "ES256");
    modify(idms, client, compat(false)).await;
    assert_eq!(standard().await, enabled);
}

#[idm_test]
async fn response_in_a_form(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let (uat, client) = setup(idms).await;
    let redirect = "https://demo.example.com/oauth2/form?tenant=one&code=registered";
    modify(
        idms,
        client,
        vec![Modify::Present(
            Attribute::OAuth2RsOrigin,
            Value::new_urln_s(redirect).unwrap(),
        )],
    )
    .await;
    let begin = |parameters: &[(&str, &str)]| {
        let parameters = [
            &[
                ("response_type", "code"),
                ("client_id", OUTLOOK),
                ("redirect_uri", redirect),
                ("state", "a \"b\" & c"),
            ],
            parameters,
        ]
        .concat();
        AuthoriseTransaction::from_adfs(&encode(&parameters), at(NOW)).unwrap()
    };
    let form = ("response_mode", "form_post");

    let transaction = begin(&[form, ("resource", RESOURCE)]);
    let (_, _, location) = consent(idms, &uat, &transaction).await;
    let response = transaction.form_response(&location).unwrap();
    assert_eq!(response.action.as_str(), redirect);
    let [(code_name, code), state] = &response.fields[..] else {
        panic!("expected two fields");
    };
    assert_eq!(code_name, "code");
    assert_eq!(*state, ("state".to_string(), "a \"b\" & c".to_string()));
    exchange(idms, OUTLOOK, code_grant(code, redirect, None), at(NOW))
        .await
        .unwrap();

    // An error also goes there.
    let transaction = begin(&[form, ("resource", "https://other.example.com")]);
    let Ok(AuthoriseStep::Redirect { location }) = step(idms, &uat, &transaction).await else {
        panic!("expected a redirect");
    };
    let response = transaction.form_response(&location).unwrap();
    assert_eq!(
        response.fields[0],
        ("error".to_string(), "invalid_target".to_string())
    );

    // Only if the client asked for it.
    for mode in [&[][..], &[("response_mode", "query")]] {
        assert!(begin(mode).form_response(&location).is_none());
    }
    let standard = AuthoriseTransaction::new(
        serde_json::from_value(json!({
            "response_type": "code",
            "response_mode": "form_post",
            "client_id": "test_resource_server",
            "redirect_uri": redirect,
            "scope": "openid",
        }))
        .unwrap(),
        at(NOW),
    );
    assert!(standard.form_response(&location).is_none());
}

#[idm_test]
async fn upn_without_a_mail_address(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let (uat, _) = setup(idms).await;
    let code = code(idms, &uat, &apple(&[])).await;
    modify(
        idms,
        UUID_TESTPERSON_1,
        vec![Modify::Purged(Attribute::Mail)],
    )
    .await;
    let tokens = exchange(
        idms,
        APPLE_MAIL,
        code_grant(&code, APPLE_REDIRECT, None),
        at(NOW),
    )
    .await
    .unwrap();
    for token in [&tokens.access_token, tokens.id_token.as_ref().unwrap()] {
        let claims = verify(idms, token).await;
        assert_eq!(claims["upn"], "testperson1@example.com");
        assert!(claims.get("email").is_none());
    }
}

/// A service would otherwise open the mailbox of somebody else, who has no mail address.
#[idm_test]
async fn mail_address_that_is_the_spn_of_another_account(
    idms: &IdmServer,
    _idms_delayed: &mut IdmServerDelayed,
) {
    let (uat, _) = setup(idms).await;
    let first = code(idms, &uat, &apple(&[])).await;
    let grant = code_grant(&first, APPLE_REDIRECT, None);
    let tokens = exchange(idms, APPLE_MAIL, grant, at(NOW)).await.unwrap();
    let second = code(idms, &uat, &apple(&[])).await;

    let mut tx = idms.proxy_write(at(NOW)).await.unwrap();
    tx.qs_write
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Name, Value::new_iname("someone_else")),
            (Attribute::DisplayName, Value::new_utf8s("Someone Else"))
        )])
        .unwrap();
    tx.commit().unwrap();
    modify(
        idms,
        UUID_TESTPERSON_1,
        vec![
            Modify::Purged(Attribute::Mail),
            Modify::Present(
                Attribute::Mail,
                Value::new_email_address_primary_s("Someone_Else@example.com").unwrap(),
            ),
        ],
    )
    .await;
    for grant in [
        code_grant(&second, APPLE_REDIRECT, None),
        refresh_grant(&tokens),
    ] {
        assert_eq!(
            exchange(idms, APPLE_MAIL, grant, at(NOW + 1))
                .await
                .unwrap_err(),
            Oauth2Error::AccessDenied
        );
    }
}

#[idm_test]
async fn refresh_grace_period(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let (uat, _) = setup(idms).await;
    let start = async || {
        let code = code(idms, &uat, &apple(&[])).await;
        exchange(
            idms,
            APPLE_MAIL,
            code_grant(&code, APPLE_REDIRECT, None),
            at(NOW),
        )
        .await
        .unwrap()
    };
    let refresh = async |tokens: &AccessTokenResponse, seconds: u64| {
        exchange(idms, APPLE_MAIL, refresh_grant(tokens), at(NOW + seconds)).await
    };

    // Two processes refresh at almost the same time.
    let first = start().await;
    let one = refresh(&first, 100).await.unwrap();
    let two = refresh(&first, 104).await.unwrap();
    assert_ne!(one.refresh_token, two.refresh_token);
    // The second pair doesn't last longer than the first.
    assert_eq!(two.expires_in, one.expires_in - 4);
    assert!(one.refresh_token_expires_in.is_some());
    assert_eq!(
        two.refresh_token_expires_in,
        one.refresh_token_expires_in.map(|seconds| seconds - 4)
    );
    for tokens in [&one, &two] {
        assert!(is_active(idms, tokens, at(NOW + 105)).await);
    }

    assert!(refresh(&first, 129).await.is_ok());
    // Each of the new tokens can continue.
    let three = refresh(&two, 129).await.unwrap();
    assert!(refresh(&one, 131).await.is_ok());
    assert!(is_active(idms, &three, at(NOW + 132)).await);
    // The period of the first token has passed.
    assert_eq!(
        refresh(&first, 133).await.unwrap_err(),
        Oauth2Error::InvalidGrant
    );
    // That was a replay, so nothing from this grant is valid any more.
    assert!(!is_active(idms, &three, at(NOW + 134)).await);
    assert_eq!(
        refresh(&three, 134).await.unwrap_err(),
        Oauth2Error::InvalidGrant
    );

    // Only the token immediately before the current one is accepted, even within the period.
    let first = start().await;
    let one = refresh(&first, 100).await.unwrap();
    let two = refresh(&one, 110).await.unwrap();
    assert_eq!(
        refresh(&first, 120).await.unwrap_err(),
        Oauth2Error::InvalidGrant
    );
    assert!(!is_active(idms, &two, at(NOW + 121)).await);

    // A replay after the period also ends the grant.
    let first = start().await;
    let second = refresh(&first, 200).await.unwrap();
    assert_eq!(
        refresh(&first, 230).await.unwrap_err(),
        Oauth2Error::InvalidGrant
    );
    assert_eq!(
        refresh(&second, 231).await.unwrap_err(),
        Oauth2Error::InvalidGrant
    );

    // A second refresh doesn't extend the period, although it replaces the first one.
    let first = start().await;
    refresh(&first, 200).await.unwrap();
    refresh(&first, 220).await.unwrap();
    assert_eq!(
        refresh(&first, 230).await.unwrap_err(),
        Oauth2Error::InvalidGrant
    );

    // A revoked grant has no grace period.
    let first = start().await;
    let second = refresh(&first, 300).await.unwrap();
    let mut tx = idms.proxy_write(at(NOW + 301)).await.unwrap();
    tx.oauth2_token_revoke(
        &TokenRevokeRequest {
            token: second.refresh_token.clone().unwrap(),
            token_type_hint: None,
            client_post_auth: Default::default(),
        },
        at(NOW + 301),
    )
    .unwrap();
    tx.commit().unwrap();
    for tokens in [&first, &second] {
        assert_eq!(
            refresh(tokens, 302).await.unwrap_err(),
            Oauth2Error::InvalidGrant
        );
    }
}

#[idm_test]
async fn refresh_scopes_and_resources(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let (uat, client) = setup(idms).await;
    let code = code(idms, &uat, &apple(&[("scope", "mail openid")])).await;
    let tokens = exchange(
        idms,
        APPLE_MAIL,
        code_grant(&code, APPLE_REDIRECT, None),
        at(NOW),
    )
    .await
    .unwrap();
    // Every scope in the request is one of ours, so there are no others than the required ones.
    let granted: BTreeSet<_> = ["mail", "openid", "profile", "email", "supplement"]
        .map(String::from)
        .into();
    assert_eq!(tokens.scope, granted);

    let refresh = async |tokens: &AccessTokenResponse, scope: &str, resource: Option<&str>| {
        let grant = GrantTypeReq::RefreshToken {
            refresh_token: tokens.refresh_token.clone().unwrap(),
            scope: Some(scope.split_whitespace().map(str::to_string).collect()),
            resource: resource.map(str::to_string).into_iter().collect(),
        };
        exchange(idms, APPLE_MAIL, grant, at(NOW)).await
    };
    let mut tokens = tokens;
    for scope in ["", "Mail.ReadWrite", "user_impersonation offline_access"] {
        tokens = refresh(&tokens, scope, Some(RESOURCE)).await.unwrap();
        assert_eq!(tokens.scope, granted, "{scope}");
        assert!(tokens.id_token.is_some());
    }
    assert_eq!(
        refresh(&tokens, "mail calendars", None).await.unwrap_err(),
        Oauth2Error::InvalidScope
    );
    // The user only consented to the first resource.
    assert_eq!(
        refresh(&tokens, "", Some(EXCHANGE)).await.unwrap_err(),
        Oauth2Error::InvalidTarget
    );

    modify(
        idms,
        client,
        vec![Modify::Removed(
            Attribute::OAuth2RsResourceIndicators,
            PartialValue::new_utf8s(RESOURCE),
        )],
    )
    .await;
    assert_eq!(
        refresh(&tokens, "", None).await.unwrap_err(),
        Oauth2Error::InvalidTarget
    );
    assert!(!is_active(idms, &tokens, at(NOW)).await);
}

#[idm_test]
async fn codes_are_used_once(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let (uat, _) = setup(idms).await;
    let code = code(idms, &uat, &apple(&[])).await;

    // Another client can't use it, nor can this one with another redirect. Neither spends it.
    assert_eq!(
        exchange(
            idms,
            OUTLOOK,
            code_grant(&code, APPLE_REDIRECT, None),
            at(NOW)
        )
        .await
        .unwrap_err(),
        Oauth2Error::InvalidGrant
    );
    assert_eq!(
        exchange(
            idms,
            APPLE_MAIL,
            code_grant(&code, OUTLOOK_REDIRECT, None),
            at(NOW)
        )
        .await
        .unwrap_err(),
        Oauth2Error::InvalidOrigin
    );

    let grant = || code_grant(&code, APPLE_REDIRECT, None);
    let tokens = exchange(idms, APPLE_MAIL, grant(), at(NOW)).await.unwrap();
    assert!(is_active(idms, &tokens, at(NOW + 1)).await);
    for _ in 0..2 {
        assert_eq!(
            exchange(idms, APPLE_MAIL, grant(), at(NOW + 1))
                .await
                .unwrap_err(),
            Oauth2Error::InvalidGrant
        );
        assert!(!is_active(idms, &tokens, at(NOW + 1)).await);
    }

    let mut tx = idms.proxy_read().await.unwrap();
    let person = tx.qs_read.internal_search_uuid(UUID_TESTPERSON_1).unwrap();
    let sessions = person
        .get_ava_as_oauth2session_map(Attribute::OAuth2Session)
        .unwrap();
    assert_eq!(sessions.len(), 1);
    assert!(sessions
        .values()
        .all(|session| matches!(session.state, SessionState::RevokedAt(Cid { .. }))));
}

/// The standard endpoints don't change for a client that has this enabled, and neither kind of
/// endpoint accepts anything from the other one.
#[idm_test]
async fn isolation_of_an_enabled_client(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let (uat, _) = setup(idms).await;
    let name = "test_resource_server";
    let secret = PkceS256Secret::default();
    let challenge = general_purpose::URL_SAFE_NO_PAD.encode(secret.to_challenge());
    let standard = |changes: Json| {
        let mut request = json!({
            "response_type": "code",
            "client_id": name,
            "redirect_uri": "https://demo.example.com/oauth2/result",
            "scope": "openid",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        });
        for (key, value) in changes.as_object().unwrap() {
            request[key] = value.clone();
        }
        AuthoriseTransaction::new(serde_json::from_value(request).unwrap(), at(NOW))
    };

    let valid = standard(json!({}));
    let Ok(AuthoriseStep::Consent { consent_token, .. }) = step(idms, &uat, &valid).await else {
        panic!("expected consent");
    };
    for changes in [
        // A fixed ID and an unregistered redirect.
        json!({ "client_id": OUTLOOK }),
        json!({ "redirect_uri": "com.example.unregistered://auth" }),
        json!({ "redirect_uri": "msauth.com.microsoft.outlook://AUTH" }),
        // No scopes, and none that the client has.
        json!({ "scope": "" }),
        // PKCE that isn't S256, or isn't there.
        json!({ "code_challenge_method": "plain" }),
        json!({ "code_challenge": null }),
    ] {
        assert!(
            matches!(
                step(idms, &uat, &standard(changes.clone())).await,
                Err(OperationError::UI0003InvalidOauth2Resume)
            ),
            "{changes}"
        );
    }
    assert!(matches!(
        step(idms, &uat, &standard(json!({ "scope": "Mail.ReadWrite" }))).await,
        Ok(AuthoriseStep::Denied { .. })
    ));
    for resource in [EXCHANGE, "https://demo.example.com"] {
        let Ok(AuthoriseStep::Redirect { location }) =
            step(idms, &uat, &standard(json!({ "resource": resource }))).await
        else {
            panic!("expected a redirect");
        };
        assert_eq!(
            parameter(&location, "error").as_deref(),
            Some("invalid_target")
        );
    }

    // A standard code and refresh token.
    let mut tx = idms.proxy_write(at(NOW)).await.unwrap();
    let ident = tx
        .process_uat_to_identity(&uat, at(NOW), Source::Internal)
        .unwrap();
    let Ok(AuthoriseStep::Redirect { location }) =
        tx.check_oauth2_transaction_permit_ident(&ident, false, &valid, &consent_token, at(NOW))
    else {
        panic!("expected a redirect");
    };
    tx.commit().unwrap();
    let grant = || {
        code_grant(
            &parameter(&location, "code").unwrap(),
            "https://demo.example.com/oauth2/result",
            Some(secret.verifier()),
        )
    };
    assert_eq!(
        exchange(idms, name, grant(), at(NOW)).await.unwrap_err(),
        Oauth2Error::InvalidGrant
    );
    let mut tx = idms.proxy_write(at(NOW)).await.unwrap();
    let tokens = tx
        .check_oauth2_token_exchange(&ClientAuthInfo::none(), &request(name, grant()), at(NOW))
        .unwrap();
    tx.commit().unwrap();
    assert!(tokens.refresh_token_expires_in.is_none());
    assert_eq!(
        JwsCompact::from_str(tokens.id_token.as_deref().unwrap())
            .unwrap()
            .header()
            .alg,
        JwaAlg::ES256
    );
    assert_eq!(
        exchange(idms, name, refresh_grant(&tokens), at(NOW))
            .await
            .unwrap_err(),
        Oauth2Error::InvalidGrant
    );
    // The standard endpoint has no grace period.
    let mut tx = idms.proxy_write(at(NOW + 1)).await.unwrap();
    tx.check_oauth2_token_exchange(
        &ClientAuthInfo::none(),
        &request(name, refresh_grant(&tokens)),
        at(NOW + 1),
    )
    .unwrap();
    tx.commit().unwrap();
    assert_eq!(
        standard_exchange(idms, name, refresh_grant(&tokens), at(NOW + 2))
            .await
            .unwrap_err(),
        Oauth2Error::InvalidGrant
    );

    // An ADFS code and refresh token.
    let code = code(
        idms,
        &uat,
        &[
            ("response_type", "code"),
            ("client_id", name),
            ("redirect_uri", APPLE_REDIRECT),
            ("resource", "https://demo.example.com/"),
        ],
    )
    .await;
    let grant = || code_grant(&code, APPLE_REDIRECT, None);
    assert_eq!(
        standard_exchange(idms, name, grant(), at(NOW))
            .await
            .unwrap_err(),
        Oauth2Error::InvalidGrant
    );
    let tokens = exchange(idms, name, grant(), at(NOW)).await.unwrap();
    assert_eq!(
        standard_exchange(idms, name, refresh_grant(&tokens), at(NOW))
            .await
            .unwrap_err(),
        Oauth2Error::InvalidGrant
    );

    let tx = idms.proxy_read().await.unwrap();
    let metadata = tx.oauth2_openid_discovery(name).unwrap();
    assert_eq!(
        metadata.id_token_signing_alg_values_supported,
        [IdTokenSignAlg::ES256]
    );
    assert_eq!(metadata.code_challenge_methods_supported, [PkceAlg::S256]);
    assert_eq!(
        metadata.protected_resources,
        Some(vec![RESOURCE.to_string()])
    );
}

/// The ADFS endpoints also accept the origin of the landing URL. That must not keep a standard grant
/// alive once an administrator removes the resource.
#[idm_test]
async fn removed_resource_of_a_standard_grant(
    idms: &IdmServer,
    _idms_delayed: &mut IdmServerDelayed,
) {
    let (uat, client) = setup(idms).await;
    let name = "test_resource_server";
    let origin = "https://demo.example.com";
    let resource = || Value::ResourceIndicator(origin.to_string());
    modify(
        idms,
        client,
        vec![Modify::Present(
            Attribute::OAuth2RsResourceIndicators,
            resource(),
        )],
    )
    .await;
    let standard_code = async || {
        let secret = PkceS256Secret::default();
        let request = json!({
            "response_type": "code",
            "client_id": name,
            "redirect_uri": "https://demo.example.com/oauth2/result",
            "scope": "openid",
            "code_challenge": general_purpose::URL_SAFE_NO_PAD.encode(secret.to_challenge()),
            "code_challenge_method": "S256",
            "resource": origin,
            // This is used twice, and the second one would be remembered.
            "prompt": "consent",
        });
        let transaction =
            AuthoriseTransaction::new(serde_json::from_value(request).unwrap(), at(NOW));
        let Ok(AuthoriseStep::Consent { consent_token, .. }) = step(idms, &uat, &transaction).await
        else {
            panic!("expected consent");
        };
        let mut tx = idms.proxy_write(at(NOW)).await.unwrap();
        let ident = tx
            .process_uat_to_identity(&uat, at(NOW), Source::Internal)
            .unwrap();
        let Ok(AuthoriseStep::Redirect { location }) = tx.check_oauth2_transaction_permit_ident(
            &ident,
            false,
            &transaction,
            &consent_token,
            at(NOW),
        ) else {
            panic!("expected a redirect");
        };
        tx.commit().unwrap();
        code_grant(
            &parameter(&location, "code").unwrap(),
            "https://demo.example.com/oauth2/result",
            Some(secret.verifier()),
        )
    };
    let grant = standard_code().await;
    let mut tx = idms.proxy_write(at(NOW)).await.unwrap();
    let tokens = tx
        .check_oauth2_token_exchange(&ClientAuthInfo::none(), &request(name, grant), at(NOW))
        .unwrap();
    tx.commit().unwrap();
    assert!(is_active(idms, &tokens, at(NOW)).await);
    let unused = standard_code().await;
    let adfs_code = code(
        idms,
        &uat,
        &[
            ("response_type", "code"),
            ("client_id", APPLE_MAIL),
            ("redirect_uri", APPLE_REDIRECT),
            ("resource", origin),
        ],
    )
    .await;
    let adfs_tokens = exchange(
        idms,
        APPLE_MAIL,
        code_grant(&adfs_code, APPLE_REDIRECT, None),
        at(NOW),
    )
    .await
    .unwrap();

    modify(
        idms,
        client,
        vec![Modify::Removed(
            Attribute::OAuth2RsResourceIndicators,
            PartialValue::new_utf8s(origin),
        )],
    )
    .await;
    assert!(!is_active(idms, &tokens, at(NOW)).await);
    for grant in [unused, refresh_grant(&tokens)] {
        assert_eq!(
            standard_exchange(idms, name, grant, at(NOW))
                .await
                .unwrap_err(),
            Oauth2Error::InvalidTarget
        );
    }
    // It is still a resource here.
    assert!(is_active(idms, &adfs_tokens, at(NOW)).await);
    exchange(idms, APPLE_MAIL, refresh_grant(&adfs_tokens), at(NOW))
        .await
        .unwrap();
}

#[idm_test]
async fn disabled_clients_are_refused(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let (uat, client) = setup(idms).await;
    let transaction = AuthoriseTransaction::from_adfs(&encode(&apple(&[])), at(NOW)).unwrap();
    let Ok(AuthoriseStep::Consent { consent_token, .. }) = step(idms, &uat, &transaction).await
    else {
        panic!("expected consent");
    };
    let code = code(idms, &uat, &apple(&[])).await;
    let grant = || code_grant(&code, APPLE_REDIRECT, None);
    let tokens = exchange(idms, APPLE_MAIL, grant(), at(NOW)).await.unwrap();

    modify(idms, client, compat(false)).await;
    let name = "test_resource_server";
    for client_id in [APPLE_MAIL, name] {
        let mut parameters = apple(&[]);
        parameters[1].1 = client_id;
        let transaction = AuthoriseTransaction::from_adfs(&encode(&parameters), at(NOW)).unwrap();
        assert!(matches!(
            step(idms, &uat, &transaction).await,
            Err(OperationError::UI0003InvalidOauth2Resume)
        ));
        for grant in [grant(), refresh_grant(&tokens)] {
            assert_eq!(
                exchange(idms, client_id, grant, at(NOW)).await.unwrap_err(),
                Oauth2Error::AuthenticationRequired
            );
        }
    }
    // Neither can a user complete what they began before.
    let mut tx = idms.proxy_write(at(NOW)).await.unwrap();
    let ident = tx
        .process_uat_to_identity(&uat, at(NOW), Source::Internal)
        .unwrap();
    assert!(matches!(
        tx.check_oauth2_transaction_permit_ident(
            &ident,
            false,
            &transaction,
            &consent_token,
            at(NOW)
        ),
        Err(OperationError::UI0003InvalidOauth2Resume)
    ));
    drop(tx);

    let mut tx = idms.proxy_read().await.unwrap();
    assert!(matches!(
        tx.oauth2_adfs_discovery(),
        Err(OperationError::NoMatchingEntries)
    ));
    assert!(matches!(
        tx.oauth2_adfs_publickey(),
        Err(OperationError::NoMatchingEntries)
    ));
    drop(tx);

    // The key is no longer in use, but services can still ask about the token.
    assert!(!is_active(idms, &tokens, at(NOW)).await);
    modify(
        idms,
        client,
        vec![Modify::Purged(Attribute::OAuth2RsAdfsCompat)],
    )
    .await;
    assert!(!is_active(idms, &tokens, at(NOW)).await);
    // The standard algorithm can still have the same key, which must not matter.
    modify(
        idms,
        client,
        vec![Modify::Set(
            Attribute::OAuth2IdTokenAlgorithm,
            ValueSetAsymmetricAlg::new(AsymmetricAlg::RS256),
        )],
    )
    .await;
    assert!(!is_active(idms, &tokens, at(NOW)).await);
}

#[idm_test]
async fn only_public_clients_and_unique_ids(
    idms: &IdmServer,
    _idms_delayed: &mut IdmServerDelayed,
) {
    let (_, client) = setup(idms).await;
    let new_client = |class: EntryClass, attributes: Vec<(Attribute, Value)>| {
        let mut entry: Entry<EntryInit, EntryNew> = entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (
                Attribute::Class,
                EntryClass::OAuth2ResourceServer.to_value()
            ),
            (Attribute::Class, class.to_value()),
            (Attribute::Name, Value::new_iname("other_client")),
            (Attribute::DisplayName, Value::new_utf8s("Other")),
            (
                Attribute::OAuth2RsOriginLanding,
                Value::new_url_s("https://other.example.com").unwrap()
            )
        );
        for (attribute, value) in attributes {
            entry.add_ava(attribute, value);
        }
        entry
    };
    let mut tx = idms.proxy_write(at(NOW)).await.unwrap();
    assert!(matches!(
        tx.qs_write.internal_create(vec![new_client(
            EntryClass::OAuth2ResourceServerBasic,
            vec![(Attribute::OAuth2RsAdfsCompat, Value::Bool(true))]
        )]),
        Err(OperationError::SchemaViolation(_))
    ));
    drop(tx);
    let mut tx = idms.proxy_write(at(NOW)).await.unwrap();
    assert!(matches!(
        tx.qs_write.internal_create(vec![new_client(
            EntryClass::OAuth2ResourceServerPublic,
            vec![(
                Attribute::OAuth2RsAdfsClientId,
                Value::UuidN(Uuid::parse_str(OUTLOOK).unwrap())
            )]
        )]),
        Err(OperationError::AttributeUniqueness(_))
    ));
    drop(tx);
    // Requests can also name a client by its UUID.
    let mut tx = idms.proxy_write(at(NOW)).await.unwrap();
    let other = Uuid::new_v4();
    let create = |uuid: Uuid, id: Uuid| {
        vec![new_client(
            EntryClass::OAuth2ResourceServerPublic,
            vec![
                (Attribute::Uuid, Value::Uuid(uuid)),
                (Attribute::OAuth2RsAdfsClientId, Value::UuidN(id)),
            ],
        )]
    };
    let refused = |result| {
        assert!(matches!(
            result,
            Err(OperationError::AttributeUniqueness(attributes))
                if attributes == [Attribute::OAuth2RsAdfsClientId]
        ))
    };
    refused(tx.qs_write.internal_create(create(other, client)));
    refused(tx.qs_write.internal_create(create(other, other)));
    refused(
        tx.qs_write
            .internal_create(create(Uuid::parse_str(OUTLOOK).unwrap(), Uuid::new_v4())),
    );
    tx.qs_write
        .internal_create(create(other, Uuid::new_v4()))
        .unwrap();
    refused(tx.qs_write.internal_modify_uuid(
        client,
        &ModifyList::new_append(Attribute::OAuth2RsAdfsClientId, Value::UuidN(other)),
    ));
    // While a client is in the recycle bin, its UUID is available. It then can't return.
    tx.qs_write.internal_delete_uuid(other).unwrap();
    tx.qs_write
        .internal_modify_uuid(
            client,
            &ModifyList::new_append(Attribute::OAuth2RsAdfsClientId, Value::UuidN(other)),
        )
        .unwrap();
    let revive = |tx: &mut IdmServerProxyWriteTransaction| tx.qs_write.internal_revive_uuid(other);
    refused(revive(&mut tx));
    tx.qs_write
        .internal_modify_uuid(
            client,
            &ModifyList::new_remove(Attribute::OAuth2RsAdfsClientId, PartialValue::Uuid(other)),
        )
        .unwrap();
    revive(&mut tx).unwrap();
    drop(tx);

    let tx = idms.proxy_read().await.unwrap();
    let inner = &tx.oauth2rs.inner;
    for id in [
        "test_resource_server",
        &client.to_string(),
        OUTLOOK,
        &OUTLOOK.to_uppercase(),
    ] {
        assert_eq!(
            inner.adfs_client(id).map(|found| found.uuid),
            Some(client),
            "{id}"
        );
    }
    assert!(inner.adfs_client(EXCHANGE).is_none());

    // Two replicas can each add the same ID before they agree.
    let mut clients = inner.private_rs_set.clone();
    let mut copy = clients["test_resource_server"].clone();
    copy.uuid = Uuid::new_v4();
    if let Some(adfs) = &mut copy.adfs_compat {
        adfs.client_ids
            .remove(&Uuid::parse_str(APPLE_MAIL).unwrap());
    }
    clients.insert("other_client".to_string(), copy);
    let index = Oauth2RSInner::index_adfs_client_ids(&clients);
    assert_eq!(index.len(), 1);
    assert_eq!(
        index[&Uuid::parse_str(APPLE_MAIL).unwrap()],
        "test_resource_server"
    );

    // Replicas can also make an ID the UUID of another client. That one isn't on these endpoints.
    let mut inner = (**inner).clone();
    let mut other = clients["test_resource_server"].clone();
    other.uuid = Uuid::parse_str(OUTLOOK).unwrap();
    other.adfs_compat = None;
    inner
        .private_rs_set
        .insert("other_client".to_string(), other);
    assert_eq!(
        inner.adfs_client(OUTLOOK).map(|found| found.uuid),
        Some(client)
    );
}

#[idm_test]
async fn discovery(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    setup(idms).await;
    let mut tx = idms.proxy_read().await.unwrap();
    let metadata = serde_json::to_value(tx.oauth2_adfs_discovery().unwrap()).unwrap();
    for (name, value) in [
        ("issuer", json!("https://idm.example.com/adfs")),
        (
            "authorization_endpoint",
            json!("https://idm.example.com/adfs/oauth2/authorize"),
        ),
        (
            "token_endpoint",
            json!("https://idm.example.com/adfs/oauth2/token"),
        ),
        (
            "jwks_uri",
            json!("https://idm.example.com/adfs/discovery/keys"),
        ),
        ("id_token_signing_alg_values_supported", json!(["RS256"])),
        ("code_challenge_methods_supported", json!(["S256", "plain"])),
        (
            "introspection_endpoint_auth_methods_supported",
            json!(["none"]),
        ),
    ] {
        assert_eq!(metadata[name], value, "{name}");
    }
    // The key that signs the usual ID tokens of the client isn't one of these.
    let keys = serde_json::to_value(tx.oauth2_adfs_publickey().unwrap()).unwrap();
    let keys = keys["keys"].as_array().unwrap();
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0]["kty"], "RSA");
}

#[idm_test(oauth2_dcr_test_fixture = true)]
async fn discovery_with_introspection_credential(
    idms: &IdmServer,
    _idms_delayed: &mut IdmServerDelayed,
) {
    let (_, client) = setup(idms).await;
    let mut tx = idms.proxy_write(at(NOW)).await.unwrap();
    let admin = Identity::from_impersonate_entry_readwrite(
        tx.qs_write.internal_search_uuid(UUID_IDM_ADMIN).unwrap(),
    );
    tx.oauth2_registration_mutate(
        &admin,
        client,
        Command::IssueIntrospectionCredential,
        at(NOW),
    )
    .unwrap();
    tx.commit().unwrap();
    assert_eq!(
        idms.proxy_read()
            .await
            .unwrap()
            .oauth2_adfs_discovery()
            .unwrap()
            .introspection_endpoint_auth_methods_supported,
        [EndpointAuthMethod::ClientSecretBasic]
    );
}

#[test]
fn request_parameters() {
    let parse =
        |extra: &[(&'static str, &'static str)]| authorisation_request(&encode(&apple(extra)));
    let minimal = parse(&[
        ("state", ""),
        ("prompt", "refresh_session select_account"),
        ("x-client-SKU", "one"),
        ("x-client-SKU", "two"),
    ])
    .unwrap();
    assert!(minimal.pkce_request.is_none());
    assert!(minimal.scope.is_empty());
    assert!(minimal.state.is_none());
    assert_eq!(minimal.prompt, [Prompt::SelectAccount]);
    assert_eq!(minimal.unknown_keys["resource"], json!([RESOURCE]));

    for extra in [
        // A client that asks for PKCE must never go on without it.
        &[("code_challenge_method", "S256")][..],
        &[
            ("code_challenge", "short"),
            ("code_challenge_method", "S256"),
        ],
        &[("code_challenge", "a"), ("code_challenge_method", "S512")],
        &[("code_challenge", "a"), ("code_challenge", "b")],
        &[("resource", "https://other.example.com")],
        &[("redirect_uri", "https://other.example.com")],
        &[("client_id", OUTLOOK)],
        &[("max_age", "soon")],
        &[("response_mode", "web_message")],
    ] {
        assert_eq!(
            parse(extra).unwrap_err(),
            Oauth2Error::InvalidRequest,
            "{extra:?}"
        );
    }
    assert_eq!(
        authorisation_request(&encode(&[("response_type", "code")])).unwrap_err(),
        Oauth2Error::InvalidClientId
    );
    assert_eq!(
        authorisation_request(&encode(&[
            ("response_type", "token"),
            ("client_id", APPLE_MAIL),
            ("redirect_uri", APPLE_REDIRECT),
        ]))
        .unwrap_err(),
        Oauth2Error::UnsupportedResponseType
    );
}

#[idm_test]
async fn refused_requests(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let (uat, client) = setup(idms).await;
    modify(
        idms,
        client,
        vec![Modify::Present(
            Attribute::OAuth2AllowLocalhostRedirect,
            Value::Bool(true),
        )],
    )
    .await;
    let step_for = async |parameters: &[(&str, &str)]| {
        let transaction = AuthoriseTransaction::from_adfs(&encode(parameters), at(NOW)).unwrap();
        step(idms, &uat, &transaction).await
    };
    let with_redirect = |redirect: &'static str, extra: &[(&'static str, &'static str)]| {
        let mut parameters = apple(extra);
        parameters[2].1 = redirect;
        parameters
    };

    for redirect in [
        "com.example.unregistered://auth",
        "msauth.com.microsoft.Outlook://auth/more",
        "msauth.com.microsoft.Outlook://other",
        "javascript:alert(1)",
        // Another program on the computer could be listening here.
        "http://localhost:8080/",
    ] {
        assert!(
            matches!(
                step_for(&with_redirect(redirect, &[])).await,
                Err(OperationError::UI0003InvalidOauth2Resume)
            ),
            "{redirect}"
        );
    }
    // Neither does it help to register one that is written in another way.
    for (redirect, is_local) in [
        ("https://localhost.:8443/cb", true),
        ("https://app.localhost/cb", true),
        ("https://[::ffff:127.0.0.1]/cb", true),
        ("https://0.0.0.0/cb", true),
        ("https://[::]/cb", true),
        ("https://127.1/cb", true),
        ("app://LOCALHOST/cb", true),
        ("https://localhost.example.com/cb", false),
    ] {
        modify(
            idms,
            client,
            vec![Modify::Present(
                Attribute::OAuth2RsOrigin,
                Value::new_urln_s(redirect).unwrap(),
            )],
        )
        .await;
        let result = step_for(&with_redirect(redirect, &[])).await;
        assert_eq!(
            matches!(result, Err(OperationError::UI0003InvalidOauth2Resume)),
            is_local,
            "{redirect}"
        );
        let challenge = ("code_challenge", "synthetic-plain-verifier-0123456789");
        assert!(
            matches!(
                step_for(&with_redirect(redirect, &[challenge])).await,
                Ok(AuthoriseStep::Consent { .. })
            ),
            "{redirect}"
        );
    }
    let challenge = ("code_challenge", "synthetic-plain-verifier-0123456789");
    assert!(matches!(
        step_for(&with_redirect("http://localhost:8080/", &[challenge])).await,
        Ok(AuthoriseStep::Consent { .. })
    ));

    // The application learns that its resource is wrong or missing.
    let mut unknown = apple(&[]);
    unknown[3].1 = "https://other.example.com";
    for parameters in [&unknown[..], &APPLE_REQUEST[..3]] {
        let Ok(AuthoriseStep::Redirect { location }) = step_for(parameters).await else {
            panic!("expected a redirect");
        };
        assert_eq!(
            parameter(&location, "error").as_deref(),
            Some("invalid_target")
        );
        assert!(parameter(&location, "code").is_none());
    }

    // Unknown scopes don't give access to somebody who has no scopes.
    modify(
        idms,
        client,
        vec![Modify::Purged(Attribute::OAuth2RsScopeMap)],
    )
    .await;
    assert!(matches!(
        step_for(&apple(&[("scope", "Mail.ReadWrite")])).await,
        Ok(AuthoriseStep::Denied { .. })
    ));

    let mut tx = idms.proxy_write(at(NOW)).await.unwrap();
    for grant_type in [
        GrantTypeReq::ClientCredentials {
            scope: None,
            resource: Vec::new(),
        },
        GrantTypeReq::DeviceCode {
            resource: Vec::new(),
            device_code: "code".to_string(),
            scope: None,
        },
    ] {
        assert_eq!(
            tx.check_oauth2_adfs_token(&request(APPLE_MAIL, grant_type), "", at(NOW))
                .unwrap_err(),
            Oauth2Error::UnauthorizedClient
        );
    }
}

/// Older tokens don't have the claims for Exchange.
#[test]
fn token_format() {
    let token: OAuth2RFC9068Token<OAuth2RFC9068TokenExtensions> = serde_json::from_value(json!({
        "iss": "https://idm.example.com/oauth2/openid/client",
        "sub": UUID_TESTPERSON_1,
        "aud": "client",
        "exp": 1, "nbf": 0, "iat": 0,
        "jti": UUID_TESTPERSON_1,
        "client_id": "client",
        "scope": "openid",
        "session_id": UUID_TESTPERSON_1,
    }))
    .unwrap();
    let json = serde_json::to_value(&token).unwrap();
    assert!(json.get("upn").is_none());
    assert!(json.get("email").is_none());
    assert!(json.get("adfs_client").is_none());
}

/// An empty list is the same as no value. Otherwise, a search would still find the client.
#[idm_test]
async fn empty_fixed_ids(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let (_, client) = setup(idms).await;
    let mut tx = idms.proxy_write(at(NOW)).await.unwrap();
    let qs = &mut tx.qs_write;
    let has_ids = |qs: &mut QueryServerWriteTransaction| {
        qs.internal_exists(&filter!(f_pres(Attribute::OAuth2RsAdfsClientId)))
            .unwrap()
    };
    assert!(has_ids(qs));
    let admin = qs.internal_search_uuid(UUID_IDM_ADMIN).unwrap();
    let ident = Identity::from_impersonate_entry_readwrite(admin);
    let put = serde_json::from_value(json!({
        "id": client,
        "oauth2_rs_adfs_client_id": [],
    }))
    .unwrap();
    let put = ScimEntryPutEvent::try_from(ident.clone(), put, qs).unwrap();
    qs.scim_put(put).unwrap();
    assert!(!has_ids(qs));

    let post = serde_json::from_value(json!({
        "name": "empty",
        "displayname": "Empty",
        "oauth2_rs_origin_landing": "https://empty.example.com/",
        "oauth2_rs_adfs_client_id": [],
    }))
    .unwrap();
    let classes = [
        EntryClass::Object,
        EntryClass::Account,
        EntryClass::OAuth2ResourceServer,
        EntryClass::OAuth2ResourceServerPublic,
    ];
    let post = ScimCreateEvent::try_from(ident, &classes, post, qs).unwrap();
    qs.scim_create(post).unwrap();
    assert!(!has_ids(qs));
}

/// Applications repeat the scopes of their first request. The scope map doesn't have `openid`.
#[idm_test]
async fn refresh_with_the_first_scopes(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let (uat, client) = setup(idms).await;
    let map = Value::new_oauthscopemap(UUID_IDM_ALL_PERSONS, ["mail".to_string()].into());
    modify(
        idms,
        client,
        vec![
            Modify::Purged(Attribute::OAuth2RsScopeMap),
            Modify::Present(Attribute::OAuth2RsScopeMap, map.unwrap()),
        ],
    )
    .await;
    let code = code(idms, &uat, &apple(&[("scope", "openid")])).await;
    let grant = code_grant(&code, APPLE_REDIRECT, None);
    let first = exchange(idms, APPLE_MAIL, grant, at(NOW)).await.unwrap();
    assert!(first.scope.contains("mail"));
    let GrantTypeReq::RefreshToken {
        refresh_token,
        resource,
        ..
    } = refresh_grant(&first)
    else {
        panic!("expected a refresh");
    };
    let grant = GrantTypeReq::RefreshToken {
        refresh_token,
        resource,
        scope: Some(["openid".to_string()].into()),
    };
    let second = exchange(idms, APPLE_MAIL, grant, at(NOW + 60))
        .await
        .unwrap();
    assert_eq!(second.scope, first.scope);
}

/// A repeated refresh doesn't change the stored session, so its refresh token can't last longer than
/// that, even if the configured expiry is longer again.
#[idm_test]
async fn repeat_after_the_expiry_changed(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let (uat, client) = setup(idms).await;
    let set_expiry = async |expiry| {
        let changes = vec![
            Modify::Purged(Attribute::OAuth2RefreshTokenExpiry),
            Modify::Present(Attribute::OAuth2RefreshTokenExpiry, Value::Uint32(expiry)),
        ];
        modify(idms, client, changes).await;
    };
    let code = code(idms, &uat, &apple(&[])).await;
    let grant = code_grant(&code, APPLE_REDIRECT, None);
    let first = exchange(idms, APPLE_MAIL, grant, at(NOW)).await.unwrap();
    let refresh = async |ct| exchange(idms, APPLE_MAIL, refresh_grant(&first), at(ct)).await;

    set_expiry(1800).await;
    let one = refresh(NOW + 60).await.unwrap();
    assert_eq!(one.refresh_token_expires_in, Some(1800));
    set_expiry(OAUTH_REFRESH_TOKEN_EXPIRY).await;
    let two = refresh(NOW + 64).await.unwrap();
    assert_eq!(two.refresh_token_expires_in, Some(1796));
}

/// The first refresh can be in the same second as the code, or after the configured expiry became
/// shorter. The server still has to know which refresh token is the current one.
#[idm_test]
async fn refresh_is_always_recorded(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let (uat, client) = setup(idms).await;
    for (seconds, expiry) in [(0, None), (0, Some(1800)), (60, Some(900))] {
        let code = code(idms, &uat, &apple(&[])).await;
        let grant = code_grant(&code, APPLE_REDIRECT, None);
        let first = exchange(idms, APPLE_MAIL, grant, at(NOW)).await.unwrap();
        if let Some(expiry) = expiry {
            modify(
                idms,
                client,
                vec![
                    Modify::Purged(Attribute::OAuth2RefreshTokenExpiry),
                    Modify::Present(Attribute::OAuth2RefreshTokenExpiry, Value::Uint32(expiry)),
                ],
            )
            .await;
        }
        let start = NOW + seconds;
        let refresh =
            async |tokens, ct| exchange(idms, APPLE_MAIL, refresh_grant(tokens), at(ct)).await;
        let one = refresh(&first, start).await.unwrap();
        // Services can refuse a token from the future.
        assert!(verify(idms, &one.access_token).await["nbf"].as_u64() <= Some(start));
        let two = refresh(&first, start + 4).await.unwrap();
        let lifetime = expiry.unwrap_or(OAUTH_REFRESH_TOKEN_EXPIRY);
        assert_eq!(one.refresh_token_expires_in, Some(lifetime));
        assert_eq!(two.refresh_token_expires_in, Some(lifetime - 4));
        assert!(is_active(idms, &one, at(start + 5)).await);
        assert_eq!(
            refresh(&first, start + 40).await.unwrap_err(),
            Oauth2Error::InvalidGrant
        );
        assert_eq!(
            refresh(&two, start + 41).await.unwrap_err(),
            Oauth2Error::InvalidGrant
        );
    }

    // The new tokens can also expire within the period in which a refresh can be repeated.
    let code = code(idms, &uat, &apple(&[])).await;
    let grant = code_grant(&code, APPLE_REDIRECT, None);
    let first = exchange(idms, APPLE_MAIL, grant, at(NOW)).await.unwrap();
    modify(
        idms,
        client,
        vec![
            Modify::Purged(Attribute::OAuth2RefreshTokenExpiry),
            Modify::Present(Attribute::OAuth2RefreshTokenExpiry, Value::Uint32(10)),
        ],
    )
    .await;
    for (seconds, is_valid) in [(60, true), (69, true), (70, false)] {
        let result = exchange(idms, APPLE_MAIL, refresh_grant(&first), at(NOW + seconds)).await;
        assert_eq!(result.is_ok(), is_valid, "{seconds}");
    }
}
