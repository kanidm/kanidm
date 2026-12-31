//! The generic pilot acceptance tests of the design, with nothing configured for SCIM.

use super::fixtures::*;
use super::*;
use crate::{
    be::dbvalue::DbValueSetV2,
    event::{DeleteEvent, ReviveRecycledEvent},
    idm::{authentication::ClientAuthInfo, server::IdmServer},
    repl::proto::ConsumerState,
    valueset::ValueSetOauth2Session,
};
use admin::Introspection;
use kanidm_proto::{
    internal::UserAuthToken,
    oauth2_registration::{Command, Cursor, GrantPage, GrantState, Query, Reply, Status},
};

mod bound;
mod profile_storage;
mod profiles;
mod relay;
mod resources;
mod restore;
mod routing;

async fn query(
    idms: &IdmServer,
    uat: &UserAuthToken,
    query: &Query,
    ct: Duration,
) -> Result<Reply, OperationError> {
    let ident = ident(idms, uat, ct).await;
    let mut tx = idms.proxy_read().await.unwrap();
    tx.oauth2_registration_query(&ident, SERVICE, query, ct)
}

async fn status(idms: &IdmServer, logins: &Logins, ct: Duration) -> Status {
    match query(idms, &logins.admin, &Query::Status, ct).await {
        Ok(Reply::Status(status)) => status,
        reply => panic!("Expected a status, not {reply:?}"),
    }
}

async fn list(
    idms: &IdmServer,
    uat: &UserAuthToken,
    registration: Option<Uuid>,
    include_inactive: bool,
    after: Option<Cursor>,
    limit: usize,
    ct: Duration,
) -> GrantPage {
    let grants = Query::Grants {
        registration,
        person: None,
        include_inactive,
        after,
        limit,
    };
    match query(idms, uat, &grants, ct).await {
        Ok(Reply::Grants(page)) => page,
        reply => panic!("Expected grants, not {reply:?}"),
    }
}

async fn own_sessions(
    idms: &IdmServer,
    uat: &UserAuthToken,
    ct: Duration,
) -> Vec<kanidm_proto::v1::OAuth2Session> {
    let ident = ident(idms, uat, ct).await;
    idms.proxy_read()
        .await
        .unwrap()
        .account_list_user_oauth2_sessions(&crate::idm::account::ListUserOAuth2SessionsEvent {
            ident,
            target: uat.uuid,
            active_only: true,
            ct,
        })
        .unwrap()
}

async fn change_eligible(
    idms: &IdmServer,
    logins: &Logins,
    generation: Uuid,
    add: impl IntoIterator<Item = Uuid>,
    remove: impl IntoIterator<Item = Uuid>,
    ct: Duration,
) {
    let command = Command::UpdateEligible {
        generation,
        revision: None,
        add: set(add),
        remove: set(remove),
    };
    mutate(idms, &logins.admin, SERVICE, command, ct)
        .await
        .unwrap();
}

async fn modify(idms: &IdmServer, id: Uuid, change: Modify, ct: Duration) {
    let mut tx = idms.proxy_write(ct).await.unwrap();
    tx.qs_write
        .internal_modify_uuid(id, &ModifyList::new_list(vec![change]))
        .unwrap();
    tx.commit().unwrap();
}

fn join(id: Uuid) -> Modify {
    Modify::Present(Attribute::Member, Value::ReferN(id))
}

fn leave(id: Uuid) -> Modify {
    Modify::Removed(Attribute::Member, PartialValue::Refer(id))
}

async fn authorise(
    idms: &IdmServer,
    uat: &UserAuthToken,
    request: &AuthorisationRequest,
    ct: Duration,
) -> Result<AuthoriseResponse, Oauth2Error> {
    let ident = ident(idms, uat, ct).await;
    idms.proxy_read()
        .await
        .unwrap()
        .check_oauth2_dynamic_authorisation(
            Some(&ident),
            request,
            &AuthorisationRequestContext::default(),
            ct,
        )
}

/// A code that a person approved, and that the client can exchange.
async fn approve(
    idms: &IdmServer,
    uat: &UserAuthToken,
    client_id: &str,
    scope: &str,
    pkce: &PkceS256Secret,
    ct: Duration,
) -> String {
    let consent =
        consent_token(authorise(idms, uat, &authorisation(client_id, scope, pkce), ct).await);
    permit(idms, uat, &consent, ct).await.unwrap()
}

/// Commit in the same cases as the actor.
async fn token(
    idms: &IdmServer,
    client_id: &str,
    grant_type: GrantTypeReq,
    ct: Duration,
) -> Result<AccessTokenResponse, Oauth2Error> {
    let request = AccessTokenRequest {
        grant_type,
        client_post_auth: (client_id, None).into(),
    };
    let mut tx = idms.proxy_write(ct).await.unwrap();
    let response = tx.check_oauth2_token_exchange(&ClientAuthInfo::none(), &request, ct);
    if matches!(response, Ok(_) | Err(Oauth2Error::InvalidGrant)) {
        tx.commit().unwrap();
    }
    response
}

async fn refresh(
    idms: &IdmServer,
    client_id: &str,
    tokens: &AccessTokenResponse,
    ct: Duration,
) -> Result<AccessTokenResponse, Oauth2Error> {
    let refresh_token = tokens.refresh_token.clone().unwrap();
    token(
        idms,
        client_id,
        GrantTypeReq::RefreshToken {
            resource: Vec::new(),
            refresh_token,
            scope: None,
        },
        ct,
    )
    .await
}

/// Everything from the authorisation to the first tokens.
async fn connect(
    idms: &IdmServer,
    uat: &UserAuthToken,
    client_id: &str,
    ct: Duration,
) -> AccessTokenResponse {
    let pkce = PkceS256Secret::default();
    let code = approve(idms, uat, client_id, "read", &pkce, ct).await;
    token(idms, client_id, code_grant(&code, &pkce), ct)
        .await
        .unwrap()
}

async fn introspect(
    idms: &IdmServer,
    tokens: &AccessTokenResponse,
    ct: Duration,
) -> AccessTokenIntrospectResponse {
    idms.proxy_read()
        .await
        .unwrap()
        .check_oauth2_token_introspect(&tokens.access_token.clone().into(), ct)
        .unwrap()
}

async fn is_active(idms: &IdmServer, tokens: &AccessTokenResponse, ct: Duration) -> bool {
    introspect(idms, tokens, ct).await.active
}

/// The manual client of the same resource server.
async fn connect_manually(
    idms: &IdmServer,
    uat: &UserAuthToken,
    ct: Duration,
) -> AccessTokenResponse {
    let grant = manual_code(idms, uat, ct).await;
    token(idms, "service", grant, ct).await.unwrap()
}

fn registration_of(client_id: &str) -> Uuid {
    let payload = client_id.split('.').nth(1).unwrap();
    let payload = general_purpose::URL_SAFE_NO_PAD.decode(payload).unwrap();
    serde_json::from_slice::<Registration>(&payload)
        .unwrap()
        .registration
}

#[test]
fn only_native_callbacks_are_accepted() {
    for uri in [
        "com.example.app:/callback",
        "com.example.app:/callback?account=2",
        "http://127.0.0.1/cb",
        "http://127.0.0.1:8080/cb",
        "http://[::1]/cb",
    ] {
        assert!(parse_callback(uri).is_some(), "{uri}");
    }
    for uri in [
        "",
        "/cb",
        "https://client.example.com/cb",
        "http://client.example.com/cb",
        "http://localhost/cb",
        "http://127.0.0.2/cb",
        "https://127.0.0.1/cb",
        "http://user@127.0.0.1/cb",
        "http://127.0.0.1/cb#fragment",
        "http://127.0.0.1/cb?code=1",
        "http://127.0.0.1/cb?iss=wrong",
        "com.example.app:/callback?%69ss=wrong",
        "myapp:/callback",
        "com.example.app:callback",
        "com.example.app://callback",
        "com..example:/callback",
        "com.example.app:/callback#fragment",
        "javascript:alert(1)",
        "data:text/html,1",
    ] {
        assert!(parse_callback(uri).is_none(), "{uri}");
    }
    let long = format!("com.example.app:/{}", "a".repeat(MAX_REDIRECT_URI_LEN));
    assert!(parse_callback(&long).is_none());
}

#[test]
fn labels_are_bounded_text() {
    assert_eq!(
        parse_label(" Mail <b>app</b> "),
        Ok(Some("Mail <b>app</b>".to_string()))
    );
    assert_eq!(parse_label("  "), Ok(None));
    assert_eq!(parse_label("メール"), Ok(Some("メール".to_string())));
    assert!(parse_label(&"a".repeat(MAX_LABEL_LEN)).is_ok());
    for label in [
        "a\nb",
        "a\u{202e}b",
        "a\u{200b}b",
        "a\u{061c}b",
        "a\u{00ad}b",
        "a\u{180e}b",
        "a\u{e0000}b",
        "a\u{e007f}b",
        &"a".repeat(65),
    ] {
        assert!(parse_label(label).is_err(), "{label:?}");
    }
}

#[test]
fn manual_sessions_keep_their_stored_format() {
    let manual = OAuth2Session {
        parent: Some(SAM),
        state: SessionState::NeverExpires,
        issued_at: OffsetDateTime::UNIX_EPOCH,
        rs_uuid: SERVICE,
        dynamic: None,
        rotated_from: None,
        current_refresh: None,
        authorised_at: None,
    };
    let dynamic = OAuth2Session {
        dynamic: Some(Box::new(OAuth2DynamicGrant {
            resource: None,
            profile: None,
            binding: None,
            eligibility: Some(BTreeMap::from([(SAM, Cid::new(SAM, HOUR))])),
            writer: Some(Uuid::new_v4()),
            client_digest: digest("dcr~"),
            registration: STAFF,
            generation: NESTED,
            key_id: "0123456789ab".to_string(),
            authorised_at: OffsetDateTime::UNIX_EPOCH + HOUR,
            scopes: scopes("read"),
            label: None,
            pending: true,
        })),
        ..manual.clone()
    };
    let mut older = dynamic.clone();
    older.dynamic.as_mut().unwrap().writer = None;
    older.dynamic.as_mut().unwrap().eligibility = None;
    let mut pending = dynamic.clone();
    pending.dynamic.as_mut().unwrap().binding = Some(OAuth2ProofBinding {
        jkt: None,
        deadline: 7200,
    });
    let mut settled = pending.clone();
    let grant = settled.dynamic.as_mut().unwrap();
    grant.pending = false;
    grant.binding.as_mut().unwrap().jkt = Some([7; 32]);
    let sessions = ValueSetOauth2Session::from_iter([
        (SAM, manual),
        (ROBIN, dynamic),
        (ADMIN, older),
        (Uuid::new_v4(), pending),
        (Uuid::new_v4(), settled),
    ])
    .unwrap();
    let stored = sessions.to_db_valueset_v2();
    let DbValueSetV2::Oauth2Session(ref entries) = stored else {
        panic!("expected OAuth2 session storage");
    };
    let mut unbound = 0;
    let mut bound = 0;
    for entry in entries {
        if let crate::be::dbvalue::DbValueOauth2Session::V4 { dynamic, .. } = entry {
            let encoded = serde_json::to_value(dynamic).unwrap();
            if dynamic.binding.is_none() {
                // Older draft records omit b. The promoted optional field must
                // neither alter that encoding nor require a migration to read it.
                assert!(encoded.get("b").is_none());
                let legacy: crate::be::dbvalue::DbValueOauth2DynamicGrant =
                    serde_json::from_value(encoded).unwrap();
                assert!(legacy.binding.is_none());
                unbound += 1;
            } else {
                assert!(encoded.get("b").is_some());
                bound += 1;
            }
        }
    }
    assert_eq!((unbound, bound), (2, 2));
    let json = serde_json::to_value(&stored).unwrap().to_string();
    assert!(json.contains("V3") && json.contains("V4"));

    let stored: DbValueSetV2 = serde_json::from_str(&json).unwrap();
    let restored = crate::valueset::from_db_valueset_v2(stored).unwrap();
    assert_eq!(
        restored.as_oauth2session_map(),
        sessions.as_oauth2session_map()
    );
}

#[idm_test(domain_level = crate::constants::DOMAIN_LEVEL_1_13)]
async fn unavailable_on_domain_level_1_13(idms: &IdmServer, _delayed: &mut IdmServerDelayed) {
    let ct = duration_from_epoch_now();
    let mut tx = idms.proxy_write(ct).await.unwrap();
    tx.qs_write
        .internal_create(vec![
            resource_server(SERVICE, "service"),
            person(ADMIN, "operator"),
        ])
        .unwrap();
    tx.qs_write
        .internal_modify_uuid(
            UUID_IDM_OAUTH2_ADMINS,
            &ModifyList::new_append(Attribute::Member, Value::ReferN(ADMIN)),
        )
        .unwrap();
    let admin = login(&mut tx, ADMIN, ct);
    tx.commit().unwrap();

    assert!(matches!(
        register_with(idms, "service", &metadata(), ct).await,
        Err(RegistrationError::Unavailable)
    ));
    let command = Command::Enable {
        allowed_profiles: kanidm_proto::oauth2_registration::default_allowed_profiles(),
        scopes: scopes("read"),
        eligible: set([ADMIN]),
    };
    assert!(matches!(
        mutate(idms, &admin, SERVICE, command, ct).await,
        Err(OperationError::NoMatchingEntries)
    ));
    assert!(matches!(
        mutate(
            idms,
            &admin,
            SERVICE,
            Command::IssueIntrospectionCredential,
            ct
        )
        .await,
        Err(OperationError::NoMatchingEntries)
    ));

    let mut tx = idms.proxy_read().await.unwrap();
    let ordinary = tx.qs_read.internal_search_uuid(ADMIN).unwrap();
    assert!(!ordinary.attribute_pres(Attribute::from(oauth2_dcr::ELIGIBILITY_STATE)));
    let discovery = tx.oauth2_openid_discovery_effective("service").unwrap();
    assert!(discovery.registration_endpoint.is_none());
    assert_eq!(
        serde_json::to_value(&discovery).unwrap(),
        serde_json::to_value(tx.oauth2_openid_discovery("service").unwrap()).unwrap()
    );
    assert_eq!(
        serde_json::to_value(tx.oauth2_rfc8414_metadata_effective("service").unwrap()).unwrap(),
        serde_json::to_value(tx.oauth2_rfc8414_metadata("service").unwrap()).unwrap()
    );
}

#[idm_test(oauth2_dcr_test_fixture = true)]
async fn registration_is_bounded_and_grants_nothing(
    idms: &IdmServer,
    _delayed: &mut IdmServerDelayed,
) {
    let ct = duration_from_epoch_now();
    let logins = setup(idms, ct).await;
    assert_eq!(
        register_with(idms, "service", &metadata(), ct).await.err(),
        Some(RegistrationError::Unavailable)
    );
    enable(idms, &logins, SERVICE, [], ct).await;

    let response = register_with(idms, "service", &metadata(), ct)
        .await
        .unwrap();
    assert!(is_dynamic(&response.client_id));
    assert!(response.client_id.len() <= MAX_CLIENT_ID_LEN);
    assert_eq!(response.scope, scopes("openid email read"));
    assert_eq!(response.token_endpoint_auth_method, "none");
    let json = serde_json::to_value(&response).unwrap();
    assert!(json.get("client_secret").is_none());

    // The same request is another registration. Neither appears anywhere.
    let again = register_with(idms, "service", &metadata(), ct)
        .await
        .unwrap();
    assert_ne!(
        registration_of(&response.client_id),
        registration_of(&again.client_id)
    );
    let page = list(idms, &logins.admin, None, true, None, 10, ct).await;
    assert!(page.grants.is_empty() && page.registrations.is_empty() && !page.partial);

    // Only the requested scopes that the policy permits.
    let reduced = RegistrationRequest {
        scope: Some("read write admin".to_string()),
        ..metadata()
    };
    let response = register_with(idms, "service", &reduced, ct).await.unwrap();
    assert_eq!(response.scope, scopes("read"));

    let invalid = |change: fn(&mut RegistrationRequest)| {
        let mut request = metadata();
        change(&mut request);
        request
    };
    for request in [
        invalid(|r| r.redirect_uris.clear()),
        invalid(|r| {
            r.redirect_uris
                .push("https://client.example.com/".to_string())
        }),
        invalid(|r| r.redirect_uris = vec![CALLBACK.to_string(); MAX_REDIRECT_URIS + 1]),
    ] {
        assert_eq!(
            register_with(idms, "service", &request, ct).await.err(),
            Some(RegistrationError::InvalidRedirectUri)
        );
    }
    for request in [
        invalid(|r| r.scope = Some("write".to_string())),
        invalid(|r| r.token_endpoint_auth_method = Some("client_secret_basic".to_string())),
        invalid(|r| r.application_type = Some("web".to_string())),
        invalid(|r| r.grant_types = Some(vec!["client_credentials".to_string()])),
        invalid(|r| r.grant_types = Some(vec!["refresh_token".to_string()])),
        invalid(|r| r.response_types = Some(vec!["token".to_string()])),
        invalid(|r| r.client_name = Some("a\u{202e}b".to_string())),
    ] {
        assert!(matches!(
            register_with(idms, "service", &request, ct).await,
            Err(RegistrationError::InvalidClientMetadata(_))
        ));
    }

    // The other resource server isn't affected.
    assert_eq!(
        register_with(idms, "other", &metadata(), ct).await.err(),
        Some(RegistrationError::Unavailable)
    );
    let mut tx = idms.proxy_read().await.unwrap();
    assert_eq!(
        tx.oauth2_openid_discovery_effective("service")
            .unwrap()
            .registration_endpoint,
        Some(Url::parse("https://idm.example.com/oauth2/openid/service/register").unwrap())
    );
    assert!(tx
        .oauth2_rfc8414_metadata_effective("other")
        .unwrap()
        .registration_endpoint
        .is_none());
}

#[test]
fn response_issuer_requires_https() {
    for invalid in [
        "http://idm.example.com/oauth2/openid/service",
        "https://idm.example.com/oauth2/openid/service?query",
        "https://idm.example.com/oauth2/openid/service#fragment",
        "https://account@idm.example.com/oauth2/openid/service",
    ] {
        assert!(!valid_issuer(&Url::parse(invalid).unwrap()));
    }
}

async fn discovery_issuer(idms: &IdmServer, parent: &str, enabled: bool) -> Url {
    let mut tx = idms.proxy_read().await.unwrap();
    let oidc = tx.oauth2_openid_discovery_effective(parent).unwrap();
    let oauth = tx.oauth2_rfc8414_metadata_effective(parent).unwrap();
    assert_eq!(oidc.issuer, oauth.issuer);
    for doc in [
        serde_json::to_value(&oidc).unwrap(),
        serde_json::to_value(&oauth).unwrap(),
    ] {
        assert_eq!(doc.get("registration_endpoint").is_some(), enabled);
        assert_eq!(
            doc.get("authorization_response_iss_parameter_supported"),
            enabled.then_some(&serde_json::Value::Bool(true))
        );
    }
    oidc.issuer
}

#[idm_test(oauth2_dcr_test_fixture = true)]
async fn authorisation_resource_is_denied_without_consent(
    idms: &IdmServer,
    _delayed: &mut IdmServerDelayed,
) {
    let ct = duration_from_epoch_now();
    let logins = setup(idms, ct).await;
    enable(idms, &logins, SERVICE, [SAM], ct).await;
    let client = register(idms, ct).await;
    let pkce = PkceS256Secret::default();
    for value in ["", "imaps://mail.example.com", "not a URI#fragment"] {
        let mut request = authorisation(&client, "read", &pkce);
        request
            .unknown_keys
            .insert("resource".to_string(), value.into());
        assert!(matches!(
            authorise(idms, &logins.sam, &request, ct).await,
            Err(Oauth2Error::InvalidTarget)
        ));
        assert!(own_sessions(idms, &logins.sam, ct).await.is_empty());
    }
    let tokens = connect(idms, &logins.sam, &client, ct).await;
    assert!(is_active(idms, &tokens, ct).await);
}

#[idm_test(oauth2_dcr_test_fixture = true)]
async fn resource_indicators_are_denied_without_spending_grants(
    idms: &IdmServer,
    _delayed: &mut IdmServerDelayed,
) {
    // Deliberately commit even the rejected request. A rollback must not hide
    // accidental code consumption, refresh rotation or revocation before denial.
    async fn reject_target_and_commit(
        idms: &IdmServer,
        client: &str,
        grant_type: GrantTypeReq,
        ct: Duration,
    ) {
        let request = AccessTokenRequest {
            grant_type,
            client_post_auth: (client, None).into(),
        };
        let mut tx = idms.proxy_write(ct).await.unwrap();
        assert_eq!(
            tx.check_oauth2_token_exchange(&ClientAuthInfo::none(), &request, ct)
                .err(),
            Some(Oauth2Error::InvalidTarget)
        );
        tx.commit().unwrap();
    }

    let ct = duration_from_epoch_now();
    let logins = setup(idms, ct).await;
    enable(idms, &logins, SERVICE, [SAM], ct).await;
    let client = register(idms, ct).await;
    let pkce = PkceS256Secret::default();
    let code = approve(idms, &logins.sam, &client, "read", &pkce, ct).await;
    for resources in [
        vec!["imaps://mail.example.com".to_string()],
        vec![
            "imaps://mail.example.com".to_string(),
            "https://mail.example.com/jmap/".to_string(),
        ],
        vec![String::new()],
        vec!["not a URI#fragment".to_string()],
    ] {
        let mut request = code_grant(&code, &pkce);
        let GrantTypeReq::AuthorizationCode { resource, .. } = &mut request else {
            unreachable!()
        };
        *resource = resources;
        reject_target_and_commit(idms, &client, request, ct).await;
    }
    // A refused target cannot consume a code. Its original exchange still works.
    let first = token(idms, &client, code_grant(&code, &pkce), ct)
        .await
        .unwrap();
    let before = introspect(idms, &first, ct).await;
    assert!(before.active);
    let session_before = stored_session(idms, before.jti).await;
    for resources in [
        vec!["imaps://mail.example.com".to_string()],
        vec![String::new()],
    ] {
        let request = GrantTypeReq::RefreshToken {
            resource: resources,
            refresh_token: first.refresh_token.clone().unwrap(),
            scope: Some(scopes("read write")),
        };
        reject_target_and_commit(idms, &client, request, ct).await;
        assert_eq!(stored_session(idms, before.jti).await, session_before);
    }
    // No refresh rotation or revocation occurred on the rejected requests.
    let next = refresh(idms, &client, &first, ct + Duration::from_secs(2))
        .await
        .unwrap();
    assert!(
        introspect(idms, &next, ct + Duration::from_secs(2))
            .await
            .active
    );

    // Manually configured clients also reject an ungranted target, while the
    // original no-resource exchange and refresh retain the legacy audience.
    let mut manual = manual_code(idms, &logins.sam, ct).await;
    let GrantTypeReq::AuthorizationCode { resource, .. } = &mut manual else {
        unreachable!()
    };
    *resource = vec![String::new(), "not a URI#fragment".to_string()];
    reject_target_and_commit(idms, "service", manual, ct).await;
    let manual = manual_code(idms, &logins.sam, ct).await;
    let first = token(idms, "service", manual, ct).await.unwrap();
    let refresh_token = first.refresh_token.unwrap();
    reject_target_and_commit(
        idms,
        "service",
        GrantTypeReq::RefreshToken {
            resource: vec!["imaps://mail.example.com".to_string()],
            refresh_token: refresh_token.clone(),
            scope: None,
        },
        ct,
    )
    .await;
    let next = token(
        idms,
        "service",
        GrantTypeReq::RefreshToken {
            resource: Vec::new(),
            refresh_token,
            scope: None,
        },
        ct + Duration::from_secs(2),
    )
    .await
    .unwrap();
    let introspection = introspect(idms, &next, ct + Duration::from_secs(2)).await;
    assert!(introspection.active);
    assert_eq!(introspection.aud, Some("service".into()));
}

#[idm_test(oauth2_dcr_test_fixture = true)]
async fn response_issuer(idms: &IdmServer, _delayed: &mut IdmServerDelayed) {
    let ct = duration_from_epoch_now();
    let logins = setup(idms, ct).await;
    enable(idms, &logins, SERVICE, [SAM], ct).await;
    let issuer = discovery_issuer(idms, "service", true).await;
    assert_ne!(issuer, discovery_issuer(idms, "other", false).await);
    let sam = ident(idms, &logins.sam, ct).await;
    let pkce = PkceS256Secret::default();
    let callback = "com.example.mail:/callback?account=2";
    let client = register_with(
        idms,
        "service",
        &RegistrationRequest {
            redirect_uris: vec![callback.to_string()],
            ..metadata()
        },
        ct,
    )
    .await
    .unwrap();

    for mode in [ResponseMode::Query, ResponseMode::Fragment] {
        let request = AuthorisationRequest {
            response_mode: Some(mode),
            redirect_uri: Url::parse(callback).unwrap(),
            state: Some("a+b&iss=wrong".to_string()),
            ..authorisation(&client.client_id, "read", &pkce)
        };
        let consent = consent_token(authorise(idms, &logins.sam, &request, ct).await);
        let rejection = idms
            .proxy_read()
            .await
            .unwrap()
            .check_oauth2_dynamic_reject(&sam, &consent, ct)
            .unwrap();
        assert!(rejection.has_issuer());

        let consent = consent_token(authorise(idms, &logins.sam, &request, ct).await);
        let mut tx = idms.proxy_write(ct).await.unwrap();
        let success = tx.check_oauth2_dynamic_permit(&sam, &consent, ct).unwrap();
        tx.commit().unwrap();
        for (uri, result) in [
            (rejection.build_redirect_uri(), ("error", "access_denied")),
            (
                success.build_redirect_uri(),
                ("code", success.code.as_str()),
            ),
        ] {
            let parameters = if mode == ResponseMode::Fragment {
                assert_eq!(uri.query(), Some("account=2"));
                uri.fragment().unwrap()
            } else {
                assert!(uri.fragment().is_none());
                uri.query().unwrap().strip_prefix("account=2&").unwrap()
            };
            let mut pairs = url::form_urlencoded::parse(parameters.as_bytes());
            assert!(pairs
                .next()
                .is_some_and(|(name, value)| name == result.0 && value == result.1));
            assert_eq!(pairs.next(), Some(("state".into(), "a+b&iss=wrong".into())));
            assert_eq!(pairs.next(), Some(("iss".into(), issuer.as_str().into())));
            assert!(pairs.next().is_none());
        }
    }
}

#[idm_test(oauth2_dcr_test_fixture = true)]
async fn changed_response_issuer(idms: &IdmServer, _delayed: &mut IdmServerDelayed) {
    let ct = duration_from_epoch_now();
    let logins = setup(idms, ct).await;
    enable(idms, &logins, SERVICE, [SAM], ct).await;
    let client = register(idms, ct).await;
    let request = authorisation(&client, "read", &PkceS256Secret::default());
    let consent = consent_token(authorise(idms, &logins.sam, &request, ct).await);
    let issuer = discovery_issuer(idms, "service", true).await;
    modify(
        idms,
        SERVICE,
        Modify::Set(Attribute::Name, ValueSetIname::new("renamed")),
        ct,
    )
    .await;
    assert_ne!(discovery_issuer(idms, "renamed", true).await, issuer);

    let sam = ident(idms, &logins.sam, ct).await;
    assert!(matches!(
        idms.proxy_read()
            .await
            .unwrap()
            .check_oauth2_dynamic_reject(&sam, &consent, ct),
        Err(OperationError::InvalidRequestState)
    ));
    assert_eq!(
        permit(idms, &logins.sam, &consent, ct).await,
        Err(OperationError::InvalidRequestState)
    );
    assert!(own_sessions(idms, &logins.sam, ct).await.is_empty());
}

#[idm_test(oauth2_dcr_test_fixture = true)]
async fn shared_response_issuer(idms: &IdmServer, _delayed: &mut IdmServerDelayed) {
    let ct = duration_from_epoch_now();
    let logins = setup(idms, ct).await;
    let sam = ident(idms, &logins.sam, ct).await;
    let issuer = discovery_issuer(idms, "service", false).await;
    let request = AuthorisationRequest {
        redirect_uri: Url::parse("https://service.example.com/cb").unwrap(),
        ..authorisation("service", "read", &PkceS256Secret::default())
    };
    let start = async || {
        let sam = ident(idms, &logins.sam, ct).await;
        idms.proxy_read()
            .await
            .unwrap()
            .check_oauth2_authorisation(
                Some(&sam),
                &request,
                &AuthorisationRequestContext::default(),
                ct,
            )
            .unwrap()
    };
    let consent = async || {
        let AuthoriseResponse::ConsentRequested { consent_token, .. } = start().await else {
            panic!("expected manual consent")
        };
        consent_token
    };
    let reject = async |token: &str| {
        idms.proxy_read()
            .await
            .unwrap()
            .check_oauth2_authorise_reject(&sam, token, ct)
            .unwrap()
            .build_redirect_uri()
    };
    assert_eq!(
        reject(&consent().await).await.query(),
        Some("error=access_denied&state=123")
    );
    let pending = consent().await;
    let generation = enable(idms, &logins, SERVICE, [SAM], ct).await;
    assert_eq!(discovery_issuer(idms, "service", true).await, issuer);
    let check_issuer = |uri: Url| {
        assert!(uri
            .query_pairs()
            .filter(|(name, _)| name == "iss")
            .map(|(_, value)| value)
            .eq([issuer.as_str()]));
    };
    // A response after enable must agree with the metadata, even for earlier requests.
    check_issuer(reject(&pending).await);
    let pending = consent().await;
    let pending_permit = consent().await;
    let permit = async |token: &str| {
        let mut tx = idms.proxy_write(ct).await.unwrap();
        let response = tx.check_oauth2_authorise_permit(&sam, token, ct).unwrap();
        tx.commit().unwrap();
        response.build_redirect_uri()
    };
    check_issuer(permit(&consent().await).await);
    let AuthoriseResponse::Permitted(remembered) = start().await else {
        panic!("expected remembered manual consent")
    };
    check_issuer(remembered.build_redirect_uri());

    mutate(
        idms,
        &logins.admin,
        SERVICE,
        Command::Disable { generation },
        ct,
    )
    .await
    .unwrap();
    assert_eq!(discovery_issuer(idms, "service", false).await, issuer);
    // An in-flight decision retains its original issuer. A new request is manual only.
    check_issuer(reject(&pending).await);
    check_issuer(permit(&pending_permit).await);
    let AuthoriseResponse::Permitted(remembered) = start().await else {
        panic!("expected remembered manual consent")
    };
    assert!(!remembered
        .build_redirect_uri()
        .query_pairs()
        .any(|(name, _)| name == "iss"));
}

#[idm_test(oauth2_dcr_test_fixture = true)]
async fn manual_shared_fragment(idms: &IdmServer, _delayed: &mut IdmServerDelayed) {
    let ct = duration_from_epoch_now();
    let logins = setup(idms, ct).await;
    let callback = Url::parse("https://service.example.com/cb?account=2").unwrap();
    modify(
        idms,
        SERVICE,
        Modify::Present(Attribute::OAuth2RsOrigin, Value::UrlN(callback.clone())),
        ct,
    )
    .await;
    enable(idms, &logins, SERVICE, [SAM], ct).await;
    let issuer = discovery_issuer(idms, "service", true).await;
    let sam = ident(idms, &logins.sam, ct).await;
    let auth = browser(idms, &logins.sam, ct).await;
    let mut request = AuthorisationRequest {
        redirect_uri: callback,
        response_mode: Some(ResponseMode::Fragment),
        prompt: vec![Prompt::None],
        ..authorisation("service", "read", &PkceS256Secret::default())
    };
    let check = |location: Url, error: &str| {
        assert_eq!(location.query(), Some("account=2"));
        let mut pairs = url::form_urlencoded::parse(location.fragment().unwrap().as_bytes());
        assert_eq!(pairs.next(), Some(("error".into(), error.into())));
        assert_eq!(pairs.next(), Some(("state".into(), "123".into())));
        assert_eq!(pairs.next(), Some(("iss".into(), issuer.as_str().into())));
        assert!(pairs.next().is_none());
    };
    for (user, error) in [
        (None, "login_required"),
        (Some(&sam), "interaction_required"),
    ] {
        let response = idms
            .proxy_read()
            .await
            .unwrap()
            .check_oauth2_authorisation(user, &request, &AuthorisationRequestContext::default(), ct)
            .unwrap();
        let AuthoriseResponse::Reject(rejection) = response else {
            panic!("expected silent rejection")
        };
        assert!(rejection.has_issuer());
        check(rejection.build_redirect_uri(), error);
    }

    // The browser transaction also assembles its own error response for a stale session.
    request.max_age = Some(0);
    let tx = AuthoriseTransaction::new(request.clone(), ct);
    let AuthoriseStep::Redirect { location } = browser_step(idms, &auth, &tx, ct).await else {
        panic!("expected silent redirect")
    };
    check(location, "login_required");

    request.max_age = None;
    request.prompt.clear();
    let tx = AuthoriseTransaction::new(request, ct);
    let AuthoriseStep::Consent { consent_token, .. } = browser_step(idms, &auth, &tx, ct).await
    else {
        panic!("expected manual consent")
    };
    let AuthoriseStep::Redirect { location } = browser_permit(idms, &auth, &tx, &consent_token, ct)
        .await
        .unwrap()
    else {
        panic!("expected manual redirect")
    };
    assert_eq!(location.query(), Some("account=2"));
    let mut pairs = url::form_urlencoded::parse(location.fragment().unwrap().as_bytes());
    assert!(pairs
        .next()
        .is_some_and(|(name, value)| name == "code" && !value.is_empty()));
    assert_eq!(pairs.next(), Some(("state".into(), "123".into())));
    assert_eq!(pairs.next(), Some(("iss".into(), issuer.as_str().into())));
    assert!(pairs.next().is_none());
}

#[idm_test(oauth2_dcr_test_fixture = true)]
async fn manual_shared_reserved_issuer(idms: &IdmServer, _delayed: &mut IdmServerDelayed) {
    let ct = duration_from_epoch_now();
    let logins = setup(idms, ct).await;
    let callback = Url::parse("https://service.example.com/cb?%69ss=custom").unwrap();
    modify(
        idms,
        SERVICE,
        Modify::Present(Attribute::OAuth2RsOrigin, Value::UrlN(callback.clone())),
        ct,
    )
    .await;
    let sam = ident(idms, &logins.sam, ct).await;
    let request = AuthorisationRequest {
        redirect_uri: callback,
        ..authorisation("service", "read", &PkceS256Secret::default())
    };
    let start = async || {
        idms.proxy_read().await.unwrap().check_oauth2_authorisation(
            Some(&sam),
            &request,
            &AuthorisationRequestContext::default(),
            ct,
        )
    };
    let AuthoriseResponse::ConsentRequested { consent_token, .. } = start().await.unwrap() else {
        panic!("expected manual consent")
    };
    let rejection = idms
        .proxy_read()
        .await
        .unwrap()
        .check_oauth2_authorise_reject(&sam, &consent_token, ct)
        .unwrap();
    assert!(!rejection.has_issuer());
    assert_eq!(
        rejection.build_redirect_uri().query(),
        Some("%69ss=custom&error=access_denied&state=123")
    );

    let AuthoriseResponse::ConsentRequested { consent_token, .. } = start().await.unwrap() else {
        panic!("expected another manual consent")
    };
    enable(idms, &logins, SERVICE, [SAM], ct).await;
    assert!(matches!(start().await, Err(Oauth2Error::InvalidOrigin)));
    assert!(matches!(
        idms.proxy_read()
            .await
            .unwrap()
            .check_oauth2_authorise_reject(&sam, &consent_token, ct),
        Err(OperationError::InvalidRequestState)
    ));
    assert!(matches!(
        idms.proxy_write(ct)
            .await
            .unwrap()
            .check_oauth2_authorise_permit(&sam, &consent_token, ct),
        Err(OperationError::InvalidRequestState)
    ));
    assert!(ident(idms, &logins.sam, ct)
        .await
        .get_oauth2_consent(SERVICE)
        .is_none());
}

/// Use the same signed login that the transaction actor validates for each step.
async fn browser(idms: &IdmServer, uat: &UserAuthToken, ct: Duration) -> ClientAuthInfo {
    let jws = compact_jwt::Jws::into_json(uat).unwrap();
    idms.proxy_read()
        .await
        .unwrap()
        .qs_read
        .get_domain_key_object_handle()
        .unwrap()
        .jws_es256_sign(&jws, ct)
        .unwrap()
        .into()
}

async fn browser_step(
    idms: &IdmServer,
    auth: &ClientAuthInfo,
    tx: &AuthoriseTransaction,
    ct: Duration,
) -> AuthoriseStep {
    idms.proxy_read()
        .await
        .unwrap()
        .check_oauth2_transaction(auth.clone(), tx, ct)
        .unwrap()
}

async fn browser_permit(
    idms: &IdmServer,
    auth: &ClientAuthInfo,
    tx: &AuthoriseTransaction,
    consent: &str,
    ct: Duration,
) -> Result<AuthoriseStep, OperationError> {
    let mut write = idms.proxy_write(ct).await.unwrap();
    let step = write.check_oauth2_transaction_permit(auth.clone(), tx, consent, ct)?;
    write.commit()?;
    Ok(step)
}

fn redirect_value(step: AuthoriseStep, key: &str) -> String {
    let AuthoriseStep::Redirect { location } = step else {
        panic!("expected a redirect")
    };
    assert_eq!(location.scheme(), "com.example.mail");
    let fields: BTreeMap<_, _> = location.query_pairs().collect();
    assert_eq!(location.query_pairs().count(), 3);
    assert_eq!(
        fields.get("iss").unwrap(),
        "https://idm.example.com/oauth2/openid/service"
    );
    assert_eq!(fields.get("state").unwrap(), "123");
    if key != "code" {
        assert!(!fields.contains_key("code"));
    }
    fields.get(key).unwrap().to_string()
}

#[idm_test(oauth2_dcr_test_fixture = true)]
async fn browser_dynamic_consent(idms: &IdmServer, _delayed: &mut IdmServerDelayed) {
    let ct = duration_from_epoch_now();
    let logins = setup(idms, ct).await;
    enable(idms, &logins, SERVICE, [SAM], ct).await;
    let manual = connect_manually(idms, &logins.sam, ct).await;
    let sam = browser(idms, &logins.sam, ct).await;
    let robin = browser(idms, &logins.robin, ct).await;
    let client = register(idms, ct).await;
    let pkce = PkceS256Secret::default();
    let request = authorisation(&client, "read openid email", &pkce);
    let tx = AuthoriseTransaction::new(request.clone(), ct);
    // Round-trip the stored request between the initial navigation and the next step.
    let tx: AuthoriseTransaction =
        serde_json::from_slice(&serde_json::to_vec(&tx).unwrap()).unwrap();
    assert!(
        matches!(browser_step(idms, &ClientAuthInfo::none(), &tx, ct).await,
        AuthoriseStep::Login { client_name, .. } if client_name == "service")
    );
    assert!(matches!(browser_step(idms, &robin, &tx, ct).await,
        AuthoriseStep::Denied { client_name, .. } if client_name == "service"));

    let step = browser_step(idms, &sam, &tx, ct).await;
    let value = serde_json::to_value(&step).unwrap();
    let AuthoriseStep::DynamicConsent { consent_token, .. } = step else {
        panic!("expected explicit consent")
    };
    assert_eq!(
        value,
        serde_json::json!({
            "step": "dynamic_consent", "service_name": "service",
            "unverified_label": "Mail app", "registration": registration_of(&client),
            "account": {"uuid": SAM, "spn": "sam@example.com"}, "scopes": ["email", "openid", "read"],
            "pii_scopes": ["email", "email_verified"], "background_access": true,
            "resources": [], "consent_token": consent_token,
        })
    );

    let step = browser_permit(idms, &sam, &tx, &consent_token, ct)
        .await
        .unwrap();
    let code = redirect_value(step, "code");
    let tokens = token(idms, &client, code_grant(&code, &pkce), ct)
        .await
        .unwrap();
    assert_eq!(tokens.scope, request.scope);

    // Even this same registration and session must prompt again.
    let repeat = AuthoriseTransaction::new(request.clone(), ct);
    let AuthoriseStep::DynamicConsent { consent_token, .. } =
        browser_step(idms, &sam, &repeat, ct).await
    else {
        panic!("expected fresh consent")
    };
    let rejected = idms
        .proxy_read()
        .await
        .unwrap()
        .check_oauth2_transaction_reject(sam.clone(), &repeat, &consent_token, ct)
        .unwrap();
    assert_eq!(redirect_value(rejected, "error"), "access_denied");
    let silent = AuthoriseTransaction::new(
        AuthorisationRequest {
            prompt: vec![Prompt::None],
            ..request.clone()
        },
        ct,
    );
    for (auth, error) in [
        (&sam, "interaction_required"),
        (&robin, "access_denied"),
        (&ClientAuthInfo::none(), "login_required"),
    ] {
        let step = browser_step(idms, auth, &silent, ct).await;
        assert_eq!(redirect_value(step, "error"), error);
    }
    let stale = AuthoriseTransaction::new(
        AuthorisationRequest {
            prompt: vec![Prompt::None],
            max_age: Some(0),
            ..request
        },
        ct,
    );
    let step = browser_step(idms, &sam, &stale, ct).await;
    assert_eq!(redirect_value(step, "error"), "login_required");
    assert!(is_active(idms, &manual, ct).await && is_active(idms, &tokens, ct).await);
    assert_eq!(
        list(idms, &logins.admin, None, true, None, 10, ct)
            .await
            .grants
            .len(),
        1
    );
}

/// The name stays what the administrator chose, so that a view can present the resource itself.
#[idm_test(oauth2_dcr_test_fixture = true)]
async fn browser_consent_has_the_resource(idms: &IdmServer, _delayed: &mut IdmServerDelayed) {
    const RESOURCE: &str = "https://api.example.com/v1";
    let ct = duration_from_epoch_now();
    let logins = setup(idms, ct).await;
    modify(
        idms,
        SERVICE,
        Modify::Present(
            Attribute::OAuth2RsResourceIndicators,
            Value::ResourceIndicator(RESOURCE.to_string()),
        ),
        ct,
    )
    .await;
    enable(idms, &logins, SERVICE, [SAM], ct).await;
    let sam = browser(idms, &logins.sam, ct).await;
    let client = register(idms, ct).await;
    let pkce = PkceS256Secret::default();
    let manual = AuthorisationRequest {
        redirect_uri: Url::parse("https://service.example.com/cb").unwrap(),
        ..authorisation("service", "read", &pkce)
    };
    for requested in [None, Some(RESOURCE)] {
        for request in [&manual, &authorisation(&client, "read", &pkce)] {
            let mut request = request.clone();
            if let Some(uri) = requested {
                request
                    .unknown_keys
                    .insert("resource".to_string(), uri.into());
            }
            let tx = AuthoriseTransaction::new(request, ct);
            let (name, resources) = match browser_step(idms, &sam, &tx, ct).await {
                AuthoriseStep::Consent {
                    client_name,
                    resources,
                    ..
                } => (client_name, resources),
                AuthoriseStep::DynamicConsent {
                    service_name,
                    resources,
                    ..
                } => (service_name, resources),
                _ => panic!("expected consent"),
            };
            assert_eq!(name, "service");
            assert!(resources.iter().map(String::as_str).eq(requested));
        }
    }

    // If the resource is removed meanwhile, the next step tells the application.
    let mut pending = Vec::new();
    for mut request in [manual, authorisation(&client, "read", &pkce)] {
        request
            .unknown_keys
            .insert("resource".to_string(), RESOURCE.into());
        let tx = AuthoriseTransaction::new(request, ct);
        let consent_token = match browser_step(idms, &sam, &tx, ct).await {
            AuthoriseStep::Consent { consent_token, .. }
            | AuthoriseStep::DynamicConsent { consent_token, .. } => consent_token,
            _ => panic!("expected consent"),
        };
        pending.push((tx, consent_token));
    }
    modify(
        idms,
        SERVICE,
        Modify::Purged(Attribute::OAuth2RsResourceIndicators),
        ct,
    )
    .await;
    for (tx, consent_token) in pending {
        assert!(matches!(
            browser_permit(idms, &sam, &tx, &consent_token, ct).await,
            Err(OperationError::InvalidSessionState)
        ));
        let AuthoriseStep::Redirect { location } = browser_step(idms, &sam, &tx, ct).await else {
            panic!("expected a redirect")
        };
        assert!(location
            .query_pairs()
            .any(|(name, value)| name == "error" && value == "invalid_target"));
    }
    let grants = list(idms, &logins.admin, None, true, None, 10, ct).await;
    assert!(grants.grants.is_empty());
}

#[idm_test(oauth2_dcr_test_fixture = true)]
async fn browser_same_label_grants(idms: &IdmServer, _delayed: &mut IdmServerDelayed) {
    let ct = duration_from_epoch_now();
    let logins = setup(idms, ct).await;
    enable(idms, &logins, SERVICE, [SAM], ct).await;
    let sam = browser(idms, &logins.sam, ct).await;

    // Two installations request the same access under the same application name.
    let mut approvals = Vec::new();
    for _ in 0..2 {
        let client = register(idms, ct).await;
        let pkce = PkceS256Secret::default();
        let tx = AuthoriseTransaction::new(authorisation(&client, "read", &pkce), ct);
        let AuthoriseStep::DynamicConsent {
            registration,
            unverified_label,
            consent_token,
            ..
        } = browser_step(idms, &sam, &tx, ct).await
        else {
            panic!("expected separate consent for each installation")
        };
        assert_eq!(unverified_label.as_deref(), Some("Mail app"));
        assert_eq!(registration, registration_of(&client));
        let step = browser_permit(idms, &sam, &tx, &consent_token, ct)
            .await
            .unwrap();
        approvals.push((registration, client, pkce, redirect_value(step, "code")));
    }

    // The operator can review both approvals before either becomes a session.
    let pending = list(idms, &logins.admin, None, false, None, 10, ct).await;
    let mut grants = BTreeMap::new();
    for grant in pending.grants {
        assert_eq!(grant.state, GrantState::Pending);
        assert_eq!(grant.person, SAM);
        assert_eq!(grant.unverified_label.as_deref(), Some("Mail app"));
        assert_eq!(grant.scopes, scopes("read"));
        assert!(grants.insert(grant.registration, grant.grant).is_none());
    }
    assert_eq!(grants.len(), 2);
    assert!(own_sessions(idms, &logins.sam, ct).await.is_empty());

    // Collect tokens in reverse order. Sam sees each grant only after its exchange.
    let mut active = BTreeMap::new();
    for (registration, client, pkce, code) in approvals.into_iter().rev() {
        let tokens = token(idms, &client, code_grant(&code, &pkce), ct)
            .await
            .unwrap();
        let info = introspect(idms, &tokens, ct).await;
        assert!(info.active);
        assert_eq!(info.client_id.as_ref(), Some(&client));
        assert_eq!(grants.get(&registration), Some(&info.jti));
        assert!(active.insert(registration, info.jti).is_none());

        let mut visible = BTreeMap::new();
        for session in own_sessions(idms, &logins.sam, ct).await {
            let dynamic = session.dynamic.unwrap();
            assert_eq!(dynamic.unverified_label.as_deref(), Some("Mail app"));
            assert_eq!(dynamic.scopes, scopes("read"));
            assert!(visible.insert(dynamic.registration, session.id).is_none());
        }
        assert_eq!(visible, active);
    }
}

#[idm_test(oauth2_dcr_test_fixture = true)]
async fn browser_dynamic_binding(idms: &IdmServer, _delayed: &mut IdmServerDelayed) {
    let ct = duration_from_epoch_now();
    let logins = setup(idms, ct).await;
    let generation = enable(idms, &logins, SERVICE, [SAM, ROBIN], ct).await;
    let sam = browser(idms, &logins.sam, ct).await;
    let robin = browser(idms, &logins.robin, ct).await;
    let client = register(idms, ct).await;
    let request = authorisation(&client, "read", &PkceS256Secret::default());
    let tx = AuthoriseTransaction::new(request.clone(), ct);
    let other = AuthoriseTransaction::new(request.clone(), ct);
    let AuthoriseStep::DynamicConsent {
        consent_token: consent,
        ..
    } = browser_step(idms, &sam, &tx, ct).await
    else {
        panic!("expected explicit consent")
    };
    let api = consent_token(authorise(idms, &logins.sam, &request, ct).await);
    let expired = ct + Duration::from_secs(CONSENT_LIFETIME);
    for (auth, transaction, decision, now) in [
        (&sam, &other, &consent, ct),
        (&robin, &tx, &consent, ct),
        (&sam, &tx, &api, ct),
        (&sam, &tx, &consent, expired),
    ] {
        assert!(matches!(
            browser_permit(idms, auth, transaction, decision, now).await,
            Err(OperationError::InvalidSessionState)
        ));
        assert!(matches!(
            idms.proxy_read()
                .await
                .unwrap()
                .check_oauth2_transaction_reject(auth.clone(), transaction, decision, now),
            Err(OperationError::InvalidSessionState)
        ));
    }
    // The JSON bearer endpoints may not consume browser decisions either.
    assert!(matches!(
        permit(idms, &logins.sam, &consent, ct).await,
        Err(OperationError::InvalidSessionState)
    ));
    let identity = ident(idms, &logins.sam, ct).await;
    assert!(matches!(
        idms.proxy_read()
            .await
            .unwrap()
            .check_oauth2_dynamic_reject(&identity, &consent, ct),
        Err(OperationError::InvalidSessionState)
    ));

    change_eligible(idms, &logins, generation, [], [SAM], ct).await;
    assert!(matches!(
        browser_permit(idms, &sam, &tx, &consent, ct).await,
        Err(OperationError::InvalidSessionState)
    ));
    assert!(matches!(
        browser_step(idms, &sam, &tx, ct).await,
        AuthoriseStep::Denied { .. }
    ));
    assert!(list(idms, &logins.admin, None, true, None, 10, ct)
        .await
        .grants
        .is_empty());
}

#[idm_test(oauth2_dcr_test_fixture = true)]
async fn browser_dynamic_start_window(idms: &IdmServer, _delayed: &mut IdmServerDelayed) {
    let ct = duration_from_epoch_now();
    let logins = setup(idms, ct).await;
    enable(idms, &logins, SERVICE, [SAM], ct).await;
    let metadata = RegistrationRequest {
        client_name: None,
        ..metadata()
    };
    let client = register_with(idms, "service", &metadata, ct)
        .await
        .unwrap()
        .client_id;
    let request = authorisation(&client, "read", &PkceS256Secret::default());
    let deadline = ct + Duration::from_secs(START_WINDOW);
    let start = deadline - Duration::from_secs(1);
    let pending = AuthoriseTransaction::new(request.clone(), start);
    assert!(matches!(
        browser_step(idms, &ClientAuthInfo::none(), &pending, start).await,
        AuthoriseStep::Login { .. }
    ));

    let sam = browser(idms, &logins.sam, deadline).await;
    let new = AuthoriseTransaction::new(request, deadline);
    assert!(matches!(
        idms.proxy_read()
            .await
            .unwrap()
            .check_oauth2_transaction(sam.clone(), &new, deadline),
        Err(OperationError::UI0003InvalidOauth2Resume)
    ));

    let AuthoriseStep::DynamicConsent {
        unverified_label: None,
        consent_token,
        ..
    } = browser_step(idms, &sam, &pending, deadline).await
    else {
        panic!("an existing transaction may continue")
    };
    let step = browser_permit(idms, &sam, &pending, &consent_token, deadline)
        .await
        .unwrap();
    assert!(!redirect_value(step, "code").is_empty());
}

/// Two installations of one application, next to the manual client.
#[idm_test(oauth2_dcr_test_fixture = true)]
async fn clients_are_isolated_and_identified(idms: &IdmServer, _delayed: &mut IdmServerDelayed) {
    let ct = duration_from_epoch_now();
    let logins = setup(idms, ct).await;
    // Exercise signed OAuth2 access tokens alongside encrypted OpenID access tokens.
    modify(
        idms,
        SERVICE,
        Modify::Present(Attribute::OAuth2RFC9068Tokens, Value::Bool(true)),
        ct,
    )
    .await;
    enable(idms, &logins, SERVICE, [SAM], ct).await;
    let manual = connect_manually(idms, &logins.sam, ct).await;
    let consent_of = |entry: &EntrySealedCommitted| {
        entry
            .get_ava_set(Attribute::OAuth2Consent)
            .and_then(|vs| vs.as_oauth2_consent())
            .cloned()
    };
    let manual_consent = consent_of(&ident(idms, &logins.sam, ct).await.get_user_entry().unwrap());
    assert!(manual_consent.is_some());

    let (a, b) = (register(idms, ct).await, register(idms, ct).await);
    let pkce = PkceS256Secret::default();

    // The manual consent doesn't apply, and a silent request can't ask for one.
    let response = authorise(idms, &logins.sam, &authorisation(&a, "read", &pkce), ct).await;
    match &response {
        Ok(AuthoriseResponse::DynamicConsentRequested {
            service_name,
            unverified_label,
            registration,
            account,
            scopes: requested,
            ..
        }) => {
            assert_eq!(service_name, "service");
            assert_eq!(unverified_label.as_deref(), Some("Mail app"));
            assert_eq!(*registration, registration_of(&a));
            assert_eq!(account, "sam@example.com");
            assert_eq!(*requested, scopes("read"));
        }
        response => panic!("Unexpected response {response:?}"),
    }
    let silent = AuthorisationRequest {
        prompt: vec![Prompt::None],
        ..authorisation(&a, "read", &pkce)
    };
    assert!(matches!(
        authorise(idms, &logins.sam, &silent, ct).await,
        Ok(AuthoriseResponse::Reject(AuthoriseReject {
            error: Oauth2Error::InteractionRequired,
            ..
        }))
    ));

    // The functions that only know manual clients refuse all of this.
    let consent = consent_token(response);
    let sam = ident(idms, &logins.sam, ct).await;
    assert!(matches!(
        idms.proxy_read().await.unwrap().check_oauth2_authorisation(
            Some(&sam),
            &authorisation(&a, "read", &pkce),
            &AuthorisationRequestContext::default(),
            ct
        ),
        Err(Oauth2Error::InvalidClientId)
    ));
    assert!(idms
        .proxy_write(ct)
        .await
        .unwrap()
        .check_oauth2_authorise_permit(&sam, &consent, ct)
        .is_err());
    // Another person can't use the consent token.
    assert!(permit(idms, &logins.robin, &consent, ct).await.is_err());

    let code = permit(idms, &logins.sam, &consent, ct).await.unwrap();
    let wrong_verifier = code_grant(&code, &PkceS256Secret::default());
    assert!(token(idms, &a, wrong_verifier, ct).await.is_err());
    let no_verifier = GrantTypeReq::AuthorizationCode {
        resource: Vec::new(),
        code: code.clone(),
        redirect_uri: Url::parse(CALLBACK).unwrap(),
        code_verifier: None,
    };
    assert!(token(idms, &a, no_verifier, ct).await.is_err());
    let other_callback = GrantTypeReq::AuthorizationCode {
        resource: Vec::new(),
        code: code.clone(),
        redirect_uri: Url::parse("http://127.0.0.1/cb").unwrap(),
        code_verifier: Some(pkce.verifier().to_string()),
    };
    assert!(token(idms, &a, other_callback, ct).await.is_err());
    assert!(matches!(
        token(idms, &b, code_grant(&code, &pkce), ct).await,
        Err(Oauth2Error::InvalidGrant)
    ));
    assert!(token(idms, "service", code_grant(&code, &pkce), ct)
        .await
        .is_err());
    // None of those spent the code.
    let first = token(idms, &a, code_grant(&code, &pkce), ct).await.unwrap();
    assert_eq!(first.scope, scopes("read"));

    // B needs its own approval. Refusing it leaves everything else alone.
    let consent =
        consent_token(authorise(idms, &logins.sam, &authorisation(&b, "read", &pkce), ct).await);
    let rejected = idms
        .proxy_read()
        .await
        .unwrap()
        .check_oauth2_dynamic_reject(&sam, &consent, ct)
        .unwrap();
    assert!(matches!(rejected.error, Oauth2Error::AccessDenied));
    assert!(is_active(idms, &first, ct).await && is_active(idms, &manual, ct).await);

    let openid = approve(idms, &logins.sam, &b, "openid read", &pkce, ct).await;
    let second = token(idms, &b, code_grant(&openid, &pkce), ct)
        .await
        .unwrap();

    // One is signed and the other is encrypted. Both name the exact client and the service.
    assert!(JwsCompact::from_str(&first.access_token).is_ok());
    assert!(JweCompact::from_str(&second.access_token).is_ok());
    for (tokens, client_id) in [(&first, &a), (&second, &b)] {
        let response = introspect(idms, tokens, ct).await;
        assert!(response.active);
        assert_eq!(response.client_id.as_ref(), Some(client_id));
        assert_eq!(response.aud, Some("service".into()));
        assert_eq!(response.sub, Some(SAM.to_string()));
        assert!(!response.scope.contains("supplement"));
        // They have to fit in a header.
        assert!(
            tokens.access_token.len() < 4096,
            "{}",
            tokens.access_token.len()
        );
    }

    let mut tx = idms.proxy_read().await.unwrap();
    let userinfo = |tokens: &AccessTokenResponse| -> ClientAuthInfo {
        match JwsCompact::from_str(&tokens.access_token) {
            Ok(jws) => jws.into(),
            Err(_) => JweCompact::from_str(&tokens.access_token).unwrap().into(),
        }
    };
    let info = tx
        .oauth2_openid_userinfo("service", &userinfo(&second), ct)
        .unwrap();
    assert_eq!(info.aud, b);
    assert!(!info.claims.contains_key("role"));
    assert!(matches!(
        tx.oauth2_openid_userinfo("service", &userinfo(&first), ct),
        Err(Oauth2Error::InsufficientScope)
    ));
    assert!(tx
        .oauth2_openid_userinfo("other", &userinfo(&second), ct)
        .is_err());
    drop(tx);

    // The claims of the ID token are public to the client that receives it.
    let id_token = second.id_token.clone().unwrap();
    let claims = general_purpose::URL_SAFE_NO_PAD
        .decode(id_token.split('.').nth(1).unwrap())
        .unwrap();
    let claims: serde_json::Value = serde_json::from_slice(&claims).unwrap();
    assert_eq!(claims.get("aud").unwrap(), &serde_json::json!(b));
    assert_eq!(claims.get("azp").unwrap(), &serde_json::json!(b));
    assert!(claims.get("role").is_none());

    // The manual client is as it was.
    let sam = ident(idms, &logins.sam, ct).await;
    assert_eq!(consent_of(&sam.get_user_entry().unwrap()), manual_consent);
    assert_eq!(
        introspect(idms, &manual, ct).await.client_id.as_deref(),
        Some("service")
    );
    assert!(refresh(idms, "service", &manual, ct).await.is_ok());
    // Tokens can't move between the two kinds of client.
    assert!(refresh(idms, "service", &first, ct).await.is_err());
}

#[idm_test(oauth2_dcr_test_fixture = true)]
async fn authorisation_enforces_the_registration(
    idms: &IdmServer,
    _delayed: &mut IdmServerDelayed,
) {
    let ct = duration_from_epoch_now();
    let logins = setup(idms, ct).await;
    enable(idms, &logins, SERVICE, [SAM], ct).await;
    let client_id = register(idms, ct).await;
    let pkce = PkceS256Secret::default();
    let request = authorisation(&client_id, "read", &pkce);

    // Only the port of a loopback callback can change.
    for (uri, permitted) in [
        ("http://127.0.0.1:49152/cb", true),
        ("http://127.0.0.1:49152/other", false),
        ("http://[::1]:49152/cb", false),
        ("http://localhost:49152/cb", false),
        ("com.example.mail:/callback/", false),
        ("com.example.other:/callback", false),
        // This is configured for the manual client.
        ("https://service.example.com/cb", false),
    ] {
        let request = AuthorisationRequest {
            redirect_uri: Url::parse(uri).unwrap(),
            ..request.clone()
        };
        let response = authorise(idms, &logins.sam, &request, ct).await;
        assert_eq!(response.is_ok(), permitted, "{uri}");
    }

    let no_pkce = AuthorisationRequest {
        pkce_request: None,
        ..request.clone()
    };
    assert!(matches!(
        authorise(idms, &logins.sam, &no_pkce, ct).await,
        Err(Oauth2Error::InvalidRequest)
    ));
    // Sam has this scope, but the policy doesn't permit it.
    for scope in ["write", "read write", "supplement"] {
        assert!(matches!(
            authorise(
                idms,
                &logins.sam,
                &authorisation(&client_id, scope, &pkce),
                ct
            )
            .await,
            Err(Oauth2Error::InvalidScope)
        ));
    }

    // Any change to the client ID makes it unusable.
    for position in 0..client_id.len() {
        let mut changed = client_id.clone().into_bytes();
        let byte = changed.get_mut(position).unwrap();
        *byte = if *byte == b'A' { b'B' } else { b'A' };
        let changed = String::from_utf8(changed).unwrap();
        let request = authorisation(&changed, "read", &pkce);
        assert!(
            matches!(
                authorise(idms, &logins.sam, &request, ct).await,
                Err(Oauth2Error::InvalidClientId)
            ),
            "{position}"
        );
    }

    // The other grant types aren't available.
    let credentials = GrantTypeReq::ClientCredentials {
        resource: Vec::new(),
        scope: None,
    };
    assert!(matches!(
        token(idms, &client_id, credentials, ct).await,
        Err(Oauth2Error::UnauthorizedClient)
    ));
}

#[idm_test(oauth2_dcr_test_fixture = true)]
async fn a_code_works_once(idms: &IdmServer, _delayed: &mut IdmServerDelayed) {
    let ct = duration_from_epoch_now();
    let logins = setup(idms, ct).await;
    enable(idms, &logins, SERVICE, [SAM], ct).await;
    let client_id = register(idms, ct).await;
    let pkce = PkceS256Secret::default();

    let code = approve(idms, &logins.sam, &client_id, "read", &pkce, ct).await;
    let late = ct + Duration::from_secs(CODE_LIFETIME - 2);
    let tokens = token(idms, &client_id, code_grant(&code, &pkce), late)
        .await
        .unwrap();
    assert!(is_active(idms, &tokens, late).await);
    assert!(matches!(
        token(idms, &client_id, code_grant(&code, &pkce), late).await,
        Err(Oauth2Error::InvalidGrant)
    ));
    assert!(!is_active(idms, &tokens, late).await);
    assert!(refresh(idms, &client_id, &tokens, late).await.is_err());

    let code = approve(idms, &logins.sam, &client_id, "read", &pkce, late).await;
    let expired = late + Duration::from_secs(CODE_LIFETIME);
    assert!(token(idms, &client_id, code_grant(&code, &pkce), expired)
        .await
        .is_err());

    // A very short refresh lifetime must not leave the code usable.
    modify(
        idms,
        SERVICE,
        Modify::Present(Attribute::OAuth2RefreshTokenExpiry, Value::Uint32(60)),
        expired,
    )
    .await;
    let code = approve(idms, &logins.sam, &client_id, "read", &pkce, expired).await;
    assert!(token(idms, &client_id, code_grant(&code, &pkce), expired)
        .await
        .is_ok());
    assert!(token(idms, &client_id, code_grant(&code, &pkce), expired)
        .await
        .is_err());
}

/// The client can end its own access, and ending the login session does as well.
#[idm_test(oauth2_dcr_test_fixture = true)]
async fn a_client_or_logout_ends_a_grant(idms: &IdmServer, _delayed: &mut IdmServerDelayed) {
    let ct = duration_from_epoch_now();
    let logins = setup(idms, ct).await;
    enable(idms, &logins, SERVICE, [SAM], ct).await;
    let client_id = register(idms, ct).await;
    let other = connect(idms, &logins.sam, &client_id, ct).await;

    for use_refresh_token in [false, true] {
        let tokens = connect(idms, &logins.sam, &client_id, ct).await;
        let token = if use_refresh_token {
            tokens.refresh_token.clone().unwrap()
        } else {
            tokens.access_token.clone()
        };
        let request = TokenRevokeRequest {
            token,
            token_type_hint: None,
            client_post_auth: ClientPostAuth::default(),
        };
        let mut tx = idms.proxy_write(ct).await.unwrap();
        tx.oauth2_token_revoke(&request, ct).unwrap();
        tx.commit().unwrap();
        assert!(!is_active(idms, &tokens, ct).await);
        assert!(refresh(idms, &client_id, &tokens, ct).await.is_err());
        assert!(is_active(idms, &other, ct).await);
    }

    let session = PartialValue::Refer(logins.sam.session_id);
    let logout = Modify::Removed(Attribute::UserAuthTokenSession, session);
    modify(idms, SAM, logout, ct).await;
    assert!(!is_active(idms, &other, ct).await);
    assert!(refresh(idms, &client_id, &other, ct).await.is_err());
}

#[idm_test(oauth2_dcr_test_fixture = true)]
async fn refresh_outlives_the_registration(idms: &IdmServer, _delayed: &mut IdmServerDelayed) {
    let ct = duration_from_epoch_now();
    let logins = setup(idms, ct).await;
    enable(idms, &logins, SERVICE, [SAM], ct).await;
    let (a, b) = (register(idms, ct).await, register(idms, ct).await);
    let pkce = PkceS256Secret::default();
    let first = connect(idms, &logins.sam, &a, ct).await;
    let authorised_at = list(idms, &logins.admin, None, false, None, 10, ct)
        .await
        .grants
        .first()
        .unwrap()
        .authorised_at;

    let later = ct + 15 * HOUR;
    let second = refresh(idms, &a, &first, later).await.unwrap();
    let after_window = ct + 25 * HOUR;
    assert!(matches!(
        refresh(idms, &b, &second, after_window).await,
        Err(Oauth2Error::InvalidGrant)
    ));
    let third = refresh(idms, &a, &second, after_window).await.unwrap();
    assert!(is_active(idms, &third, after_window).await);
    let grants = list(idms, &logins.admin, None, false, None, 10, after_window)
        .await
        .grants;
    let grant = grants.first().unwrap();
    assert_eq!(grant.authorised_at, authorised_at);
    assert_eq!(grant.issued_at, after_window.as_secs() as i64);

    // The registration can't start anything new.
    let request = authorisation(&a, "read", &pkce);
    assert!(matches!(
        authorise(idms, &logins.sam, &request, after_window).await,
        Err(Oauth2Error::InvalidClientId)
    ));

    // An earlier refresh token ends the grant, even after its lifetime was reduced.
    modify(
        idms,
        SERVICE,
        Modify::Present(Attribute::OAuth2RefreshTokenExpiry, Value::Uint32(7200)),
        after_window,
    )
    .await;
    // The time for replaced tokens is only for the client itself.
    modify(
        idms,
        SERVICE,
        Modify::Present(Attribute::OAuth2RefreshTokenReuse, Value::Uint32(86400)),
        after_window,
    )
    .await;
    let third = refresh(idms, &a, &third, after_window).await.unwrap();
    let person = idms
        .proxy_read()
        .await
        .unwrap()
        .qs_read
        .internal_search_uuid(SAM)
        .unwrap();
    assert!(person
        .get_ava_as_oauth2session_map(Attribute::OAuth2Session)
        .unwrap()
        .values()
        .all(|session| session.current_refresh.is_none()));
    let soon = after_window + Duration::from_secs(60);
    let fourth = refresh(idms, &a, &third, soon).await.unwrap();
    assert!(matches!(
        refresh(idms, &a, &third, soon).await,
        Err(Oauth2Error::InvalidGrant)
    ));
    assert!(!is_active(idms, &fourth, soon).await);
    assert!(refresh(idms, &a, &fourth, soon).await.is_err());
}

#[idm_test(oauth2_dcr_test_fixture = true)]
async fn eligibility_is_an_additional_check(idms: &IdmServer, _delayed: &mut IdmServerDelayed) {
    let ct = duration_from_epoch_now();
    let logins = setup(idms, ct).await;
    let generation = enable(idms, &logins, SERVICE, [], ct).await;
    let client_id = register(idms, ct).await;
    let pkce = PkceS256Secret::default();
    let request = authorisation(&client_id, "read", &pkce);
    modify(idms, STAFF, join(SAM), ct).await;

    // Directly listed, and in a listed group.
    for (eligible, expected) in [
        (vec![], false),
        (vec![SAM], true),
        (vec![STAFF], true),
        (vec![SAM, STAFF], true),
    ] {
        if !eligible.is_empty() {
            change_eligible(idms, &logins, generation, eligible.clone(), [], ct).await;
        }
        let response = authorise(idms, &logins.sam, &request, ct).await;
        assert_eq!(response.is_ok(), expected, "{eligible:?}");
        if !expected {
            assert!(matches!(response, Err(Oauth2Error::AccessDenied)));
        }
        assert!(authorise(idms, &logins.robin, &request, ct).await.is_err());
        if !eligible.is_empty() {
            change_eligible(idms, &logins, generation, [], eligible, ct).await;
        }
    }
    // The last entry was removed, so nobody qualifies.
    assert!(authorise(idms, &logins.sam, &request, ct).await.is_err());

    // It doesn't replace the scope that the resource server requires.
    change_eligible(idms, &logins, generation, [SAM], [], ct).await;
    modify(
        idms,
        SERVICE,
        Modify::Removed(
            Attribute::OAuth2RsScopeMap,
            PartialValue::Refer(UUID_IDM_ALL_ACCOUNTS),
        ),
        ct,
    )
    .await;
    assert!(matches!(
        authorise(idms, &logins.sam, &request, ct).await,
        Err(Oauth2Error::AccessDenied)
    ));
}

/// Aborted directory changes stay silent; committed changes revoke grants and wake SCIM.
#[qs_test(oauth2_dcr_test_fixture = true)]
async fn eligibility_revocation_commits_with_outbound_wake(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let idms = replica(server).await;
    let logins = setup(&idms, ct).await;
    enable(&idms, &logins, SERVICE, [STAFF], ct).await;
    modify(&idms, STAFF, join(SAM), ct).await;
    let client_id = register(&idms, ct).await;
    let tokens = connect(&idms, &logins.sam, &client_id, ct).await;
    let wake = server.scim_outbound_wake();
    // Consume the coalesced notifications from fixture construction and approval.
    tokio::time::timeout(Duration::from_millis(50), wake.notified())
        .await
        .unwrap();

    let removal = ModifyList::new_list(vec![leave(SAM)]);
    let mut tx = idms.proxy_write(ct).await.unwrap();
    tx.qs_write.internal_modify_uuid(STAFF, &removal).unwrap();
    drop(tx);
    assert!(
        tokio::time::timeout(Duration::from_millis(10), wake.notified())
            .await
            .is_err()
    );
    assert!(is_active(&idms, &tokens, ct).await);

    let mut tx = idms.proxy_write(ct).await.unwrap();
    tx.qs_write.internal_modify_uuid(STAFF, &removal).unwrap();
    // Uncommitted membership changes cannot wake an observer.
    assert!(
        tokio::time::timeout(Duration::from_millis(10), wake.notified())
            .await
            .is_err()
    );
    tx.commit().unwrap();
    tokio::time::timeout(Duration::from_millis(50), wake.notified())
        .await
        .unwrap();
    // A fresh outer IDM reader sees the revoked grant after the notification.
    // This also requires all directory/cache transaction tickets to be released.
    assert!(
        !tokio::time::timeout(Duration::from_secs(1), is_active(&idms, &tokens, ct))
            .await
            .unwrap()
    );
}

/// Each kind of membership counts alone, and only losing the last one ends the grants.
#[idm_test(oauth2_dcr_test_fixture = true)]
async fn losing_the_last_path_is_permanent(idms: &IdmServer, _delayed: &mut IdmServerDelayed) {
    let ct = duration_from_epoch_now();
    let logins = setup(idms, ct).await;
    let generation = enable(idms, &logins, SERVICE, [STAFF, ROBIN], ct).await;
    let client_id = register(idms, ct).await;
    let pkce = PkceS256Secret::default();
    let robin = connect(idms, &logins.robin, &client_id, ct).await;
    let manual = connect_manually(idms, &logins.sam, ct).await;

    let describe = |text: &str| {
        Modify::Set(
            Attribute::Description,
            crate::valueset::ValueSetUtf8::new(text.to_string()),
        )
    };
    modify(idms, STAFF, join(NESTED), ct).await;
    modify(idms, STAFF, join(DYNAMIC), ct).await;
    let paths = [
        (NESTED, join(SAM), leave(SAM)),
        (SAM, describe("contractor"), describe("employee")),
    ];
    for (target, gain, lose) in paths {
        modify(idms, target, gain.clone(), ct).await;
        let tokens = connect(idms, &logins.sam, &client_id, ct).await;
        let code = approve(idms, &logins.sam, &client_id, "read", &pkce, ct).await;

        // Another path keeps the grant.
        change_eligible(idms, &logins, generation, [SAM], [], ct).await;
        modify(idms, target, lose.clone(), ct).await;
        assert!(is_active(idms, &tokens, ct).await);
        modify(idms, target, gain.clone(), ct).await;
        change_eligible(idms, &logins, generation, [], [SAM], ct).await;
        assert!(is_active(idms, &tokens, ct).await);

        modify(idms, target, lose.clone(), ct).await;
        assert!(!is_active(idms, &tokens, ct).await);
        // Regaining it needs a new approval, including for the code that was in flight.
        modify(idms, target, gain, ct).await;
        assert!(!is_active(idms, &tokens, ct).await);
        assert!(refresh(idms, &client_id, &tokens, ct).await.is_err());
        assert!(token(idms, &client_id, code_grant(&code, &pkce), ct)
            .await
            .is_err());
        let fresh = connect(idms, &logins.sam, &client_id, ct).await;
        assert!(is_active(idms, &fresh, ct).await);
        modify(idms, target, lose, ct).await;
        assert!(!is_active(idms, &fresh, ct).await);
    }
    assert!(is_active(idms, &robin, ct).await && is_active(idms, &manual, ct).await);

    // Another group with the same name isn't the one that was listed.
    modify(idms, STAFF, join(SAM), ct).await;
    let tokens = connect(idms, &logins.sam, &client_id, ct).await;
    let mut tx = idms.proxy_write(ct).await.unwrap();
    tx.qs_write.internal_delete_uuid(STAFF).unwrap();
    let mut replacement = group(Uuid::new_v4(), "staff");
    replacement.add_ava(Attribute::Member, Value::ReferN(SAM));
    tx.qs_write.internal_create(vec![replacement]).unwrap();
    tx.commit().unwrap();
    assert!(!is_active(idms, &tokens, ct).await);
    let request = authorisation(&client_id, "read", &pkce);
    assert!(authorise(idms, &logins.sam, &request, ct).await.is_err());

    // Nor does restoring a person from the recycle bin restore their grants.
    let mut tx = idms.proxy_write(ct).await.unwrap();
    tx.qs_write.internal_delete_uuid(ROBIN).unwrap();
    tx.commit().unwrap();
    assert!(!is_active(idms, &robin, ct).await);
    let mut tx = idms.proxy_write(ct).await.unwrap();
    let revive = ReviveRecycledEvent::from_parts(
        Identity::from_internal(),
        &filter_all!(f_eq(Attribute::Uuid, PartialValue::Uuid(ROBIN))),
        &tx.qs_write,
    )
    .unwrap();
    tx.qs_write.revive_recycled(&revive).unwrap();
    tx.commit().unwrap();
    change_eligible(idms, &logins, generation, [ROBIN], [], ct).await;
    assert!(!is_active(idms, &robin, ct).await);
}

#[idm_test(oauth2_dcr_test_fixture = true)]
async fn disabling_starts_over(idms: &IdmServer, _delayed: &mut IdmServerDelayed) {
    let ct = duration_from_epoch_now();
    let logins = setup(idms, ct).await;
    let generation = enable(idms, &logins, SERVICE, [SAM], ct).await;
    let other_generation = enable(idms, &logins, OTHER, [SAM], ct).await;
    let client_id = register(idms, ct).await;
    let other_id = register_with(idms, "other", &metadata(), ct)
        .await
        .unwrap()
        .client_id;
    let pkce = PkceS256Secret::default();
    let tokens = connect(idms, &logins.sam, &client_id, ct).await;
    let other = connect(idms, &logins.sam, &other_id, ct).await;
    let manual = connect_manually(idms, &logins.sam, ct).await;
    let request = authorisation(&client_id, "read", &pkce);
    let consent = consent_token(authorise(idms, &logins.sam, &request, ct).await);
    let code = approve(idms, &logins.sam, &client_id, "read", &pkce, ct).await;

    let disable = |generation| Command::Disable { generation };
    assert!(matches!(
        mutate(idms, &logins.admin, SERVICE, disable(other_generation), ct).await,
        Err(OperationError::InvalidState)
    ));
    let Ok(Reply::Revoked { grants: 2, .. }) =
        mutate(idms, &logins.admin, SERVICE, disable(generation), ct).await
    else {
        panic!("Expected the grant and the pending approval to end");
    };

    let check_ended = async || {
        assert!(authorise(idms, &logins.sam, &request, ct).await.is_err());
        assert!(permit(idms, &logins.sam, &consent, ct).await.is_err());
        assert!(token(idms, &client_id, code_grant(&code, &pkce), ct)
            .await
            .is_err());
        assert!(refresh(idms, &client_id, &tokens, ct).await.is_err());
        assert!(!is_active(idms, &tokens, ct).await);
    };
    check_ended().await;
    assert_eq!(
        register_with(idms, "service", &metadata(), ct).await.err(),
        Some(RegistrationError::Unavailable)
    );
    assert!(is_active(idms, &manual, ct).await && is_active(idms, &other, ct).await);
    assert!(refresh(idms, "service", &manual, ct).await.is_ok());

    // Restoring the old policy doesn't enable it.
    let mut tx = idms.proxy_write(ct).await.unwrap();
    let revive = ReviveRecycledEvent::from_parts(
        Identity::from_internal(),
        &filter_all!(f_eq(Attribute::Uuid, PartialValue::Uuid(generation))),
        &tx.qs_write,
    )
    .unwrap();
    tx.qs_write.revive_recycled(&revive).unwrap();
    tx.commit().unwrap();
    check_ended().await;
    mutate(idms, &logins.admin, SERVICE, disable(generation), ct)
        .await
        .unwrap();

    let next = enable(idms, &logins, SERVICE, [SAM], ct).await;
    assert_ne!(next, generation);
    check_ended().await;
    let client_id = register(idms, ct).await;
    let tokens = connect(idms, &logins.sam, &client_id, ct).await;
    assert!(is_active(idms, &tokens, ct).await);

    // Deleting the resource server takes its policy with it.
    let mut tx = idms.proxy_write(ct).await.unwrap();
    tx.qs_write.internal_delete_uuid(SERVICE).unwrap();
    tx.commit().unwrap();
    assert!(authorise(
        idms,
        &logins.sam,
        &authorisation(&client_id, "read", &pkce),
        ct
    )
    .await
    .is_err());
    assert!(is_active(idms, &other, ct).await);
}

#[idm_test(oauth2_dcr_test_fixture = true)]
async fn keys_rotate_and_can_be_revoked(idms: &IdmServer, _delayed: &mut IdmServerDelayed) {
    let ct = duration_from_epoch_now();
    let logins = setup(idms, ct).await;
    let generation = enable(idms, &logins, SERVICE, [SAM], ct).await;
    let pkce = PkceS256Secret::default();
    let old = register(idms, ct).await;
    let old_tokens = connect(idms, &logins.sam, &old, ct).await;
    let old_key = status(idms, &logins, ct)
        .await
        .policy
        .unwrap()
        .keys
        .first()
        .unwrap()
        .id
        .clone();

    let rotate = |at: Duration| Command::RotateKey {
        generation,
        at: at.as_secs(),
    };
    assert!(mutate(idms, &logins.admin, SERVICE, rotate(ct), ct)
        .await
        .is_err());
    let cutover = ct + HOUR;
    mutate(idms, &logins.admin, SERVICE, rotate(cutover), ct)
        .await
        .unwrap();
    // One at a time.
    assert!(matches!(
        mutate(idms, &logins.admin, SERVICE, rotate(cutover + HOUR), ct).await,
        Err(OperationError::InvalidState)
    ));

    // Before the cutover, retiring changes nothing.
    let retire = || Command::RetireReplacedKeys { generation };
    mutate(idms, &logins.admin, SERVICE, retire(), ct)
        .await
        .unwrap();
    let statuses = |status: Status| -> BTreeMap<String, String> {
        status
            .policy
            .unwrap()
            .keys
            .into_iter()
            .map(|key| (key.id, key.status))
            .collect()
    };
    let before = statuses(status(idms, &logins, ct).await);
    assert_eq!(before.len(), 2);
    assert!(before.values().all(|status| status == "valid"));

    let after = cutover + Duration::from_secs(1);
    mutate(idms, &logins.admin, SERVICE, retire(), after)
        .await
        .unwrap();
    let keys = statuses(status(idms, &logins, after).await);
    assert_eq!(keys.len(), 2);
    assert_eq!(keys.get(&old_key).map(String::as_str), Some("retained"));

    // Both keys verify, and the old grant is unaffected.
    let new = register(idms, after).await;
    let new_tokens = connect(idms, &logins.sam, &new, after).await;
    let request = authorisation(&old, "read", &pkce);
    assert!(authorise(idms, &logins.sam, &request, after).await.is_ok());
    let old_tokens = refresh(idms, &old, &old_tokens, after).await.unwrap();

    // Changing something else doesn't add keys.
    change_eligible(idms, &logins, generation, [ROBIN], [], after).await;
    assert_eq!(statuses(status(idms, &logins, after).await), keys);

    let revoke = |key: &str| Command::RevokeKey {
        generation,
        key: key.to_string(),
    };
    assert!(matches!(
        mutate(idms, &logins.admin, SERVICE, revoke("000000000000"), after).await,
        Err(OperationError::NoMatchingEntries)
    ));
    let Ok(Reply::Revoked { grants: 1, .. }) =
        mutate(idms, &logins.admin, SERVICE, revoke(&old_key), after).await
    else {
        panic!("Expected one grant to end");
    };
    assert!(authorise(idms, &logins.sam, &request, after).await.is_err());
    assert!(refresh(idms, &old, &old_tokens, after).await.is_err());
    assert!(!is_active(idms, &old_tokens, after).await);
    assert!(is_active(idms, &new_tokens, after).await);

    // The key stays blocked when nothing remembers it any more.
    let trimmed = after + Duration::from_secs(CHANGELOG_MAX_AGE * 2);
    change_eligible(idms, &logins, generation, [], [ROBIN], trimmed).await;
    change_eligible(
        idms,
        &logins,
        generation,
        [ROBIN],
        [],
        trimmed + Duration::from_secs(1),
    )
    .await;
    let mut tx = idms.proxy_read().await.unwrap();
    assert!(!key_is_trusted(&tx.qs_read, generation, &old_key).unwrap());
    assert!(Client::resolve(&mut tx.qs_read, &old, trimmed, false)
        .unwrap()
        .is_none());
    assert!(Client::resolve(&mut tx.qs_read, &new, trimmed, false)
        .unwrap()
        .is_some());
}

#[idm_test(oauth2_dcr_test_fixture = true)]
async fn administration_needs_authority(idms: &IdmServer, _delayed: &mut IdmServerDelayed) {
    let ct = duration_from_epoch_now();
    let logins = setup(idms, ct).await;
    let generation = enable(idms, &logins, SERVICE, [SAM], ct).await;
    let commands = || {
        [
            Command::Enable {
                allowed_profiles: kanidm_proto::oauth2_registration::default_allowed_profiles(),
                scopes: scopes("read"),
                eligible: set([ROBIN]),
            },
            Command::SetScopes {
                generation,
                revision: None,
                scopes: scopes("write"),
            },
            Command::UpdateEligible {
                generation,
                revision: None,
                add: set([ROBIN]),
                remove: set([]),
            },
            Command::RotateKey {
                generation,
                at: (ct + HOUR).as_secs(),
            },
            Command::RetireReplacedKeys { generation },
            Command::Disable { generation },
            Command::IssueIntrospectionCredential,
        ]
    };
    let before = format!("{:?}", status(idms, &logins, ct).await);
    for command in commands() {
        assert!(mutate(idms, &logins.robin, SERVICE, command, ct)
            .await
            .is_err());
    }
    // An administrator needs to have reauthenticated.
    let read_only = ident(idms, &logins.admin, ct)
        .await
        .project_with_scope(AccessScope::ReadOnly);
    for command in commands() {
        let mut tx = idms.proxy_write(ct).await.unwrap();
        assert!(matches!(
            tx.oauth2_registration_mutate(&read_only, SERVICE, command, ct),
            Err(OperationError::AccessDenied)
        ));
    }
    assert!(query(idms, &logins.robin, &Query::Status, ct)
        .await
        .is_err());

    // Requests that are out of date, or that name something that can't qualify.
    let stale = Command::SetScopes {
        generation: Uuid::new_v4(),
        revision: None,
        scopes: scopes("write"),
    };
    assert!(matches!(
        mutate(idms, &logins.admin, SERVICE, stale, ct).await,
        Err(OperationError::InvalidState)
    ));
    for (add, expected) in [
        (OTHER, OperationError::InvalidValueState),
        (Uuid::new_v4(), OperationError::AccessDenied),
    ] {
        let command = Command::UpdateEligible {
            generation,
            revision: None,
            add: set([add]),
            remove: set([]),
        };
        assert_eq!(
            mutate(idms, &logins.admin, SERVICE, command, ct)
                .await
                .err(),
            Some(expected)
        );
    }
    assert_eq!(format!("{:?}", status(idms, &logins, ct).await), before);

    // Direct writes would avoid these checks, so nobody can make them.
    let admin = ident(idms, &logins.admin, ct).await;
    let filter = filter!(f_eq(Attribute::Uuid, PartialValue::Uuid(generation)));
    let mut tx = idms.proxy_write(ct).await.unwrap();
    let change = ModifyEvent::new_impersonate_identity(
        admin.clone(),
        filter.clone(),
        ModifyList::new_append(Attribute::from(ELIGIBLE), Value::ReferN(ROBIN)),
    );
    assert!(tx.qs_write.modify(&change).is_err());
    let delete = DeleteEvent::new_impersonate_identity(admin.clone(), filter);
    assert!(tx.qs_write.delete(&delete).is_err());
    let policy = tx.qs_write.internal_search_uuid(generation).unwrap();
    assert!(matches!(
        tx.qs_write
            .guard_oauth2_policies(&admin, std::iter::once(policy.as_ref())),
        Err(OperationError::AccessDenied)
    ));
    let mut manual = resource_server(OTHER, "other");
    manual.add_ava(
        Attribute::from(oauth2_dcr::KEY_ACTION_RETAIN),
        Value::Bool(true),
    );
    assert!(matches!(
        tx.qs_write
            .guard_oauth2_policies(&admin, std::iter::once(&manual)),
        Err(OperationError::AccessDenied)
    ));
    drop(tx);

    // Fewer scopes block a grant that has more, without ending it.
    let client_id = register(idms, ct).await;
    let tokens = connect(idms, &logins.sam, &client_id, ct).await;
    let limit = |names| Command::SetScopes {
        generation,
        revision: None,
        scopes: scopes(names),
    };
    mutate(idms, &logins.admin, SERVICE, limit("openid"), ct)
        .await
        .unwrap();
    assert!(!is_active(idms, &tokens, ct).await);
    let page = list(idms, &logins.admin, None, true, None, 10, ct).await;
    assert_eq!(page.grants.first().unwrap().state, GrantState::Blocked);
    assert!(page.registrations.first().unwrap().can_revoke);

    // Say that there is more, without naming what the caller can't see.
    change_eligible(idms, &logins, generation, [STAFF], [], ct).await;
    modify(idms, UUID_IDM_GROUP_ADMINS, leave(ADMIN), ct).await;
    let policy = status(idms, &logins, ct).await.policy.unwrap();
    assert_eq!(policy.eligible, set([SAM]));
    assert!(policy.eligible_hidden);
}

#[idm_test(oauth2_dcr_test_fixture = true)]
async fn policy_changes_need_the_reviewed_settings(
    idms: &IdmServer,
    _delayed: &mut IdmServerDelayed,
) {
    let ct = duration_from_epoch_now();
    let logins = setup(idms, ct).await;
    let generation = enable(idms, &logins, SERVICE, [SAM], ct).await;
    let limit = |revision, names| Command::SetScopes {
        generation,
        revision,
        scopes: scopes(names),
    };
    let allow = |revision, add: &[Uuid], remove: &[Uuid]| Command::UpdateEligible {
        generation,
        revision,
        add: set(add.iter().copied()),
        remove: set(remove.iter().copied()),
    };
    let current = || async { status(idms, &logins, ct).await.policy.unwrap() };
    let apply = |command| mutate(idms, &logins.admin, SERVICE, command, ct);

    // Nothing changes by only looking, and the keys are something else.
    let first = current().await;
    assert!(first.revision.is_some());
    assert_eq!(current().await.revision, first.revision);
    let at = (ct + HOUR).as_secs();
    apply(Command::RotateKey { generation, at }).await.unwrap();
    assert_eq!(current().await.revision, first.revision);

    apply(limit(first.revision, "openid read")).await.unwrap();
    let second = current().await;
    assert_ne!(second.revision, first.revision);
    apply(allow(second.revision, &[ROBIN], &[])).await.unwrap();
    let third = current().await;
    assert_ne!(third.revision, second.revision);
    assert_eq!(third.eligible, set([SAM, ROBIN]));

    // Neither change can be made with what somebody saw before, whatever has changed since.
    let before = format!("{third:?}");
    for revision in [first.revision, second.revision, Some(Uuid::new_v4())] {
        for command in [
            limit(revision, "write"),
            allow(revision, &[STAFF], &[]),
            allow(revision, &[], &[SAM]),
        ] {
            assert_eq!(
                apply(command).await.err(),
                Some(OperationError::InvalidState)
            );
        }
    }
    assert_eq!(format!("{:?}", current().await), before);

    // The right to change this comes first, and doesn't depend on knowing the revision.
    assert_eq!(
        mutate(
            idms,
            &logins.robin,
            SERVICE,
            limit(Some(Uuid::new_v4()), "write"),
            ct
        )
        .await
        .err(),
        mutate(
            idms,
            &logins.robin,
            SERVICE,
            limit(third.revision, "write"),
            ct
        )
        .await
        .err(),
    );
    assert_eq!(format!("{:?}", current().await), before);

    // Earlier clients send none.
    apply(limit(None, "read")).await.unwrap();
    apply(allow(None, &[STAFF], &[ROBIN])).await.unwrap();
    let fourth = current().await;
    assert_eq!(fourth.scopes, scopes("read"));
    assert_eq!(fourth.eligible, set([SAM, STAFF]));

    // Someone that the caller can't see doesn't show in the revision, except that they exist.
    modify(idms, UUID_IDM_GROUP_ADMINS, leave(ADMIN), ct).await;
    let hidden = current().await;
    assert!(hidden.eligible_hidden && hidden.eligible == set([SAM]));
    assert_ne!(hidden.revision, fourth.revision);
    let other = Modify::Present(Attribute::from(ELIGIBLE), Value::ReferN(UUID_IDM_ADMINS));
    modify(idms, generation, other, ct).await;
    let still_hidden = current().await;
    assert_eq!(still_hidden.eligible, hidden.eligible);
    assert_eq!(still_hidden.revision, hidden.revision);
    apply(limit(hidden.revision, "openid")).await.unwrap();
}

/// The revision depends on the content, so that a replica only accepts what it has itself.
#[qs_pair_test(oauth2_dcr_test_fixture = true)]
async fn policy_revisions_follow_replication(server_a: &QueryServer, server_b: &QueryServer) {
    let ct = duration_from_epoch_now();
    let (a, b, logins) = replicas(server_a, server_b, ct).await;
    let generation = enable(&a, &logins, SERVICE, [SAM], ct).await;
    replicate(&a, &b, ct).await;
    let logins = &logins;
    let revision = |server, ct| async move {
        status(server, logins, ct)
            .await
            .policy
            .unwrap()
            .revision
            .unwrap()
    };
    let limit = |revision, names| Command::SetScopes {
        generation,
        revision: Some(revision),
        scopes: scopes(names),
    };
    let first = revision(&a, ct).await;
    assert_eq!(revision(&b, ct).await, first);

    // Both change a different part before they converge. The later change is on B.
    let ct = ct + Duration::from_secs(5);
    mutate(&a, &logins.admin, SERVICE, limit(first, "openid"), ct)
        .await
        .unwrap();
    let on_a = revision(&a, ct).await;
    // B doesn't have what was reviewed on A yet.
    assert_eq!(
        mutate(&b, &logins.admin, SERVICE, limit(on_a, "write"), ct)
            .await
            .err(),
        Some(OperationError::InvalidState)
    );
    assert_eq!(revision(&b, ct).await, first);
    let ct = ct + Duration::from_secs(5);
    change_eligible(&b, logins, generation, [ROBIN], [], ct).await;
    let on_b = revision(&b, ct).await;

    replicate(&a, &b, ct).await;
    replicate(&b, &a, ct).await;
    let merged = revision(&a, ct).await;
    assert_eq!(revision(&b, ct).await, merged);
    // The last change of the entry on B is still its own, but the scopes are other ones.
    for server in [&a, &b] {
        for old in [first, on_a, on_b] {
            assert_eq!(
                mutate(server, &logins.admin, SERVICE, limit(old, "write"), ct)
                    .await
                    .err(),
                Some(OperationError::InvalidState)
            );
        }
        assert_eq!(revision(server, ct).await, merged);
    }
    mutate(&b, &logins.admin, SERVICE, limit(merged, "write"), ct)
        .await
        .unwrap();
}

#[idm_test(oauth2_dcr_test_fixture = true)]
async fn grants_can_be_reviewed_and_revoked(idms: &IdmServer, _delayed: &mut IdmServerDelayed) {
    let ct = duration_from_epoch_now();
    let logins = setup(idms, ct).await;
    let admin = ident(idms, &logins.admin, ct).await;
    assert!(
        idms.proxy_read()
            .await
            .unwrap()
            .qs_read
            .administration_access(&admin)
            .unwrap()
            .dynamic_registration_available
    );
    enable(idms, &logins, SERVICE, [SAM, ROBIN], ct).await;
    let (a, b) = (register(idms, ct).await, register(idms, ct).await);
    let a_id = registration_of(&a);
    let sam_a = connect(idms, &logins.sam, &a, ct).await;
    let sam_a_again = connect(idms, &logins.sam, &a, ct).await;
    let robin_a = connect(idms, &logins.robin, &a, ct).await;
    let sam_b = connect(idms, &logins.sam, &b, ct).await;
    let manual = connect_manually(idms, &logins.sam, ct).await;

    // Counts cover every page.
    let first = list(idms, &logins.admin, Some(a_id), false, None, 2, ct).await;
    assert_eq!(first.grants.len(), 2);
    let summary = first.registrations.first().unwrap();
    assert_eq!((summary.people, summary.grants), (2, 3));
    assert!(summary.can_revoke);
    let second = list(idms, &logins.admin, Some(a_id), false, first.next, 2, ct).await;
    assert_eq!(second.grants.len(), 1);
    assert_eq!(second.registrations, first.registrations);
    assert!(second.next.is_none() && !second.partial);
    let reviewed: BTreeSet<Uuid> = first
        .grants
        .iter()
        .chain(&second.grants)
        .map(|grant| grant.grant)
        .collect();
    assert_eq!(reviewed.len(), 3);
    let all = list(idms, &logins.admin, None, false, None, 10, ct).await;
    assert_eq!((all.grants.len(), all.registrations.len()), (4, 2));
    let json = serde_json::to_string(&all).unwrap();
    assert!(!json.contains(PREFIX) && !json.contains("callback"));

    // Someone who only administers resource servers can't see the people, nor end their grants.
    modify(idms, UUID_IDM_PEOPLE_ADMINS, leave(ADMIN), ct).await;
    let hidden = list(idms, &logins.admin, None, true, None, 10, ct).await;
    assert!(hidden.partial && hidden.grants.is_empty() && hidden.registrations.is_empty());
    let revoke = |reviewed: &BTreeSet<Uuid>| Command::RevokeRegistration {
        registration: a_id,
        reviewed: reviewed.clone(),
    };
    assert!(matches!(
        mutate(idms, &logins.admin, SERVICE, revoke(&reviewed), ct).await,
        Err(OperationError::AccessDenied)
    ));
    assert!(is_active(idms, &sam_a, ct).await && is_active(idms, &robin_a, ct).await);
    modify(idms, UUID_IDM_PEOPLE_PII_READ, join(ADMIN), ct).await;
    let read_only_access = list(idms, &logins.admin, Some(a_id), false, None, 2, ct).await;
    let summary = read_only_access.registrations.first().unwrap();
    assert_eq!((summary.people, summary.grants), (2, 3));
    assert!(!summary.can_revoke);
    assert!(matches!(
        mutate(idms, &logins.admin, SERVICE, revoke(&reviewed), ct).await,
        Err(OperationError::AccessDenied)
    ));
    assert!(is_active(idms, &sam_a, ct).await && is_active(idms, &robin_a, ct).await);
    modify(idms, UUID_IDM_PEOPLE_PII_READ, leave(ADMIN), ct).await;
    modify(idms, UUID_IDM_PEOPLE_ADMINS, join(ADMIN), ct).await;

    let filtered = Query::Grants {
        registration: Some(a_id),
        person: Some(SAM),
        include_inactive: false,
        after: None,
        limit: 1,
    };
    let locked = ident(idms, &logins.admin, ct)
        .await
        .project_with_scope(AccessScope::ReadOnly);
    let mut tx = idms.proxy_read().await.unwrap();
    let Reply::Grants(locked_page) = tx
        .oauth2_registration_query(&locked, SERVICE, &filtered, ct)
        .unwrap()
    else {
        panic!("Expected a grant page");
    };
    assert!(!locked_page.registrations.first().unwrap().can_revoke);
    drop(tx);

    // People see their own grants next to the manual sessions, and can end one.
    let sessions = own_sessions(idms, &logins.sam, ct).await;
    assert_eq!(sessions.len(), 4);
    assert_eq!(sessions.iter().filter(|s| s.dynamic.is_none()).count(), 1);
    let own = introspect(idms, &sam_a_again, ct).await.jti;
    let end = |person, grant| Command::RevokeGrant { person, grant };
    let robins = introspect(idms, &robin_a, ct).await.jti;
    assert!(mutate(idms, &logins.sam, SERVICE, end(ROBIN, robins), ct)
        .await
        .is_err());
    for expected in [1, 0] {
        match mutate(idms, &logins.sam, SERVICE, end(SAM, own), ct).await {
            Ok(Reply::Revoked { grants, .. }) => assert_eq!(grants, expected),
            reply => panic!("Unexpected reply {reply:?}"),
        }
    }
    // Manual sessions have their own management.
    let manual_id = introspect(idms, &manual, ct).await.jti;
    assert!(mutate(idms, &logins.sam, SERVICE, end(SAM, manual_id), ct)
        .await
        .is_err());

    // The set has changed since the review.
    assert!(matches!(
        mutate(idms, &logins.admin, SERVICE, revoke(&reviewed), ct).await,
        Err(OperationError::InvalidState)
    ));
    assert!(is_active(idms, &sam_a, ct).await && is_active(idms, &robin_a, ct).await);
    let reviewed: BTreeSet<Uuid> = reviewed.into_iter().filter(|id| *id != own).collect();
    for expected in [2, 0] {
        match mutate(idms, &logins.admin, SERVICE, revoke(&reviewed), ct).await {
            Ok(Reply::Revoked { grants, .. }) => assert_eq!(grants, expected),
            reply => panic!("Unexpected reply {reply:?}"),
        }
    }
    assert!(!is_active(idms, &sam_a, ct).await && !is_active(idms, &robin_a, ct).await);
    assert!(is_active(idms, &sam_b, ct).await && is_active(idms, &manual, ct).await);
    let history = list(idms, &logins.admin, Some(a_id), true, None, 10, ct).await;
    assert_eq!(history.grants.len(), 3);
    assert!(!history.registrations.first().unwrap().can_revoke);
    assert!(history
        .grants
        .iter()
        .all(|grant| grant.state == GrantState::Revoked && grant.revoked_at.is_some()));

    // The registration is still valid, and a repeated request doesn't include what is new.
    let fresh = connect(idms, &logins.sam, &a, ct).await;
    assert!(mutate(idms, &logins.admin, SERVICE, revoke(&reviewed), ct)
        .await
        .is_err());
    assert!(is_active(idms, &fresh, ct).await);

    // The visible filter and count remain the same when another holder's grants are hidden.
    let fresh_robin = connect(idms, &logins.robin, &a, ct).await;
    let Ok(Reply::Grants(visible)) = query(idms, &logins.admin, &filtered, ct).await else {
        panic!("Expected a grant page");
    };
    assert!(visible.registrations.first().unwrap().can_revoke);
    let mut tx = idms.proxy_write(ct).await.unwrap();
    tx.qs_write
        .internal_modify_uuid(
            UUID_IDM_ACP_PEOPLE_READ_V1,
            &ModifyList::new_purge_and_set(
                Attribute::AcpTargetScope,
                Value::JsonFilt(kanidm_proto::internal::Filter::Eq(
                    Attribute::Uuid.to_string(),
                    SAM.to_string(),
                )),
            ),
        )
        .unwrap();
    tx.commit().unwrap();
    let Ok(Reply::Grants(hidden)) = query(idms, &logins.admin, &filtered, ct).await else {
        panic!("Expected a grant page");
    };
    assert!(hidden.partial);
    let summary = hidden.registrations.first().unwrap();
    assert_eq!((summary.people, summary.grants), (1, 1));
    assert!(!summary.can_revoke);
    assert_eq!(hidden.grants[0].person, SAM);
    assert!(!serde_json::to_string(&hidden)
        .unwrap()
        .contains(&ROBIN.to_string()));
    let reviewed = set([introspect(idms, &fresh, ct).await.jti]);
    assert!(matches!(
        mutate(idms, &logins.admin, SERVICE, revoke(&reviewed), ct).await,
        Err(OperationError::AccessDenied)
    ));
    assert!(is_active(idms, &fresh, ct).await && is_active(idms, &fresh_robin, ct).await);
}

#[idm_test(oauth2_dcr_test_fixture = true)]
async fn introspection_can_require_a_credential(idms: &IdmServer, _delayed: &mut IdmServerDelayed) {
    let ct = duration_from_epoch_now();
    let logins = setup(idms, ct).await;
    enable(idms, &logins, SERVICE, [SAM], ct).await;
    let client_id = register(idms, ct).await;
    let dynamic = connect(idms, &logins.sam, &client_id, ct).await;
    let manual = connect_manually(idms, &logins.sam, ct).await;

    let introspect_as = async |credential: Option<(&str, &str)>, token: &str| {
        let auth = ClientAuthInfo {
            basic_authz: credential
                .map(|(id, secret)| general_purpose::STANDARD.encode(format!("{id}:{secret}"))),
            ..ClientAuthInfo::none()
        };
        idms.proxy_read()
            .await
            .unwrap()
            .check_oauth2_token_introspect_caller(&auth, &token.to_string().into(), ct)
    };
    let issue = async |parent| match mutate(
        idms,
        &logins.admin,
        parent,
        Command::IssueIntrospectionCredential,
        ct,
    )
    .await
    {
        Ok(Reply::IntrospectionCredential { client_id, secret }) => (client_id, secret),
        reply => panic!("Unexpected reply {reply:?}"),
    };

    // Without a requirement nothing changes, even with an unknown credential.
    for credential in [None, Some(("service", "wrong"))] {
        assert!(matches!(
            introspect_as(credential, &manual.access_token).await,
            Ok(Introspection::Response(response)) if response.active
        ));
    }

    let (id, secret) = issue(SERVICE).await;
    let (other_id, other_secret) = issue(OTHER).await;
    for tokens in [&dynamic, &manual] {
        let token = &tokens.access_token;
        assert!(matches!(
            introspect_as(Some((&id, &secret)), token).await,
            Ok(Introspection::Response(response)) if response.active
        ));
        for credential in [
            None,
            Some((id.as_str(), "wrong")),
            Some(("unknown", &secret)),
        ] {
            assert!(matches!(
                introspect_as(credential, token).await,
                Ok(Introspection::Unauthenticated)
            ));
        }
        // The credential of another resource server is valid, but says nothing about this token.
        assert!(matches!(
            introspect_as(Some((&other_id, &other_secret)), token).await,
            Ok(Introspection::Inactive)
        ));
    }
    assert!(matches!(
        introspect_as(Some((&id, &secret)), "invalid").await,
        Ok(Introspection::Inactive)
    ));
    let mut tx = idms.proxy_read().await.unwrap();
    assert_eq!(
        tx.oauth2_openid_discovery_effective("service")
            .unwrap()
            .introspection_endpoint_auth_methods_supported,
        vec![EndpointAuthMethod::ClientSecretBasic]
    );
    drop(tx);

    // A new credential replaces the old one. The grants aren't affected.
    let (_, next) = issue(SERVICE).await;
    let token = &dynamic.access_token;
    assert!(matches!(
        introspect_as(Some((&id, &secret)), token).await,
        Ok(Introspection::Unauthenticated)
    ));
    assert!(matches!(
        introspect_as(Some((&id, &next)), token).await,
        Ok(Introspection::Response(response)) if response.active
    ));

    // Removing it leaves the requirement.
    let revoke = Command::RevokeIntrospectionCredential;
    mutate(idms, &logins.admin, SERVICE, revoke, ct)
        .await
        .unwrap();
    for credential in [None, Some((id.as_str(), next.as_str()))] {
        assert!(matches!(
            introspect_as(credential, token).await,
            Ok(Introspection::Unauthenticated)
        ));
    }
    let current = status(idms, &logins, ct).await;
    assert!(current.introspection_requires_authentication);
    assert!(!current.introspection_credential_configured);
    let allow = Command::AllowAnonymousIntrospection;
    mutate(idms, &logins.admin, SERVICE, allow, ct)
        .await
        .unwrap();
    assert!(matches!(
        introspect_as(None, token).await,
        Ok(Introspection::Response(response)) if response.active
    ));
}

async fn replica(qs: &QueryServer) -> IdmServer {
    let origin = Url::parse("https://idm.example.com").unwrap();
    IdmServer::new(qs.clone(), &origin, true, duration_from_epoch_now())
        .await
        .unwrap()
        .0
}

async fn copy_all(from: &IdmServer, to: &IdmServer, ct: Duration) {
    let refresh = from
        .proxy_read()
        .await
        .unwrap()
        .qs_read
        .supplier_provide_refresh()
        .unwrap();
    let mut tx = to.proxy_write(ct).await.unwrap();
    tx.qs_write.consumer_apply_refresh(refresh).unwrap();
    tx.commit().unwrap();
}

/// Explicit recovery arrangement only for synthetic replication tests whose
/// subject is serving after reconciliation. Raw full replacement stays held.
async fn recover_synthetic_fixture(idms: &IdmServer, ct: Duration) {
    let mut tx = idms.proxy_write(ct).await.unwrap();
    reset_after_import(&mut tx.qs_write).unwrap();
    tx.commit().unwrap();
}

async fn replicate(from: &IdmServer, to: &IdmServer, ct: Duration) {
    let mut tx = to.proxy_write(ct).await.unwrap();
    let state = tx.qs_write.consumer_get_state().unwrap();
    let changes = from
        .proxy_read()
        .await
        .unwrap()
        .qs_read
        .supplier_provide_changes(state)
        .unwrap();
    assert!(matches!(
        tx.qs_write.consumer_apply_changes(changes).unwrap(),
        ConsumerState::Ok
    ));
    tx.commit().unwrap();
}

/// Two replicas with the production schema and an explicitly reconciled synthetic import.
async fn replicas(
    server_a: &QueryServer,
    server_b: &QueryServer,
    ct: Duration,
) -> (IdmServer, IdmServer, Logins) {
    let (a, b) = (replica(server_a).await, replica(server_b).await);
    let logins = setup(&a, ct).await;
    copy_all(&a, &b, ct).await;
    recover_synthetic_fixture(&b, ct).await;
    (a, b, logins)
}

async fn stored_session(idms: &IdmServer, grant: Uuid) -> OAuth2Session {
    idms.proxy_read()
        .await
        .unwrap()
        .qs_read
        .internal_search_uuid(SAM)
        .unwrap()
        .get_ava_as_oauth2session_map(Attribute::OAuth2Session)
        .unwrap()
        .get(&grant)
        .unwrap()
        .clone()
}

/// Availability control for the manual client on the same resource server.
/// Pause replication after initial setup. Neither transaction contacts its peer.
#[qs_pair_test(oauth2_dcr_test_fixture = true)]
async fn manual_client_changes_replicas(server_a: &QueryServer, server_b: &QueryServer) {
    let ct = duration_from_epoch_now();
    let (a, b, logins) = replicas(server_a, server_b, ct).await;
    enable(&a, &logins, SERVICE, [SAM], ct).await;
    replicate(&a, &b, ct).await;
    let grant = manual_code(&a, &logins.sam, ct).await;
    let first = token(&b, "service", grant, ct).await.unwrap();
    let first_info = introspect(&a, &first, ct).await;
    // Introspection allows grace. Refresh needs the session itself.
    assert!(first_info.active);
    let grant_id = first_info.jti;
    assert!(matches!(
        refresh(&a, "service", &first, ct).await,
        Err(Oauth2Error::InvalidGrant)
    ));
    replicate(&b, &a, ct).await;
    let later = ct + Duration::from_secs(2);
    let second = refresh(&a, "service", &first, later).await.unwrap();
    let session = stored_session(&a, grant_id).await;
    assert!(session.dynamic.is_none());
    assert_eq!(session.issued_at.unix_timestamp(), later.as_secs() as i64);

    // B already knows this session. A newer refresh can move back to B
    // before the update from A arrives.
    let latest = later + Duration::from_secs(2);
    let third = refresh(&b, "service", &second, latest).await.unwrap();
    replicate(&b, &a, latest).await;
    let info = introspect(&a, &third, latest).await;
    assert!(info.active);
    assert_eq!(info.jti, grant_id);
    assert_eq!(
        stored_session(&a, grant_id)
            .await
            .issued_at
            .unix_timestamp(),
        latest.as_secs() as i64
    );
    assert_eq!(
        stored_session(&a, grant_id).await,
        stored_session(&b, grant_id).await
    );
}

/// The inventory is local to the replica serving the query. A pending
/// approval on B does not establish that the client is still waiting on A.
#[qs_pair_test(oauth2_dcr_test_fixture = true)]
async fn grant_inventory_converges_after_exchange(server_a: &QueryServer, server_b: &QueryServer) {
    let ct = duration_from_epoch_now();
    let (a, b, logins) = replicas(server_a, server_b, ct).await;
    enable(&a, &logins, SERVICE, [SAM], ct).await;
    let client = register(&a, ct).await;
    let registration = Some(registration_of(&client));
    let pkce = PkceS256Secret::default();
    let code = approve(&a, &logins.sam, &client, "read", &pkce, ct).await;
    replicate(&a, &b, ct).await;
    let pending = list(&b, &logins.admin, registration, false, None, 2, ct).await;
    let [grant] = pending.grants.as_slice() else {
        panic!("expected one pending grant")
    };
    assert_eq!(grant.state, GrantState::Pending);

    // B knows everything about the approval but cannot consume it. InvalidGrant
    // commits, so check the entire stored session as well as the response.
    let before = stored_session(&b, grant.grant).await;
    let writer = a.proxy_write(ct).await.unwrap().qs_write.get_server_uuid();
    assert_eq!(before.dynamic.as_ref().unwrap().writer, Some(writer));
    let (owner, peer) = tokio::join!(
        token(&a, &client, code_grant(&code, &pkce), ct),
        token(&b, &client, code_grant(&code, &pkce), ct),
    );
    assert!(matches!(peer, Err(Oauth2Error::InvalidGrant)));
    assert_eq!(stored_session(&b, grant.grant).await, before);

    let tokens = owner.unwrap();
    let info = introspect(&a, &tokens, ct).await;
    assert!(info.active);
    assert_eq!(info.jti, grant.grant);
    for (replica, expected) in [(&a, GrantState::Active), (&b, GrantState::Pending)] {
        let page = list(replica, &logins.admin, registration, false, None, 2, ct).await;
        assert!(
            matches!(page.grants.as_slice(), [row] if row.grant == grant.grant && row.state == expected)
        );
    }

    replicate(&a, &b, ct).await;
    let page = list(&b, &logins.admin, registration, false, None, 2, ct).await;
    assert!(
        matches!(page.grants.as_slice(), [row] if row.grant == grant.grant && row.state == GrantState::Active)
    );

    // A late delivery to B must not trigger the writer's reuse revocation.
    let active = stored_session(&b, grant.grant).await;
    assert_eq!(active.dynamic.as_ref().unwrap().writer, Some(writer));
    assert!(matches!(
        token(&b, &client, code_grant(&code, &pkce), ct).await,
        Err(Oauth2Error::InvalidGrant)
    ));
    assert_eq!(stored_session(&b, grant.grant).await, active);
    assert!(is_active(&b, &tokens, ct).await);
}

#[qs_pair_test(oauth2_dcr_test_fixture = true)]
async fn grants_work_across_replicas(server_a: &QueryServer, server_b: &QueryServer) {
    let ct = duration_from_epoch_now();
    let (a, b, logins) = replicas(server_a, server_b, ct).await;
    let generation = enable(&a, &logins, SERVICE, [SAM, STAFF], ct).await;

    // Until B has the policy and its key, it refuses.
    let client_id = register(&a, ct).await;
    let pkce = PkceS256Secret::default();
    let request = authorisation(&client_id, "read", &pkce);
    assert!(authorise(&b, &logins.sam, &request, ct).await.is_err());
    replicate(&a, &b, ct).await;

    // Register on A and authorise on B.
    let tokens = connect(&b, &logins.sam, &client_id, ct).await;
    assert!(is_active(&b, &tokens, ct).await);
    // A has no grant yet, and there is no grace period.
    assert!(!is_active(&a, &tokens, ct).await);
    assert!(refresh(&a, &client_id, &tokens, ct).await.is_err());
    replicate(&b, &a, ct).await;
    assert!(is_active(&a, &tokens, ct).await);

    // Rotate on A. B still owns this grant after the registration window closes.
    let rotate = Command::RotateKey {
        generation,
        at: (ct + HOUR).as_secs(),
    };
    mutate(&a, &logins.admin, SERVICE, rotate, ct)
        .await
        .unwrap();
    replicate(&a, &b, ct).await;
    let ct = ct + 15 * HOUR;
    let tokens = refresh(&b, &client_id, &tokens, ct).await.unwrap();
    let ct = ct + 10 * HOUR;
    let tokens = refresh(&b, &client_id, &tokens, ct).await.unwrap();
    replicate(&b, &a, ct).await;
    assert!(is_active(&a, &tokens, ct).await);
    let grant = introspect(&a, &tokens, ct).await.jti;
    let writer = b.proxy_write(ct).await.unwrap().qs_write.get_server_uuid();
    let before = stored_session(&a, grant).await;
    assert_eq!(before.dynamic.as_ref().unwrap().writer, Some(writer));
    let ct = ct + Duration::from_secs(5);
    let (peer, owner) = tokio::join!(
        refresh(&a, &client_id, &tokens, ct),
        refresh(&b, &client_id, &tokens, ct),
    );
    assert!(matches!(peer, Err(Oauth2Error::InvalidGrant)));
    assert_eq!(stored_session(&a, grant).await, before);
    let tokens = owner.unwrap();
    replicate(&b, &a, ct).await;
    assert!(is_active(&a, &tokens, ct).await);

    // Revoke on A while B refreshes. The revocation wins on both.
    let revoke = Command::RevokeGrant { person: SAM, grant };
    mutate(&a, &logins.admin, SERVICE, revoke, ct)
        .await
        .unwrap();
    let later = ct + Duration::from_secs(5);
    let refreshed = refresh(&b, &client_id, &tokens, later).await.unwrap();
    replicate(&a, &b, later).await;
    replicate(&b, &a, later).await;
    for server in [&a, &b] {
        let revoked = stored_session(server, grant).await;
        assert_eq!(revoked.dynamic.as_ref().unwrap().writer, Some(writer));
        assert!(matches!(revoked.state, SessionState::RevokedAt(_)));
        assert!(!is_active(server, &refreshed, later).await);
        assert!(refresh(server, &client_id, &refreshed, later)
            .await
            .is_err());
    }
}

/// An older draft grant has no trustworthy writer. Keep it available for cleanup.
#[idm_test(oauth2_dcr_test_fixture = true)]
async fn unowned_grants_require_new_approval(idms: &IdmServer, _delayed: &mut IdmServerDelayed) {
    let ct = duration_from_epoch_now();
    let logins = setup(idms, ct).await;
    enable(idms, &logins, SERVICE, [SAM], ct).await;
    let client = register(idms, ct).await;
    let tokens = connect(idms, &logins.sam, &client, ct).await;
    let grant = introspect(idms, &tokens, ct).await.jti;

    // Model a pre-writer V4 session. The value set only accepts a later expiry.
    let mut legacy = stored_session(idms, grant).await;
    legacy.dynamic.as_mut().unwrap().writer = None;
    legacy.state =
        SessionState::ExpiresAt(legacy.state.expires().unwrap() + Duration::from_secs(1));
    let change = Modify::Present(
        Attribute::OAuth2Session,
        Value::OAuth2Session(grant, legacy.clone()),
    );
    modify(idms, SAM, change, ct).await;

    assert!(matches!(
        refresh(idms, &client, &tokens, ct).await,
        Err(Oauth2Error::InvalidGrant)
    ));
    assert_eq!(stored_session(idms, grant).await, legacy);
    let page = list(idms, &logins.admin, None, false, None, 2, ct).await;
    assert!(matches!(page.grants.as_slice(), [row] if row.grant == grant));
    let revoke = Command::RevokeGrant { person: SAM, grant };
    mutate(idms, &logins.admin, SERVICE, revoke, ct)
        .await
        .unwrap();
    assert!(!is_active(idms, &tokens, ct).await);
}

/// A new replication identity cannot take over grants from the old one.
#[idm_test(oauth2_dcr_test_fixture = true)]
async fn changing_replica_identity_requires_new_approval(
    idms: &IdmServer,
    _delayed: &mut IdmServerDelayed,
) {
    let ct = duration_from_epoch_now();
    let logins = setup(idms, ct).await;
    enable(idms, &logins, SERVICE, [SAM], ct).await;
    let client = register(idms, ct).await;
    let tokens = connect(idms, &logins.sam, &client, ct).await;
    let grant = introspect(idms, &tokens, ct).await.jti;
    let before = stored_session(idms, grant).await;

    let mut tx = idms.proxy_write(ct).await.unwrap();
    tx.qs_write.reset_server_uuid().unwrap();
    tx.commit().unwrap();

    assert!(matches!(
        refresh(idms, &client, &tokens, ct).await,
        Err(Oauth2Error::InvalidGrant)
    ));
    assert_eq!(stored_session(idms, grant).await, before);
    let revoke = Command::RevokeGrant { person: SAM, grant };
    mutate(idms, &logins.admin, SERVICE, revoke, ct)
        .await
        .unwrap();
    assert!(!is_active(idms, &tokens, ct).await);
    let fresh = connect(idms, &logins.sam, &client, ct).await;
    assert!(is_active(idms, &fresh, ct).await);
}

/// Neither replica sees the loss alone. It only results from both changes.
#[qs_pair_test(oauth2_dcr_test_fixture = true)]
async fn a_loss_from_a_merge_is_recorded(server_a: &QueryServer, server_b: &QueryServer) {
    let ct = duration_from_epoch_now();
    let (a, b, logins) = replicas(server_a, server_b, ct).await;
    modify(&a, STAFF, join(SAM), ct).await;
    let generation = enable(&a, &logins, SERVICE, [SAM, STAFF], ct).await;
    let client_id = register(&a, ct).await;
    let tokens = connect(&a, &logins.sam, &client_id, ct).await;
    replicate(&a, &b, ct).await;

    change_eligible(&a, &logins, generation, [], [SAM], ct).await;
    modify(&b, STAFF, leave(SAM), ct).await;
    assert!(is_active(&a, &tokens, ct).await && is_active(&b, &tokens, ct).await);

    replicate(&a, &b, ct).await;
    assert!(!is_active(&b, &tokens, ct).await);
    // Restore the membership on B before A hears of any of this.
    modify(&b, STAFF, join(SAM), ct).await;
    replicate(&b, &a, ct).await;
    for server in [&a, &b] {
        assert!(!is_active(server, &tokens, ct).await);
        assert!(refresh(server, &client_id, &tokens, ct).await.is_err());
    }
    let fresh = connect(&a, &logins.sam, &client_id, ct).await;
    assert!(is_active(&a, &fresh, ct).await);
}

/// Disable on one replica during a new approval on the other. Then enable on both.
#[qs_pair_test(oauth2_dcr_test_fixture = true)]
async fn concurrent_policy_changes_fail_closed(server_a: &QueryServer, server_b: &QueryServer) {
    let ct = duration_from_epoch_now();
    let (a, b, logins) = replicas(server_a, server_b, ct).await;
    let generation = enable(&a, &logins, SERVICE, [SAM], ct).await;
    replicate(&a, &b, ct).await;
    let client_id = register(&b, ct).await;
    let manual = connect_manually(&b, &logins.sam, ct).await;

    let disable = |generation| Command::Disable { generation };
    mutate(&a, &logins.admin, SERVICE, disable(generation), ct)
        .await
        .unwrap();
    // B doesn't know yet, and changes everything about the policy later.
    let ct = ct + Duration::from_secs(5);
    let tokens = connect(&b, &logins.sam, &client_id, ct).await;
    change_eligible(&b, &logins, generation, [ROBIN], [], ct).await;
    let command = Command::SetScopes {
        generation,
        revision: None,
        scopes: scopes("read write"),
    };
    mutate(&b, &logins.admin, SERVICE, command, ct)
        .await
        .unwrap();
    replicate(&a, &b, ct).await;
    replicate(&b, &a, ct).await;
    for server in [&a, &b] {
        assert!(!is_active(server, &tokens, ct).await);
        assert_eq!(
            register_with(server, "service", &metadata(), ct)
                .await
                .err(),
            Some(RegistrationError::Unavailable)
        );
        // The resource server itself has no conflict.
        assert!(is_active(server, &manual, ct).await);
    }

    let first = enable(&a, &logins, SERVICE, [SAM], ct).await;
    let second = enable(&b, &logins, SERVICE, [ROBIN], ct).await;
    let client_id = register(&a, ct).await;
    replicate(&a, &b, ct).await;
    replicate(&b, &a, ct).await;
    let pkce = PkceS256Secret::default();
    for server in [&a, &b] {
        assert!(register_with(server, "service", &metadata(), ct)
            .await
            .is_err());
        let request = authorisation(&client_id, "read", &pkce);
        assert!(authorise(server, &logins.sam, &request, ct).await.is_err());
        assert!(is_active(server, &manual, ct).await);
        let mut tx = server.proxy_read().await.unwrap();
        let oidc = tx.oauth2_openid_discovery_effective("service").unwrap();
        assert!(oidc.registration_endpoint.is_none());
        assert_eq!(oidc.authorization_response_iss_parameter_supported, None);
        let metadata = tx.oauth2_rfc8414_metadata_effective("service").unwrap();
        assert!(metadata.registration_endpoint.is_none());
        assert_eq!(
            metadata.authorization_response_iss_parameter_supported,
            None
        );
        drop(tx);
        // The administrator can see what to disable.
        let status = status(server, &logins, ct).await;
        assert!(status.policy.is_none());
        assert_eq!(status.conflicting_generations, set([first, second]));
    }
    for generation in [first, second] {
        mutate(&a, &logins.admin, SERVICE, disable(generation), ct)
            .await
            .unwrap();
    }
    enable(&a, &logins, SERVICE, [SAM], ct).await;
    assert!(register_with(&a, "service", &metadata(), ct).await.is_ok());
}

/// A missed grant must not outlive a last-path loss followed by requalification.
#[qs_pair_test(oauth2_dcr_test_fixture = true)]
async fn eligibility_loss_before_grant_arrives(server_a: &QueryServer, server_b: &QueryServer) {
    let ct = duration_from_epoch_now();
    let (a, b, logins) = replicas(server_a, server_b, ct).await;
    modify(&a, STAFF, join(SAM), ct).await;
    enable(&a, &logins, SERVICE, [STAFF], ct).await;
    let client = register(&a, ct).await;
    replicate(&a, &b, ct).await;
    let tokens = connect(&a, &logins.sam, &client, ct).await;
    assert!(is_active(&a, &tokens, ct).await);
    let grants = list(&a, &logins.admin, None, false, None, 10, ct).await;
    let old_grant = grants.grants.first().unwrap().grant;
    assert!(list(&b, &logins.admin, None, false, None, 10, ct)
        .await
        .grants
        .is_empty());
    let lost = ct + Duration::from_secs(1);
    modify(&b, STAFF, leave(SAM), lost).await;
    let regained = lost + Duration::from_secs(1);
    modify(&b, STAFF, join(SAM), regained).await;
    replicate(&a, &b, regained).await;
    assert!(matches!(
        stored_session(&b, old_grant).await.state,
        SessionState::RevokedAt(_)
    ));
    assert!(!is_active(&b, &tokens, regained).await);

    // Fresh independent consent after qualification returns is permitted. It cannot revive
    // the old grant when either direction of replication delivers an older session copy.
    let fresh = connect(&b, &logins.sam, &client, regained).await;
    assert!(is_active(&b, &fresh, regained).await);
    replicate(&b, &a, regained).await;
    replicate(&a, &b, regained).await;
    for server in [&a, &b] {
        assert!(!is_active(server, &tokens, regained).await);
        assert!(is_active(server, &fresh, regained).await);
    }

    // Full refresh reloads the release schema and preserves the loss records.
    let refresh = b
        .proxy_read()
        .await
        .unwrap()
        .qs_read
        .supplier_provide_refresh()
        .unwrap();
    let mut tx = a.proxy_write(regained).await.unwrap();
    tx.qs_write.consumer_apply_refresh(refresh).unwrap();
    tx.commit().unwrap();
    recover_synthetic_fixture(&a, regained).await;
    assert!(!is_active(&a, &tokens, regained).await);
    assert!(is_active(&a, &fresh, regained).await);
}

/// A higher scalar loss time must not hide a lower concurrent loss on another replica.
#[qs_pair_test(oauth2_dcr_test_fixture = true)]
async fn concurrent_eligibility_losses_revoke_independently(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    let ct = duration_from_epoch_now();
    let (a, b, logins) = replicas(server_a, server_b, ct).await;
    modify(&a, STAFF, join(SAM), ct).await;
    enable(&a, &logins, SERVICE, [STAFF], ct).await;
    let client = register(&a, ct).await;
    replicate(&a, &b, ct).await;
    let low = ct + Duration::from_secs(5);
    let high = ct + Duration::from_secs(10);
    modify(&a, STAFF, leave(SAM), high).await;
    modify(&a, STAFF, join(SAM), high + Duration::from_secs(1)).await;
    modify(&b, STAFF, leave(SAM), low).await;
    modify(&b, STAFF, join(SAM), low + Duration::from_secs(1)).await;
    let after = high + Duration::from_secs(2);
    let granted_a = connect(&a, &logins.sam, &client, after).await;
    let granted_b = connect(&b, &logins.sam, &client, after).await;
    assert!(is_active(&a, &granted_a, after).await);
    assert!(is_active(&b, &granted_b, after).await);
    replicate(&b, &a, after).await;
    replicate(&a, &b, after).await;
    replicate(&b, &a, after).await;
    for server in [&a, &b] {
        assert!(!is_active(server, &granted_a, after).await);
        assert!(!is_active(server, &granted_b, after).await);
    }
    let fresh = connect(&a, &logins.sam, &client, after).await;
    replicate(&a, &b, after).await;
    for server in [&a, &b] {
        assert!(is_active(server, &fresh, after).await);
    }
}

/// An approval containing newer loss evidence is denied on an older replica, not revoked by it.
#[qs_pair_test(oauth2_dcr_test_fixture = true)]
async fn eligibility_snapshot_ahead_is_not_terminal(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    let ct = duration_from_epoch_now();
    let (a, b, logins) = replicas(server_a, server_b, ct).await;
    modify(&a, STAFF, join(SAM), ct).await;
    enable(&a, &logins, SERVICE, [STAFF], ct).await;
    let client = register(&a, ct).await;
    replicate(&a, &b, ct).await;
    let later = ct + Duration::from_secs(1);
    modify(&a, STAFF, leave(SAM), later).await;
    let after = later + Duration::from_secs(1);
    modify(&a, STAFF, join(SAM), after).await;
    let fresh = connect(&a, &logins.sam, &client, after).await;
    let page = list(&a, &logins.admin, None, false, None, 10, after).await;
    let grant = page.grants.first().unwrap().grant;
    let session = stored_session(&a, grant).await;
    let mut tx = b.proxy_write(after).await.unwrap();
    tx.qs_write
        .internal_modify_uuid(
            SAM,
            &ModifyList::new_append(
                Attribute::OAuth2Session,
                Value::OAuth2Session(grant, session.clone()),
            ),
        )
        .unwrap();
    tx.commit().unwrap();
    assert!(!is_active(&b, &fresh, after).await);
    assert_eq!(stored_session(&b, grant).await, session);
    replicate(&a, &b, after).await;
    assert!(is_active(&b, &fresh, after).await);
}

#[test]
fn schema_manifest_cannot_declare_internal_eligibility_state() {
    let edit = serde_json::json!({
        "formatVersion": 1, "revision": 1,
        "personAttributes": [{ "name": "ext_dynamic_loss", "syntax": "oauth2_dcr_state" }]
    });
    assert!(
        crate::schema::manifest::DomainSchemaManifest::normalise_edit(&edit.to_string()).is_err()
    );
}

#[idm_test(oauth2_dcr_test_fixture = true)]
async fn eligibility_state_rejects_raw_writes_and_visibility(
    idms: &IdmServer,
    _delayed: &mut IdmServerDelayed,
) {
    use crate::migration_data::oauth2_dcr::ELIGIBILITY_STATE;
    let ct = duration_from_epoch_now();
    let logins = setup(idms, ct).await;
    enable(idms, &logins, SERVICE, [SAM], ct).await;
    let client = register(idms, ct).await;
    let tokens = connect(idms, &logins.sam, &client, ct).await;
    let attr = Attribute::from(ELIGIBILITY_STATE);
    let mut tx = idms.proxy_write(ct).await.unwrap();
    let person = tx.qs_write.internal_search_uuid(SAM).unwrap();
    let before = person.get_ava_set(&attr).unwrap().clone();
    assert!(before.to_scim_value().is_none());
    assert_eq!(before.to_proto_string_clone_iter().count(), 0);
    assert!(tx.qs_write.clone_value(&attr, "{}").is_err());
    assert!(tx.qs_write.clone_partialvalue(&attr, "{}").is_err());
    assert!(tx
        .qs_write
        .resolve_scim_json_put(&attr, Some(serde_json::json!({})))
        .is_err());
    tx.qs_write
        .internal_modify_uuid(SAM, &ModifyList::new_purge(attr.clone()))
        .unwrap();
    tx.commit().unwrap();
    let mut read = idms.proxy_read().await.unwrap();
    let person = read.qs_read.internal_search_uuid(SAM).unwrap();
    assert_eq!(person.get_ava_set(&attr), Some(&before));
    drop(read);
    assert!(is_active(idms, &tokens, ct).await);
}

#[qs_pair_test(oauth2_dcr_test_fixture = true)]
async fn recycled_person_does_not_reopen_delayed_grants(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    use crate::migration_data::oauth2_dcr::ELIGIBILITY_STATE;
    let ct = duration_from_epoch_now();
    let (a, b, logins) = replicas(server_a, server_b, ct).await;
    let generation = enable(&a, &logins, SERVICE, [SAM], ct).await;
    let client = register(&a, ct).await;
    replicate(&a, &b, ct).await;
    let tokens = connect(&a, &logins.sam, &client, ct).await;
    assert!(is_active(&a, &tokens, ct).await);
    let grant = list(&a, &logins.admin, None, false, None, 10, ct)
        .await
        .grants[0]
        .grant;
    let later = ct + Duration::from_secs(1);
    let mut tx = b.proxy_write(later).await.unwrap();
    tx.qs_write.internal_delete_uuid(SAM).unwrap();
    tx.commit().unwrap();
    let after = later + Duration::from_secs(1);
    let mut tx = b.proxy_write(after).await.unwrap();
    let revive = ReviveRecycledEvent::from_parts(
        Identity::from_internal(),
        &filter_all!(f_eq(Attribute::Uuid, PartialValue::Uuid(SAM))),
        &tx.qs_write,
    )
    .unwrap();
    tx.qs_write.revive_recycled(&revive).unwrap();
    tx.commit().unwrap();
    // Referential integrity removed the direct eligible-person reference on recycle.
    change_eligible(&b, &logins, generation, [SAM], [], after).await;
    let mut read = b.proxy_read().await.unwrap();
    let person = read.qs_read.internal_search_uuid(SAM).unwrap();
    let losses = person
        .get_ava_set(Attribute::from(ELIGIBILITY_STATE))
        .unwrap()
        .as_oauth2_dcr_state()
        .unwrap()
        .losses(generation);
    assert!(!losses.is_empty());
    drop(read);
    replicate(&a, &b, after).await;
    assert!(matches!(
        stored_session(&b, grant).await.state,
        SessionState::RevokedAt(_)
    ));
    assert!(!is_active(&b, &tokens, after).await);
    let mut tx = b.proxy_write(after).await.unwrap();
    // login() supplies a synthetic credential on an initially empty account. Remove the old
    // fixture credential first, since Present deliberately never replaces an existing label.
    tx.qs_write
        .internal_modify_uuid(SAM, &ModifyList::new_purge(Attribute::PrimaryCredential))
        .unwrap();
    let new_login = login(&mut tx, SAM, after);
    tx.commit().unwrap();
    let fresh = connect(&b, &new_login, &client, after).await;
    assert!(is_active(&b, &fresh, after).await);
    replicate(&b, &a, after).await;
    assert!(!is_active(&a, &tokens, after).await);
    assert!(is_active(&a, &fresh, after).await);
}

#[idm_test(oauth2_dcr_test_fixture = true)]
async fn incomplete_legacy_snapshot_denies_only_dynamic_grant(
    idms: &IdmServer,
    _delayed: &mut IdmServerDelayed,
) {
    let ct = duration_from_epoch_now();
    let logins = setup(idms, ct).await;
    enable(idms, &logins, SERVICE, [SAM], ct).await;
    let client = register(idms, ct).await;
    let dynamic = connect(idms, &logins.sam, &client, ct).await;
    let manual = connect_manually(idms, &logins.sam, ct).await;
    assert!(is_active(idms, &dynamic, ct).await && is_active(idms, &manual, ct).await);
    let grant = list(idms, &logins.admin, None, false, None, 10, ct)
        .await
        .grants[0]
        .grant;
    let mut tx = idms.proxy_write(ct).await.unwrap();
    let person = tx.qs_write.internal_search_uuid(SAM).unwrap();
    let mut sessions = person
        .get_ava_as_oauth2session_map(Attribute::OAuth2Session)
        .unwrap()
        .clone();
    sessions
        .get_mut(&grant)
        .unwrap()
        .dynamic
        .as_mut()
        .unwrap()
        .eligibility = None;
    let mut changed = person
        .as_ref()
        .clone()
        .invalidate(*tx.qs_write.get_cid(), tx.qs_write.trim_cid());
    // Load the legacy storage fixture without invoking the normal purge-and-set revocation.
    let _ = changed.force_trim_ava(Attribute::OAuth2Session);
    changed.set_ava_set(
        &Attribute::OAuth2Session,
        ValueSetOauth2Session::from_iter(sessions).unwrap(),
    );
    tx.qs_write
        .internal_apply_writable(vec![(person, changed)])
        .unwrap();
    tx.commit().unwrap();
    assert!(!is_active(idms, &dynamic, ct).await);
    assert!(is_active(idms, &manual, ct).await);
}

async fn stored_person(idms: &IdmServer, person: Uuid) -> Arc<EntrySealedCommitted> {
    idms.proxy_read()
        .await
        .unwrap()
        .qs_read
        .internal_search_uuid(person)
        .unwrap()
}

fn eligibility_state_cid(person: &EntrySealedCommitted) -> Cid {
    *person
        .get_changestate()
        .get_attr_cid(&Attribute::from(oauth2_dcr::ELIGIBILITY_STATE))
        .unwrap()
}

fn recorded_losses(person: &EntrySealedCommitted, generation: Uuid) -> BTreeMap<Uuid, Cid> {
    person
        .get_ava_set(Attribute::from(oauth2_dcr::ELIGIBILITY_STATE))
        .unwrap()
        .as_oauth2_dcr_state()
        .unwrap()
        .losses(generation)
}

/// A DCR observation must not compete with the independently edited Class attribute.
#[qs_pair_test(oauth2_dcr_test_fixture = true)]
async fn eligibility_observations_preserve_concurrent_person_classes(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    let ct = duration_from_epoch_now();
    let (a, b, logins) = replicas(server_a, server_b, ct).await;
    let manual_sam = connect_manually(&a, &logins.sam, ct).await;
    let manual_robin = connect_manually(&a, &logins.robin, ct).await;
    replicate(&a, &b, ct).await;
    let original = stored_person(&a, SAM)
        .await
        .get_changestate()
        .get_attr_cid(&Attribute::Class)
        .copied();
    enable(&a, &logins, SERVICE, [SAM], ct + Duration::from_secs(1)).await;
    assert_eq!(
        stored_person(&a, SAM)
            .await
            .get_changestate()
            .get_attr_cid(&Attribute::Class)
            .copied(),
        original
    );

    // A's first observation is older than B's independent valid class change.
    let mut tx = b.proxy_write(ct + Duration::from_secs(2)).await.unwrap();
    tx.qs_write
        .internal_modify_uuid(
            SAM,
            &ModifyList::new_list(vec![
                Modify::Present(Attribute::Class, EntryClass::PosixAccount.to_value()),
                Modify::Present(Attribute::GidNumber, Value::Uint32(2001)),
            ]),
        )
        .unwrap();
    tx.commit().unwrap();
    let edited = stored_person(&b, SAM)
        .await
        .get_changestate()
        .get_attr_cid(&Attribute::Class)
        .copied();
    let after = ct + Duration::from_secs(3);
    replicate(&a, &b, after).await;
    assert_eq!(
        stored_person(&b, SAM)
            .await
            .get_changestate()
            .get_attr_cid(&Attribute::Class)
            .copied(),
        edited
    );
    replicate(&b, &a, after).await;

    // B's first observation is newer than A's independent valid class change.
    let mut tx = a.proxy_write(ct + Duration::from_secs(4)).await.unwrap();
    tx.qs_write
        .internal_modify_uuid(
            ROBIN,
            &ModifyList::new_list(vec![
                Modify::Present(Attribute::Class, EntryClass::PosixAccount.to_value()),
                Modify::Present(Attribute::GidNumber, Value::Uint32(2002)),
            ]),
        )
        .unwrap();
    tx.commit().unwrap();
    let original = stored_person(&b, ROBIN)
        .await
        .get_changestate()
        .get_attr_cid(&Attribute::Class)
        .copied();
    enable(&b, &logins, OTHER, [ROBIN], ct + Duration::from_secs(5)).await;
    assert_eq!(
        stored_person(&b, ROBIN)
            .await
            .get_changestate()
            .get_attr_cid(&Attribute::Class)
            .copied(),
        original
    );
    let after = ct + Duration::from_secs(6);
    replicate(&b, &a, after).await;
    replicate(&a, &b, after).await;
    for server in [&a, &b] {
        for person in [SAM, ROBIN] {
            let entry = stored_person(server, person).await;
            assert!(entry.mask_recycled_ts().is_some());
            assert!(!entry.has_class(&EntryClass::Conflict));
            assert!(entry.has_class(&EntryClass::PosixAccount));
            assert!(entry.attribute_pres(Attribute::from(oauth2_dcr::ELIGIBILITY_STATE)));
        }
        assert!(is_active(server, &manual_sam, after).await);
        assert!(is_active(server, &manual_robin, after).await);
    }
}

#[idm_test(oauth2_dcr_test_fixture = true)]
async fn disabled_generations_do_not_initialize_unobserved_people(
    idms: &IdmServer,
    _delayed: &mut IdmServerDelayed,
) {
    let ct = duration_from_epoch_now();
    let logins = setup(idms, ct).await;
    let generation = enable(idms, &logins, SERVICE, [SAM], ct).await;
    let attr = Attribute::from(oauth2_dcr::ELIGIBILITY_STATE);
    assert!(!stored_person(idms, ROBIN).await.attribute_pres(&attr));
    mutate(
        idms,
        &logins.admin,
        SERVICE,
        Command::Disable { generation },
        ct,
    )
    .await
    .unwrap();
    for person in [ROBIN, ADMIN] {
        assert!(!stored_person(idms, person).await.attribute_pres(&attr));
    }
    assert!(stored_person(idms, SAM).await.attribute_pres(&attr));
    let newcomer = Uuid::new_v4();
    let mut tx = idms.proxy_write(ct).await.unwrap();
    tx.qs_write
        .internal_create(vec![person(newcomer, "newcomer")])
        .unwrap();
    tx.qs_write
        .internal_modify_uuid(
            ROBIN,
            &ModifyList::new_append(
                Attribute::Description,
                Value::new_utf8s("ordinary directory edit"),
            ),
        )
        .unwrap();
    tx.commit().unwrap();
    for person in [ROBIN, ADMIN, newcomer] {
        assert!(!stored_person(idms, person).await.attribute_pres(&attr));
    }
}

/// Replica-local loss records can echo a remotely observed loss. Keep the conservative denial
/// explicit: an approval before those records converge may need another consent after convergence.
#[qs_pair_test(oauth2_dcr_test_fixture = true)]
async fn echoed_eligibility_loss_requires_converged_consent(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    let server_c = crate::testkit::setup_test(crate::testkit::TestConfiguration {
        oauth2_dcr_test_fixture: true,
        ..Default::default()
    })
    .await;
    let ct = duration_from_epoch_now();
    let (a, b, logins) = replicas(server_a, server_b, ct).await;
    let c = replica(&server_c).await;
    copy_all(&a, &c, ct).await;
    recover_synthetic_fixture(&c, ct).await;
    modify(&a, STAFF, join(SAM), ct).await;
    let generation = enable(&a, &logins, SERVICE, [STAFF], ct).await;
    let client = register(&a, ct).await;
    for peer in [&b, &c] {
        replicate(&a, peer, ct).await;
    }
    let old = connect(&a, &logins.sam, &client, ct).await;
    let loss = ct + Duration::from_secs(1);
    modify(&a, STAFF, leave(SAM), loss).await;
    for peer in [&b, &c] {
        replicate(&a, peer, loss).await;
    }
    assert_eq!(
        recorded_losses(stored_person(&a, SAM).await.as_ref(), generation).len(),
        1
    );
    for peer in [&b, &c] {
        assert_eq!(
            recorded_losses(stored_person(peer, SAM).await.as_ref(), generation).len(),
            2
        );
    }
    let restored = loss + Duration::from_secs(1);
    modify(&a, STAFF, join(SAM), restored).await;
    let before_convergence = connect(&a, &logins.sam, &client, restored).await;
    assert!(is_active(&a, &before_convergence, restored).await);
    replicate(&b, &a, restored).await;
    assert!(!is_active(&a, &before_convergence, restored).await);
    replicate(&a, &b, restored).await;
    replicate(&b, &a, restored).await;

    // Convergence of two peers does not establish that the third has no pending component.
    let before_third = connect(&a, &logins.sam, &client, restored).await;
    replicate(&a, &b, restored).await;
    assert!(is_active(&b, &before_third, restored).await);
    replicate(&c, &a, restored).await;
    assert!(!is_active(&a, &before_third, restored).await);
    for peer in [&b, &c] {
        replicate(&a, peer, restored).await;
    }
    for peer in [&b, &c] {
        replicate(peer, &a, restored).await;
    }
    // Settle the complete observations and their publication metadata as well as the losses.
    for _ in 0..2 {
        for peer in [&b, &c] {
            replicate(&a, peer, restored).await;
        }
        for peer in [&b, &c] {
            replicate(peer, &a, restored).await;
        }
    }
    let settled_person = stored_person(&a, SAM).await;
    let settled_state = settled_person
        .get_ava_set(Attribute::from(oauth2_dcr::ELIGIBILITY_STATE))
        .unwrap();
    let settled_stamp = eligibility_state_cid(&settled_person);
    for peer in [&b, &c] {
        let person = stored_person(peer, SAM).await;
        assert_eq!(
            person.get_ava_set(Attribute::from(oauth2_dcr::ELIGIBILITY_STATE)),
            Some(settled_state)
        );
        assert_eq!(eligibility_state_cid(&person), settled_stamp);
    }
    let settled_losses = recorded_losses(stored_person(&a, SAM).await.as_ref(), generation);
    assert_eq!(settled_losses.len(), 3);
    for peer in [&b, &c] {
        assert_eq!(
            recorded_losses(stored_person(peer, SAM).await.as_ref(), generation),
            settled_losses
        );
    }
    let converged = connect(&a, &logins.sam, &client, restored).await;
    let mut stable_stamps = None;
    for _ in 0..3 {
        for peer in [&b, &c] {
            replicate(&a, peer, restored).await;
        }
        for peer in [&b, &c] {
            replicate(peer, &a, restored).await;
        }
        let stamps = [
            eligibility_state_cid(stored_person(&a, SAM).await.as_ref()),
            eligibility_state_cid(stored_person(&b, SAM).await.as_ref()),
            eligibility_state_cid(stored_person(&c, SAM).await.as_ref()),
        ];
        if let Some(previous) = stable_stamps {
            assert_eq!(stamps, previous);
        } else {
            stable_stamps = Some(stamps);
        }
        for server in [&a, &b, &c] {
            assert_eq!(
                recorded_losses(stored_person(server, SAM).await.as_ref(), generation),
                settled_losses
            );
            assert!(is_active(server, &converged, restored).await);
            for earlier in [&old, &before_convergence, &before_third] {
                assert!(!is_active(server, earlier, restored).await);
            }
        }
    }

    // A genuine later local loss remains independent, even after prior remote losses were seen.
    let later = restored + Duration::from_secs(1);
    modify(&b, STAFF, leave(SAM), later).await;
    let later = later + Duration::from_secs(1);
    modify(&b, STAFF, join(SAM), later).await;
    replicate(&b, &a, later).await;
    for peer in [&b, &c] {
        replicate(&a, peer, later).await;
    }
    for server in [&a, &b, &c] {
        assert!(!is_active(server, &converged, later).await);
    }
}

/// Forward a lower-CID component across B -> C -> A after A already knows C's outer revision.
/// The relay's clock remains behind the incoming state and its encoded observations.
#[qs_pair_test(oauth2_dcr_test_fixture = true)]
async fn eligibility_joins_forward_indirectly_under_clock_skew(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    let server_c = crate::testkit::setup_test(crate::testkit::TestConfiguration {
        oauth2_dcr_test_fixture: true,
        ..Default::default()
    })
    .await;
    let ct = duration_from_epoch_now();
    let (a, b, logins) = replicas(server_a, server_b, ct).await;
    let c = replica(&server_c).await;
    copy_all(&a, &c, ct).await;
    recover_synthetic_fixture(&c, ct).await;
    modify(&a, STAFF, join(SAM), ct).await;
    let generation = enable(&a, &logins, SERVICE, [STAFF], ct).await;
    let client = register(&a, ct).await;
    for peer in [&b, &c] {
        replicate(&a, peer, ct).await;
    }
    for peer in [&b, &c] {
        replicate(peer, &a, ct).await;
    }
    for peer in [&b, &c] {
        replicate(&a, peer, ct).await;
    }

    let low = ct + Duration::from_secs(10);
    modify(&b, STAFF, leave(SAM), low).await;
    modify(&b, STAFF, join(SAM), low + Duration::from_secs(1)).await;
    let low_stamp = eligibility_state_cid(stored_person(&b, SAM).await.as_ref());
    let high = ct + Duration::from_secs(20);
    modify(&a, STAFF, leave(SAM), high).await;
    modify(&a, STAFF, join(SAM), high + Duration::from_secs(1)).await;
    let before_join = connect(&a, &logins.sam, &client, high + Duration::from_secs(1)).await;
    assert!(is_active(&a, &before_join, high + Duration::from_secs(1)).await);
    let incoming = stored_person(&a, SAM).await;
    let incoming_stamp = eligibility_state_cid(&incoming);
    let encoded_floor = incoming
        .get_ava_set(Attribute::from(oauth2_dcr::ELIGIBILITY_STATE))
        .unwrap()
        .as_oauth2_dcr_state()
        .unwrap()
        .max_cid()
        .unwrap();
    let skewed = ct + Duration::from_secs(1);
    assert!(incoming_stamp.ts > skewed);
    replicate(&a, &c, skewed).await;
    let known_stamp = eligibility_state_cid(stored_person(&c, SAM).await.as_ref());
    assert!(known_stamp > incoming_stamp && known_stamp > encoded_floor);
    replicate(&c, &a, skewed).await;
    assert_eq!(
        eligibility_state_cid(stored_person(&a, SAM).await.as_ref()),
        known_stamp
    );
    assert!(low_stamp < known_stamp);

    // This join would retain the already-known known_stamp without an explicit semantic
    // join publication. A must receive B's loss through C without contacting B directly.
    replicate(&b, &c, skewed).await;
    let forwarded = eligibility_state_cid(stored_person(&c, SAM).await.as_ref());
    assert!(forwarded > known_stamp);
    replicate(&c, &a, skewed).await;
    let joined = recorded_losses(stored_person(&a, SAM).await.as_ref(), generation);
    assert_eq!(joined.len(), 2);
    assert_eq!(
        joined,
        recorded_losses(stored_person(&c, SAM).await.as_ref(), generation)
    );
    let after = high + Duration::from_secs(2);
    assert!(!is_active(&a, &before_join, after).await);
    replicate(&a, &c, skewed).await;
    replicate(&c, &b, skewed).await;
    replicate(&b, &c, skewed).await;
    replicate(&c, &a, skewed).await;
    let fresh = connect(&a, &logins.sam, &client, after).await;
    let mut stable_stamps = None;
    for _ in 0..3 {
        for (from, to) in [(&a, &c), (&c, &b), (&b, &c), (&c, &a)] {
            replicate(from, to, after).await;
        }
        let stamps = [
            eligibility_state_cid(stored_person(&a, SAM).await.as_ref()),
            eligibility_state_cid(stored_person(&b, SAM).await.as_ref()),
            eligibility_state_cid(stored_person(&c, SAM).await.as_ref()),
        ];
        if let Some(previous) = stable_stamps {
            assert_eq!(stamps, previous);
        } else {
            stable_stamps = Some(stamps);
        }
        for server in [&a, &b, &c] {
            assert_eq!(
                recorded_losses(stored_person(server, SAM).await.as_ref(), generation),
                joined
            );
            assert!(is_active(server, &fresh, after).await);
        }
    }
}

/// A strict subset can replace a superset's outer CID without changing joined content.
/// Its already-known CID must not hide the preserved local loss from the other replicas.
#[qs_pair_test(oauth2_dcr_test_fixture = true)]
async fn higher_cid_subset_cannot_hide_existing_eligibility_loss(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    let server_c = crate::testkit::setup_test(crate::testkit::TestConfiguration {
        oauth2_dcr_test_fixture: true,
        ..Default::default()
    })
    .await;
    let ct = duration_from_epoch_now();
    let (a, b, logins) = replicas(server_a, server_b, ct).await;
    let c = replica(&server_c).await;
    copy_all(&a, &c, ct).await;
    recover_synthetic_fixture(&c, ct).await;
    modify(&a, STAFF, join(SAM), ct).await;
    let generation = enable(&a, &logins, SERVICE, [STAFF], ct).await;
    let client = register(&a, ct).await;
    for _ in 0..3 {
        for peer in [&b, &c] {
            replicate(&a, peer, ct).await;
        }
        for peer in [&b, &c] {
            replicate(peer, &a, ct).await;
        }
    }
    for (server, second) in [(&b, 10), (&c, 12)] {
        modify(server, STAFF, leave(SAM), ct + Duration::from_secs(second)).await;
        modify(
            server,
            STAFF,
            join(SAM),
            ct + Duration::from_secs(second + 1),
        )
        .await;
    }
    // C -> B publishes the union. C -> A then publishes only C's component at a later CID.
    replicate(&c, &b, ct + Duration::from_secs(14)).await;
    let union = recorded_losses(stored_person(&b, SAM).await.as_ref(), generation);
    assert_eq!(union.len(), 2);
    let union_stamp = eligibility_state_cid(stored_person(&b, SAM).await.as_ref());
    replicate(&c, &a, ct + Duration::from_secs(15)).await;
    let incoming = stored_person(&a, SAM).await;
    let incoming_stamp = eligibility_state_cid(&incoming);
    assert!(incoming_stamp > union_stamp);
    assert_eq!(recorded_losses(&incoming, generation).len(), 1);
    replicate(&a, &c, ct + Duration::from_secs(16)).await;
    assert_eq!(
        eligibility_state_cid(stored_person(&c, SAM).await.as_ref()),
        incoming_stamp
    );
    let before = stored_person(&b, SAM).await;
    let attr = Attribute::from(oauth2_dcr::ELIGIBILITY_STATE);
    replicate(&a, &b, ct + Duration::from_secs(17)).await;
    let after = stored_person(&b, SAM).await;
    assert_eq!(after.get_ava_set(&attr), before.get_ava_set(&attr));
    assert_eq!(recorded_losses(&after, generation), union);
    assert!(eligibility_state_cid(&after) > incoming_stamp);

    let after_time = ct + Duration::from_secs(18);
    let fresh = connect(&b, &logins.sam, &client, after_time).await;
    // A and C both already know incoming_stamp. B must still forward its full joined value.
    for peer in [&a, &c] {
        replicate(&b, peer, after_time).await;
    }
    for _ in 0..2 {
        for peer in [&b, &c] {
            replicate(peer, &a, after_time).await;
        }
        for peer in [&b, &c] {
            replicate(&a, peer, after_time).await;
        }
    }
    let settled = stored_person(&a, SAM).await;
    let settled_stamp = eligibility_state_cid(&settled);
    for server in [&a, &b, &c] {
        let person = stored_person(server, SAM).await;
        assert_eq!(person.get_ava_set(&attr), settled.get_ava_set(&attr));
        assert_eq!(eligibility_state_cid(&person), settled_stamp);
        assert_eq!(recorded_losses(&person, generation), union);
        assert!(is_active(server, &fresh, after_time).await);
    }
    for _ in 0..3 {
        for peer in [&b, &c] {
            replicate(peer, &a, after_time).await;
        }
        for peer in [&b, &c] {
            replicate(&a, peer, after_time).await;
        }
        for server in [&a, &b, &c] {
            let person = stored_person(server, SAM).await;
            assert_eq!(person.get_ava_set(&attr), settled.get_ava_set(&attr));
            assert_eq!(eligibility_state_cid(&person), settled_stamp);
            assert!(is_active(server, &fresh, after_time).await);
        }
    }
}
