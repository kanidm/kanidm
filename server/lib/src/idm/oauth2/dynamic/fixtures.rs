//! Synthetic isolated DCR fixtures. Compiled only for explicit test support.
//! Fixtures use the released schema. Synthetic helpers require a separate constructor capability.
use super::*;
use crate::{
    credential::Credential,
    idm::{accountpolicy::ResolvedAccountPolicy, server::IdmServer},
    value::{AuthType, Session},
};
use kanidm_lib_crypto::CryptoPolicy;
use kanidm_proto::{
    internal::{Filter as ProtoFilter, UatPurpose, UserAuthToken},
    oauth2_registration::{Command, Reply},
};
pub(super) const SAM: Uuid = uuid!("4ad544d0-46bb-4a62-82cb-1bc68bb9c27d");
pub(super) const ROBIN: Uuid = uuid!("0cca62ad-3689-4599-bcef-9fb9173ee4ed");
pub(super) const ADMIN: Uuid = uuid!("d0a2c7c4-6847-4b42-81ea-2dcc1db6b291");
pub(super) const STAFF: Uuid = uuid!("98bfa900-bc5e-46ee-b64d-ed3e6caaa4aa");
pub(super) const NESTED: Uuid = uuid!("67c8ce9e-3668-4a84-9f9e-7164b0c877db");
pub(super) const DYNAMIC: Uuid = uuid!("aeeb55b3-9dee-4222-8103-1acaf381a4fd");
pub(super) const SERVICE: Uuid = uuid!("20b251c4-f496-4b05-9429-71296e73ce05");
pub(super) const OTHER: Uuid = uuid!("5e3b0c46-6d9f-4a7e-8f0b-2c1d9a7e4b35");

pub(super) const CALLBACK: &str = "com.example.mail:/callback";
pub(super) const HOUR: Duration = Duration::from_secs(3600);

pub(super) fn set<T: Ord>(items: impl IntoIterator<Item = T>) -> BTreeSet<T> {
    items.into_iter().collect()
}

pub(super) fn scopes(names: &str) -> BTreeSet<String> {
    names.split_whitespace().map(str::to_string).collect()
}

pub(super) fn person(id: Uuid, name: &str) -> EntryInitNew {
    entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (Attribute::Class, EntryClass::Account.to_value()),
        (Attribute::Class, EntryClass::Person.to_value()),
        (Attribute::Uuid, Value::Uuid(id)),
        (Attribute::Name, Value::new_iname(name)),
        (Attribute::DisplayName, Value::new_utf8s(name))
    )
}

pub(super) fn group(id: Uuid, name: &str) -> EntryInitNew {
    entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (Attribute::Class, EntryClass::Group.to_value()),
        (Attribute::Uuid, Value::Uuid(id)),
        (Attribute::Name, Value::new_iname(name))
    )
}

pub(super) fn resource_server(id: Uuid, name: &str) -> EntryInitNew {
    let scope_map =
        |scopes: BTreeSet<String>| Value::new_oauthscopemap(UUID_IDM_ALL_ACCOUNTS, scopes).unwrap();
    entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (Attribute::Class, EntryClass::Account.to_value()),
        (
            Attribute::Class,
            EntryClass::OAuth2ResourceServer.to_value()
        ),
        (
            Attribute::Class,
            EntryClass::OAuth2ResourceServerPublic.to_value()
        ),
        (Attribute::Uuid, Value::Uuid(id)),
        (Attribute::Name, Value::new_iname(name)),
        (Attribute::DisplayName, Value::new_utf8s(name)),
        (
            Attribute::OAuth2RsOriginLanding,
            Value::new_url_s("https://service.example.com/cb").unwrap()
        ),
        (
            Attribute::OAuth2RsScopeMap,
            scope_map(scopes("openid email read write"))
        ),
        (
            Attribute::OAuth2RsSupScopeMap,
            scope_map(scopes("supplement"))
        ),
        (
            Attribute::OAuth2RsClaimMap,
            Value::OauthClaimValue(
                "role".to_string(),
                UUID_IDM_ALL_ACCOUNTS,
                set(["privileged".to_string()])
            )
        )
    )
}

/// Give someone a login session that lasts, as a persistent login would.
pub(super) fn login(
    idms: &mut IdmServerProxyWriteTransaction,
    id: Uuid,
    ct: Duration,
) -> UserAuthToken {
    let session_id = Uuid::new_v4();
    let mut uat = idms
        .target_to_account(id)
        .unwrap()
        .to_userauthtoken(
            session_id,
            SessionScope::ReadWrite,
            ct,
            &ResolvedAccountPolicy::test_policy(),
        )
        .unwrap();
    // This must agree with the stored session.
    uat.expiry = None;
    // As if the person reauthenticated whenever a test needs it.
    uat.purpose = UatPurpose::ReadWrite {
        expiry: Some(OffsetDateTime::UNIX_EPOCH + ct + 1000 * HOUR),
    };
    let credential = Credential::new_password_only(
        &CryptoPolicy::minimum(),
        "test_password",
        OffsetDateTime::UNIX_EPOCH,
    )
    .unwrap();
    let session = Session {
        label: "label".to_string(),
        state: SessionState::NeverExpires,
        issued_at: OffsetDateTime::UNIX_EPOCH + ct,
        issued_by: IdentityId::Internal(UUID_SYSTEM),
        cred_id: credential.uuid,
        scope: SessionScope::ReadWrite,
        type_: AuthType::Passkey,
        ext_metadata: Default::default(),
    };
    idms.qs_write
        .internal_modify_uuid(
            id,
            &ModifyList::new_list(vec![
                Modify::Present(
                    Attribute::UserAuthTokenSession,
                    Value::Session(session_id, session),
                ),
                Modify::Present(
                    Attribute::PrimaryCredential,
                    Value::Cred("primary".to_string(), credential),
                ),
            ]),
        )
        .unwrap();
    uat
}

pub(super) struct Logins {
    pub(super) sam: UserAuthToken,
    #[cfg(test)]
    pub(super) robin: UserAuthToken,
    pub(super) admin: UserAuthToken,
}

/// The current identity, with the memberships that apply now.
pub(super) async fn ident(idms: &IdmServer, uat: &UserAuthToken, ct: Duration) -> Identity {
    idms.proxy_read()
        .await
        .unwrap()
        .process_uat_to_identity(uat, ct, Source::Internal)
        .unwrap()
}

pub(super) async fn setup(idms: &IdmServer, ct: Duration) -> Logins {
    let mut tx = idms.proxy_write(ct).await.unwrap();
    assert!(tx.qs_write.oauth2_dcr_test_fixture());
    assert!(installed(&tx.qs_write));
    let mut dynamic = group(DYNAMIC, "dynamic");
    dynamic.add_ava(Attribute::Class, EntryClass::DynGroup.to_value());
    dynamic.add_ava(
        Attribute::DynGroupFilter,
        Value::JsonFilt(ProtoFilter::Eq(
            Attribute::Description.to_string(),
            "contractor".to_string(),
        )),
    );
    tx.qs_write
        .internal_create(vec![
            person(SAM, "sam"),
            person(ROBIN, "robin"),
            person(ADMIN, "operator"),
            group(STAFF, "staff"),
            group(NESTED, "nested"),
            dynamic,
            resource_server(SERVICE, "service"),
            resource_server(OTHER, "other"),
        ])
        .unwrap();
    for admins in [
        UUID_IDM_OAUTH2_ADMINS,
        UUID_IDM_PEOPLE_ADMINS,
        UUID_IDM_GROUP_ADMINS,
    ] {
        tx.qs_write
            .internal_modify_uuid(
                admins,
                &ModifyList::new_append(Attribute::Member, Value::ReferN(ADMIN)),
            )
            .unwrap();
    }
    let logins = Logins {
        sam: login(&mut tx, SAM, ct),
        #[cfg(test)]
        robin: login(&mut tx, ROBIN, ct),
        admin: login(&mut tx, ADMIN, ct),
    };
    tx.commit().unwrap();
    logins
}

pub(super) async fn mutate(
    idms: &IdmServer,
    uat: &UserAuthToken,
    parent: Uuid,
    command: Command,
    ct: Duration,
) -> Result<Reply, OperationError> {
    let ident = ident(idms, uat, ct).await;
    let mut tx = idms.proxy_write(ct).await.unwrap();
    let reply = tx.oauth2_registration_mutate(&ident, parent, command, ct)?;
    tx.commit()?;
    Ok(reply)
}

pub(super) async fn enable(
    idms: &IdmServer,
    logins: &Logins,
    parent: Uuid,
    eligible: impl IntoIterator<Item = Uuid>,
    ct: Duration,
) -> Uuid {
    let command = Command::Enable {
        allowed_profiles: kanidm_proto::oauth2_registration::default_allowed_profiles(),
        scopes: scopes("openid email read"),
        eligible: set(eligible),
    };
    match mutate(idms, &logins.admin, parent, command, ct).await {
        Ok(Reply::Applied {
            generation: Some(generation),
        }) => {
            let mut tx = idms.proxy_write(ct).await.unwrap();
            tx.qs_write
                .internal_modify_uuid(
                    generation,
                    &ModifyList::new_purge(Attribute::from(PROFILES)),
                )
                .unwrap();
            tx.commit().unwrap();
            generation
        }
        reply => panic!("Expected a generation, not {reply:?}"),
    }
}

pub(super) fn metadata() -> RegistrationRequest {
    RegistrationRequest {
        redirect_uris: vec![CALLBACK.to_string(), "http://127.0.0.1/cb".to_string()],
        client_name: Some("Mail app".to_string()),
        ..Default::default()
    }
}

pub(super) async fn register_with(
    idms: &IdmServer,
    parent: &str,
    metadata: &RegistrationRequest,
    ct: Duration,
) -> Result<RegistrationResponse, RegistrationError> {
    idms.proxy_read()
        .await
        .unwrap()
        .oauth2_register_legacy(parent, metadata, ct)
}

pub(super) async fn register(idms: &IdmServer, ct: Duration) -> String {
    register_with(idms, "service", &metadata(), ct)
        .await
        .unwrap()
        .client_id
}

pub(super) fn authorisation(
    client_id: &str,
    scope: &str,
    pkce: &PkceS256Secret,
) -> AuthorisationRequest {
    AuthorisationRequest {
        response_type: ResponseType::Code,
        response_mode: None,
        client_id: client_id.to_string(),
        state: Some("123".to_string()),
        pkce_request: Some(pkce.to_request()),
        redirect_uri: Url::parse(CALLBACK).unwrap(),
        scope: scopes(scope),
        nonce: Some("abcdef".to_string()),
        oidc_ext: Default::default(),
        max_age: None,
        prompt: Default::default(),
        ui_locales: Default::default(),
        unknown_keys: Default::default(),
    }
}

pub(super) fn consent_token(response: Result<AuthoriseResponse, Oauth2Error>) -> String {
    match response {
        Ok(AuthoriseResponse::DynamicConsentRequested { consent_token, .. }) => consent_token,
        response => panic!("Expected a consent request, not {response:?}"),
    }
}

pub(super) async fn permit(
    idms: &IdmServer,
    uat: &UserAuthToken,
    consent: &str,
    ct: Duration,
) -> Result<String, OperationError> {
    let ident = ident(idms, uat, ct).await;
    let mut tx = idms.proxy_write(ct).await.unwrap();
    let success = tx.check_oauth2_dynamic_permit(&ident, consent, ct)?;
    tx.commit()?;
    Ok(success.code)
}

pub(super) fn code_grant(code: &str, pkce: &PkceS256Secret) -> GrantTypeReq {
    GrantTypeReq::AuthorizationCode {
        resource: Vec::new(),
        code: code.to_string(),
        redirect_uri: Url::parse(CALLBACK).unwrap(),
        code_verifier: Some(pkce.verifier().to_string()),
    }
}

/// The immutable constructor capability is provided through TestConfiguration.
/// This helper only populates disposable synthetic identities and approval state.
pub struct Fixture {
    logins: Logins,
}

impl Fixture {
    pub async fn initialise(server: &IdmServer, ct: Duration) -> Self {
        Self {
            logins: setup(server, ct).await,
        }
    }

    /// Signed logins for the fixed synthetic person and administrator. HTTP
    /// tests still pass through the ordinary identity and access checks.
    pub async fn http_tokens(&self, server: &IdmServer, ct: Duration) -> (String, String) {
        (
            Self::http_token(server, &self.logins.sam, ct).await,
            Self::http_token(server, &self.logins.admin, ct).await,
        )
    }

    /// A valid login whose elevated privileges have expired.
    pub async fn http_expired_admin_privileges(&self, server: &IdmServer, ct: Duration) -> String {
        let mut admin = self.logins.admin.clone();
        admin.purpose = UatPurpose::ReadWrite {
            expiry: Some(OffsetDateTime::UNIX_EPOCH + ct),
        };
        Self::http_token(server, &admin, ct).await
    }

    async fn http_token(server: &IdmServer, uat: &UserAuthToken, ct: Duration) -> String {
        let tx = server.proxy_read().await.unwrap();
        assert!(tx.qs_read.oauth2_dcr_test_fixture());
        let key = tx.qs_read.get_domain_key_object_handle().unwrap();
        let jws = compact_jwt::Jws::into_json(uat).unwrap();
        key.jws_es256_sign(&jws, ct).unwrap().to_string()
    }
    pub async fn enable_and_register(&self, server: &IdmServer, ct: Duration) -> String {
        enable(server, &self.logins, SERVICE, [SAM], ct).await;
        register(server, ct).await
    }
    pub async fn bound_request(
        &self,
        server: &IdmServer,
        client: &str,
        ct: Duration,
    ) -> AccessTokenRequest {
        self.bound_request_with_scopes(server, client, "read", ct)
            .await
    }

    /// Select real approved scopes through the same synthetic consent helpers.
    pub async fn bound_request_with_scopes(
        &self,
        server: &IdmServer,
        client: &str,
        scopes: &str,
        ct: Duration,
    ) -> AccessTokenRequest {
        self.approve_bound_request(server, client, scopes, &[], ct)
            .await
    }

    pub async fn set_resources(&self, server: &IdmServer, resources: &[&str], ct: Duration) {
        let mut changes = vec![Modify::Purged(Attribute::OAuth2RsResourceIndicators)];
        changes.extend(resources.iter().map(|resource| {
            Modify::Present(
                Attribute::OAuth2RsResourceIndicators,
                Value::ResourceIndicator(resource.to_string()),
            )
        }));
        let mut tx = server.proxy_write(ct).await.unwrap();
        assert!(tx.qs_write.oauth2_dcr_test_fixture());
        tx.qs_write
            .internal_modify_uuid(SERVICE, &ModifyList::new_list(changes))
            .unwrap();
        tx.commit().unwrap();
    }

    pub async fn bound_request_for_resources(
        &self,
        server: &IdmServer,
        client: &str,
        resources: &[&str],
        ct: Duration,
    ) -> AccessTokenRequest {
        self.set_resources(server, resources, ct).await;
        self.approve_bound_request(server, client, "read", resources, ct)
            .await
    }

    async fn approve_bound_request(
        &self,
        server: &IdmServer,
        client: &str,
        scopes: &str,
        targets: &[&str],
        ct: Duration,
    ) -> AccessTokenRequest {
        let pkce = PkceS256Secret::default();
        let ident = ident(server, &self.logins.sam, ct).await;
        let mut tx = server.proxy_read().await.unwrap();
        assert!(tx.qs_read.oauth2_dcr_test_fixture());
        let mut request = authorisation(client, scopes, &pkce);
        if !targets.is_empty() {
            request
                .unknown_keys
                .insert("resource".to_string(), serde_json::json!(targets));
        }
        let consent = consent_token(tx.check_oauth2_bound_authorisation(&ident, &request, &[], ct));
        drop(tx);
        let code = permit(server, &self.logins.sam, &consent, ct)
            .await
            .unwrap();
        let mut grant_type = code_grant(&code, &pkce);
        grant_type.set_resource_indicators(targets.iter().map(|uri| uri.to_string()).collect());
        AccessTokenRequest {
            client_post_auth: (client, None).into(),
            grant_type,
        }
    }
    /// Configure the standard OIDC name claim's real synthetic account source.
    /// Dynamic grants intentionally omit custom RS claims. With openid approved,
    /// this attribute is read by the normal signed ID-token generation path.
    pub async fn set_large_name_claim(
        &self,
        server: &IdmServer,
        bytes: usize,
        ct: Duration,
    ) -> Result<(), OperationError> {
        let mut tx = server.proxy_write(ct).await?;
        if !tx.qs_write.oauth2_dcr_test_fixture() {
            return Err(OperationError::AccessDenied);
        }
        tx.qs_write.internal_modify_uuid(
            SAM,
            &ModifyList::new_purge_and_set(
                Attribute::DisplayName,
                Value::new_utf8s(&"x".repeat(bytes)),
            ),
        )?;
        tx.commit()
    }

    /// Existing manual client control on the same synthetic resource server.
    pub async fn manual_request(&self, server: &IdmServer, ct: Duration) -> AccessTokenRequest {
        AccessTokenRequest {
            grant_type: manual_code(server, &self.logins.sam, ct).await,
            client_post_auth: ("service", None).into(),
        }
    }

    /// Snapshot only the synthetic fixture person's sessions for committed-state assertions.
    pub async fn sessions(&self, server: &IdmServer) -> BTreeMap<Uuid, OAuth2Session> {
        sessions(server).await
    }

    pub async fn revoke(&self, server: &IdmServer, grant: Uuid, ct: Duration) {
        mutate(
            server,
            &self.logins.admin,
            SERVICE,
            Command::RevokeGrant { person: SAM, grant },
            ct,
        )
        .await
        .unwrap();
    }
}

/// Explicit synthetic reconciliation after an import. A normal constructor
/// cannot acquire this immutable capability by importing fixture contents.
/// Real imports remain held for operator recovery.
pub fn reset_after_import(tx: &mut QueryServerWriteTransaction<'_>) -> Result<(), OperationError> {
    if !tx.oauth2_dcr_test_fixture() {
        return Err(OperationError::AccessDenied);
    }
    tx.be_txn.reset_dcr_restore_hold_for_synthetic_fixture()
}

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use crypto_glue::{
    ecdsa_p256::{self, EcdsaP256PublicSec1Point, EcdsaP256Signature, EcdsaP256SigningKey},
    traits::Signer,
};
use serde_json::{json, Value as JsonValue};
/// Synthetic proofs for the DCR transaction tests. Sign arbitrary JSON here so
/// invalid-claim tests exercise the validator with otherwise valid signatures.
pub struct TestKey {
    key: EcdsaP256SigningKey,
    jwk: JsonValue,
}

impl Default for TestKey {
    fn default() -> Self {
        Self::new()
    }
}

impl TestKey {
    pub fn new() -> Self {
        let key = ecdsa_p256::new_key();
        let public = EcdsaP256PublicSec1Point::from(key.public_key());
        Self {
            key: EcdsaP256SigningKey::from(&key),
            jwk: json!({
                "crv": "P-256", "kty": "EC",
                "x": URL_SAFE_NO_PAD.encode(public.x().unwrap()),
                "y": URL_SAFE_NO_PAD.encode(public.y().unwrap()),
            }),
        }
    }

    pub fn jkt(&self) -> [u8; 32] {
        Sha256::digest(self.jwk.to_string().as_bytes()).into()
    }

    pub(super) fn header(&self) -> JsonValue {
        json!({"alg": "ES256", "typ": "dpop+jwt", "jwk": self.jwk})
    }

    pub(super) fn sign(&self, header: &str, claims: &str) -> String {
        let message = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header),
            URL_SAFE_NO_PAD.encode(claims)
        );
        let signature: EcdsaP256Signature = self.key.sign(message.as_bytes());
        format!("{message}.{}", URL_SAFE_NO_PAD.encode(signature.to_bytes()))
    }

    pub fn proof(&self, endpoint: &Url, ct: Duration, jti: &str, nonce: Option<&str>) -> String {
        let mut claims = json!({"htm": "POST", "htu": endpoint, "iat": ct.as_secs(), "jti": jti});
        if let Some(nonce) = nonce {
            claims
                .as_object_mut()
                .unwrap()
                .insert("nonce".to_string(), json!(nonce));
        }
        self.sign(&self.header().to_string(), &claims.to_string())
    }
}

pub(super) async fn manual_code(
    idms: &IdmServer,
    uat: &UserAuthToken,
    ct: Duration,
) -> GrantTypeReq {
    let pkce = PkceS256Secret::default();
    let callback = Url::parse("https://service.example.com/cb").unwrap();
    let request = AuthorisationRequest {
        redirect_uri: callback.clone(),
        ..authorisation("service", "read", &pkce)
    };
    let ident = ident(idms, uat, ct).await;
    let response = idms
        .proxy_read()
        .await
        .unwrap()
        .check_oauth2_authorisation(
            Some(&ident),
            &request,
            &AuthorisationRequestContext::default(),
            ct,
        )
        .unwrap();
    let code = match response {
        AuthoriseResponse::ConsentRequested { consent_token, .. } => {
            let mut tx = idms.proxy_write(ct).await.unwrap();
            let success = tx
                .check_oauth2_authorise_permit(&ident, &consent_token, ct)
                .unwrap();
            tx.commit().unwrap();
            success.code
        }
        AuthoriseResponse::Permitted(success) => success.code,
        response => panic!("Unexpected response {response:?}"),
    };
    GrantTypeReq::AuthorizationCode {
        resource: Vec::new(),
        code,
        redirect_uri: callback,
        code_verifier: Some(pkce.to_verifier()),
    }
}

/// Read-only committed state for the fixed synthetic fixture person.
pub async fn sessions(server: &IdmServer) -> BTreeMap<Uuid, OAuth2Session> {
    server
        .proxy_read()
        .await
        .unwrap()
        .qs_read
        .internal_search_uuid(SAM)
        .unwrap()
        .get_ava_as_oauth2session_map(Attribute::OAuth2Session)
        .cloned()
        .unwrap_or_default()
}
