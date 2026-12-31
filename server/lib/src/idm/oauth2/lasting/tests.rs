use super::super::{
    adfs::tests::{
        apple, at, code, code_grant, consent, exchange, is_active, modify, refresh_grant, setup,
        standard_exchange, step, APPLE_MAIL, APPLE_REDIRECT, NOW,
    },
    tests::UUID_TESTGROUP,
    AccessTokenResponse, AuthoriseStep, AuthoriseTransaction, GrantTypeReq, PkceS256Secret,
    TokenRevokeRequest, OAUTH2_ACCESS_TOKEN_EXPIRY,
};
use super::*;
use crate::{
    credential::Credential,
    idm::{
        account::{DestroySessionTokenEvent, ListUserOAuth2SessionsEvent},
        authentication::ClientAuthInfo,
        server::{IdmServer, IdmServerTransaction},
    },
    repl::proto::ConsumerState,
    testkit::{setup_idm_test, TestConfiguration},
    value::{AuthType, Session, SessionScope},
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use compact_jwt::jws::JwsBuilder;
use kanidm_lib_crypto::CryptoPolicy;
use kanidm_proto::internal::UserAuthToken;
use serde_json::json;
use std::sync::{Arc, Mutex};

/// They need the same clients and sessions.
mod reuse;

const HOUR: u64 = 3600;
const DAY: u64 = 24 * HOUR;
/// Every session that approves something here ends then.
const LOGIN_END: u64 = NOW + HOUR;
const REDIRECT: &str = "https://demo.example.com/oauth2/result";

#[derive(Clone, Copy, Debug, PartialEq)]
enum Endpoints {
    Standard,
    Adfs,
}
use Endpoints::*;

/// How long grants last, and how long the applications may be idle. That is long enough here not to
/// matter, except in the test for it.
fn client_settings(lifetime: Option<u64>, idle: u64) -> Vec<Modify> {
    let mut changes = vec![
        Modify::Purged(Attribute::OAuth2GrantLifetime),
        Modify::Purged(Attribute::OAuth2RefreshTokenExpiry),
        Modify::Present(
            Attribute::OAuth2RefreshTokenExpiry,
            Value::Uint32(idle as u32),
        ),
    ];
    changes.extend(lifetime.map(|seconds| {
        Modify::Present(
            Attribute::OAuth2GrantLifetime,
            Value::Uint32(seconds as u32),
        )
    }));
    changes
}

fn policy(limit: Option<u64>) -> Vec<Modify> {
    let mut changes = vec![Modify::Purged(Attribute::OAuth2GrantLifetimeLimit)];
    changes.extend(limit.map(|seconds| {
        Modify::Present(
            Attribute::OAuth2GrantLifetimeLimit,
            Value::Uint32(seconds as u32),
        )
    }));
    changes
}

struct Test<'a> {
    idms: &'a IdmServer,
    /// The session that approved the last grant.
    uat: Mutex<UserAuthToken>,
    client: Uuid,
}

impl<'a> Test<'a> {
    async fn new(idms: &'a IdmServer, lifetime: Option<u64>, limit: Option<u64>) -> Self {
        let (uat, client) = setup(idms).await;
        let mut changes = client_settings(lifetime, 365 * DAY);
        let scopes = ["mail", "email"].map(String::from).into();
        changes.push(Modify::Present(
            Attribute::OAuth2RsScopeMap,
            Value::new_oauthscopemap(UUID_IDM_ALL_PERSONS, scopes).unwrap(),
        ));
        modify(idms, client, changes).await;
        modify(idms, UUID_IDM_ALL_ACCOUNTS, policy(limit)).await;
        Test {
            idms,
            uat: Mutex::new(uat),
            client,
        }
    }

    fn uat(&self) -> UserAuthToken {
        self.uat.lock().unwrap().clone()
    }

    /// Start a new session, and approve the application with it.
    async fn sign_in(&self, endpoints: Endpoints) -> AccessTokenResponse {
        let uat = self.log_in().await;
        *self.uat.lock().unwrap() = uat;
        self.approve(endpoints, NOW).await
    }

    async fn log_in(&self) -> UserAuthToken {
        let mut uat = self.uat();
        uat.session_id = Uuid::new_v4();
        let cred_id = self
            .person()
            .await
            .get_ava_single_credential(Attribute::PrimaryCredential)
            .unwrap()
            .uuid;
        let session = Session {
            label: "label".to_string(),
            state: SessionState::ExpiresAt(uat.expiry.unwrap()),
            issued_at: OffsetDateTime::UNIX_EPOCH + at(NOW),
            issued_by: IdentityId::Internal(UUID_SYSTEM),
            cred_id,
            scope: SessionScope::ReadWrite,
            type_: AuthType::Passkey,
            ext_metadata: Default::default(),
        };
        let changes = vec![Modify::Present(
            Attribute::UserAuthTokenSession,
            Value::Session(uat.session_id, session),
        )];
        self.change_person(NOW, changes).await;
        uat
    }

    /// A request at the standard endpoints, and the code verifier for it.
    fn request() -> (AuthoriseTransaction, PkceS256Secret) {
        let secret = PkceS256Secret::default();
        let request = serde_json::from_value(json!({
            "response_type": "code",
            "client_id": "test_resource_server",
            "redirect_uri": REDIRECT,
            "scope": "openid groups email mail",
            "code_challenge": URL_SAFE_NO_PAD.encode(secret.to_challenge()),
            "code_challenge_method": "S256",
        }))
        .unwrap();
        (AuthoriseTransaction::new(request, at(NOW)), secret)
    }

    /// Whether the person has to consent when they sign in to the application with a new session.
    async fn asks(&self) -> bool {
        let uat = self.log_in().await;
        let (transaction, _) = Self::request();
        match step(self.idms, &uat, &transaction).await.unwrap() {
            AuthoriseStep::Consent { .. } => true,
            AuthoriseStep::Redirect { .. } => false,
            _ => panic!("unexpected step"),
        }
    }

    /// Approve the application with the current session. It uses the code at this time.
    async fn approve(&self, endpoints: Endpoints, used: u64) -> AccessTokenResponse {
        let code = self.approve_code(endpoints).await;
        self.use_code(endpoints, &code, used).await.unwrap()
    }

    /// Approve the application with the current session, and get the code and the verifier for it.
    async fn approve_code(&self, endpoints: Endpoints) -> (String, Option<String>) {
        let uat = self.uat();
        self.change_person(NOW, vec![Modify::Purged(Attribute::OAuth2Consent)])
            .await;
        match endpoints {
            Adfs => (code(self.idms, &uat, &apple(&[])).await, None),
            Standard => {
                let (transaction, secret) = Self::request();
                let (_, _, location) = consent(self.idms, &uat, &transaction).await;
                let code = location
                    .query_pairs()
                    .find_map(|(key, value)| (key == "code").then(|| value.into_owned()))
                    .unwrap();
                (code, Some(secret.verifier().to_string()))
            }
        }
    }

    async fn use_code(
        &self,
        endpoints: Endpoints,
        (code, verifier): &(String, Option<String>),
        ct: u64,
    ) -> Result<AccessTokenResponse, Oauth2Error> {
        let redirect = match endpoints {
            Adfs => APPLE_REDIRECT,
            Standard => REDIRECT,
        };
        let grant = code_grant(code, redirect, verifier.as_deref());
        self.token(endpoints, grant, ct).await
    }

    async fn refresh(
        &self,
        endpoints: Endpoints,
        tokens: &AccessTokenResponse,
        ct: u64,
    ) -> Result<AccessTokenResponse, Oauth2Error> {
        self.token(endpoints, refresh_grant(tokens), ct).await
    }

    async fn token(
        &self,
        endpoints: Endpoints,
        grant: GrantTypeReq,
        ct: u64,
    ) -> Result<AccessTokenResponse, Oauth2Error> {
        match endpoints {
            Adfs => exchange(self.idms, APPLE_MAIL, grant, at(ct)).await,
            Standard => standard_exchange(self.idms, "test_resource_server", grant, at(ct)).await,
        }
    }

    async fn assert_ended(&self, endpoints: Endpoints, tokens: &AccessTokenResponse, ct: u64) {
        assert_eq!(
            self.refresh(endpoints, tokens, ct).await.unwrap_err(),
            Oauth2Error::InvalidGrant,
            "{endpoints:?}"
        );
    }

    async fn person(&self) -> Arc<EntrySealedCommitted> {
        self.idms
            .proxy_read()
            .await
            .unwrap()
            .qs_read
            .internal_search_uuid(UUID_TESTPERSON_1)
            .unwrap()
    }

    async fn login_state(&self) -> Option<SessionState> {
        self.person()
            .await
            .get_ava_as_session_map(Attribute::UserAuthTokenSession)
            .and_then(|sessions| sessions.get(&self.uat().session_id))
            .map(|session| session.state.clone())
    }

    /// Change the person, which also cleans up their sessions.
    async fn touch(&self, ct: u64) {
        self.change_person(
            ct,
            vec![
                Modify::Purged(Attribute::Description),
                Modify::Present(Attribute::Description, Value::new_utf8s("changed")),
            ],
        )
        .await
    }

    async fn change_person(&self, ct: u64, changes: Vec<Modify>) {
        let mut tx = self.idms.proxy_write(at(ct)).await.unwrap();
        tx.qs_write
            .internal_modify_uuid(UUID_TESTPERSON_1, &ModifyList::new_list(changes))
            .unwrap();
        tx.commit().unwrap();
    }
}

/// Without the setting, a grant still ends with the session, and nothing new is stored.
#[idm_test]
async fn default_is_unchanged(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    // The policy alone allows nothing.
    let test = Test::new(idms, None, Some(90 * DAY)).await;
    let mut grants = Vec::new();
    for endpoints in [Standard, Adfs] {
        let tokens = test.sign_in(endpoints).await;
        let tokens = test.refresh(endpoints, &tokens, LOGIN_END - 60).await;
        grants.push((endpoints, tokens.unwrap()));
    }
    let person = test.person().await;
    let sessions = person
        .get_ava_as_oauth2session_map(Attribute::OAuth2Session)
        .unwrap();
    assert_eq!(sessions.len(), 2);
    assert!(sessions.values().all(|s| s.authorised_at.is_none()));

    // A setting from later doesn't extend them either.
    let changes = client_settings(Some(90 * DAY), 365 * DAY);
    modify(idms, test.client, changes).await;
    test.touch(LOGIN_END).await;
    assert!(matches!(
        test.login_state().await,
        Some(SessionState::RevokedAt(_))
    ));
    for (endpoints, tokens) in grants {
        test.assert_ended(endpoints, &tokens, LOGIN_END).await;
    }
}

/// A grant that outlives the session doesn't keep the others of that session.
#[idm_test]
async fn ordinary_grants_still_end(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let test = Test::new(idms, None, Some(90 * DAY)).await;
    for endpoints in [Standard, Adfs] {
        modify(idms, test.client, client_settings(None, 365 * DAY)).await;
        let ordinary = test.sign_in(endpoints).await;
        // The client has the setting from now on, and the same session approves it again.
        modify(
            idms,
            test.client,
            client_settings(Some(30 * DAY), 365 * DAY),
        )
        .await;
        let lasting = test.approve(endpoints, NOW).await;

        test.touch(LOGIN_END).await;
        assert!(matches!(
            test.login_state().await,
            Some(SessionState::ExpiresAt(_))
        ));
        test.assert_ended(endpoints, &ordinary, LOGIN_END).await;
        assert!(!is_active(idms, &ordinary, at(LOGIN_END)).await);
        assert!(test.refresh(endpoints, &lasting, LOGIN_END).await.is_ok());
    }
}

/// The lifetime counts from the approval, not from when the application uses the code.
#[idm_test]
async fn counts_from_the_approval(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let test = Test::new(idms, Some(DAY), Some(90 * DAY)).await;
    for endpoints in [Standard, Adfs] {
        test.sign_in(endpoints).await;
        let tokens = test.approve(endpoints, NOW + 50).await;
        let end = NOW + DAY;
        let tokens = test.refresh(endpoints, &tokens, end - 60).await.unwrap();
        assert_eq!(tokens.expires_in, 60);
        test.assert_ended(endpoints, &tokens, end).await;
    }
}

/// People see when access really ends, also after the settings became shorter.
#[idm_test]
async fn listed_until_it_ends(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let test = Test::new(idms, Some(30 * DAY), Some(90 * DAY)).await;
    let identity = async || {
        let mut tx = idms.proxy_read().await.unwrap();
        tx.process_uat_to_identity(&test.uat(), at(NOW), Source::Internal)
            .unwrap()
    };
    let list = async |ident: &Identity, ct| {
        let mut tx = idms.proxy_read().await.unwrap();
        tx.account_list_user_oauth2_sessions(&ListUserOAuth2SessionsEvent {
            ident: ident.clone(),
            target: UUID_TESTPERSON_1,
            active_only: true,
            ct: at(ct),
        })
        .unwrap()
    };
    for endpoints in [Standard, Adfs] {
        modify(
            idms,
            test.client,
            client_settings(Some(30 * DAY), 365 * DAY),
        )
        .await;
        let tokens = test.sign_in(endpoints).await;
        let ident = identity().await;
        let ends = async |ct| {
            let sessions = list(&ident, ct).await;
            assert_eq!(sessions.len(), 1);
            sessions[0].expires.unwrap().unix_timestamp() as u64
        };
        assert_eq!(ends(NOW).await, NOW + 30 * DAY);
        modify(idms, test.client, client_settings(Some(2 * DAY), 365 * DAY)).await;
        test.refresh(endpoints, &tokens, NOW + DAY).await.unwrap();
        assert_eq!(ends(NOW + DAY).await, NOW + 2 * DAY);
        assert!(list(&ident, NOW + 2 * DAY).await.is_empty());

        // A client that comes back too late to learn of the new lifetime isn't listed any more.
        modify(
            idms,
            test.client,
            client_settings(Some(30 * DAY), 365 * DAY),
        )
        .await;
        let late = test.approve(endpoints, NOW).await;
        modify(idms, test.client, client_settings(Some(2 * DAY), 365 * DAY)).await;
        assert_eq!(ends(NOW + 3 * DAY).await, NOW + 30 * DAY);
        test.assert_ended(endpoints, &late, NOW + 3 * DAY).await;
        assert!(list(&ident, NOW + 3 * DAY).await.is_empty());

        // Nothing needs the session then either.
        test.touch(NOW + 3 * DAY).await;
        assert!(matches!(
            test.login_state().await,
            Some(SessionState::RevokedAt(_))
        ));
    }
}

/// Logging out ends a grant that outlives the session, also if the session has just expired.
#[idm_test]
async fn logout_after_expiry(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let test = Test::new(idms, Some(30 * DAY), Some(90 * DAY)).await;
    for endpoints in [Standard, Adfs] {
        let tokens = test.sign_in(endpoints).await;
        let ct = at(LOGIN_END + 1);
        let mut tx = idms.proxy_write(ct).await.unwrap();
        let jws = JwsBuilder::into_json(&test.uat()).unwrap().build();
        let token = tx
            .qs_write
            .get_domain_key_object_handle()
            .unwrap()
            .jws_es256_sign(&jws, ct)
            .unwrap();
        let auth = ClientAuthInfo::from(token);
        assert_eq!(
            tx.validate_client_auth_info_to_ident(auth.clone(), ct)
                .unwrap_err(),
            OperationError::SessionExpired
        );
        tx.account_logout_expired(&auth).unwrap();
        // Nothing is left to end.
        tx.account_logout_expired(&auth).unwrap();
        tx.account_logout_expired(&ClientAuthInfo::none()).unwrap();
        tx.commit().unwrap();
        test.assert_ended(endpoints, &tokens, LOGIN_END + 2).await;
    }
}

/// The grant outlives the session, but not its own end.
#[idm_test]
async fn outlives_the_session(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let test = Test::new(idms, Some(30 * DAY), Some(90 * DAY)).await;
    for endpoints in [Standard, Adfs] {
        let mut tokens = test.sign_in(endpoints).await;
        for day in 1..30 {
            // Every change of the person cleans up their sessions.
            test.touch(NOW + day * DAY).await;
            tokens = test
                .refresh(endpoints, &tokens, NOW + day * DAY + 1)
                .await
                .unwrap();
            assert_eq!(tokens.expires_in, OAUTH2_ACCESS_TOKEN_EXPIRY);
            assert!(is_active(idms, &tokens, at(NOW + day * DAY + 2)).await);
        }
        // Nobody can use the expired session to sign in.
        assert_eq!(
            test.login_state().await,
            Some(SessionState::ExpiresAt(
                OffsetDateTime::UNIX_EPOCH + at(LOGIN_END)
            ))
        );
        let mut tx = idms.proxy_read().await.unwrap();
        assert!(tx
            .process_uat_to_identity(&test.uat(), at(LOGIN_END + 1), Source::Internal)
            .is_err());
        drop(tx);

        // The last tokens end with the grant.
        let end = NOW + 30 * DAY;
        let last = test.refresh(endpoints, &tokens, end - 60).await.unwrap();
        assert_eq!(last.expires_in, 60);
        if endpoints == Adfs {
            assert_eq!(last.refresh_token_expires_in, Some(60));
        }
        assert!(is_active(idms, &last, at(end - 1)).await);
        assert!(!is_active(idms, &last, at(end)).await);
        test.assert_ended(endpoints, &last, end).await;
    }
    // Nothing needs the session now.
    test.touch(NOW + 30 * DAY + HOUR).await;
    assert!(matches!(
        test.login_state().await,
        Some(SessionState::RevokedAt(_))
    ));
}

/// The policy of the person decides how long a grant may outlive the session.
#[idm_test]
async fn stricter_policy_wins(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let test = Test::new(idms, Some(30 * DAY), None).await;
    for endpoints in [Standard, Adfs] {
        // The default policy limits sessions, so it doesn't allow more.
        modify(idms, UUID_IDM_ALL_ACCOUNTS, policy(None)).await;
        let tokens = test.sign_in(endpoints).await;
        let tokens = test
            .refresh(endpoints, &tokens, LOGIN_END - 60)
            .await
            .unwrap();
        assert_eq!(tokens.expires_in, 60);
        test.assert_ended(endpoints, &tokens, LOGIN_END).await;

        // A policy can allow less than the client, and counts from the approval.
        modify(idms, UUID_IDM_ALL_ACCOUNTS, policy(Some(3 * DAY))).await;
        let tokens = test.sign_in(endpoints).await;
        let end = NOW + 3 * DAY;
        let tokens = test.refresh(endpoints, &tokens, end - 60).await.unwrap();
        assert_eq!(tokens.expires_in, 60);
        test.assert_ended(endpoints, &tokens, end).await;

        // It never shortens a grant to less than the session.
        modify(idms, UUID_IDM_ALL_ACCOUNTS, policy(Some(HOUR / 2))).await;
        let tokens = test.sign_in(endpoints).await;
        assert!(test
            .refresh(endpoints, &tokens, LOGIN_END - 60)
            .await
            .is_ok());
    }

    // Another group with a limit for sessions and none for grants stops this for its members.
    modify(idms, UUID_IDM_ALL_ACCOUNTS, policy(Some(90 * DAY))).await;
    let tokens = test.sign_in(Standard).await;
    let mut strict = policy(None);
    strict.extend([
        Modify::Present(Attribute::Class, EntryClass::AccountPolicy.to_value()),
        Modify::Present(Attribute::AuthSessionExpiry, Value::Uint32(7 * 86400)),
    ]);
    modify(idms, UUID_TESTGROUP, strict).await;
    test.assert_ended(Standard, &tokens, LOGIN_END).await;
}

/// Current settings count, also for a grant from before a change.
#[idm_test]
async fn settings_change(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let test = Test::new(idms, Some(30 * DAY), Some(90 * DAY)).await;
    for endpoints in [Standard, Adfs] {
        let set =
            async |lifetime| modify(idms, test.client, client_settings(lifetime, 365 * DAY)).await;
        set(Some(30 * DAY)).await;
        let first = test.sign_in(endpoints).await;
        let second = test.sign_in(endpoints).await;

        set(Some(2 * DAY)).await;
        let first = test
            .refresh(endpoints, &first, NOW + 2 * DAY - 60)
            .await
            .unwrap();
        assert_eq!(first.expires_in, 60);
        test.assert_ended(endpoints, &first, NOW + 2 * DAY).await;

        // Without the setting, the session counts again.
        set(None).await;
        test.assert_ended(endpoints, &second, LOGIN_END).await;
        // Zero is the same as none.
        set(Some(30 * DAY)).await;
        let third = test.sign_in(endpoints).await;
        set(Some(0)).await;
        test.assert_ended(endpoints, &third, LOGIN_END).await;
        // It can also be shorter than the session.
        set(Some(HOUR / 2)).await;
        let fourth = test.sign_in(endpoints).await;
        test.assert_ended(endpoints, &fourth, NOW + HOUR / 2).await;
    }
}

/// The idle limit is separate.
#[idm_test]
async fn idle_applications(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let test = Test::new(idms, Some(30 * DAY), Some(90 * DAY)).await;
    modify(idms, test.client, client_settings(Some(30 * DAY), 2 * DAY)).await;
    for endpoints in [Standard, Adfs] {
        let tokens = test.sign_in(endpoints).await;
        let tokens = test
            .refresh(endpoints, &tokens, NOW + 2 * DAY - 1)
            .await
            .unwrap();
        test.assert_ended(endpoints, &tokens, NOW + 4 * DAY).await;
    }
}

/// Everything that ends a grant before its time, also after the session has expired.
#[idm_test]
async fn early_ends(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let test = Test::new(idms, Some(30 * DAY), Some(90 * DAY)).await;
    let late = NOW + 5 * DAY;
    let sign_in = async |endpoints| {
        let tokens = test.sign_in(endpoints).await;
        test.touch(late).await;
        test.refresh(endpoints, &tokens, late).await.unwrap()
    };
    let assert_ended = async |endpoints, tokens: &AccessTokenResponse| {
        assert!(!is_active(idms, tokens, at(late + 2)).await);
        test.assert_ended(endpoints, tokens, late + 2).await;
    };

    for endpoints in [Standard, Adfs] {
        // The application gives it back.
        let tokens = sign_in(endpoints).await;
        let mut tx = idms.proxy_write(at(late + 1)).await.unwrap();
        tx.oauth2_token_revoke(
            &TokenRevokeRequest {
                token: tokens.access_token.clone(),
                token_type_hint: None,
                client_post_auth: Default::default(),
            },
            at(late + 1),
        )
        .unwrap();
        tx.commit().unwrap();
        assert_ended(endpoints, &tokens).await;

        // The account expires.
        let tokens = sign_in(endpoints).await;
        let expire = Value::new_datetime_epoch(at(late + 1));
        test.change_person(
            late + 1,
            vec![Modify::Present(Attribute::AccountExpire, expire)],
        )
        .await;
        assert_ended(endpoints, &tokens).await;
        test.change_person(late + 1, vec![Modify::Purged(Attribute::AccountExpire)])
            .await;
        assert!(test.refresh(endpoints, &tokens, late + 3).await.is_ok());

        // Somebody ends the session, long after it expired.
        let tokens = sign_in(endpoints).await;
        let mut tx = idms.proxy_write(at(late + 1)).await.unwrap();
        tx.account_destroy_session_token(&DestroySessionTokenEvent::new_internal(
            UUID_TESTPERSON_1,
            test.uat().session_id,
        ))
        .unwrap();
        tx.commit().unwrap();
        assert_ended(endpoints, &tokens).await;
    }
}

/// Somebody who ends the access of an application has to be asked before it comes back. Ending a
/// login session is a logout, also from another device, and keeps the consent like everything else
/// that the server ends by itself.
#[idm_test]
async fn consent_after_the_end(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    consent_after_ends_at(idms, NOW + 10).await;
}

/// The same long after the login session has expired.
#[idm_test]
async fn consent_after_a_late_end(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    consent_after_ends_at(idms, NOW + 5 * DAY).await;
}

/// The application was last used at this time.
async fn consent_after_ends_at(idms: &IdmServer, used: u64) {
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum End {
        /// Of the OAuth2 session.
        ByHand(Uuid),
        /// Of the login session.
        Login,
        ByTheApplication,
        Reuse,
        Policy,
        Itself,
    }
    use End::*;

    let test = Test::new(idms, Some(30 * DAY), Some(90 * DAY)).await;
    for (end, asks) in [
        (ByHand(UUID_TESTPERSON_1), true),
        (ByHand(UUID_IDM_ADMIN), true),
        (Login, false),
        (ByTheApplication, false),
        (Reuse, false),
        (Policy, false),
        (Itself, false),
    ] {
        // Another device of the person has the same application.
        let other = test.sign_in(Standard).await;
        let first = test.sign_in(Standard).await;
        assert!(!test.asks().await);
        let tokens = test.refresh(Standard, &first, used).await.unwrap();

        let mut late = used + 1;
        match end {
            ByHand(_) | Login => {
                let actor = match end {
                    ByHand(actor) => actor,
                    _ => UUID_TESTPERSON_1,
                };
                let mut tx = idms.proxy_write(at(late)).await.unwrap();
                let entry = tx.qs_write.internal_search_uuid(actor).unwrap();
                // People can end their own without a reauthentication.
                let ident = if actor == UUID_TESTPERSON_1 {
                    Identity::from_impersonate_entry_readonly(entry)
                } else {
                    Identity::from_impersonate_entry_readwrite(entry)
                };
                let login = test.uat().session_id;
                let person = tx.qs_write.internal_search_uuid(UUID_TESTPERSON_1).unwrap();
                let (id, _) = person
                    .get_ava_as_oauth2session_map(Attribute::OAuth2Session)
                    .and_then(|map| map.iter().find(|(_, s)| s.parent == Some(login)))
                    .unwrap();
                let is_login = end == Login;
                let event = DestroySessionTokenEvent {
                    ident,
                    target: UUID_TESTPERSON_1,
                    token_id: if is_login { login } else { *id },
                };
                if is_login {
                    tx.account_destroy_session_token(&event).unwrap();
                } else {
                    tx.account_destroy_oauth2_session(&event).unwrap();
                }
                tx.commit().unwrap();
            }
            ByTheApplication => {
                let mut tx = idms.proxy_write(at(late)).await.unwrap();
                let request = TokenRevokeRequest {
                    token: tokens.access_token.clone(),
                    token_type_hint: None,
                    client_post_auth: Default::default(),
                };
                tx.oauth2_token_revoke(&request, at(late)).unwrap();
                tx.commit().unwrap();
            }
            Reuse => test.assert_ended(Standard, &first, late).await,
            Policy => {
                modify(idms, UUID_IDM_ALL_ACCOUNTS, policy(None)).await;
                late = late.max(LOGIN_END);
            }
            Itself => late = NOW + 30 * DAY,
        }
        test.assert_ended(Standard, &tokens, late).await;
        assert_eq!(test.asks().await, asks, "{end:?} at {used}");
        if end == Policy {
            modify(idms, UUID_IDM_ALL_ACCOUNTS, policy(Some(90 * DAY))).await;
        } else if end != Itself {
            assert!(
                test.refresh(Standard, &other, late).await.is_ok(),
                "{end:?}"
            );
        }
    }
}

/// The credential of the session is replaced after the session has expired.
#[idm_test]
async fn changed_credential(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let test = Test::new(idms, Some(30 * DAY), Some(90 * DAY)).await;
    let tokens = [
        (Standard, test.sign_in(Standard).await),
        (Adfs, test.sign_in(Adfs).await),
    ];
    test.touch(LOGIN_END + HOUR).await;
    let new = Credential::new_password_only(
        &CryptoPolicy::minimum(),
        "another_password",
        OffsetDateTime::UNIX_EPOCH,
    )
    .unwrap();
    test.change_person(
        LOGIN_END + HOUR,
        vec![
            Modify::Purged(Attribute::PrimaryCredential),
            Modify::Present(
                Attribute::PrimaryCredential,
                Value::Cred("primary".to_string(), new),
            ),
        ],
    )
    .await;
    for (endpoints, tokens) in tokens {
        test.assert_ended(endpoints, &tokens, LOGIN_END + HOUR + 1)
            .await;
    }
}

/// Refresh tokens still work once, also if the refresh is in the same second or the
/// limits became shorter in between.
#[idm_test]
async fn reuse_is_detected(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let lasting = Some(30 * DAY);
    let test = Test::new(idms, lasting, Some(90 * DAY)).await;
    for endpoints in [Standard, Adfs] {
        for (lifetime, seconds, idle) in [
            (lasting, 0, 365 * DAY),
            (lasting, 60, 365 * DAY),
            (lasting, 5 * DAY, 365 * DAY),
            (lasting, 0, HOUR),
            (lasting, 60, HOUR),
            (None, 0, 365 * DAY),
            (None, 60, 365 * DAY),
            (None, 0, HOUR),
            (None, 60, HOUR),
        ] {
            modify(idms, test.client, client_settings(lifetime, 365 * DAY)).await;
            let first = test.sign_in(endpoints).await;
            modify(idms, test.client, client_settings(lifetime, idle)).await;
            let second = test
                .refresh(endpoints, &first, NOW + seconds)
                .await
                .unwrap();
            let third = test
                .refresh(endpoints, &second, NOW + seconds)
                .await
                .unwrap();
            // The ADFS endpoints accept the previous one for a short time, but not the one before.
            test.assert_ended(endpoints, &first, NOW + seconds + 1)
                .await;
            // Somebody else may have used it, so the grant has ended.
            test.assert_ended(endpoints, &third, NOW + seconds + 1)
                .await;
        }
    }
}

/// The clock of another replica can be behind. The refresh there still counts as the later one.
#[idm_test]
async fn refresh_with_a_clock_behind(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let lasting = Some(30 * DAY);
    let test = Test::new(idms, lasting, Some(90 * DAY)).await;
    for endpoints in [Standard, Adfs] {
        for lifetime in [None, lasting] {
            for idle in [DAY, 2 * DAY, HOUR] {
                modify(idms, test.client, client_settings(lifetime, DAY)).await;
                let first = test.sign_in(endpoints).await;
                let second = test.refresh(endpoints, &first, NOW + 60).await.unwrap();
                modify(idms, test.client, client_settings(lifetime, idle)).await;
                let third = test.refresh(endpoints, &second, NOW + 50).await.unwrap();
                let fourth = test.refresh(endpoints, &third, NOW + 120).await.unwrap();
                test.assert_ended(endpoints, &second, NOW + 121).await;
                test.assert_ended(endpoints, &fourth, NOW + 122).await;
            }
        }
    }
}

/// A refresh on a replica that doesn't know about the last one, and has a clock that is behind. The
/// client only ever has one refresh token, and it has to stay valid.
#[idm_test]
async fn refresh_on_replicas_in_turn(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    refresh_on_replicas_in_turn_with(idms, None).await;
}

#[idm_test]
async fn refresh_on_replicas_in_turn_lasting(
    idms: &IdmServer,
    _idms_delayed: &mut IdmServerDelayed,
) {
    refresh_on_replicas_in_turn_with(idms, Some(30 * DAY)).await;
}

async fn refresh_on_replicas_in_turn_with(idms: &IdmServer, lifetime: Option<u64>) {
    let (replica, _delayed, _audit) = setup_idm_test(TestConfiguration::default()).await;
    let test = Test::new(idms, lifetime, Some(90 * DAY)).await;
    let on_replica = Test {
        idms: &replica,
        client: test.client,
        uat: Mutex::new(test.uat()),
    };
    let mut grants = [
        (Standard, test.approve(Standard, NOW).await),
        (Adfs, test.approve(Adfs, NOW).await),
    ];
    copy_to(idms, &replica, NOW + 1).await;

    for (endpoints, tokens) in &mut grants {
        *tokens = test.refresh(*endpoints, tokens, NOW + 60).await.unwrap();
        *tokens = on_replica
            .refresh(*endpoints, tokens, NOW + 50)
            .await
            .unwrap();
    }
    let sessions = async |test: &Test<'_>| {
        test.person()
            .await
            .get_ava_as_oauth2session_map(Attribute::OAuth2Session)
            .cloned()
            .unwrap()
    };
    let latest = sessions(&on_replica).await;
    replicate(idms, &replica, NOW + 70).await;
    replicate(&replica, idms, NOW + 71).await;
    assert_eq!(sessions(&on_replica).await, latest);
    assert_eq!(sessions(&test).await, latest);
    for (endpoints, tokens) in &grants {
        let tokens = test.refresh(*endpoints, tokens, NOW + 120).await.unwrap();
        assert!(is_active(idms, &tokens, at(NOW + 121)).await);
    }
}

/// The refresh itself can be the first change of the person after the login has expired.
#[idm_test]
async fn refresh_after_the_login_expired(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let test = Test::new(idms, None, Some(90 * DAY)).await;
    for endpoints in [Standard, Adfs] {
        let tokens = test.sign_in(endpoints).await;
        test.assert_ended(endpoints, &tokens, LOGIN_END).await;
        // This is saved, although the client got an error.
        let person = test.person().await;
        let sessions = person
            .get_ava_as_oauth2session_map(Attribute::OAuth2Session)
            .unwrap();
        assert!(sessions
            .values()
            .all(|session| matches!(session.state, SessionState::RevokedAt(_))));
    }
}

/// A code works once, and using it again ends the grant.
#[idm_test]
async fn code_reuse_is_detected(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let test = Test::new(idms, None, Some(90 * DAY)).await;
    for lifetime in [None, Some(30 * DAY)] {
        modify(idms, test.client, client_settings(lifetime, 365 * DAY)).await;
        for endpoints in [Standard, Adfs] {
            let other = test.sign_in(endpoints).await;
            let code = test.approve_code(endpoints).await;
            let tokens = test.use_code(endpoints, &code, NOW).await.unwrap();
            // It doesn't matter whether the client has used the refresh token since.
            let tokens = test.refresh(endpoints, &tokens, NOW + 1).await.unwrap();

            // Without the verifier, nobody can end the grant either.
            if endpoints == Standard {
                for verifier in [None, Some(PkceS256Secret::default().verifier().to_string())] {
                    let stolen = (code.0.clone(), verifier);
                    assert!(test.use_code(endpoints, &stolen, NOW + 2).await.is_err());
                }
            }
            assert!(is_active(idms, &tokens, at(NOW + 3)).await);

            for seconds in [4, 5] {
                assert_eq!(
                    test.use_code(endpoints, &code, NOW + seconds)
                        .await
                        .unwrap_err(),
                    Oauth2Error::InvalidGrant,
                    "{endpoints:?} {lifetime:?}"
                );
            }
            assert!(!is_active(idms, &tokens, at(NOW + 6)).await);
            test.assert_ended(endpoints, &tokens, NOW + 6).await;
            // The other grant of the same login has nothing to do with it.
            assert!(test.refresh(endpoints, &other, NOW + 7).await.is_ok());
        }
    }
}

/// Two replicas can't know that both of them accepted a code. They have the same session for it, so
/// after replication it ends once somebody uses a refresh token that isn't the latest. If both were in
/// the same second, they stay equal until the next refresh.
#[idm_test]
async fn code_reuse_on_replicas(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    code_reuse_on_replicas_with(idms, None, 3, false).await;
}

#[idm_test]
async fn code_reuse_on_replicas_lasting(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    code_reuse_on_replicas_with(idms, Some(30 * DAY), 3, false).await;
}

#[idm_test]
async fn code_reuse_on_replicas_same_second(
    idms: &IdmServer,
    _idms_delayed: &mut IdmServerDelayed,
) {
    code_reuse_on_replicas_with(idms, None, 2, false).await;
}

/// The same if both were also used for a refresh before that.
#[idm_test]
async fn code_reuse_on_replicas_refreshed(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    code_reuse_on_replicas_with(idms, None, 3, true).await;
}

async fn code_reuse_on_replicas_with(
    idms: &IdmServer,
    lifetime: Option<u64>,
    second_use: u64,
    refresh_before: bool,
) {
    let (replica, _delayed, _audit) = setup_idm_test(TestConfiguration::default()).await;
    let test = Test::new(idms, lifetime, Some(90 * DAY)).await;
    let on_replica = Test {
        idms: &replica,
        client: test.client,
        uat: Mutex::new(test.uat()),
    };
    let codes = [
        (Standard, test.approve_code(Standard).await),
        (Adfs, test.approve_code(Adfs).await),
    ];
    copy_to(idms, &replica, NOW + 1).await;

    let mut grants = Vec::new();
    for (endpoints, code) in &codes {
        let mut first = test.use_code(*endpoints, code, NOW + 2).await.unwrap();
        let mut second = on_replica
            .use_code(*endpoints, code, NOW + second_use)
            .await
            .unwrap();
        if refresh_before {
            first = test.refresh(*endpoints, &first, NOW + 5).await.unwrap();
            second = on_replica
                .refresh(*endpoints, &second, NOW + 7)
                .await
                .unwrap();
        }
        grants.push((*endpoints, first, second));
    }
    replicate(idms, &replica, NOW + 10).await;
    replicate(&replica, idms, NOW + 11).await;
    let sessions = async |test: &Test<'_>| {
        test.person()
            .await
            .get_ava_as_oauth2session_map(Attribute::OAuth2Session)
            .cloned()
            .unwrap()
    };
    let merged = sessions(&test).await;
    assert_eq!(merged, sessions(&on_replica).await);
    assert_eq!(merged.len(), codes.len());
    assert!(merged
        .values()
        .all(|session| session.authorised_at.is_some() == lifetime.is_some()));

    for (endpoints, first, second) in &grants {
        let second = test.refresh(*endpoints, second, NOW + 60).await.unwrap();
        test.assert_ended(*endpoints, first, NOW + 120).await;
        test.assert_ended(*endpoints, &second, NOW + 121).await;
    }
}

/// A grant can't keep access that came from a group that the person has left.
#[idm_test]
async fn lost_groups(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let test = Test::new(idms, Some(30 * DAY), Some(90 * DAY)).await;
    let member = PartialValue::Refer(UUID_TESTPERSON_1);
    for endpoints in [Standard, Adfs] {
        let first = test.sign_in(endpoints).await;
        assert!(first.scope.contains("groups"));
        assert!(first.scope.contains("mail"));

        modify(
            idms,
            UUID_TESTGROUP,
            vec![Modify::Removed(Attribute::Member, member.clone())],
        )
        .await;
        let second = test
            .refresh(endpoints, &first, NOW + 2 * DAY)
            .await
            .unwrap();
        assert!(!second.scope.contains("groups"), "{:?}", second.scope);
        assert!(second.scope.contains("mail"));

        // It doesn't come back by itself.
        modify(
            idms,
            UUID_TESTGROUP,
            vec![Modify::Present(
                Attribute::Member,
                Value::ReferN(UUID_TESTPERSON_1),
            )],
        )
        .await;
        let third = test
            .refresh(endpoints, &second, NOW + 3 * DAY)
            .await
            .unwrap();
        assert_eq!(second.scope, third.scope);

        // Asking for it again doesn't help. An application can still ask for less, also for only a
        // supplementary scope, and refresh that.
        if endpoints == Standard {
            let narrow = async |tokens: &AccessTokenResponse, scope: &str| {
                let GrantTypeReq::RefreshToken { refresh_token, .. } = refresh_grant(tokens) else {
                    panic!("expected a refresh");
                };
                let grant = GrantTypeReq::RefreshToken {
                    refresh_token,
                    resource: Vec::new(),
                    scope: Some([scope.to_string()].into()),
                };
                standard_exchange(idms, "test_resource_server", grant, at(NOW + 3 * DAY)).await
            };
            assert_eq!(
                narrow(&third, "groups").await.unwrap_err(),
                Oauth2Error::InvalidScope
            );
            let fourth = narrow(&third, "supplement").await.unwrap();
            let fifth = test
                .refresh(endpoints, &fourth, NOW + 4 * DAY)
                .await
                .unwrap();
            assert_eq!(fifth.scope, ["supplement".to_string()].into());
        }
    }

    // Without any scope there is no access.
    let tokens = [
        (Standard, test.sign_in(Standard).await),
        (Adfs, test.sign_in(Adfs).await),
    ];
    let active = async || {
        let person = test.person().await;
        let sessions = person.get_ava_as_oauth2session_map(Attribute::OAuth2Session);
        sessions
            .unwrap()
            .values()
            .filter(|session| !matches!(session.state, SessionState::RevokedAt(_)))
            .count()
    };
    let before = active().await;
    modify(
        idms,
        test.client,
        vec![Modify::Purged(Attribute::OAuth2RsScopeMap)],
    )
    .await;
    for (endpoints, tokens) in tokens {
        test.assert_ended(endpoints, &tokens, NOW + DAY).await;
    }
    // The list of what still has access loses them too.
    assert_eq!(active().await, before - 2);
}

/// Make a new replica of a server.
pub(in crate::idm::oauth2) async fn copy_to(from: &IdmServer, to: &IdmServer, ct: u64) {
    let refresh = from
        .proxy_read()
        .await
        .unwrap()
        .qs_read
        .supplier_provide_refresh()
        .unwrap();
    let mut tx = to.proxy_write(at(ct)).await.unwrap();
    tx.qs_write.consumer_apply_refresh(refresh).unwrap();
    tx.commit().unwrap();
}

pub(in crate::idm::oauth2) async fn replicate(from: &IdmServer, to: &IdmServer, ct: u64) {
    let mut tx = to.proxy_write(at(ct)).await.unwrap();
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

/// Any replica can continue a grant, also when it can't have seen the session before it expired.
#[idm_test]
async fn replicas(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let (replica, _delayed, _audit) = setup_idm_test(TestConfiguration::default()).await;
    let test = Test::new(idms, Some(30 * DAY), Some(90 * DAY)).await;
    let uat = test.uat();
    let on_replica = Test {
        idms: &replica,
        client: test.client,
        uat: Mutex::new(uat),
    };
    let first = [
        (Standard, test.sign_in(Standard).await),
        (Adfs, test.sign_in(Adfs).await),
    ];
    let late = NOW + 5 * DAY;
    test.touch(late).await;

    copy_to(idms, &replica, late).await;

    let mut second = Vec::new();
    for (endpoints, tokens) in &first {
        let tokens = on_replica.refresh(*endpoints, tokens, late + 1).await;
        second.push((*endpoints, tokens.unwrap()));
    }
    replicate(&replica, idms, late + 2).await;
    let sessions = async |test: &Test<'_>| {
        test.person()
            .await
            .get_ava_as_oauth2session_map(Attribute::OAuth2Session)
            .cloned()
            .unwrap()
    };
    assert_eq!(sessions(&test).await, sessions(&on_replica).await);
    let mut third = Vec::new();
    for (endpoints, tokens) in &second {
        let tokens = test.refresh(*endpoints, tokens, late + 60).await;
        third.push((*endpoints, tokens.unwrap()));
    }

    // Both know which refresh tokens were used.
    replicate(idms, &replica, late + 61).await;
    on_replica
        .assert_ended(Standard, &second[0].1, late + 120)
        .await;
    on_replica
        .assert_ended(Standard, &third[0].1, late + 121)
        .await;

    // Someone ends the last session on one of them, so the grant ends on both.
    let tokens = &third[1].1;
    on_replica.refresh(Adfs, tokens, late + 122).await.unwrap();
    let mut tx = idms.proxy_write(at(late + 123)).await.unwrap();
    tx.account_destroy_session_token(&DestroySessionTokenEvent::new_internal(
        UUID_TESTPERSON_1,
        test.uat().session_id,
    ))
    .unwrap();
    tx.commit().unwrap();
    replicate(idms, &replica, late + 124).await;
    on_replica.assert_ended(Adfs, tokens, late + 125).await;
}

/// The record of the login can be lost, because an account only has a limited number of them. Then
/// nothing says whether somebody ended it, however often the client refreshes.
#[idm_test]
async fn lost_login(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let test = Test::new(idms, Some(30 * DAY), Some(DAY)).await;
    let grants = [
        (Standard, test.approve(Standard, NOW).await),
        (Adfs, test.approve(Adfs, NOW).await),
    ];
    lose_login(&test).await;

    let mut latest = Vec::new();
    for (endpoints, mut tokens) in grants {
        for minute in [2, 4] {
            tokens = test
                .refresh(endpoints, &tokens, NOW + minute * 60)
                .await
                .unwrap();
        }
        latest.push((endpoints, tokens));
    }
    for (endpoints, tokens) in &latest {
        test.assert_ended(*endpoints, tokens, NOW + 6 * 60).await;
    }
}

/// A refresh in the same second is issued in the next one, which must not give more time to a grant
/// without a login.
#[idm_test]
async fn lost_login_after_a_refresh(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let test = Test::new(idms, None, Some(DAY)).await;
    let mut grants = Vec::new();
    for endpoints in [Standard, Adfs] {
        let tokens = test.approve(endpoints, NOW).await;
        let tokens = test.refresh(endpoints, &tokens, NOW).await.unwrap();
        grants.push((endpoints, tokens));
    }
    lose_login(&test).await;
    for (endpoints, tokens) in &grants {
        test.assert_ended(*endpoints, tokens, NOW + 5 * 60).await;
    }
}

async fn lose_login(test: &Test<'_>) {
    let person = test.person().await;
    let logins = person
        .get_ava_as_session_map(Attribute::UserAuthTokenSession)
        .unwrap();
    let newer = (0..48)
        .map(|number| {
            let mut login = logins[&test.uat().session_id].clone();
            login.issued_at += Duration::from_secs(1 + number);
            Modify::Present(
                Attribute::UserAuthTokenSession,
                Value::Session(Uuid::new_v4(), login),
            )
        })
        .collect();
    test.change_person(NOW + 60, newer).await;
    // The next change removes the oldest ones.
    test.touch(NOW + 61).await;
    assert_eq!(test.login_state().await, None);
}

/// Refreshes on two replicas at once. The latest one counts, however often each of them had one.
#[idm_test]
async fn concurrent_replicas(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let (replica, _delayed, _audit) = setup_idm_test(TestConfiguration::default()).await;
    let test = Test::new(idms, Some(30 * DAY), Some(90 * DAY)).await;
    // The grant ends before the refresh tokens would, so its expiry never moves.
    modify(
        idms,
        test.client,
        client_settings(Some(30 * DAY), 365 * DAY),
    )
    .await;
    let uat = test.uat();
    let on_replica = Test {
        idms: &replica,
        client: test.client,
        uat: Mutex::new(uat),
    };
    let first = [
        (Standard, test.sign_in(Standard).await),
        (Adfs, test.sign_in(Adfs).await),
    ];
    copy_to(idms, &replica, NOW + 60).await;

    let mut spent = Vec::new();
    for (endpoints, tokens) in &first {
        let once = test.refresh(*endpoints, tokens, NOW + HOUR).await.unwrap();
        let twice = test
            .refresh(*endpoints, &once, NOW + HOUR + 60)
            .await
            .unwrap();
        // The replica doesn't know about that.
        let latest = on_replica
            .refresh(*endpoints, tokens, NOW + HOUR + 120)
            .await
            .unwrap();
        spent.push((*endpoints, twice, latest));
    }
    // Something else changes the person on the first one later.
    test.touch(NOW + HOUR + 180).await;
    replicate(idms, &replica, NOW + HOUR + 200).await;
    replicate(&replica, idms, NOW + HOUR + 210).await;

    let sessions = async |test: &Test<'_>| {
        test.person()
            .await
            .get_ava_as_oauth2session_map(Attribute::OAuth2Session)
            .cloned()
            .unwrap()
    };
    assert_eq!(sessions(&test).await, sessions(&on_replica).await);
    for (endpoints, twice, latest) in &spent {
        let next = test
            .refresh(*endpoints, latest, NOW + 2 * HOUR)
            .await
            .unwrap();
        test.assert_ended(*endpoints, twice, NOW + 3 * HOUR).await;
        // That was a reuse, so it ended the grant.
        test.assert_ended(*endpoints, &next, NOW + 3 * HOUR).await;
    }
}
