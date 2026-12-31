//! Access tokens of another client. `exchange` is the ADFS client of the applications, and `mail` its
//! token client, which is the one that the service trusts.

use super::{
    super::super::{
        dynamic::admin::Introspection,
        lasting::tests::{copy_to, replicate},
        tests::UUID_TESTGROUP,
    },
    *,
};
use crate::{
    idm::account::DestroySessionTokenEvent,
    server::keys::KeyObjectInternal,
    testkit::{setup_idm_test, TestConfiguration},
    value::OAuth2Session,
};
use compact_jwt::crypto::JwsEs256Verifier;
use kanidm_proto::oauth2_registration::Reply;
use std::collections::BTreeMap;

const MAIL_NAME: &str = "mail_service";
const MAIL_ISSUER: &str = "https://idm.example.com/oauth2/openid/mail_service";
const MAIL_REDIRECT: &str = "https://webmail.example.com/cb";
const ADFS_ISSUER: &str = "https://idm.example.com/adfs";
/// The members have the scopes of `mail`. Those of [`UUID_TESTGROUP`] have the ones of `exchange`.
const MAIL_GROUP: Uuid = uuid::uuid!("0b1b6f5c-3f9e-4a2f-9a4f-6f0d6f5a7f01");
/// `exchange` can name this, and it is the origin of the landing URL of `mail`.
const LANDING: &str = "https://webmail.example.com";

fn set(values: &[&str]) -> BTreeSet<String> {
    values.iter().map(|value| value.to_string()).collect()
}

fn scope_map(attribute: Attribute, group: Uuid, scopes: &[&str]) -> Modify {
    Modify::Present(
        attribute,
        Value::new_oauthscopemap(group, set(scopes)).unwrap(),
    )
}

fn token_client(target: Option<Uuid>) -> Vec<Modify> {
    let mut changes = vec![Modify::Purged(Attribute::OAuth2RsAdfsTokenClient)];
    changes.extend(
        target.map(|target| {
            Modify::Present(Attribute::OAuth2RsAdfsTokenClient, Value::Refer(target))
        }),
    );
    changes
}

fn algorithm(alg: AsymmetricAlg) -> Vec<Modify> {
    vec![Modify::Set(
        Attribute::OAuth2IdTokenAlgorithm,
        ValueSetAsymmetricAlg::new(alg),
    )]
}

fn member(group: Uuid, is_member: bool) -> (Uuid, Vec<Modify>) {
    let change = if is_member {
        Modify::Present(Attribute::Member, Value::ReferN(UUID_TESTPERSON_1))
    } else {
        Modify::Removed(Attribute::Member, PartialValue::Refer(UUID_TESTPERSON_1))
    };
    (group, vec![change])
}

fn resource(client: Uuid, resource: &str, is_allowed: bool) -> (Uuid, Vec<Modify>) {
    let attribute = Attribute::OAuth2RsResourceIndicators;
    let change = if is_allowed {
        Modify::Present(attribute, Value::ResourceIndicator(resource.to_string()))
    } else {
        Modify::Removed(attribute, PartialValue::new_utf8s(resource))
    };
    (client, vec![change])
}

fn new_client(uuid: Uuid, name: &str) -> EntryInitNew {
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
        (Attribute::Uuid, Value::Uuid(uuid)),
        (Attribute::Name, Value::new_iname(name)),
        (Attribute::DisplayName, Value::new_utf8s(name)),
        (
            Attribute::OAuth2RsOriginLanding,
            Value::new_url_s(LANDING).unwrap()
        ),
        (
            Attribute::OAuth2RsOrigin,
            Value::new_urln_s(MAIL_REDIRECT).unwrap()
        )
    )
}

struct Test<'a> {
    idms: &'a IdmServer,
    uat: UserAuthToken,
    exchange: Uuid,
    mail: Uuid,
}

impl<'a> Test<'a> {
    /// The two clients, without the setting.
    async fn without_setting(idms: &'a IdmServer) -> Self {
        let (uat, exchange) = setup(idms).await;
        let mail = Uuid::new_v4();
        let mut client = new_client(mail, MAIL_NAME);
        client.add_ava(
            Attribute::OAuth2RsResourceIndicators,
            Value::ResourceIndicator(RESOURCE.to_string()),
        );
        for (attribute, scopes) in [
            (
                Attribute::OAuth2RsScopeMap,
                &["openid", "mail:read", "only:mail"][..],
            ),
            (Attribute::OAuth2RsSupScopeMap, &["calendar:read"]),
        ] {
            client.add_ava(
                attribute,
                Value::new_oauthscopemap(MAIL_GROUP, set(scopes)).unwrap(),
            );
        }
        let group = entry_init!(
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Name, Value::new_iname("mail_group")),
            (Attribute::Uuid, Value::Uuid(MAIL_GROUP)),
            (Attribute::Member, Value::ReferN(UUID_TESTPERSON_1))
        );
        let mut tx = idms.proxy_write(at(NOW)).await.unwrap();
        tx.qs_write.internal_create(vec![group, client]).unwrap();
        tx.commit().unwrap();

        let test = Test {
            idms,
            uat,
            exchange,
            mail,
        };
        test.set_exchange_scopes(&["mail:read", "calendar:read", "only:exchange"])
            .await;
        let (_, change) = resource(exchange, LANDING, true);
        modify(idms, exchange, change).await;
        test
    }

    async fn new(idms: &'a IdmServer) -> Self {
        let test = Self::without_setting(idms).await;
        modify(idms, test.exchange, token_client(Some(test.mail))).await;
        test
    }

    /// The application asks for the first scope. The person gets the others in addition.
    async fn set_exchange_scopes(&self, supplementary: &[&str]) {
        let changes = vec![
            Modify::Purged(Attribute::OAuth2RsScopeMap),
            Modify::Purged(Attribute::OAuth2RsSupScopeMap),
            scope_map(
                Attribute::OAuth2RsScopeMap,
                UUID_TESTGROUP,
                &["EAS.AccessAsUser.All"],
            ),
            scope_map(
                Attribute::OAuth2RsSupScopeMap,
                UUID_TESTGROUP,
                supplementary,
            ),
        ];
        modify(self.idms, self.exchange, changes).await;
    }

    async fn set_mail_scopes(&self, scopes: &[&str]) {
        let changes = vec![
            Modify::Purged(Attribute::OAuth2RsScopeMap),
            Modify::Purged(Attribute::OAuth2RsSupScopeMap),
            scope_map(Attribute::OAuth2RsScopeMap, MAIL_GROUP, scopes),
        ];
        modify(self.idms, self.mail, changes).await;
    }

    /// Break a rule after everything was issued, and then correct it. Nothing may be lost.
    async fn assert_refused_until_corrected(
        &self,
        name: &str,
        (target, broken): (Uuid, Vec<Modify>),
        (_, corrected): (Uuid, Vec<Modify>),
        refusal: Refusal,
        error: Oauth2Error,
    ) {
        let code = self.code().await;
        let tokens = self.sign_in().await;
        assert!(self.is_active(&tokens, NOW).await, "{name}");
        let before = self.sessions().await;

        modify(self.idms, target, broken).await;
        match (refusal, self.step_for(RESOURCE).await.unwrap()) {
            (Denied, AuthoriseStep::Denied { .. }) => {}
            (InvalidTarget, AuthoriseStep::Redirect { location }) => {
                assert_eq!(
                    parameter(&location, "error").as_deref(),
                    Some("invalid_target")
                );
                assert!(parameter(&location, "code").is_none());
            }
            _ => panic!("{name}"),
        }
        // Trying again doesn't change that, or anything else.
        for ct in [NOW, NOW + 10, NOW + 45] {
            for result in [
                self.use_code(&code, ct).await,
                self.refresh(&tokens, ct).await,
            ] {
                assert_eq!(result.unwrap_err(), error, "{name}");
            }
            assert!(!self.is_active(&tokens, ct).await, "{name}");
        }
        assert_eq!(self.sessions().await, before, "{name}");

        modify(self.idms, target, corrected).await;
        self.assert_asks().await;
        assert!(self.is_active(&tokens, NOW + 46).await, "{name}");
        let next = self.refresh(&tokens, NOW + 46).await.unwrap();
        assert!(self.is_active(&next, NOW + 46).await, "{name}");
        let new = self.use_code(&code, NOW + 46).await.unwrap();
        assert!(self.is_active(&new, NOW + 46).await, "{name}");
    }

    async fn code(&self) -> String {
        code(self.idms, &self.uat, &apple(&[("nonce", "a nonce")])).await
    }

    async fn use_code(&self, code: &str, ct: u64) -> Result<AccessTokenResponse, Oauth2Error> {
        let grant = code_grant(code, APPLE_REDIRECT, None);
        exchange(self.idms, APPLE_MAIL, grant, at(ct)).await
    }

    async fn sign_in(&self) -> AccessTokenResponse {
        let code = self.code().await;
        self.use_code(&code, NOW).await.unwrap()
    }

    async fn refresh(
        &self,
        tokens: &AccessTokenResponse,
        ct: u64,
    ) -> Result<AccessTokenResponse, Oauth2Error> {
        exchange(self.idms, APPLE_MAIL, refresh_grant(tokens), at(ct)).await
    }

    /// What the person gets when they open the application for a resource.
    async fn step_for(&self, resource: &'static str) -> Result<AuthoriseStep, OperationError> {
        let mut parameters = apple(&[]);
        parameters[3].1 = resource;
        let transaction = AuthoriseTransaction::from_adfs(&encode(&parameters), at(NOW)).unwrap();
        step(self.idms, &self.uat, &transaction).await
    }

    async fn assert_asks(&self) {
        assert!(matches!(
            self.step_for(RESOURCE).await,
            Ok(AuthoriseStep::Consent { .. })
        ));
    }

    async fn is_active(&self, tokens: &AccessTokenResponse, ct: u64) -> bool {
        is_active(self.idms, tokens, at(ct)).await
    }

    async fn sessions(&self) -> BTreeMap<Uuid, OAuth2Session> {
        self.idms
            .proxy_read()
            .await
            .unwrap()
            .qs_read
            .internal_search_uuid(UUID_TESTPERSON_1)
            .unwrap()
            .get_ava_as_oauth2session_map(Attribute::OAuth2Session)
            .cloned()
            .unwrap_or_default()
    }

    /// The claims of a token, if one of the published keys of this client signed it.
    async fn verify_as(&self, client: &str, token: &str) -> Option<Json> {
        let keys = self
            .idms
            .proxy_read()
            .await
            .unwrap()
            .oauth2_openid_publickey(client)
            .unwrap();
        let token = JwsCompact::from_str(token).unwrap();
        keys.keys
            .iter()
            .find_map(|key| match token.header().alg {
                JwaAlg::ES256 => JwsEs256Verifier::try_from(key).ok()?.verify(&token).ok(),
                JwaAlg::RS256 => JwsRs256Verifier::try_from(key).ok()?.verify(&token).ok(),
                _ => None,
            })
            .map(|token| token.from_json().unwrap())
    }

    /// Sign in to `mail` itself.
    async fn sign_in_to_mail(&self, scope: &str) -> AccessTokenResponse {
        modify(
            self.idms,
            UUID_TESTPERSON_1,
            vec![Modify::Purged(Attribute::OAuth2Consent)],
        )
        .await;
        let secret = PkceS256Secret::default();
        let request = serde_json::from_value(json!({
            "response_type": "code",
            "client_id": MAIL_NAME,
            "redirect_uri": MAIL_REDIRECT,
            "scope": scope,
            "resource": RESOURCE,
            "code_challenge": general_purpose::URL_SAFE_NO_PAD.encode(secret.to_challenge()),
            "code_challenge_method": "S256",
        }))
        .unwrap();
        let transaction = AuthoriseTransaction::new(request, at(NOW));
        let Ok(AuthoriseStep::Consent { consent_token, .. }) =
            step(self.idms, &self.uat, &transaction).await
        else {
            panic!("expected consent");
        };
        let mut tx = self.idms.proxy_write(at(NOW)).await.unwrap();
        let ident = tx
            .process_uat_to_identity(&self.uat, at(NOW), Source::Internal)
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
        let code = parameter(&location, "code").unwrap();
        let grant = code_grant(&code, MAIL_REDIRECT, Some(secret.verifier()));
        standard_exchange(self.idms, MAIL_NAME, grant, at(NOW))
            .await
            .unwrap()
    }

    fn unverified(token: &str) -> Json {
        let payload = token.split('.').nth(1).unwrap();
        serde_json::from_slice(&general_purpose::URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap()
    }
}

/// Without the values that differ for each token.
fn comparable(mut claims: Json) -> Json {
    for name in ["jti", "session_id"] {
        assert!(claims.as_object_mut().unwrap().remove(name).is_some());
    }
    claims
}

fn claim_names(claims: &Json) -> BTreeSet<&str> {
    claims
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect()
}

/// Only the access token is one of the token client. It is a signed one, although the other tokens of
/// that client are encrypted.
#[idm_test]
async fn tokens_with_and_without_the_setting(
    idms: &IdmServer,
    _idms_delayed: &mut IdmServerDelayed,
) {
    let test = Test::without_setting(idms).await;
    let all = set(&[
        "openid",
        "profile",
        "email",
        "EAS.AccessAsUser.All",
        "mail:read",
        "calendar:read",
        "only:exchange",
    ]);

    let before = test.sign_in().await;
    let access_before = verify(idms, &before.access_token).await;
    let id_before = verify(idms, before.id_token.as_deref().unwrap()).await;
    assert_eq!(access_before["iss"], ADFS_ISSUER);
    assert_eq!(access_before["aud"], RESOURCE);
    assert_eq!(access_before["upn"], MAIL);
    assert_eq!(
        access_before["scope"],
        json!(Vec::from_iter(&all)
            .iter()
            .map(|s| s.as_str())
            .collect::<Vec<_>>()
            .join(" "))
    );
    assert!(access_before.get("adfs_client").is_none());

    modify(idms, test.exchange, token_client(Some(test.mail))).await;
    for (alg, jwa) in [
        (AsymmetricAlg::ES256, JwaAlg::ES256),
        (AsymmetricAlg::RS256, JwaAlg::RS256),
    ] {
        modify(idms, test.mail, algorithm(alg)).await;
        // `mail` doesn't have signed access tokens for its own applications.
        let own = test.sign_in_to_mail("openid mail:read").await;
        assert!(JwsCompact::from_str(&own.access_token).is_err());

        let first = test.sign_in().await;
        let second = test.refresh(&first, NOW).await.unwrap();
        for tokens in [&first, &second] {
            let header = JwsCompact::from_str(&tokens.access_token).unwrap();
            assert_eq!(header.header().alg, jwa);
            assert_eq!(header.header().typ.as_deref(), Some("at+jwt"));
            let mut access = test
                .verify_as(MAIL_NAME, &tokens.access_token)
                .await
                .unwrap();
            let session_id = access["session_id"].clone();
            let object = access.as_object_mut().unwrap();
            for name in ["jti", "session_id", "parent_session_id", "nonce"] {
                assert!(object.remove(name).is_some(), "{name}");
            }
            assert_eq!(
                access,
                json!({
                    "iss": MAIL_ISSUER,
                    "sub": UUID_TESTPERSON_1,
                    "aud": RESOURCE,
                    "client_id": APPLE_MAIL,
                    "iat": NOW,
                    "nbf": NOW,
                    "exp": NOW + u64::from(OAUTH2_ACCESS_TOKEN_EXPIRY),
                    "auth_time": access_before["auth_time"],
                    "scope": "calendar:read mail:read",
                    "adfs_client": test.exchange,
                })
            );

            // Everything else is the same as before.
            assert_eq!(tokens.scope, all);
            assert_eq!(tokens.expires_in, before.expires_in);
            assert_eq!(
                tokens.refresh_token_expires_in,
                before.refresh_token_expires_in
            );
            let id = verify(idms, tokens.id_token.as_deref().unwrap()).await;
            assert_eq!(claim_names(&id), claim_names(&id_before));
            for name in ["iss", "aud", "sub", "upn", "email", "nonce", "tid", "sid"] {
                assert_eq!(id[name], id_before[name], "{name}");
            }
            // The grant belongs to `exchange`.
            let session_id = serde_json::from_value(session_id).unwrap();
            assert_eq!(test.sessions().await[&session_id].rs_uuid, test.exchange);
        }
    }

    // Removing it restores everything.
    modify(idms, test.exchange, token_client(None)).await;
    let after = test.sign_in().await;
    let access = verify(idms, &after.access_token).await;
    assert_eq!(comparable(access), comparable(access_before));
}

#[idm_test]
async fn tokens_of_the_token_client_itself(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let test = Test::without_setting(idms).await;
    modify(
        idms,
        test.mail,
        vec![Modify::Present(
            Attribute::OAuth2RFC9068Tokens,
            Value::Bool(true),
        )],
    )
    .await;
    let before = test.sign_in_to_mail("mail:read").await;
    modify(idms, test.exchange, token_client(Some(test.mail))).await;
    let after = test.sign_in_to_mail("mail:read").await;

    let claims = async |tokens: &AccessTokenResponse| {
        test.verify_as(MAIL_NAME, &tokens.access_token)
            .await
            .unwrap()
    };
    let access = claims(&after).await;
    assert_eq!(access["iss"], MAIL_ISSUER);
    assert_eq!(access["client_id"], MAIL_NAME);
    for name in ["adfs_client", "upn", "email"] {
        assert!(access.get(name).is_none());
    }
    assert_eq!(comparable(claims(&before).await), comparable(access));
    assert_eq!(before.scope, after.scope);

    // They don't depend on `exchange`.
    let (group, change) = member(UUID_TESTGROUP, false);
    modify(idms, group, change).await;
    modify(idms, test.exchange, compat(false)).await;
    for tokens in [&before, &after] {
        assert!(test.is_active(tokens, NOW).await);
    }
}

/// How a person sees that they can't use the application.
#[derive(Clone, Copy, Debug)]
enum Refusal {
    Denied,
    InvalidTarget,
}
use Refusal::*;

#[idm_test]
async fn rules_at_each_moment(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let test = Test::new(idms).await;
    let maps = |scopes: &[&str]| {
        (
            test.mail,
            vec![
                Modify::Purged(Attribute::OAuth2RsScopeMap),
                scope_map(Attribute::OAuth2RsScopeMap, MAIL_GROUP, scopes),
                Modify::Purged(Attribute::OAuth2RsSupScopeMap),
                scope_map(
                    Attribute::OAuth2RsSupScopeMap,
                    MAIL_GROUP,
                    &scopes
                        .iter()
                        .copied()
                        .filter(|scope| scope.starts_with("mail"))
                        .chain((scopes.len() > 3).then_some("calendar:read"))
                        .chain(["only:mail"])
                        .collect::<Vec<_>>(),
                ),
            ],
        )
    };
    // The three scopes that every ADFS client gives are not enough.
    let exchange_scopes = ["mail:read", "calendar:read", "openid", "profile", "email"];
    test.set_exchange_scopes(&exchange_scopes).await;
    let mail_scopes = ["openid", "profile", "email", "mail:read"];
    let (_, changes) = maps(&mail_scopes);
    modify(idms, test.mail, changes).await;

    let cases = [
        (
            "the person isn't in the group of mail",
            member(MAIL_GROUP, false),
            member(MAIL_GROUP, true),
            Denied,
            Oauth2Error::InvalidGrant,
        ),
        (
            "the person isn't in the group of exchange",
            member(UUID_TESTGROUP, false),
            member(UUID_TESTGROUP, true),
            Denied,
            Oauth2Error::InvalidGrant,
        ),
        (
            "only the three scopes are left",
            maps(&mail_scopes[..3]),
            maps(&mail_scopes),
            Denied,
            Oauth2Error::InvalidGrant,
        ),
        (
            "the resource isn't allowed for mail",
            resource(test.mail, RESOURCE, false),
            resource(test.mail, RESOURCE, true),
            InvalidTarget,
            Oauth2Error::InvalidGrant,
        ),
        // Every ADFS client has this check, which is before the one for a token client.
        (
            "the resource isn't allowed for exchange",
            resource(test.exchange, RESOURCE, false),
            resource(test.exchange, RESOURCE, true),
            InvalidTarget,
            Oauth2Error::InvalidTarget,
        ),
    ];
    for (name, broken, corrected, refusal, error) in cases {
        test.assert_refused_until_corrected(name, broken, corrected, refusal, error)
            .await;
    }
}

/// Supplementary scopes don't decide who can use a client, so they are not enough here either. The
/// person has them from another group, which they stay in.
#[idm_test]
async fn supplementary_scopes_are_not_enough(
    idms: &IdmServer,
    _idms_delayed: &mut IdmServerDelayed,
) {
    let test = Test::new(idms).await;
    let supplementary = Uuid::new_v4();
    let group = entry_init!(
        (Attribute::Class, EntryClass::Group.to_value()),
        (Attribute::Name, Value::new_iname("supplementary_group")),
        (Attribute::Uuid, Value::Uuid(supplementary)),
        (Attribute::Member, Value::ReferN(UUID_TESTPERSON_1))
    );
    let mut tx = idms.proxy_write(at(NOW)).await.unwrap();
    tx.qs_write.internal_create(vec![group]).unwrap();
    tx.commit().unwrap();
    for (client, group, scope) in [
        (test.exchange, UUID_TESTGROUP, "EAS.AccessAsUser.All"),
        (test.mail, MAIL_GROUP, "openid"),
    ] {
        let changes = vec![
            Modify::Purged(Attribute::OAuth2RsScopeMap),
            Modify::Purged(Attribute::OAuth2RsSupScopeMap),
            scope_map(Attribute::OAuth2RsScopeMap, group, &[scope]),
            scope_map(
                Attribute::OAuth2RsSupScopeMap,
                supplementary,
                &["mail:read"],
            ),
        ];
        modify(idms, client, changes).await;
    }

    // They still count for the scopes in the token.
    let tokens = test.sign_in().await;
    assert_eq!(Test::unverified(&tokens.access_token)["scope"], "mail:read");
    for (name, group) in [("exchange", UUID_TESTGROUP), ("mail", MAIL_GROUP)] {
        test.assert_refused_until_corrected(
            name,
            member(group, false),
            member(group, true),
            Denied,
            Oauth2Error::InvalidGrant,
        )
        .await;
    }
}

/// A resource has to be in the list of the token client. Its landing URL isn't enough there, unlike
/// for the ADFS client.
#[idm_test]
async fn resource_of_a_landing_url(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    const EXCHANGE_LANDING: &str = "https://demo.example.com";
    let test = Test::new(idms).await;
    // Only `exchange` allows the GUID.
    for resource in [LANDING, EXCHANGE, EXCHANGE_LANDING] {
        let Ok(AuthoriseStep::Redirect { location }) = test.step_for(resource).await else {
            panic!("expected a redirect");
        };
        assert_eq!(
            parameter(&location, "error").as_deref(),
            Some("invalid_target")
        );
    }
    for name in [LANDING, EXCHANGE, EXCHANGE_LANDING] {
        let (client, change) = resource(test.mail, name, true);
        modify(idms, client, change).await;
        assert!(matches!(
            test.step_for(name).await,
            Ok(AuthoriseStep::Consent { .. })
        ));
    }
    // Only `mail` allows this.
    let (client, change) = resource(test.mail, "https://other.example.com", true);
    modify(idms, client, change).await;
    assert!(matches!(
        test.step_for("https://other.example.com").await,
        Ok(AuthoriseStep::Redirect { .. })
    ));
}

/// An access token has every scope that the person has from both clients, and no other. It isn't valid
/// any more once one of them is gone, but the next one can be.
#[idm_test]
async fn scope_of_one_client(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let test = Test::new(idms).await;
    let scope =
        |tokens: &AccessTokenResponse| Test::unverified(&tokens.access_token)["scope"].clone();
    let mut tokens = test.sign_in().await;
    assert_eq!(scope(&tokens), "calendar:read mail:read");

    let granted = tokens.scope.clone();
    for is_mail in [true, false] {
        if is_mail {
            test.set_mail_scopes(&["mail:read"]).await;
        } else {
            test.set_exchange_scopes(&["mail:read"]).await;
        }
        assert!(!test.is_active(&tokens, NOW).await);
        tokens = test.refresh(&tokens, NOW).await.unwrap();
        assert_eq!(scope(&tokens), "mail:read");
        assert_eq!(tokens.scope, granted);
        assert!(test.is_active(&tokens, NOW).await);

        test.set_mail_scopes(&["mail:read", "calendar:read"]).await;
        test.set_exchange_scopes(&["mail:read", "calendar:read"])
            .await;
        // This one never had the other scope, but doesn't have a wrong one.
        assert!(test.is_active(&tokens, NOW).await);
        tokens = test.refresh(&tokens, NOW).await.unwrap();
        assert_eq!(scope(&tokens), "calendar:read mail:read");
    }

    // The scopes for OpenID Connect are only in it if both clients have them.
    test.set_exchange_scopes(&["mail:read", "openid", "profile"])
        .await;
    test.set_mail_scopes(&["mail:read", "openid", "email"])
        .await;
    let tokens = test.sign_in().await;
    assert_eq!(scope(&tokens), "mail:read openid");
    assert!(test.is_active(&tokens, NOW).await);
}

/// What an administrator does with the clients.
#[idm_test]
async fn changes_of_the_clients(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let test = Test::new(idms).await;
    let issuer =
        |tokens: &AccessTokenResponse| Test::unverified(&tokens.access_token)["iss"].clone();

    // Without the setting, the grant continues with the usual tokens.
    let first = test.sign_in().await;
    modify(idms, test.exchange, token_client(None)).await;
    assert!(!test.is_active(&first, NOW).await);
    let second = test.refresh(&first, NOW).await.unwrap();
    assert_eq!(issuer(&second), ADFS_ISSUER);
    assert!(test.is_active(&second, NOW).await);

    // The same with another token client.
    modify(idms, test.exchange, token_client(Some(test.mail))).await;
    let third = test.refresh(&second, NOW).await.unwrap();
    assert_eq!(issuer(&third), MAIL_ISSUER);
    let other = Uuid::new_v4();
    let mut client = new_client(other, "other_service");
    client.add_ava(
        Attribute::OAuth2RsResourceIndicators,
        Value::ResourceIndicator(RESOURCE.to_string()),
    );
    client.add_ava(
        Attribute::OAuth2RsScopeMap,
        Value::new_oauthscopemap(MAIL_GROUP, set(&["mail:read", "calendar:read"])).unwrap(),
    );
    let mut tx = idms.proxy_write(at(NOW)).await.unwrap();
    tx.qs_write.internal_create(vec![client]).unwrap();
    tx.commit().unwrap();
    modify(idms, test.exchange, token_client(Some(other))).await;
    assert!(!test.is_active(&third, NOW).await);
    let fourth = test.refresh(&third, NOW).await.unwrap();
    assert_eq!(
        issuer(&fourth),
        "https://idm.example.com/oauth2/openid/other_service"
    );
    assert!(test.is_active(&fourth, NOW).await);
    modify(idms, test.exchange, token_client(Some(test.mail))).await;
    assert!(!test.is_active(&fourth, NOW).await);

    // Without ADFS compatibility, nobody can use it.
    let tokens = test.refresh(&fourth, NOW).await.unwrap();
    let before = test.sessions().await;
    modify(idms, test.exchange, compat(false)).await;
    assert!(!test.is_active(&tokens, NOW).await);
    assert_eq!(
        test.refresh(&tokens, NOW).await.unwrap_err(),
        Oauth2Error::AuthenticationRequired
    );
    assert!(test.step_for(RESOURCE).await.is_err());
    assert_eq!(test.sessions().await, before);
    modify(idms, test.exchange, compat(true)).await;
    assert!(test.is_active(&tokens, NOW).await);

    // The key of a deleted client is gone. The applications wait for an administrator, and never get
    // another kind of token.
    let code = test.code().await;
    let tokens = test.refresh(&tokens, NOW).await.unwrap();
    let before = test.sessions().await;
    let mut tx = idms.proxy_write(at(NOW)).await.unwrap();
    tx.qs_write.internal_delete_uuid(test.mail).unwrap();
    tx.commit().unwrap();
    // As for every token whose key isn't known.
    let result = idms
        .proxy_read()
        .await
        .unwrap()
        .check_oauth2_token_introspect(&tokens.access_token.clone().into(), at(NOW));
    assert_eq!(result.unwrap_err(), Oauth2Error::AuthenticationRequired);
    assert!(matches!(
        test.step_for(RESOURCE).await,
        Ok(AuthoriseStep::Denied { .. })
    ));
    for result in [
        test.use_code(&code, NOW).await,
        test.refresh(&tokens, NOW).await,
    ] {
        assert_eq!(result.unwrap_err(), Oauth2Error::InvalidGrant);
    }
    assert_eq!(test.sessions().await, before);
    // Other changes are still possible.
    modify(
        idms,
        test.exchange,
        vec![
            Modify::Purged(Attribute::DisplayName),
            Modify::Present(Attribute::DisplayName, Value::new_utf8s("Changed")),
        ],
    )
    .await;

    let mut tx = idms.proxy_write(at(NOW)).await.unwrap();
    tx.qs_write.internal_revive_uuid(test.mail).unwrap();
    tx.commit().unwrap();
    assert!(test.is_active(&tokens, NOW).await);
    for tokens in [
        test.use_code(&code, NOW).await.unwrap(),
        test.refresh(&tokens, NOW).await.unwrap(),
    ] {
        assert_eq!(issuer(&tokens), MAIL_ISSUER);
    }

    // Without `exchange`, nothing says who may have the token.
    let tokens = test.sign_in().await;
    let mut tx = idms.proxy_write(at(NOW)).await.unwrap();
    tx.qs_write.internal_delete_uuid(test.exchange).unwrap();
    tx.commit().unwrap();
    assert!(!test.is_active(&tokens, NOW).await);
}

/// The person, or somebody for them, ends the access.
#[idm_test]
async fn revoked_grants(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let test = Test::new(idms).await;
    let revoke = async |token: String| {
        let mut tx = idms.proxy_write(at(NOW)).await.unwrap();
        tx.oauth2_token_revoke(
            &TokenRevokeRequest {
                token,
                token_type_hint: None,
                client_post_auth: Default::default(),
            },
            at(NOW),
        )
        .unwrap();
        tx.commit().unwrap();
    };
    let assert_ended = async |tokens: &AccessTokenResponse| {
        assert!(!test.is_active(tokens, NOW).await);
        assert_eq!(
            test.refresh(tokens, NOW).await.unwrap_err(),
            Oauth2Error::InvalidGrant
        );
    };
    let other = test.sign_in().await;
    let tokens = test.sign_in().await;
    revoke(tokens.access_token.clone()).await;
    assert_ended(&tokens).await;
    let tokens = test.sign_in().await;
    revoke(tokens.refresh_token.clone().unwrap()).await;
    assert_ended(&tokens).await;

    assert!(test.is_active(&other, NOW).await);
    let mut tx = idms.proxy_write(at(NOW)).await.unwrap();
    tx.account_destroy_session_token(&DestroySessionTokenEvent::new_internal(
        UUID_TESTPERSON_1,
        test.uat.session_id,
    ))
    .unwrap();
    tx.commit().unwrap();
    assert_ended(&other).await;
}

#[idm_test]
async fn userinfo_is_refused(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let test = Test::new(idms).await;
    // The token has every scope that this endpoint needs, and is for this endpoint.
    const USERINFO: &str = "https://idm.example.com/oauth2/openid/mail_service/userinfo";
    let scopes = ["mail:read", "openid", "profile", "email"];
    test.set_exchange_scopes(&scopes).await;
    test.set_mail_scopes(&scopes).await;
    for client in [test.exchange, test.mail] {
        let (client, change) = resource(client, USERINFO, true);
        modify(idms, client, change).await;
    }
    let mut parameters = apple(&[]);
    parameters[3].1 = USERINFO;
    let code = code(idms, &test.uat, &parameters).await;
    let tokens = test.use_code(&code, NOW).await.unwrap();
    assert_eq!(Test::unverified(&tokens.access_token)["aud"], USERINFO);
    assert!(test.is_active(&tokens, NOW).await);
    for client in [MAIL_NAME, "test_resource_server"] {
        let result = idms.proxy_read().await.unwrap().oauth2_openid_userinfo(
            client,
            &JwsCompact::from_str(&tokens.access_token).unwrap().into(),
            at(NOW),
        );
        assert!(result.is_err(), "{client}");
    }
}

/// The service uses the credential that it already has for its own client.
#[idm_test(oauth2_dcr_test_fixture = true)]
async fn introspection_credentials(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let test = Test::new(idms).await;
    let tokens = test.sign_in().await;
    let introspect = async |credential: Option<&(String, String)>| {
        let auth = ClientAuthInfo {
            basic_authz: credential
                .map(|(id, secret)| general_purpose::STANDARD.encode(format!("{id}:{secret}"))),
            ..ClientAuthInfo::none()
        };
        idms.proxy_read()
            .await
            .unwrap()
            .check_oauth2_token_introspect_caller(
                &auth,
                &tokens.access_token.clone().into(),
                at(NOW),
            )
            .unwrap()
    };
    let issue = async |client| {
        let mut tx = idms.proxy_write(at(NOW)).await.unwrap();
        let admin = Identity::from_impersonate_entry_readwrite(
            tx.qs_write.internal_search_uuid(UUID_IDM_ADMIN).unwrap(),
        );
        let reply = tx
            .oauth2_registration_mutate(
                &admin,
                client,
                Command::IssueIntrospectionCredential,
                at(NOW),
            )
            .unwrap();
        tx.commit().unwrap();
        let Reply::IntrospectionCredential { client_id, secret } = reply else {
            panic!("expected a credential");
        };
        (client_id, secret)
    };

    assert!(matches!(
        introspect(None).await,
        Introspection::Response(response) if response.active
    ));
    // That of the ADFS client is for its own tokens.
    let exchange = issue(test.exchange).await;
    assert!(matches!(
        introspect(Some(&exchange)).await,
        Introspection::Inactive
    ));
    assert!(matches!(
        introspect(None).await,
        Introspection::Response(response) if response.active
    ));

    let mail = issue(test.mail).await;
    let Introspection::Response(response) = introspect(Some(&mail)).await else {
        panic!("expected a response");
    };
    assert!(response.active);
    assert_eq!(response.iss.as_deref(), Some(MAIL_ISSUER));
    assert_eq!(response.client_id.as_deref(), Some(APPLE_MAIL));
    assert_eq!(response.aud, Some(Audience::One(RESOURCE.to_string())));
    assert_eq!(response.scope, set(&["mail:read", "calendar:read"]));
    assert_eq!(
        response.sub.as_deref(),
        Some(UUID_TESTPERSON_1.to_string().as_str())
    );
    assert!(matches!(
        introspect(Some(&exchange)).await,
        Introspection::Inactive
    ));
    assert!(matches!(
        introspect(None).await,
        Introspection::Unauthenticated
    ));

    // The response still agrees with the token when the client has another name, and so another
    // issuer. The credential also has the new name.
    let rename = vec![
        Modify::Purged(Attribute::Name),
        Modify::Present(Attribute::Name, Value::new_iname("renamed_service")),
    ];
    modify(idms, test.mail, rename).await;
    let mail = ("renamed_service".to_string(), mail.1);
    let Introspection::Response(response) = introspect(Some(&mail)).await else {
        panic!("expected a response");
    };
    assert_eq!(response.iss.as_deref(), Some(MAIL_ISSUER));

    let (group, change) = member(MAIL_GROUP, false);
    modify(idms, group, change).await;
    assert!(matches!(
        introspect(Some(&mail)).await,
        Introspection::Inactive
    ));
}

/// Only another client can be the token client.
#[idm_test]
async fn references(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let test = Test::without_setting(idms).await;
    let mut tx = idms.proxy_write(at(NOW)).await.unwrap();
    let qs = &mut tx.qs_write;
    let deleted = Uuid::new_v4();
    qs.internal_create(vec![new_client(deleted, "deleted")])
        .unwrap();
    qs.internal_delete_uuid(deleted).unwrap();

    let is_refused = |result| {
        matches!(
            result,
            Err(OperationError::InvalidAttribute(message))
                if message.contains("oauth2_rs_adfs_token_client")
        )
    };
    let change = |target| ModifyList::new_list(token_client(Some(target)));
    for target in [
        test.exchange,
        MAIL_GROUP,
        UUID_TESTPERSON_1,
        deleted,
        Uuid::new_v4(),
    ] {
        assert!(is_refused(
            qs.internal_modify_uuid(test.exchange, &change(target))
        ));
        assert!(is_refused(qs.internal_batch_modify(
            [(test.exchange, change(target))].into_iter()
        )));
        let mut client = new_client(Uuid::new_v4(), "new_client");
        client.add_ava(Attribute::OAuth2RsAdfsTokenClient, Value::Refer(target));
        // The first one is another client here.
        if target != test.exchange {
            assert!(is_refused(qs.internal_create(vec![client])));
        }
    }
    let uuid = Uuid::new_v4();
    let mut client = new_client(uuid, "new_client");
    client.add_ava(Attribute::OAuth2RsAdfsTokenClient, Value::Refer(uuid));
    assert!(is_refused(qs.internal_create(vec![client])));
    drop(tx);

    // Two new clients at once.
    let mut tx = idms.proxy_write(at(NOW)).await.unwrap();
    let other = Uuid::new_v4();
    let mut client = new_client(uuid, "new_client");
    client.add_ava(Attribute::OAuth2RsAdfsTokenClient, Value::Refer(other));
    tx.qs_write
        .internal_create(vec![client, new_client(other, "other_client")])
        .unwrap();
    drop(tx);

    // Clients with a secret have no ADFS compatibility, but can be the token client.
    let mut tx = idms.proxy_write(at(NOW)).await.unwrap();
    let client = entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (Attribute::Class, EntryClass::Account.to_value()),
        (
            Attribute::Class,
            EntryClass::OAuth2ResourceServer.to_value()
        ),
        (
            Attribute::Class,
            EntryClass::OAuth2ResourceServerBasic.to_value()
        ),
        (Attribute::Uuid, Value::Uuid(other)),
        (Attribute::Name, Value::new_iname("with_secret")),
        (Attribute::DisplayName, Value::new_utf8s("With a secret")),
        (
            Attribute::OAuth2RsOriginLanding,
            Value::new_url_s(LANDING).unwrap()
        )
    );
    tx.qs_write.internal_create(vec![client]).unwrap();
    tx.qs_write
        .internal_modify_uuid(test.exchange, &change(other))
        .unwrap();
    assert!(matches!(
        tx.qs_write.internal_modify_uuid(other, &change(test.mail)),
        Err(OperationError::SchemaViolation(_))
    ));
    drop(tx);

    // The administrators of the clients can set this.
    let mut tx = idms.proxy_write(at(NOW)).await.unwrap();
    let admin = tx.qs_write.internal_search_uuid(UUID_IDM_ADMIN).unwrap();
    let ident = Identity::from_impersonate_entry_readwrite(admin);
    let put = serde_json::from_value(json!({
        "id": test.exchange,
        "oauth2_rs_adfs_token_client": MAIL_NAME,
    }))
    .unwrap();
    let put = ScimEntryPutEvent::try_from(ident, put, &mut tx.qs_write).unwrap();
    tx.qs_write.scim_put(put).unwrap();
    assert_eq!(
        tx.qs_write
            .internal_search_uuid(test.exchange)
            .unwrap()
            .get_ava_single_refer(Attribute::OAuth2RsAdfsTokenClient),
        Some(test.mail)
    );
}

/// The token client has to have a key for its algorithm.
#[idm_test]
async fn token_client_without_a_key(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let test = Test::new(idms).await;
    let mut tx = idms.proxy_read().await.unwrap();
    let person = tx.qs_read.internal_search_uuid(UUID_TESTPERSON_1).unwrap();
    let resource = ResourceSet::new([RESOURCE.to_string()]);
    let scopes = set(&["mail:read"]);
    let mut inner = (*tx.oauth2rs.inner).clone();
    // This only has a key for ES256.
    let key_object = KeyObjectInternal::new_test();
    for (alg, expected) in [
        (SignatureAlgo::Es256, Ok(Some(test.mail))),
        (SignatureAlgo::Rs256, Err(Oauth2Error::AccessDenied)),
    ] {
        let mail = inner.private_rs_set.get_mut(MAIL_NAME).unwrap();
        mail.sign_alg = alg;
        mail.key_object = key_object.clone();
        let grant =
            inner.token_client_grant(test.exchange, &person, resource.as_ref(), &scopes, at(NOW));
        assert_eq!(
            grant.map(|grant| grant.map(|grant| grant.client.uuid)),
            expected
        );
    }
}

/// Rotation, the time for a repeated refresh, and an old token, as for other ADFS clients.
#[idm_test]
async fn refresh_tokens(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let test = Test::new(idms).await;
    let first = test.sign_in().await;
    let one = test.refresh(&first, NOW + 100).await.unwrap();
    let two = test.refresh(&first, NOW + 104).await.unwrap();
    for tokens in [&one, &two] {
        assert_eq!(Test::unverified(&tokens.access_token)["iss"], MAIL_ISSUER);
        assert!(test.is_active(tokens, NOW + 105).await);
    }

    // The repeat is refused like the first one, which is no reason to end the grant.
    let (group, change) = member(MAIL_GROUP, false);
    modify(idms, group, change).await;
    for tokens in [&first, &one] {
        assert_eq!(
            test.refresh(tokens, NOW + 110).await.unwrap_err(),
            Oauth2Error::InvalidGrant
        );
    }
    let (group, change) = member(MAIL_GROUP, true);
    modify(idms, group, change).await;
    assert!(test.refresh(&first, NOW + 111).await.is_ok());
    let next = test.refresh(&two, NOW + 111).await.unwrap();
    assert!(test.is_active(&next, NOW + 112).await);

    // An old token ends it.
    assert_eq!(
        test.refresh(&first, NOW + 131).await.unwrap_err(),
        Oauth2Error::InvalidGrant
    );
    assert!(!test.is_active(&next, NOW + 132).await);
    assert_eq!(
        test.refresh(&next, NOW + 132).await.unwrap_err(),
        Oauth2Error::InvalidGrant
    );

    // An old token also ends it while the person can't have a new one.
    let first = test.sign_in().await;
    let second = test.refresh(&first, NOW + 100).await.unwrap();
    let (group, change) = member(MAIL_GROUP, false);
    modify(idms, group, change).await;
    assert!(test.refresh(&first, NOW + 200).await.is_err());
    let (group, change) = member(MAIL_GROUP, true);
    modify(idms, group, change).await;
    assert_eq!(
        test.refresh(&second, NOW + 201).await.unwrap_err(),
        Oauth2Error::InvalidGrant
    );
}

/// The settings that let a grant, or its replaced refresh tokens, continue for longer.
#[idm_test]
async fn lasting_grants(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    const DAY: u32 = 24 * 3600;
    let test = Test::new(idms).await;
    let changes = [
        Attribute::OAuth2GrantLifetime,
        Attribute::OAuth2RefreshTokenReuse,
        Attribute::OAuth2RefreshTokenExpiry,
    ]
    .into_iter()
    .zip([30 * DAY, DAY, 10 * DAY])
    .flat_map(|(name, value)| {
        [
            Modify::Purged(name.clone()),
            Modify::Present(name, Value::Uint32(value)),
        ]
    })
    .collect();
    modify(idms, test.exchange, changes).await;
    modify(
        idms,
        UUID_IDM_ALL_ACCOUNTS,
        vec![Modify::Present(
            Attribute::OAuth2GrantLifetimeLimit,
            Value::Uint32(30 * DAY),
        )],
    )
    .await;

    let first = test.sign_in().await;
    let second = test.refresh(&first, NOW + 600).await.unwrap();
    // A replaced token still works, with the same checks.
    let (group, change) = member(MAIL_GROUP, false);
    modify(idms, group, change).await;
    let before = test.sessions().await;
    for tokens in [&first, &second] {
        assert_eq!(
            test.refresh(tokens, NOW + 700).await.unwrap_err(),
            Oauth2Error::InvalidGrant
        );
    }
    assert_eq!(test.sessions().await, before);
    let (group, change) = member(MAIL_GROUP, true);
    modify(idms, group, change).await;
    let again = test.refresh(&first, NOW + 800).await.unwrap();
    assert_eq!(Test::unverified(&again.access_token)["iss"], MAIL_ISSUER);
    let third = test.refresh(&second, NOW + 900).await.unwrap();
    assert!(test.is_active(&third, NOW + 901).await);

    // The scope maps of the ADFS client end such a grant, as they do without a token client.
    let (group, change) = member(UUID_TESTGROUP, false);
    modify(idms, group, change).await;
    assert_eq!(
        test.refresh(&third, NOW + 1000).await.unwrap_err(),
        Oauth2Error::InvalidGrant
    );
    let (group, change) = member(UUID_TESTGROUP, true);
    modify(idms, group, change).await;
    assert_eq!(
        test.refresh(&third, NOW + 1001).await.unwrap_err(),
        Oauth2Error::InvalidGrant
    );
}

/// Two replicas each create a client with the same name, so that neither of them remains. The
/// setting then has no target.
#[idm_test]
async fn token_client_in_conflict(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let (replica, _delayed, _audit) = setup_idm_test(TestConfiguration::default()).await;
    let test = Test::new(idms).await;
    copy_to(idms, &replica, NOW).await;

    let create = async |idms: &IdmServer, ct| {
        let uuid = Uuid::new_v4();
        let mut client = new_client(uuid, "new_service");
        client.add_ava(
            Attribute::OAuth2RsResourceIndicators,
            Value::ResourceIndicator(RESOURCE.to_string()),
        );
        client.add_ava(
            Attribute::OAuth2RsScopeMap,
            Value::new_oauthscopemap(MAIL_GROUP, set(&["mail:read"])).unwrap(),
        );
        let mut tx = idms.proxy_write(at(ct)).await.unwrap();
        tx.qs_write.internal_create(vec![client]).unwrap();
        tx.commit().unwrap();
        uuid
    };
    let target = create(idms, NOW + 1).await;
    modify(idms, test.exchange, token_client(Some(target))).await;
    let code = test.code().await;
    let tokens = test.sign_in().await;
    assert!(test.is_active(&tokens, NOW).await);
    create(&replica, NOW + 2).await;

    replicate(idms, &replica, NOW + 3).await;
    replicate(&replica, idms, NOW + 4).await;
    for server in [idms, &replica] {
        let mut tx = server.proxy_read().await.unwrap();
        assert!(tx.qs_read.internal_search_uuid(target).is_err());
        assert_eq!(
            tx.qs_read
                .internal_search_uuid(test.exchange)
                .unwrap()
                .get_ava_single_refer(Attribute::OAuth2RsAdfsTokenClient),
            Some(target)
        );
        drop(tx);

        let test = Test {
            idms: server,
            uat: test.uat.clone(),
            ..test
        };
        assert!(matches!(
            test.step_for(RESOURCE).await,
            Ok(AuthoriseStep::Denied { .. })
        ));
        for result in [
            test.use_code(&code, NOW + 5).await,
            test.refresh(&tokens, NOW + 5).await,
        ] {
            assert_eq!(result.unwrap_err(), Oauth2Error::InvalidGrant);
        }
        // The client can still be changed.
        modify(
            server,
            test.exchange,
            vec![Modify::Present(
                Attribute::OAuth2AllowLocalhostRedirect,
                Value::Bool(true),
            )],
        )
        .await;
    }

    // A new replica also gets it.
    let (new, _delayed, _audit) = setup_idm_test(TestConfiguration::default()).await;
    copy_to(idms, &new, NOW + 6).await;
    let result = exchange(&new, APPLE_MAIL, refresh_grant(&tokens), at(NOW + 7)).await;
    assert_eq!(result.unwrap_err(), Oauth2Error::InvalidGrant);

    // An administrator corrects it, and the applications continue.
    modify(idms, test.exchange, token_client(Some(test.mail))).await;
    assert!(test.refresh(&tokens, NOW + 8).await.is_ok());
    assert!(test.use_code(&code, NOW + 8).await.is_ok());
}
