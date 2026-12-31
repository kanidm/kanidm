//! Tests for refresh tokens that still work after they were replaced.

use super::super::super::{AccessTokenIntrospectRequest, Audience};
use super::*;
use crate::value::OAuth2Session;

/// The time between two refreshes counts as this at most.
const GAP: u64 = HOUR;

fn reuse(limit: Option<u64>) -> Vec<Modify> {
    let mut changes = vec![Modify::Purged(Attribute::OAuth2RefreshTokenReuse)];
    changes.extend(limit.map(|seconds| {
        Modify::Present(
            Attribute::OAuth2RefreshTokenReuse,
            Value::Uint32(seconds as u32),
        )
    }));
    changes
}

/// Another process has the same tokens.
fn copy(tokens: &AccessTokenResponse) -> AccessTokenResponse {
    serde_json::from_str(&serde_json::to_string(tokens).unwrap()).unwrap()
}

/// The grants last for 30 days here, and the refresh tokens don't expire before.
async fn start(idms: &IdmServer, limit: Option<u64>) -> Test<'_> {
    let test = Test::new(idms, Some(30 * DAY), Some(90 * DAY)).await;
    modify(idms, test.client, reuse(limit)).await;
    test
}

/// All sessions of the applications that aren't revoked.
async fn sessions(test: &Test<'_>) -> Vec<(Uuid, OAuth2Session)> {
    test.person()
        .await
        .get_ava_as_oauth2session_map(Attribute::OAuth2Session)
        .into_iter()
        .flatten()
        .filter(|(_, session)| !matches!(session.state, SessionState::RevokedAt(_)))
        .map(|(id, session)| (*id, session.clone()))
        .collect()
}

/// Refresh for only some of the scopes.
async fn refresh_for(
    test: &Test<'_>,
    endpoints: Endpoints,
    tokens: &AccessTokenResponse,
    scope: &str,
    ct: u64,
) -> Result<AccessTokenResponse, Oauth2Error> {
    let GrantTypeReq::RefreshToken { refresh_token, .. } = refresh_grant(tokens) else {
        panic!("expected a refresh");
    };
    let grant = GrantTypeReq::RefreshToken {
        refresh_token,
        resource: Vec::new(),
        scope: Some(scope.split_whitespace().map(str::to_string).collect()),
    };
    test.token(endpoints, grant, ct).await
}

/// Without the setting, the server stores nothing new, and an old token ends the grant.
#[idm_test]
async fn off_by_default(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let test = start(idms, None).await;
    for endpoints in [Standard, Adfs] {
        let first = test.sign_in(endpoints).await;
        let second = test.refresh(endpoints, &first, NOW + HOUR).await.unwrap();
        assert!(sessions(&test)
            .await
            .iter()
            .all(|(_, session)| session.current_refresh.is_none()));
        // The ADFS endpoints still allow a short time.
        if endpoints == Adfs {
            let again = test.refresh(endpoints, &first, NOW + HOUR + 29).await;
            assert!(again.is_ok());
        }
        test.assert_ended(endpoints, &first, NOW + HOUR + 99).await;
        assert!(!is_active(idms, &second, at(NOW + HOUR + 100)).await);
        test.assert_ended(endpoints, &second, NOW + HOUR + 100)
            .await;
    }
}

/// Two processes of an application share the tokens, and one is always late.
#[idm_test]
async fn two_processes(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let test = start(idms, Some(DAY)).await;
    for endpoints in [Standard, Adfs] {
        let first = test.sign_in(endpoints).await;
        let mut early = copy(&first);
        let mut late = copy(&first);
        for hour in 1..=100 {
            let ct = NOW + hour * HOUR;
            early = test.refresh(endpoints, &early, ct).await.unwrap();
            late = test.refresh(endpoints, &late, ct + 99).await.unwrap();
            assert_eq!(late.expires_in, OAUTH2_ACCESS_TOKEN_EXPIRY);
            assert_eq!(late.scope, early.scope);
            for tokens in [&early, &late] {
                assert!(is_active(idms, tokens, at(ct + 100)).await);
            }
        }
        // They have the same refresh token, so it doesn't matter which of them is next.
        let ct = NOW + 101 * HOUR;
        let next = test.refresh(endpoints, &late, ct).await.unwrap();
        assert!(test.refresh(endpoints, &early, ct + 99).await.is_ok());
        // The first token is too old now, and that still ends everything.
        test.assert_ended(endpoints, &first, ct + 100).await;
        assert!(!is_active(idms, &next, at(ct + 101)).await);
        test.assert_ended(endpoints, &next, ct + 101).await;
        test.assert_ended(endpoints, &early, ct + 101).await;
    }
}

/// A laptop sleeps every night and over the weekend, and one process keeps its first token. It works
/// until the laptop was in use for the limit.
#[idm_test]
async fn nights_and_weekends(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let test = start(idms, Some(DAY)).await;
    for endpoints in [Standard, Adfs] {
        let first = test.sign_in(endpoints).await;
        let mut current = copy(&first);
        let mut ct = NOW;
        let mut used = 0;
        // It starts on a Friday. The time between two refreshes is a bit less than an hour.
        'days: for sleep in [62 * HOUR, 14 * HOUR, 14 * HOUR, 14 * HOUR] {
            for gap in [3300; 8].into_iter().chain([sleep]) {
                ct += gap;
                used += gap.min(GAP);
                current = test.refresh(endpoints, &current, ct).await.unwrap();
                if used + 99 >= DAY + GAP {
                    break 'days;
                }
                let again = test.refresh(endpoints, &first, ct + 99).await;
                assert!(again.is_ok(), "{endpoints:?} after {used}");
            }
        }
        // That was in the fourth night.
        assert!(ct > NOW + 4 * DAY, "{ct}");
        test.assert_ended(endpoints, &first, ct + 99).await;
        test.assert_ended(endpoints, &current, ct + 100).await;
    }
}

/// A replaced token works for at least the limit, and for less than one [`GAP`] more.
#[idm_test]
async fn limit_is_exact(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let limit = 3 * HOUR;
    let test = start(idms, Some(limit)).await;
    for endpoints in [Standard, Adfs] {
        for (replaced_after, works_for) in [
            (0, limit + GAP),
            (1, limit + GAP - 1),
            (600, limit + GAP - 600),
            (GAP - 1, limit + 1),
            (GAP, limit),
            (GAP + 1, limit),
            (62 * HOUR, limit),
        ] {
            let first = test.sign_in(endpoints).await;
            let replaced = NOW + replaced_after;
            let mut current = test.refresh(endpoints, &first, replaced).await.unwrap();
            // All tokens until then are old ones of this grant.
            let mut old = vec![copy(&first)];
            let last = replaced + works_for - 1;
            let mut ct = replaced;
            while ct + 1800 < last {
                ct += 1800;
                old.push(copy(&current));
                current = test.refresh(endpoints, &current, ct).await.unwrap();
            }
            for tokens in &old {
                let again = test.refresh(endpoints, tokens, last).await;
                assert!(again.is_ok(), "{endpoints:?} {replaced_after}");
            }
            test.assert_ended(endpoints, &first, last + 1).await;
            test.assert_ended(endpoints, &current, last + 1).await;
        }
    }
}

/// Tokens of the same second have different issue times, but that isn't use.
#[idm_test]
async fn refreshes_in_one_second(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let limit = 10;
    let test = start(idms, Some(limit)).await;
    for endpoints in [Standard, Adfs] {
        let first = test.sign_in(endpoints).await;
        let mut current = copy(&first);
        for _ in 0..20 {
            current = test.refresh(endpoints, &current, NOW + GAP).await.unwrap();
        }
        for ct in [NOW + GAP, NOW + GAP + limit - 1] {
            let again = test.refresh(endpoints, &first, ct).await;
            assert!(again.is_ok(), "{endpoints:?} at {ct}");
        }
        test.assert_ended(endpoints, &first, NOW + GAP + limit)
            .await;
    }

    // The same if the replicas in turn have different clocks.
    for endpoints in [Standard, Adfs] {
        let first = test.sign_in(endpoints).await;
        let mut current = copy(&first);
        for _ in 0..20 {
            for ct in [NOW + 60, NOW + 30] {
                current = test.refresh(endpoints, &current, ct).await.unwrap();
            }
        }
        let session = sessions(&test)
            .await
            .into_iter()
            .find(|(_, session)| session.parent == Some(test.uat().session_id));
        let time = session.unwrap().1.current_refresh.unwrap().time;
        assert_eq!(time.in_use, (NOW + 60) as i64);
    }

    // Nor does it count after a long time without use.
    modify(idms, test.client, reuse(Some(GAP + 1))).await;
    for endpoints in [Standard, Adfs] {
        let first = test.sign_in(endpoints).await;
        let mut current = copy(&first);
        for _ in 0..20 {
            current = test.refresh(endpoints, &current, NOW + GAP).await.unwrap();
        }
        assert!(test.refresh(endpoints, &first, NOW + DAY).await.is_ok());
    }
}

/// Only refreshes with the current token count as use, and at most one gap after the last of them.
#[idm_test]
async fn time_without_use(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let test = start(idms, Some(HOUR)).await;
    for endpoints in [Standard, Adfs] {
        let first = test.sign_in(endpoints).await;
        test.refresh(endpoints, &first, NOW + 600).await.unwrap();
        for ct in [NOW + 601, NOW + HOUR, NOW + 2 * DAY, NOW + 29 * DAY] {
            let again = test.refresh(endpoints, &first, ct).await;
            assert!(again.is_ok(), "{endpoints:?} at {ct}");
        }
    }
}

/// An old token gets what is there, and changes nothing.
#[idm_test]
async fn extends_nothing(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let test = start(idms, Some(DAY)).await;
    for endpoints in [Standard, Adfs] {
        modify(
            idms,
            test.client,
            client_settings(Some(30 * DAY), 365 * DAY),
        )
        .await;
        let first = test.sign_in(endpoints).await;
        // From now on an application can be idle for two hours.
        modify(idms, test.client, client_settings(Some(30 * DAY), 2 * HOUR)).await;
        let refreshed = NOW + 600;
        let end = refreshed + 2 * HOUR;
        test.refresh(endpoints, &first, refreshed).await.unwrap();
        // This is for later refreshes.
        modify(
            idms,
            test.client,
            client_settings(Some(30 * DAY), 365 * DAY),
        )
        .await;

        let person = test.person().await;
        let before = sessions(&test).await;
        let mut again = copy(&first);
        for ct in [refreshed + 1, refreshed + 99, end - 1000, end - 60] {
            again = test.refresh(endpoints, &first, ct).await.unwrap();
            assert_eq!(
                again.expires_in,
                OAUTH2_ACCESS_TOKEN_EXPIRY.min((end - ct) as u32)
            );
            if endpoints == Adfs {
                assert_eq!(again.refresh_token_expires_in, Some((end - ct) as u32));
            }
            assert!(is_active(idms, &again, at(ct + 1)).await);
        }
        assert_eq!(sessions(&test).await, before);
        assert_eq!(
            test.person().await.get_changestate(),
            person.get_changestate()
        );
        // The access token ends with the current refresh token.
        assert!(is_active(idms, &again, at(end - 1)).await);
        assert!(!is_active(idms, &again, at(end)).await);
        for tokens in [&again, &first] {
            test.assert_ended(endpoints, tokens, end).await;
        }
    }
}

/// The current refresh token keeps its expiry if an administrator makes the time for later ones shorter.
#[idm_test]
async fn shorter_expiry(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let test = start(idms, Some(DAY)).await;
    for endpoints in [Standard, Adfs] {
        modify(idms, test.client, client_settings(Some(30 * DAY), 2 * HOUR)).await;
        let first = test.sign_in(endpoints).await;
        let second = test.refresh(endpoints, &first, NOW + 60).await.unwrap();
        modify(idms, test.client, client_settings(Some(30 * DAY), 600)).await;
        let ct = NOW + 60 + 660;
        let again = test.refresh(endpoints, &first, ct).await.unwrap();
        assert_eq!(again.expires_in, OAUTH2_ACCESS_TOKEN_EXPIRY);
        if endpoints == Adfs {
            assert_eq!(
                again.refresh_token_expires_in,
                Some((2 * HOUR - 660) as u32)
            );
        }
        assert!(test.refresh(endpoints, &again, ct + 60).await.is_ok());
        assert!(test.refresh(endpoints, &second, ct + 99).await.is_ok());
    }
}

/// The expiry of a token is separate from this, and an expired one doesn't end the grant.
#[idm_test]
async fn expired_tokens(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let test = start(idms, Some(DAY)).await;
    modify(idms, test.client, client_settings(Some(30 * DAY), 2 * HOUR)).await;
    for endpoints in [Standard, Adfs] {
        let first = test.sign_in(endpoints).await;
        let second = test.refresh(endpoints, &first, NOW + HOUR).await.unwrap();
        let again = test.refresh(endpoints, &first, NOW + 2 * HOUR - 1).await;
        assert!(again.is_ok());
        test.assert_ended(endpoints, &first, NOW + 2 * HOUR).await;
        assert!(test
            .refresh(endpoints, &second, NOW + 2 * HOUR)
            .await
            .is_ok());
    }
}

/// An old token has no more time than the grant.
#[idm_test]
async fn end_of_the_grant(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let test = start(idms, Some(7 * DAY)).await;
    for lifetime in [Some(2 * DAY), None] {
        modify(idms, test.client, client_settings(lifetime, 365 * DAY)).await;
        let end = lifetime.map_or(LOGIN_END, |seconds| NOW + seconds);
        for endpoints in [Standard, Adfs] {
            let first = test.sign_in(endpoints).await;
            let second = test.refresh(endpoints, &first, NOW + 60).await.unwrap();
            let again = test.refresh(endpoints, &first, end - 60).await.unwrap();
            assert!(is_active(idms, &again, at(end - 1)).await);
            if lifetime.is_some() {
                assert_eq!(again.expires_in, 60);
                assert!(!is_active(idms, &again, at(end)).await);
            }
            for tokens in [&first, &again, &second] {
                test.assert_ended(endpoints, tokens, end).await;
            }
        }
    }
}

/// Without an end, somebody could use a stolen token for ever, so an old one always ends the grant.
#[idm_test]
async fn needs_an_end(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let test = start(idms, Some(DAY)).await;
    for (lifetime, works) in [(None, false), (Some(30 * DAY), true)] {
        modify(idms, test.client, client_settings(lifetime, 365 * DAY)).await;
        for endpoints in [Standard, Adfs] {
            // This login never expires.
            let session_id = Uuid::new_v4();
            let person = test.person().await;
            let mut login = person
                .get_ava_as_session_map(Attribute::UserAuthTokenSession)
                .and_then(|logins| logins.values().next())
                .unwrap()
                .clone();
            login.state = SessionState::NeverExpires;
            let login = Value::Session(session_id, login);
            let changes = vec![Modify::Present(Attribute::UserAuthTokenSession, login)];
            test.change_person(NOW, changes).await;
            {
                let mut uat = test.uat.lock().unwrap();
                uat.session_id = session_id;
                uat.expiry = None;
            }

            let first = test.approve(endpoints, NOW).await;
            let second = test.refresh(endpoints, &first, NOW + 60).await.unwrap();
            if works {
                assert!(test.refresh(endpoints, &first, NOW + 159).await.is_ok());
                // Without the lifetime, this grant has no end either.
                modify(idms, test.client, client_settings(None, 365 * DAY)).await;
            }
            test.assert_ended(endpoints, &first, NOW + 160).await;
            test.assert_ended(endpoints, &second, NOW + 161).await;
            modify(idms, test.client, client_settings(lifetime, 365 * DAY)).await;
        }
    }
}

/// A replica can get a request before it knows about the login. The client still limits the grant then,
/// and the login has to arrive soon.
#[idm_test]
async fn login_on_another_replica(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let test = start(idms, Some(DAY)).await;
    for (lifetime, works) in [(Some(30 * DAY), true), (None, false)] {
        modify(idms, test.client, client_settings(lifetime, 365 * DAY)).await;
        for endpoints in [Standard, Adfs] {
            // The server has no record of this one.
            test.uat.lock().unwrap().session_id = Uuid::new_v4();
            let first = test.approve(endpoints, NOW).await;
            test.refresh(endpoints, &first, NOW + 60).await.unwrap();
            if works {
                assert!(test.refresh(endpoints, &first, NOW + 159).await.is_ok());
                test.assert_ended(endpoints, &first, NOW + 300).await;
            } else {
                test.assert_ended(endpoints, &first, NOW + 159).await;
            }
        }
    }
}

/// The current value counts, also for a grant from before a change.
#[idm_test]
async fn setting_changes(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let test = start(idms, Some(DAY)).await;
    for endpoints in [Standard, Adfs] {
        for (limit, works) in [
            (None, false),
            (Some(2 * HOUR), false),
            (Some(3 * HOUR), true),
        ] {
            modify(idms, test.client, reuse(Some(DAY))).await;
            let first = test.sign_in(endpoints).await;
            let mut current = copy(&first);
            for hour in 1..=3 {
                current = test
                    .refresh(endpoints, &current, NOW + hour * HOUR)
                    .await
                    .unwrap();
            }
            let ct = NOW + 3 * HOUR + 99;
            assert!(test.refresh(endpoints, &first, ct).await.is_ok());
            modify(idms, test.client, reuse(limit)).await;
            if works {
                assert!(test.refresh(endpoints, &first, ct + 1).await.is_ok());
            } else {
                test.assert_ended(endpoints, &first, ct + 1).await;
                test.assert_ended(endpoints, &current, ct + 2).await;
            }
        }

        // The use while there was no setting counts too.
        modify(idms, test.client, reuse(Some(DAY))).await;
        let first = test.sign_in(endpoints).await;
        modify(idms, test.client, reuse(None)).await;
        let mut current = copy(&first);
        let mut old = Vec::new();
        for hour in 1..=25 {
            old.push(copy(&current));
            let ct = NOW + hour * HOUR;
            current = test.refresh(endpoints, &current, ct).await.unwrap();
        }
        modify(idms, test.client, reuse(Some(DAY))).await;
        let ct = NOW + 25 * HOUR;
        assert!(test.refresh(endpoints, &old[1], ct).await.is_ok());
        test.assert_ended(endpoints, &first, ct).await;
    }
}

/// Nothing says how old a token from before the setting or the upgrade is.
#[idm_test]
async fn tokens_from_before(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let test = start(idms, None).await;
    for endpoints in [Standard, Adfs] {
        for refresh_since in [false, true] {
            modify(idms, test.client, reuse(None)).await;
            let first = test.sign_in(endpoints).await;
            let mut ct = NOW + 60;
            let mut current = copy(&first);
            if !refresh_since {
                current = test.refresh(endpoints, &current, ct).await.unwrap();
            }
            modify(idms, test.client, reuse(Some(DAY))).await;
            if refresh_since {
                // From here on the tokens have what it needs.
                current = test.refresh(endpoints, &current, ct).await.unwrap();
                let second = copy(&current);
                ct += 60;
                current = test.refresh(endpoints, &current, ct).await.unwrap();
                assert!(test.refresh(endpoints, &second, ct + 99).await.is_ok());
            }
            test.assert_ended(endpoints, &first, ct + 100).await;
            test.assert_ended(endpoints, &current, ct + 101).await;
        }
    }
}

/// An old token doesn't bring back a scope that the current one doesn't have any more.
#[idm_test]
async fn narrowed_scopes(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let test = start(idms, Some(DAY)).await;
    // The application asked for less.
    let first = test.sign_in(Standard).await;
    let second = refresh_for(&test, Standard, &first, "openid mail", NOW + 60)
        .await
        .unwrap();
    assert!(first.scope.len() > second.scope.len());
    let again = test.refresh(Standard, &first, NOW + 159).await.unwrap();
    assert_eq!(again.scope, second.scope);
    assert_eq!(
        refresh_for(&test, Standard, &first, "openid groups", NOW + 160)
            .await
            .unwrap_err(),
        Oauth2Error::InvalidScope
    );
    let less = refresh_for(&test, Standard, &first, "mail", NOW + 161)
        .await
        .unwrap();
    assert_eq!(less.scope, ["mail".to_string()].into());
    // That was only for this access token and its refresh token, and changed nothing for the others.
    let third = test.refresh(Standard, &second, NOW + 200).await.unwrap();
    assert_eq!(third.scope, second.scope);

    // The person lost a group for a while.
    let member = PartialValue::Refer(UUID_TESTPERSON_1);
    for endpoints in [Standard, Adfs] {
        let first = test.sign_in(endpoints).await;
        assert!(first.scope.contains("groups"));
        let leave = Modify::Removed(Attribute::Member, member.clone());
        modify(idms, UUID_TESTGROUP, vec![leave]).await;
        let second = test.refresh(endpoints, &first, NOW + 60).await.unwrap();
        assert!(!second.scope.contains("groups"));
        let join = Modify::Present(Attribute::Member, Value::ReferN(UUID_TESTPERSON_1));
        modify(idms, UUID_TESTGROUP, vec![join]).await;
        let again = test.refresh(endpoints, &first, NOW + 159).await.unwrap();
        assert_eq!(again.scope, second.scope);
    }
}

/// One process only has a scope that the person lost. The other one continues with the rest.
#[idm_test]
async fn lost_scopes_of_one_process(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let test = start(idms, Some(DAY)).await;
    let member = PartialValue::Refer(UUID_TESTPERSON_1);
    for is_current in [true, false] {
        let first = test.sign_in(Standard).await;
        let mut current = test.refresh(Standard, &first, NOW + 60).await.unwrap();
        let other = refresh_for(&test, Standard, &first, "groups", NOW + 159)
            .await
            .unwrap();
        if !is_current {
            current = test.refresh(Standard, &current, NOW + 200).await.unwrap();
        }
        let leave = Modify::Removed(Attribute::Member, member.clone());
        modify(idms, UUID_TESTGROUP, vec![leave]).await;
        assert_eq!(
            test.refresh(Standard, &other, NOW + 300).await.unwrap_err(),
            Oauth2Error::InvalidScope
        );
        let next = test.refresh(Standard, &current, NOW + 301).await.unwrap();
        assert!(next.scope.contains("mail"));

        // Without any scope that is left, it ends.
        let scope_map = idms
            .proxy_read()
            .await
            .unwrap()
            .qs_read
            .internal_search_uuid(test.client)
            .unwrap()
            .get_ava_set(Attribute::OAuth2RsScopeMap)
            .unwrap()
            .clone();
        let purge = Modify::Purged(Attribute::OAuth2RsScopeMap);
        modify(idms, test.client, vec![purge]).await;
        test.assert_ended(Standard, &other, NOW + 302).await;
        let restore = Modify::Set(Attribute::OAuth2RsScopeMap, scope_map);
        modify(idms, test.client, vec![restore]).await;
        test.assert_ended(Standard, &next, NOW + 303).await;
        let join = Modify::Present(Attribute::Member, Value::ReferN(UUID_TESTPERSON_1));
        modify(idms, UUID_TESTGROUP, vec![join]).await;
    }
}

/// A token without any scope is no use, and doesn't take the scopes from the other process.
#[idm_test]
async fn empty_scope(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let test = start(idms, Some(DAY)).await;
    let first = test.sign_in(Standard).await;
    let second = test.refresh(Standard, &first, NOW + 60).await.unwrap();
    let empty = refresh_for(&test, Standard, &first, "", NOW + 159)
        .await
        .unwrap();
    assert_eq!(
        test.refresh(Standard, &empty, NOW + 160).await.unwrap_err(),
        Oauth2Error::InvalidScope
    );
    let third = test.refresh(Standard, &second, NOW + 200).await.unwrap();
    assert_eq!(third.scope, second.scope);
    assert!(test.refresh(Standard, &third, NOW + 300).await.is_ok());
}

/// An old token doesn't bring back a resource that an administrator removed before the last refresh.
#[idm_test]
async fn removed_resources(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    const MAIL: &str = "https://mail.example.com";
    const CALENDAR: &str = "https://calendar.example.com";
    let test = start(idms, Some(DAY)).await;
    let attribute = Attribute::OAuth2RsResourceIndicators;
    let add = |uri: &str| Modify::Present(attribute.clone(), Value::ResourceIndicator(uri.into()));
    let remove = |uri| Modify::Removed(attribute.clone(), PartialValue::new_utf8s(uri));
    let refresh_for = async |tokens, resource: &str, ct| {
        let mut grant = refresh_grant(tokens);
        if let GrantTypeReq::RefreshToken {
            resource: asked, ..
        } = &mut grant
        {
            asked.push(resource.to_string());
        }
        test.token(Standard, grant, ct).await
    };
    let audience = async |tokens: &AccessTokenResponse, ct| {
        let request = AccessTokenIntrospectRequest {
            token: tokens.access_token.clone(),
            token_type_hint: None,
            client_post_auth: Default::default(),
        };
        idms.proxy_read()
            .await
            .unwrap()
            .check_oauth2_token_introspect(&request, at(ct))
            .unwrap()
            .aud
    };
    modify(idms, test.client, vec![add(CALENDAR)]).await;

    let secret = PkceS256Secret::default();
    let request = serde_json::from_value(json!({
        "response_type": "code",
        "client_id": "test_resource_server",
        "redirect_uri": REDIRECT,
        "scope": "openid email mail",
        "resource": [MAIL, CALENDAR],
        "code_challenge": URL_SAFE_NO_PAD.encode(secret.to_challenge()),
        "code_challenge_method": "S256",
    }))
    .unwrap();
    let transaction = AuthoriseTransaction::new(request, at(NOW));
    let (_, _, location) = consent(idms, &test.uat(), &transaction).await;
    let code = location
        .query_pairs()
        .find_map(|(key, value)| (key == "code").then(|| value.into_owned()))
        .unwrap();
    let code = (code, Some(secret.verifier().to_string()));
    let first = test.use_code(Standard, &code, NOW).await.unwrap();
    let second = test.refresh(Standard, &first, NOW + 60).await.unwrap();
    let again = refresh_for(&first, CALENDAR, NOW + 159).await.unwrap();
    let calendar = Some(Audience::One(CALENDAR.to_string()));
    assert_eq!(audience(&again, NOW + 159).await, calendar);

    modify(idms, test.client, vec![remove(CALENDAR)]).await;
    let third = test.refresh(Standard, &second, NOW + 200).await.unwrap();
    modify(idms, test.client, vec![add(CALENDAR)]).await;
    for tokens in [&first, &second, &third] {
        let again = test.refresh(Standard, tokens, NOW + 230).await.unwrap();
        let mail = Some(Audience::One(MAIL.to_string()));
        assert_eq!(audience(&again, NOW + 230).await, mail);
        assert_eq!(
            refresh_for(tokens, CALENDAR, NOW + 230).await.unwrap_err(),
            Oauth2Error::InvalidTarget
        );
    }
}

/// An administrator can change how a resource is written.
#[idm_test]
async fn respelled_resource(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    const RESOURCE: &str = "https://mail.example.com";
    let test = start(idms, Some(DAY)).await;
    let first = test.sign_in(Adfs).await;
    let attribute = Attribute::OAuth2RsResourceIndicators;
    let with_slash = Value::ResourceIndicator(format!("{RESOURCE}/"));
    let changes = vec![
        Modify::Removed(attribute.clone(), PartialValue::new_utf8s(RESOURCE)),
        Modify::Present(attribute, with_slash),
    ];
    modify(idms, test.client, changes).await;
    test.refresh(Adfs, &first, NOW + 60).await.unwrap();
    assert!(test.refresh(Adfs, &first, NOW + 159).await.is_ok());
}

/// Everything that ends a grant also does so for an old token.
#[idm_test]
async fn ended_grants(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    #[derive(Clone, Copy, Debug)]
    enum End {
        ByTheApplication,
        OAuth2Session,
        Login,
        Account,
        ScopeMap,
        Client,
    }
    use End::*;

    let test = start(idms, Some(DAY)).await;
    let scope_map = idms
        .proxy_read()
        .await
        .unwrap()
        .qs_read
        .internal_search_uuid(test.client)
        .unwrap()
        .get_ava_set(Attribute::OAuth2RsScopeMap)
        .unwrap()
        .clone();
    for end in [
        ByTheApplication,
        OAuth2Session,
        Login,
        Account,
        ScopeMap,
        Client,
    ] {
        let mut grants = Vec::new();
        for endpoints in [Standard, Adfs] {
            let first = test.sign_in(endpoints).await;
            let second = test.refresh(endpoints, &first, NOW + 60).await.unwrap();
            assert!(test.refresh(endpoints, &first, NOW + 159).await.is_ok());

            let ct = at(NOW + 160);
            let mut tx = idms.proxy_write(ct).await.unwrap();
            let login = test.uat().session_id;
            match end {
                ByTheApplication => tx
                    .oauth2_token_revoke(
                        &TokenRevokeRequest {
                            token: second.access_token.clone(),
                            token_type_hint: None,
                            client_post_auth: Default::default(),
                        },
                        ct,
                    )
                    .unwrap(),
                OAuth2Session => {
                    let person = tx.qs_write.internal_search_uuid(UUID_TESTPERSON_1).unwrap();
                    let (id, _) = person
                        .get_ava_as_oauth2session_map(Attribute::OAuth2Session)
                        .and_then(|map| map.iter().find(|(_, s)| s.parent == Some(login)))
                        .unwrap();
                    tx.account_destroy_oauth2_session(&DestroySessionTokenEvent {
                        ident: Identity::from_impersonate_entry_readonly(person.clone()),
                        target: UUID_TESTPERSON_1,
                        token_id: *id,
                    })
                    .unwrap();
                }
                Login => tx
                    .account_destroy_session_token(&DestroySessionTokenEvent::new_internal(
                        UUID_TESTPERSON_1,
                        login,
                    ))
                    .unwrap(),
                Account | ScopeMap | Client => (),
            }
            tx.commit().unwrap();
            grants.push((endpoints, first, second));
        }
        let expired = Value::new_datetime_epoch(at(NOW + 160));
        match end {
            Account => {
                let expire = Modify::Present(Attribute::AccountExpire, expired);
                test.change_person(NOW + 160, vec![expire]).await;
            }
            ScopeMap => {
                let purge = Modify::Purged(Attribute::OAuth2RsScopeMap);
                modify(idms, test.client, vec![purge]).await;
            }
            Client => {
                let mut tx = idms.proxy_write(at(NOW + 160)).await.unwrap();
                tx.qs_write.internal_delete_uuid(test.client).unwrap();
                tx.commit().unwrap();
            }
            ByTheApplication | OAuth2Session | Login => (),
        }
        for (endpoints, first, second) in &grants {
            for tokens in [first, second] {
                let result = test.refresh(*endpoints, tokens, NOW + 161).await;
                assert!(result.is_err(), "{endpoints:?} {end:?}");
            }
        }
        match end {
            Account => {
                let purge = Modify::Purged(Attribute::AccountExpire);
                test.change_person(NOW + 162, vec![purge]).await;
            }
            ScopeMap => {
                let restore = Modify::Set(Attribute::OAuth2RsScopeMap, scope_map.clone());
                modify(idms, test.client, vec![restore]).await;
            }
            _ => (),
        }
    }
}

/// The endpoints don't accept the tokens of each other, and that doesn't end the grant.
#[idm_test]
async fn other_endpoints(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let test = start(idms, Some(DAY)).await;
    for (endpoints, others) in [(Standard, Adfs), (Adfs, Standard)] {
        let first = test.sign_in(endpoints).await;
        test.refresh(endpoints, &first, NOW + 60).await.unwrap();
        test.assert_ended(others, &first, NOW + 159).await;
        assert!(test.refresh(endpoints, &first, NOW + 160).await.is_ok());
    }
}

/// Every replica counts the use on the other ones, as soon as it knows about it. Until then it can
/// miss that, so a token can work for longer by the time for which the replicas were apart.
#[idm_test]
async fn replicas_in_turn(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let limit = 3 * HOUR;
    let (replica, _delayed, _audit) = setup_idm_test(TestConfiguration::default()).await;
    let test = start(idms, Some(limit)).await;
    let on_replica = Test {
        idms: &replica,
        client: test.client,
        uat: Mutex::new(test.uat()),
    };
    let firsts = [
        (Standard, test.approve(Standard, NOW).await),
        (Adfs, test.approve(Adfs, NOW).await),
    ];
    copy_to(idms, &replica, NOW + 1).await;

    let mut current = firsts
        .each_ref()
        .map(|(endpoints, tokens)| (*endpoints, copy(tokens)));
    for number in 1..=8 {
        let ct = NOW + number * HOUR / 2 - 10;
        let (here, there) = if number % 2 == 0 {
            (&test, &on_replica)
        } else {
            (&on_replica, &test)
        };
        for (index, (endpoints, tokens)) in current.iter_mut().enumerate() {
            *tokens = here.refresh(*endpoints, tokens, ct).await.unwrap();
            assert!(here.refresh(*endpoints, &firsts[index].1, ct).await.is_ok());
        }
        replicate(here.idms, there.idms, ct + 1).await;
        assert_eq!(sessions(&test).await, sessions(&on_replica).await);
    }
    for (endpoints, tokens) in &firsts {
        for test in [&test, &on_replica] {
            test.assert_ended(*endpoints, tokens, NOW + limit + GAP)
                .await;
        }
    }
}

/// Both replicas continue the same grant while they are apart. The later refresh counts, with what it
/// knows.
#[idm_test]
async fn replicas_apart(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let limit = 3 * HOUR;
    let (replica, _delayed, _audit) = setup_idm_test(TestConfiguration::default()).await;
    let test = start(idms, Some(limit)).await;
    let on_replica = Test {
        idms: &replica,
        client: test.client,
        uat: Mutex::new(test.uat()),
    };
    let first = test.approve(Standard, NOW).await;
    copy_to(idms, &replica, NOW + 1).await;

    let apart = 2 * HOUR;
    let mut here = copy(&first);
    for number in 1..=4 {
        let ct = NOW + number * HOUR / 2 - 10;
        here = refresh_for(&test, Standard, &here, "mail", ct)
            .await
            .unwrap();
    }
    let there = refresh_for(
        &on_replica,
        Standard,
        &first,
        "openid email",
        NOW + apart - 5,
    )
    .await
    .unwrap();
    replicate(idms, &replica, NOW + apart).await;
    replicate(&replica, idms, NOW + apart).await;
    let merged = sessions(&test).await;
    assert_eq!(merged, sessions(&on_replica).await);
    let record = merged[0].1.current_refresh.as_ref().unwrap();
    assert_eq!(record.scopes, there.scope);
    // It only knows about one refresh.
    assert_eq!(record.time.in_use, (NOW + GAP) as i64);

    // The token that lost has nothing in common with the current one, which doesn't end the grant.
    assert_eq!(
        test.refresh(Standard, &here, NOW + apart)
            .await
            .unwrap_err(),
        Oauth2Error::InvalidScope
    );

    // The first token still ends, at the latest after the limit and the time apart.
    let mut current = there;
    let mut ct = NOW + apart - 5;
    while ct + 1800 < NOW + limit + GAP + apart {
        ct += 1800;
        current = test.refresh(Standard, &current, ct).await.unwrap();
    }
    let end = NOW + limit + GAP + apart;
    test.assert_ended(Standard, &first, end).await;
    test.assert_ended(Standard, &current, end + 1).await;
}

/// The refresh of the other replica was later, and it knows about much more use. The token that lost is
/// still a new one.
#[idm_test]
async fn token_of_the_earlier_replica(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let (replica, _delayed, _audit) = setup_idm_test(TestConfiguration::default()).await;
    let test = start(idms, Some(HOUR)).await;
    let on_replica = Test {
        idms: &replica,
        client: test.client,
        uat: Mutex::new(test.uat()),
    };
    let first = test.approve(Standard, NOW).await;
    copy_to(idms, &replica, NOW + 1).await;
    let apart = 4 * HOUR;
    let there = on_replica
        .refresh(Standard, &first, NOW + apart - 5)
        .await
        .unwrap();
    let mut here = copy(&first);
    for hour in 1..=4 {
        here = test
            .refresh(Standard, &here, NOW + hour * HOUR)
            .await
            .unwrap();
    }
    replicate(idms, &replica, NOW + apart + 1).await;
    replicate(&replica, idms, NOW + apart + 1).await;
    for test in [&test, &on_replica] {
        for ct in [apart + 5, apart + HOUR] {
            assert!(test.refresh(Standard, &there, NOW + ct).await.is_ok());
        }
        test.assert_ended(Standard, &first, NOW + apart + HOUR)
            .await;
    }
}

/// A replica can get a token that is later than what it knows. Its own record says nothing about that.
#[idm_test]
async fn later_token_of_a_replica(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let (replica, _delayed, _audit) = setup_idm_test(TestConfiguration::default()).await;
    let test = start(idms, Some(DAY)).await;
    let on_replica = Test {
        idms: &replica,
        client: test.client,
        uat: Mutex::new(test.uat()),
    };
    let first = test.approve(Standard, NOW).await;
    copy_to(idms, &replica, NOW + 1).await;
    refresh_for(&test, Standard, &first, "mail", NOW + 60)
        .await
        .unwrap();
    let later = on_replica
        .refresh(Standard, &first, NOW + 61)
        .await
        .unwrap();
    let next = test.refresh(Standard, &later, NOW + 62).await.unwrap();
    assert_eq!(next.scope, first.scope);
}
