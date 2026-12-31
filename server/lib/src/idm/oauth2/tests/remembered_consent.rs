//! When a person is asked again, and when what they approved before is enough.
use super::*;
use crate::valueset::OAuth2AccountConsent;

const APP: &str = "https://demo.example.com/oauth2/result";
const MAIL: &str = "https://mail.example.com/jmap";
const FILES: &str = "https://files.example.com/";

/// A request that only differs from others in the parts that matter for consent.
#[derive(Clone)]
struct Request {
    client: &'static str,
    redirect_uri: &'static str,
    scopes: &'static [&'static str],
    resources: &'static [&'static str],
    prompt: Vec<Prompt>,
}

const fn request() -> Request {
    Request {
        client: "test_resource_server",
        redirect_uri: APP,
        scopes: &["openid"],
        resources: &[MAIL],
        prompt: Vec::new(),
    }
}

async fn authorise_as(
    idms: &IdmServer,
    ident: &Identity,
    request: &Request,
) -> Result<AuthoriseResponse, Oauth2Error> {
    let mut auth_req = auth_req_with_prompt(
        PkceS256Secret::default().to_request(),
        request.prompt.clone(),
    );
    auth_req.client_id = request.client.to_string();
    auth_req.redirect_uri = Url::parse(request.redirect_uri).unwrap();
    auth_req.scope = request.scopes.iter().map(|s| s.to_string()).collect();
    if !request.resources.is_empty() {
        auth_req
            .unknown_keys
            .insert("resource".to_string(), request.resources.into());
    }
    idms.proxy_read().await.unwrap().check_oauth2_authorisation(
        Some(ident),
        &auth_req,
        &AuthorisationRequestContext::default(),
        Duration::from_secs(TEST_CURRENT_TIME),
    )
}

async fn person(idms: &IdmServer, uuid: Uuid) -> Identity {
    let mut tx = idms.proxy_read().await.unwrap();
    Identity::from_impersonate_entry_readwrite(tx.qs_read.internal_search_uuid(uuid).unwrap())
}

/// The consent token if the person is asked, or None if the request passes.
async fn asked(idms: &IdmServer, uuid: Uuid, request: &Request) -> Option<String> {
    match authorise_as(idms, &person(idms, uuid).await, request).await {
        Ok(AuthoriseResponse::ConsentRequested { consent_token, .. }) => Some(consent_token),
        Ok(AuthoriseResponse::Permitted(_)) => None,
        other => panic!("unexpected response {other:?}"),
    }
}

async fn asks(idms: &IdmServer, request: &Request) -> bool {
    asked(idms, UUID_TESTPERSON_1, request).await.is_some()
}

/// Every approval has a time of its own, as it does on a running server.
async fn approve(idms: &IdmServer, request: &Request) {
    let ct = Duration::from_secs(TEST_CURRENT_TIME);
    let token = asked(idms, UUID_TESTPERSON_1, request)
        .await
        .expect("the person must be asked first");
    let ident = person(idms, UUID_TESTPERSON_1).await;
    let mut tx = idms.proxy_write(ct).await.unwrap();
    tx.check_oauth2_authorise_permit(&ident, &token, ct)
        .unwrap();
    tx.commit().unwrap();
}

async fn stored(idms: &IdmServer) -> Option<OAuth2AccountConsent> {
    let ident = person(idms, UUID_TESTPERSON_1).await;
    ident
        .get_user_entry()
        .unwrap()
        .get_ava_set(Attribute::OAuth2Consent)
        .and_then(|vs| vs.as_oauth2_consent())
        .cloned()
}

async fn change(idms: &IdmServer, target: Uuid, changes: Vec<Modify>) {
    let ct = Duration::from_secs(TEST_CURRENT_TIME);
    let mut tx = idms.proxy_write(ct).await.unwrap();
    tx.qs_write
        .internal_modify_uuid(target, &ModifyList::new_list(changes))
        .unwrap();
    tx.commit().unwrap();
}

async fn change_as(
    idms: &IdmServer,
    actor: Uuid,
    changes: Vec<Modify>,
) -> Result<(), OperationError> {
    let ident = person(idms, actor).await;
    let target = filter_all!(f_eq(Attribute::Uuid, PartialValue::Uuid(UUID_TESTPERSON_1)));
    let ct = Duration::from_secs(TEST_CURRENT_TIME);
    let mut tx = idms.proxy_write(ct).await.unwrap();
    tx.qs_write
        .impersonate_modify(&target, &target, &ModifyList::new_list(changes), &ident)?;
    tx.commit()
}

/// A public client with a web address, an address of its own scheme and two resources.
async fn setup(idms: &IdmServer) -> Uuid {
    let ct = Duration::from_secs(TEST_CURRENT_TIME);
    let (_uat, _ident, client) = setup_oauth2_resource_server_public(idms, ct).await;
    change(
        idms,
        client,
        vec![
            Modify::Present(
                Attribute::OAuth2RsOrigin,
                Value::new_urln_s("https://demo.example.com/other").unwrap(),
            ),
            Modify::Present(
                Attribute::OAuth2RsOrigin,
                Value::new_urln_s("app://cheese").unwrap(),
            ),
            Modify::Present(
                Attribute::OAuth2AllowLocalhostRedirect,
                Value::new_bool(true),
            ),
            Modify::Present(
                Attribute::OAuth2RsResourceIndicators,
                Value::ResourceIndicator(MAIL.to_string()),
            ),
            Modify::Present(
                Attribute::OAuth2RsResourceIndicators,
                Value::ResourceIndicator(FILES.to_string()),
            ),
        ],
    )
    .await;
    client
}

#[idm_test]
async fn an_approval_answers_the_same_or_a_smaller_request(
    idms: &IdmServer,
    _delayed: &mut IdmServerDelayed,
) {
    setup(idms).await;
    let approved = Request {
        scopes: &["openid", "groups"],
        resources: &[MAIL, FILES],
        ..request()
    };
    approve(idms, &approved).await;

    assert!(!asks(idms, &approved).await);
    for smaller in [
        Request {
            scopes: &["openid"],
            ..approved.clone()
        },
        Request {
            resources: &[FILES],
            ..approved.clone()
        },
        Request {
            prompt: vec![Prompt::None],
            ..approved.clone()
        },
    ] {
        assert!(!asks(idms, &smaller).await);
    }

    // The client can still have the person asked.
    let again = Request {
        prompt: vec![Prompt::Consent],
        ..approved.clone()
    };
    assert!(asks(idms, &again).await);
    approve(idms, &again).await;
    assert!(asks(idms, &again).await);
    assert!(!asks(idms, &approved).await);

    // Tokens for the client itself are not less than tokens for a resource.
    let own_audience = Request {
        resources: &[],
        ..approved.clone()
    };
    assert!(asks(idms, &own_audience).await);
    approve(idms, &own_audience).await;
    assert!(!asks(idms, &own_audience).await);
    assert!(!asks(idms, &approved).await);
}

#[idm_test]
async fn anything_new_asks_again(idms: &IdmServer, _delayed: &mut IdmServerDelayed) {
    let client = setup(idms).await;
    approve(idms, &request()).await;
    assert!(!asks(idms, &request()).await);

    for new in [
        Request {
            scopes: &["openid", "groups"],
            ..request()
        },
        Request {
            resources: &[FILES],
            ..request()
        },
        Request {
            resources: &[MAIL, FILES],
            ..request()
        },
        Request {
            redirect_uri: "https://demo.example.com/other",
            ..request()
        },
    ] {
        assert!(asks(idms, &new).await);
        let silent = Request {
            prompt: vec![Prompt::None],
            ..new
        };
        let ident = person(idms, UUID_TESTPERSON_1).await;
        assert!(matches!(
            authorise_as(idms, &ident, &silent).await,
            Ok(AuthoriseResponse::Reject(reject))
                if reject.error == Oauth2Error::InteractionRequired
        ));
    }

    // Two approvals are never added together.
    approve(
        idms,
        &Request {
            resources: &[FILES],
            ..request()
        },
    )
    .await;
    assert!(
        asks(
            idms,
            &Request {
                resources: &[MAIL, FILES],
                ..request()
            }
        )
        .await
    );

    // Another person, and another client that is the same apart from its name.
    let ct = Duration::from_secs(TEST_CURRENT_TIME);
    let mut tx = idms.proxy_write(ct).await.unwrap();
    tx.qs_write
        .internal_create(vec![
            E_TESTPERSON_2.clone(),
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
                (Attribute::Name, Value::new_iname("other_client")),
                (Attribute::DisplayName, Value::new_utf8s("other_client")),
                (
                    Attribute::OAuth2RsOriginLanding,
                    Value::new_url_s(APP).unwrap()
                ),
                (
                    Attribute::OAuth2RsResourceIndicators,
                    Value::ResourceIndicator(MAIL.to_string())
                ),
                (
                    Attribute::OAuth2RsScopeMap,
                    Value::new_oauthscopemap(
                        UUID_IDM_ALL_ACCOUNTS,
                        btreeset![OAUTH2_SCOPE_OPENID.to_string()]
                    )
                    .unwrap()
                )
            ),
        ])
        .unwrap();
    tx.commit().unwrap();
    assert!(asked(idms, UUID_TESTPERSON_2, &request()).await.is_some());
    assert!(
        asks(
            idms,
            &Request {
                client: "other_client",
                ..request()
            }
        )
        .await
    );

    // The administrator gives the client another scope for everybody.
    change(
        idms,
        client,
        vec![Modify::Present(
            Attribute::OAuth2RsSupScopeMap,
            Value::new_oauthscopemap(UUID_IDM_ALL_ACCOUNTS, btreeset!["added".to_string()])
                .unwrap(),
        )],
    )
    .await;
    assert!(asks(idms, &request()).await);
}

/// An approval doesn't get past the configuration of the client.
#[idm_test]
async fn an_approval_does_not_replace_the_other_checks(
    idms: &IdmServer,
    _delayed: &mut IdmServerDelayed,
) {
    let client = setup(idms).await;
    approve(idms, &request()).await;
    let ident = person(idms, UUID_TESTPERSON_1).await;

    let resource = |uri: &str| PartialValue::new_utf8s(uri);
    change(
        idms,
        client,
        vec![Modify::Removed(
            Attribute::OAuth2RsResourceIndicators,
            resource(MAIL),
        )],
    )
    .await;
    assert_eq!(
        authorise_as(idms, &ident, &request()).await.unwrap_err(),
        Oauth2Error::InvalidTarget
    );

    change(
        idms,
        client,
        vec![
            Modify::Present(
                Attribute::OAuth2RsResourceIndicators,
                Value::ResourceIndicator(MAIL.to_string()),
            ),
            Modify::Removed(
                Attribute::OAuth2RsOrigin,
                PartialValue::Url(Url::parse(APP).unwrap()),
            ),
        ],
    )
    .await;
    assert_eq!(
        authorise_as(idms, &ident, &request()).await.unwrap_err(),
        Oauth2Error::InvalidOrigin
    );
}

/// Another application on the device could listen at these addresses, so it must not get a code
/// without the person noticing. That includes a client that was approved at its web address.
#[idm_test]
async fn addresses_that_prove_nothing_always_ask(
    idms: &IdmServer,
    _delayed: &mut IdmServerDelayed,
) {
    let client = setup(idms).await;
    // Even if an administrator registers them, and the client could use them anyway.
    let local = [
        "http://127.0.0.1:1234/callback",
        "http://localhost/callback",
        "https://localhost/callback",
        "https://localhost.:8443/callback",
        "https://app.localhost:8443/callback",
        "https://127.0.0.1:8443/callback",
        "https://[::1]:8443/callback",
        "https://[::ffff:127.0.0.1]:8443/callback",
    ];
    let register = local
        .iter()
        .map(|uri| Modify::Present(Attribute::OAuth2RsOrigin, Value::new_urln_s(uri).unwrap()));
    change(idms, client, register.collect()).await;
    for resources in [&[] as &[&str], &[MAIL]] {
        let web = Request {
            resources,
            ..request()
        };
        approve(idms, &web).await;
        assert!(!asks(idms, &web).await);
        let remembered = stored(idms).await;
        assert!(remembered.is_some());

        for redirect_uri in ["app://cheese"].into_iter().chain(local) {
            let unproven = Request {
                redirect_uri,
                ..web.clone()
            };
            assert!(asks(idms, &unproven).await, "{redirect_uri}");
            approve(idms, &unproven).await;
            assert!(asks(idms, &unproven).await, "{redirect_uri}");
            assert_eq!(stored(idms).await, remembered, "{redirect_uri}");
        }
    }

    // A web address without TLS.
    change(
        idms,
        client,
        vec![
            Modify::Purged(Attribute::OAuth2RsOrigin),
            Modify::Purged(Attribute::OAuth2RsOriginLanding),
            Modify::Present(
                Attribute::OAuth2RsOriginLanding,
                Value::new_url_s("http://demo.example.com/callback").unwrap(),
            ),
        ],
    )
    .await;
    let insecure = Request {
        redirect_uri: "http://demo.example.com/callback",
        ..request()
    };
    let remembered = stored(idms).await;
    approve(idms, &insecure).await;
    assert!(asks(idms, &insecure).await);
    assert_eq!(stored(idms).await, remembered);
}

/// The client secret is the proof, so the address doesn't matter.
#[idm_test]
async fn confidential_clients_are_remembered_at_every_address(
    idms: &IdmServer,
    _delayed: &mut IdmServerDelayed,
) {
    let ct = Duration::from_secs(TEST_CURRENT_TIME);
    let (_secret, _uat, _ident, client) =
        setup_oauth2_resource_server_basic(idms, ct, true, false).await;
    change(
        idms,
        client,
        vec![Modify::Present(
            Attribute::OAuth2RsOrigin,
            Value::new_urln_s("app://confidential").unwrap(),
        )],
    )
    .await;
    for redirect_uri in [APP, "app://confidential"] {
        let request = Request {
            redirect_uri,
            resources: &[],
            ..request()
        };
        approve(idms, &request).await;
        assert!(!asks(idms, &request).await, "{redirect_uri}");
    }
}

/// Records from before the approvals had an address can't answer a request.
#[idm_test]
async fn the_earlier_records_do_not_count(idms: &IdmServer, _delayed: &mut IdmServerDelayed) {
    let client = setup(idms).await;
    change(
        idms,
        UUID_TESTPERSON_1,
        vec![Modify::Present(
            Attribute::OAuth2ConsentScopeMap,
            Value::OauthScopeMap(
                client,
                btreeset!["openid".to_string(), "supplement".to_string()],
            ),
        )],
    )
    .await;
    assert!(
        asks(
            idms,
            &Request {
                resources: &[],
                ..request()
            }
        )
        .await
    );
}

fn new_session(client: Uuid) -> crate::value::OAuth2Session {
    crate::value::OAuth2Session {
        parent: None,
        state: SessionState::NeverExpires,
        issued_at: OffsetDateTime::UNIX_EPOCH + Duration::from_secs(TEST_CURRENT_TIME),
        rs_uuid: client,
        dynamic: None,
        rotated_from: None,
        current_refresh: None,
        authorised_at: None,
    }
}

fn session(client: Uuid) -> (Uuid, Modify) {
    let id = Uuid::new_v4();
    let session = new_session(client);
    (
        id,
        Modify::Present(Attribute::OAuth2Session, Value::OAuth2Session(id, session)),
    )
}

#[idm_test]
async fn ending_a_session_by_hand_withdraws_consent(
    idms: &IdmServer,
    _delayed: &mut IdmServerDelayed,
) {
    let client = setup(idms).await;
    let end = |id: Uuid| {
        vec![Modify::Removed(
            Attribute::OAuth2Session,
            PartialValue::Refer(id),
        )]
    };
    approve(idms, &request()).await;

    // A change by the server itself, as when the client revokes its token or a session expires.
    let (id, present) = session(client);
    change(idms, UUID_TESTPERSON_1, vec![present]).await;
    change(idms, UUID_TESTPERSON_1, end(id)).await;
    assert!(!asks(idms, &request()).await);

    // Somebody who can see it but not end it changes nothing.
    change(
        idms,
        UUID_IDM_SERVICE_DESK,
        vec![Modify::Present(
            Attribute::Member,
            Value::ReferN(UUID_ADMIN),
        )],
    )
    .await;
    let (id, present) = session(client);
    change(idms, UUID_TESTPERSON_1, vec![present]).await;
    let refused = change_as(idms, UUID_ADMIN, end(id)).await;
    assert_eq!(refused, Err(OperationError::AccessDenied));
    assert!(!asks(idms, &request()).await);

    // The session of an app that registered itself for the same service, one that has expired since the
    // last change of the account, and one that the server removes because the person has logged out.
    let now = Duration::from_secs(TEST_CURRENT_TIME);
    let mut registered = new_session(client);
    registered.dynamic = Some(Box::new(crate::value::OAuth2DynamicGrant {
        resource: None,
        profile: None,
        eligibility: None,
        binding: None,
        writer: None,
        client_digest: vec![0; 32],
        registration: Uuid::new_v4(),
        generation: Uuid::new_v4(),
        key_id: "key".to_string(),
        authorised_at: OffsetDateTime::UNIX_EPOCH + now,
        scopes: btreeset!["read".to_string()],
        label: None,
        pending: false,
    }));
    let mut expired = new_session(client);
    expired.state = SessionState::ExpiresAt(OffsetDateTime::UNIX_EPOCH + now);
    let mut logged_out = new_session(client);
    logged_out.parent = Some(Uuid::new_v4());
    logged_out.issued_at = OffsetDateTime::UNIX_EPOCH + now - AUTH_TOKEN_GRACE_WINDOW;
    for session in [registered, expired, logged_out] {
        let id = Uuid::new_v4();
        let is_logged_out = session.parent.is_some();
        let mut tx = idms
            .proxy_write(now - Duration::from_secs(1))
            .await
            .unwrap();
        tx.qs_write
            .internal_modify_uuid(
                UUID_TESTPERSON_1,
                &ModifyList::new_append(
                    Attribute::OAuth2Session,
                    Value::OAuth2Session(id, session),
                ),
            )
            .unwrap();
        tx.commit().unwrap();
        let before = person(idms, UUID_TESTPERSON_1).await;
        let sessions = before
            .get_user_entry()
            .and_then(|e| {
                e.get_ava_as_oauth2session_map(Attribute::OAuth2Session)
                    .cloned()
            })
            .unwrap();
        assert_eq!(sessions[&id].state.revoked(), None);

        let change = if is_logged_out {
            vec![Modify::Purged(Attribute::AccountExpire)]
        } else {
            end(id)
        };
        change_as(idms, UUID_IDM_ADMIN, change).await.unwrap();
        let after = person(idms, UUID_TESTPERSON_1).await;
        let sessions = after
            .get_user_entry()
            .and_then(|e| {
                e.get_ava_as_oauth2session_map(Attribute::OAuth2Session)
                    .cloned()
            })
            .unwrap();
        assert!(sessions[&id].state.revoked().is_some());
        assert!(!asks(idms, &request()).await);
    }

    // Another change by the administrator, while a session is live.
    change_as(
        idms,
        UUID_IDM_ADMIN,
        vec![Modify::Purged(Attribute::AccountExpire)],
    )
    .await
    .unwrap();
    assert!(!asks(idms, &request()).await);

    // The administrator ends the session of this client.
    change_as(idms, UUID_IDM_ADMIN, end(id)).await.unwrap();
    assert!(asks(idms, &request()).await);

    // Ending all sessions does the same, and people can do both for themselves.
    for (actor, all) in [
        (UUID_IDM_ADMIN, true),
        (UUID_TESTPERSON_1, false),
        (UUID_TESTPERSON_1, true),
    ] {
        // The person can approve it again.
        approve(idms, &request()).await;
        let (id, present) = session(client);
        change(idms, UUID_TESTPERSON_1, vec![present]).await;
        assert!(!asks(idms, &request()).await);
        let changes = if all {
            vec![Modify::Purged(Attribute::OAuth2Session)]
        } else {
            end(id)
        };
        change_as(idms, actor, changes).await.unwrap();
        assert!(asks(idms, &request()).await);
    }
}

/// The record of an account that withdrew everything in its last change, and nothing else later.
fn all_withdrawn_at_change(entry: &EntrySealedCommitted) -> OAuth2AccountConsent {
    let at = entry
        .get_ava_set(Attribute::LastModifiedCid)
        .and_then(|vs| vs.to_cid_single())
        .unwrap();
    let mut consent = OAuth2AccountConsent::default();
    consent.withdraw_all(at);
    consent
}

/// A server that the approval hasn't reached yet still has to record that it was withdrawn.
#[idm_test]
async fn withdrawal_does_not_depend_on_a_known_approval(
    idms: &IdmServer,
    _delayed: &mut IdmServerDelayed,
) {
    let client = setup(idms).await;
    let (id, present) = session(client);
    change(idms, UUID_TESTPERSON_1, vec![present]).await;
    change_as(
        idms,
        UUID_IDM_ADMIN,
        vec![Modify::Removed(
            Attribute::OAuth2Session,
            PartialValue::Refer(id),
        )],
    )
    .await
    .unwrap();

    let entry = person(idms, UUID_TESTPERSON_1).await;
    let entry = entry.get_user_entry().unwrap();
    let marker = entry
        .get_ava_set(Attribute::OAuth2Consent)
        .and_then(|vs| vs.as_oauth2_consent());
    let ended_at = entry
        .get_ava_as_oauth2session_map(Attribute::OAuth2Session)
        .and_then(|sessions| sessions[&id].state.revoked())
        .unwrap();
    let mut expected = OAuth2AccountConsent::default();
    expected.withdraw(client, ended_at);
    assert_eq!(marker, Some(&expected));
    // Nobody sees that marker.
    assert!(!entry.attribute_pres(Attribute::OAuth2Consent));

    // The same if the person withdraws everything. The session of the test is unlocked.
    change_as(
        idms,
        UUID_TESTPERSON_1,
        vec![Modify::Purged(Attribute::OAuth2Consent)],
    )
    .await
    .unwrap();
    let later = person(idms, UUID_TESTPERSON_1).await;
    let later = later.get_user_entry().unwrap();
    let marker = later
        .get_ava_set(Attribute::OAuth2Consent)
        .and_then(|vs| vs.as_oauth2_consent());
    assert_eq!(marker, Some(&all_withdrawn_at_change(&later)));

    // A single client, although nothing is approved for it here. If the server doesn't know the client,
    // it says so.
    for (target, result) in [
        (client, Ok(())),
        (UUID_IDM_ADMIN, Err(OperationError::NoMatchingEntries)),
        (Uuid::new_v4(), Err(OperationError::NoMatchingEntries)),
    ] {
        let change = Modify::Removed(Attribute::OAuth2Consent, PartialValue::Refer(target));
        let before = stored(idms).await.unwrap();
        assert_eq!(
            change_as(idms, UUID_TESTPERSON_1, vec![change]).await,
            result
        );
        assert_eq!(stored(idms).await.unwrap() != before, result.is_ok());
    }

    // Also where the server has no record at all.
    let ct = Duration::from_secs(TEST_CURRENT_TIME);
    let mut tx = idms.proxy_write(ct).await.unwrap();
    tx.qs_write
        .internal_create(vec![E_TESTPERSON_2.clone()])
        .unwrap();
    tx.commit().unwrap();
    let ident = person(idms, UUID_IDM_ADMIN).await;
    let target = filter_all!(f_eq(Attribute::Uuid, PartialValue::Uuid(UUID_TESTPERSON_2)));
    let mut tx = idms.proxy_write(ct).await.unwrap();
    tx.qs_write
        .impersonate_modify(
            &target,
            &target,
            &ModifyList::new_purge(Attribute::OAuth2Consent),
            &ident,
        )
        .unwrap();
    tx.commit().unwrap();
    let other = person(idms, UUID_TESTPERSON_2).await;
    let other = other.get_user_entry().unwrap();
    let marker = other
        .get_ava_set(Attribute::OAuth2Consent)
        .and_then(|vs| vs.as_oauth2_consent());
    assert_eq!(marker, Some(&all_withdrawn_at_change(&other)));
}

#[idm_test]
async fn the_person_and_administrators_can_withdraw_but_not_give_consent(
    idms: &IdmServer,
    _delayed: &mut IdmServerDelayed,
) {
    let client = setup(idms).await;
    let ct = Duration::from_secs(TEST_CURRENT_TIME);
    let mut tx = idms.proxy_write(ct).await.unwrap();
    tx.qs_write
        .internal_create(vec![E_TESTPERSON_2.clone()])
        .unwrap();
    // No text becomes a value, so the HTTP API can't add one.
    assert!(tx
        .qs_write
        .clone_value(&Attribute::OAuth2Consent, &client.to_string())
        .is_err());
    tx.commit().unwrap();

    let withdraw = vec![Modify::Removed(
        Attribute::OAuth2Consent,
        PartialValue::Refer(client),
    )];
    for actor in [UUID_TESTPERSON_1, UUID_IDM_ADMIN] {
        approve(idms, &request()).await;
        assert!(change_as(idms, UUID_TESTPERSON_2, withdraw.clone())
            .await
            .is_err());
        assert!(!asks(idms, &request()).await);

        // Taken from the entry, as only a server can build this.
        let entry = person(idms, UUID_TESTPERSON_1).await;
        let value = entry
            .get_user_entry()
            .unwrap()
            .get_ava_set(Attribute::OAuth2Consent)
            .and_then(|vs| vs.to_value_iter().next())
            .unwrap();
        change_as(idms, actor, withdraw.clone()).await.unwrap();
        assert!(asks(idms, &request()).await);

        assert_eq!(
            change_as(
                idms,
                actor,
                vec![Modify::Present(Attribute::OAuth2Consent, value)]
            )
            .await,
            Err(OperationError::AccessDenied)
        );
        assert!(asks(idms, &request()).await);
    }
}

/// Restoring a deleted client doesn't restore what was approved for it.
#[idm_test]
async fn deleting_the_client_withdraws_consent(idms: &IdmServer, _delayed: &mut IdmServerDelayed) {
    let client = setup(idms).await;
    approve(idms, &request()).await;

    let ct = Duration::from_secs(TEST_CURRENT_TIME);
    let mut tx = idms.proxy_write(ct).await.unwrap();
    tx.qs_write.internal_delete_uuid(client).unwrap();
    tx.commit().unwrap();
    let ident = person(idms, UUID_TESTPERSON_1).await;
    assert!(ident.get_oauth2_consent(client).is_none());

    let mut tx = idms.proxy_write(ct).await.unwrap();
    let filter = filter_all!(f_eq(Attribute::Uuid, PartialValue::Uuid(client)));
    tx.qs_write
        .revive_recycled(&crate::event::ReviveRecycledEvent::new_internal(
            filter.validate(tx.qs_write.get_schema()).unwrap(),
        ))
        .unwrap();
    tx.commit().unwrap();
    assert!(asks(idms, &request()).await);
}

/// Another client gets the name of the one that the person was asked about.
#[idm_test]
async fn an_answer_is_only_for_the_client_that_asked(
    idms: &IdmServer,
    _delayed: &mut IdmServerDelayed,
) {
    let client = setup(idms).await;
    let ct = Duration::from_secs(TEST_CURRENT_TIME);
    let ident = person(idms, UUID_TESTPERSON_1).await;
    let Ok(AuthoriseResponse::ConsentRequested { consent_token, .. }) =
        authorise_as(idms, &ident, &request()).await
    else {
        panic!("Not asked");
    };

    let mut tx = idms.proxy_write(ct).await.unwrap();
    let old = tx.qs_write.internal_search_uuid(client).unwrap();
    let name = old
        .get_ava_single_iname(Attribute::Name)
        .unwrap()
        .to_string();
    tx.qs_write.internal_delete_uuid(client).unwrap();
    tx.qs_write
        .internal_create(vec![entry_init!(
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
            (Attribute::Name, Value::new_iname(&name)),
            (Attribute::DisplayName, Value::new_utf8s("replacement")),
            (
                Attribute::OAuth2RsOriginLanding,
                Value::new_url_s(APP).unwrap()
            ),
            (
                Attribute::OAuth2RsResourceIndicators,
                Value::ResourceIndicator(MAIL.to_string())
            )
        )])
        .unwrap();
    tx.commit().unwrap();

    let mut tx = idms.proxy_write(ct).await.unwrap();
    assert_eq!(
        tx.check_oauth2_authorise_permit(&ident, &consent_token, ct)
            .map(|_| ()),
        Err(OperationError::InvalidRequestState)
    );
    drop(tx);
    assert_eq!(stored(idms).await, None);
}
