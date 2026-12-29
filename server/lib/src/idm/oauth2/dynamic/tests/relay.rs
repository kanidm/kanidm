//! Owning-layer checks only: these tests make no network transport claim.
use super::*;
use crate::idm::oauth2::dynamic::relay::{
    NotExecutedReason, Preparation, RelayExecution, RelayIdentity, RoutingTarget,
};

fn public_auth() -> ClientAuthInfo {
    ClientAuthInfo::new(
        Source::Https("127.0.0.1".parse().unwrap()),
        None,
        None,
        None,
        None,
    )
}

async fn prepare(
    server: &IdmServer,
    request: &AccessTokenRequest,
    headers: &[Vec<u8>],
    ct: Duration,
) -> Preparation {
    server
        .proxy_read()
        .await
        .unwrap()
        .prepare_oauth2_token_relay(&public_auth(), request, headers, ct)
}

fn request(client: &str, grant_type: GrantTypeReq) -> AccessTokenRequest {
    AccessTokenRequest {
        grant_type,
        client_post_auth: (client, None).into(),
    }
}

async fn receive(
    server: &IdmServer,
    expected: &RelayIdentity,
    request: &AccessTokenRequest,
    headers: &[Vec<u8>],
    ct: Duration,
) -> RelayExecution {
    let identity_before = server.oauth2_relay_identity().await.unwrap();
    let mut tx = server.proxy_write(ct).await.unwrap();
    let sessions_before = tx
        .qs_write
        .internal_search_uuid(SAM)
        .unwrap()
        .get_ava_as_oauth2session_map(Attribute::OAuth2Session)
        .cloned()
        .unwrap_or_default();
    let result = tx.receive_oauth2_token_relay(expected, &public_auth(), request, headers, ct);
    // Inspect errors while the owning writer is still alive: rollback must not
    // conceal accidental session changes on PKCE/resource/scope/proof denials.
    if !matches!(
        &result,
        RelayExecution::Executed(
            Ok(_) | Err(TokenEndpointError::OAuth2(Oauth2Error::InvalidGrant))
        )
    ) {
        let sessions_after = tx
            .qs_write
            .internal_search_uuid(SAM)
            .unwrap()
            .get_ava_as_oauth2session_map(Attribute::OAuth2Session)
            .cloned()
            .unwrap_or_default();
        assert_eq!(sessions_after, sessions_before);
    }
    let not_executed = matches!(&result, RelayExecution::NotExecuted(_));
    if not_executed
        || matches!(
            &result,
            RelayExecution::Executed(
                Ok(_) | Err(TokenEndpointError::OAuth2(Oauth2Error::InvalidGrant))
            )
        )
    {
        // Commit NotExecuted too, so an unexpected write cannot be masked by drop.
        tx.commit().unwrap();
    } else {
        drop(tx);
    }
    if not_executed {
        assert_eq!(
            server.oauth2_relay_identity().await.unwrap(),
            identity_before
        );
    }
    result
}

#[qs_pair_test(oauth2_dcr_test_fixture = true)]
async fn preparation_is_read_only_and_code_nonce_does_not_choose_owner(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    let ct = duration_from_epoch_now();
    let (a, b, logins) = replicas(server_a, server_b, ct).await;
    enable(&a, &logins, SERVICE, [SAM], ct).await;
    let client = register(&a, ct).await;
    let pkce = PkceS256Secret::default();
    let code = bound::service::bound_code(&a, &logins, &client, &pkce, ct).await;
    replicate(&a, &b, ct).await;
    let grant = list(&a, &logins.admin, None, false, None, 10, ct)
        .await
        .grants[0]
        .grant;
    let pending = stored_session(&a, grant).await;
    let owner = a.oauth2_relay_identity().await.unwrap();
    let ingress = b.oauth2_relay_identity().await.unwrap();
    assert_eq!(owner.dpop_nonce, None);
    assert_eq!(ingress.dpop_nonce, None);
    let endpoint = a
        .proxy_read()
        .await
        .unwrap()
        .oauth2rs
        .inner
        .rs_from_uuid(&SERVICE)
        .unwrap()
        .token_endpoint
        .clone();
    let key = dpop::TestKey::new();
    let request = request(&client, code_grant(&code, &pkce));
    for nonce in [None, Some("foreign-process")] {
        let proof = key.proof(&endpoint, ct, "not-reserved", nonce).into_bytes();
        let headers = [proof];
        let Preparation::Relay(candidate) = prepare(&b, &request, &headers, ct).await else {
            panic!("valid code must route");
        };
        assert_eq!(
            candidate.target(),
            &RoutingTarget::Code {
                server: owner.server,
                approval_process: owner.approval_process
            }
        );
        assert!(matches!(
            prepare(&a, &request, &headers, ct).await,
            Preparation::ExecuteLocal
        ));
        assert_eq!(stored_session(&a, grant).await, pending);
        assert_eq!(stored_session(&b, grant).await, pending);
        assert_eq!(a.oauth2_relay_identity().await.unwrap(), owner);
        assert_eq!(b.oauth2_relay_identity().await.unwrap(), ingress);
    }
    // Only the owner challenges. Preparing twice with the same proof reserved nothing.
    let proof = key.proof(&endpoint, ct, "not-reserved", None).into_bytes();
    let RelayExecution::Executed(Err(TokenEndpointError::UseDpopNonce(nonce))) =
        receive(&a, &owner, &request, &[proof], ct).await
    else {
        panic!("owner must challenge");
    };
    let proof = key
        .proof(&endpoint, ct, "not-reserved", Some(&nonce))
        .into_bytes();
    for _ in 0..2 {
        assert!(matches!(
            prepare(&b, &request, std::slice::from_ref(&proof), ct).await,
            Preparation::Relay(_)
        ));
    }
    let current = a.oauth2_relay_identity().await.unwrap();
    let RelayExecution::Executed(Ok(tokens)) =
        receive(&a, &current, &request, std::slice::from_ref(&proof), ct).await
    else {
        panic!("preparation must not consume proof");
    };
    assert!(is_active(&a, &tokens, ct).await);
    let active = stored_session(&a, grant).await;
    replicate(&a, &b, ct).await;
    assert!(matches!(
        prepare(&b, &request, std::slice::from_ref(&proof), ct).await,
        Preparation::ExecuteLocal
    ));
    // Baseline bound code reuse rejects without adding terminal revocation.
    assert!(matches!(
        receive(&a, &current, &request, &[proof], ct).await,
        RelayExecution::Executed(Err(TokenEndpointError::OAuth2(Oauth2Error::InvalidGrant)))
    ));
    assert_eq!(stored_session(&a, grant).await, active);
}

/// A replica that knows of a removal relays to an owner that doesn't. The owner must not add the
/// resource to the token again.
#[qs_pair_test(oauth2_dcr_test_fixture = true)]
async fn relayed_request_names_the_resources_that_are_left(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    const JMAP: &str = "https://mail.example.com/jmap";
    const HOST: &str = "mail.example.com";
    let set_resources = async |server: &IdmServer, resources: &[&str], ct| {
        let mut changes = vec![Modify::Purged(Attribute::OAuth2RsResourceIndicators)];
        changes.extend(resources.iter().map(|resource| {
            Modify::Present(
                Attribute::OAuth2RsResourceIndicators,
                Value::ResourceIndicator(resource.to_string()),
            )
        }));
        let mut tx = server.proxy_write(ct).await.unwrap();
        tx.qs_write
            .internal_modify_uuid(SERVICE, &ModifyList::new_list(changes))
            .unwrap();
        tx.commit().unwrap();
    };

    let ct = duration_from_epoch_now();
    let (a, b, logins) = replicas(server_a, server_b, ct).await;
    enable(&a, &logins, SERVICE, [SAM], ct).await;
    set_resources(&a, &[JMAP, HOST], ct).await;
    let client = register(&a, ct).await;
    let pkce = PkceS256Secret::default();
    let mut authorise = authorisation(&client, "read", &pkce);
    authorise
        .unknown_keys
        .insert("resource".to_string(), serde_json::json!([JMAP, HOST]));
    let sam = ident(&a, &logins.sam, ct).await;
    let consent = consent_token(
        a.proxy_read()
            .await
            .unwrap()
            .check_oauth2_bound_authorisation(&sam, &authorise, &[], ct),
    );
    let code = permit(&a, &logins.sam, &consent, ct).await.unwrap();
    replicate(&a, &b, ct).await;

    let endpoint = {
        let tx = a.proxy_read().await.unwrap();
        let server = tx.oauth2rs.inner.rs_from_uuid(&SERVICE).unwrap();
        server.token_endpoint.clone()
    };
    let key = dpop::TestKey::new();
    let mut request = request(&client, code_grant(&code, &pkce));
    let proof = key.proof(&endpoint, ct, "first", None).into_bytes();
    // The owner decides if nothing is removed here, as it can know of a removal itself.
    let Preparation::Relay(candidate) =
        prepare(&b, &request, std::slice::from_ref(&proof), ct).await
    else {
        panic!("valid code must route");
    };
    assert_eq!(candidate.resources(), None);

    set_resources(&b, &[HOST], ct + Duration::from_secs(1)).await;
    let Preparation::Relay(candidate) =
        prepare(&b, &request, std::slice::from_ref(&proof), ct).await
    else {
        panic!("valid code must route");
    };
    let resources = candidate.resources().unwrap();
    assert_eq!(resources, [HOST]);

    request
        .grant_type
        .set_resource_indicators(resources.to_vec());
    let owner = a.oauth2_relay_identity().await.unwrap();
    let RelayExecution::Executed(Err(TokenEndpointError::UseDpopNonce(nonce))) =
        receive(&a, &owner, &request, &[proof], ct).await
    else {
        panic!("owner must challenge");
    };
    let proof = key
        .proof(&endpoint, ct, "second", Some(&nonce))
        .into_bytes();
    let owner = a.oauth2_relay_identity().await.unwrap();
    let RelayExecution::Executed(Ok(tokens)) = receive(&a, &owner, &request, &[proof], ct).await
    else {
        panic!("owner must issue the token");
    };
    assert_eq!(introspect(&a, &tokens, ct).await.aud, Some(HOST.into()));
}

#[qs_pair_test(oauth2_dcr_test_fixture = true)]
async fn preparation_denials_always_use_complete_local_executor(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    let ct = duration_from_epoch_now();
    let (a, b, logins) = replicas(server_a, server_b, ct).await;
    enable(&a, &logins, SERVICE, [SAM], ct).await;
    let client = register(&a, ct).await;
    let pkce = PkceS256Secret::default();
    let code = bound::service::bound_code(&a, &logins, &client, &pkce, ct).await;
    replicate(&a, &b, ct).await;
    let endpoint = a
        .proxy_read()
        .await
        .unwrap()
        .oauth2rs
        .inner
        .rs_from_uuid(&SERVICE)
        .unwrap()
        .token_endpoint
        .clone();
    let key = dpop::TestKey::new();
    let proof = key.proof(&endpoint, ct, "local-denials", None).into_bytes();
    let valid = request(&client, code_grant(&code, &pkce));
    assert!(matches!(
        prepare(&b, &valid, std::slice::from_ref(&proof), ct).await,
        Preparation::Relay(_)
    ));

    for headers in [
        vec![],
        vec![b"bad".to_vec()],
        vec![vec![0xff]],
        vec![proof.clone(), proof.clone()],
    ] {
        assert!(matches!(
            prepare(&b, &valid, &headers, ct).await,
            Preparation::ExecuteLocal
        ));
    }
    let wrong_endpoint = Url::parse("https://idm.example.com/private-token").unwrap();
    assert!(matches!(
        prepare(
            &b,
            &valid,
            &[key
                .proof(&wrong_endpoint, ct, "wrong-uri", None)
                .into_bytes()],
            ct
        )
        .await,
        Preparation::ExecuteLocal
    ));
    for mut auth in [public_auth(), ClientAuthInfo::none()] {
        // Basic auth is not stripped into a public-client relay request.
        if matches!(auth.source, Source::Https(_)) {
            auth.basic_authz = Some("irrelevant".to_string());
        }
        assert!(matches!(
            b.proxy_read().await.unwrap().prepare_oauth2_token_relay(
                &auth,
                &valid,
                std::slice::from_ref(&proof),
                ct
            ),
            Preparation::ExecuteLocal
        ));
    }
    let mut confidential = request(&client, code_grant(&code, &pkce));
    confidential.client_post_auth.client_secret = Some("synthetic-wrong-secret".to_string());
    assert!(matches!(
        prepare(&b, &confidential, std::slice::from_ref(&proof), ct).await,
        Preparation::ExecuteLocal
    ));
    let wrong_pkce = PkceS256Secret::default();
    let invalid = request(&client, code_grant(&code, &wrong_pkce));
    assert!(matches!(
        prepare(&b, &invalid, std::slice::from_ref(&proof), ct).await,
        Preparation::ExecuteLocal
    ));
    assert!(matches!(
        receive(
            &b,
            &b.oauth2_relay_identity().await.unwrap(),
            &invalid,
            std::slice::from_ref(&proof),
            ct
        )
        .await,
        RelayExecution::Executed(Err(TokenEndpointError::OAuth2(Oauth2Error::InvalidRequest)))
    ));
    let mut targeted = request(&client, code_grant(&code, &pkce));
    let GrantTypeReq::AuthorizationCode { resource, .. } = &mut targeted.grant_type else {
        unreachable!()
    };
    *resource = vec!["https://resource.example.com".into()];
    assert!(matches!(
        prepare(&b, &targeted, std::slice::from_ref(&proof), ct).await,
        Preparation::ExecuteLocal
    ));
    assert!(matches!(
        receive(
            &b,
            &b.oauth2_relay_identity().await.unwrap(),
            &targeted,
            std::slice::from_ref(&proof),
            ct
        )
        .await,
        RelayExecution::Executed(Err(TokenEndpointError::OAuth2(Oauth2Error::InvalidTarget)))
    ));
    // An unbound grant uses the existing full writer, including code reuse revocation.
    let unbound = approve(&b, &logins.sam, &client, "read", &pkce, ct).await;
    let unbound = request(&client, code_grant(&unbound, &pkce));
    assert!(matches!(
        prepare(&b, &unbound, std::slice::from_ref(&proof), ct).await,
        Preparation::ExecuteLocal
    ));
    let expected = b.oauth2_relay_identity().await.unwrap();
    let RelayExecution::Executed(Ok(tokens)) =
        receive(&b, &expected, &unbound, std::slice::from_ref(&proof), ct).await
    else {
        panic!("unbound baseline");
    };
    assert!(is_active(&b, &tokens, ct).await);
    assert!(matches!(
        prepare(&b, &unbound, std::slice::from_ref(&proof), ct).await,
        Preparation::ExecuteLocal
    ));
    assert!(matches!(
        receive(&b, &expected, &unbound, std::slice::from_ref(&proof), ct).await,
        RelayExecution::Executed(Err(TokenEndpointError::OAuth2(Oauth2Error::InvalidGrant)))
    ));
    assert!(!is_active(&b, &tokens, ct).await);
    // A known revoked bound approval stays local even while A still holds it active.
    let bound_grant = list(&a, &logins.admin, None, false, None, 10, ct)
        .await
        .grants[0]
        .grant;

    assert!(matches!(
        prepare(&b, &valid, std::slice::from_ref(&proof), ct).await,
        Preparation::Relay(_)
    ));
    mutate(
        &b,
        &logins.admin,
        SERVICE,
        Command::RevokeGrant {
            person: SAM,
            grant: bound_grant,
        },
        ct,
    )
    .await
    .unwrap();
    assert!(matches!(
        prepare(&b, &valid, &[proof], ct).await,
        Preparation::ExecuteLocal
    ));
}

#[qs_pair_test(oauth2_dcr_test_fixture = true)]
async fn receiver_fences_before_execution_and_refresh_keeps_nonce_routing_separate(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    let ct = duration_from_epoch_now();
    let (a, b, logins) = replicas(server_a, server_b, ct).await;
    enable(&a, &logins, SERVICE, [SAM], ct).await;
    let client = register(&a, ct).await;
    let pkce = PkceS256Secret::default();
    let code = bound::service::bound_code(&a, &logins, &client, &pkce, ct).await;
    replicate(&a, &b, ct).await;
    let expected = a.oauth2_relay_identity().await.unwrap();
    let req = request(&client, code_grant(&code, &pkce));
    let endpoint = a
        .proxy_read()
        .await
        .unwrap()
        .oauth2rs
        .inner
        .rs_from_uuid(&SERVICE)
        .unwrap()
        .token_endpoint
        .clone();
    let key = dpop::TestKey::new();
    let mismatch_proof = key
        .proof(&endpoint, ct, "metadata-mismatch", None)
        .into_bytes();
    let mut wrong = expected.clone();
    wrong.domain = Uuid::new_v4();
    assert!(matches!(
        receive(&a, &wrong, &req, std::slice::from_ref(&mismatch_proof), ct).await,
        RelayExecution::NotExecuted(NotExecutedReason::TargetMismatch)
    ));
    wrong = expected.clone();
    wrong.server = Uuid::new_v4();
    assert!(matches!(
        receive(&a, &wrong, &req, std::slice::from_ref(&mismatch_proof), ct).await,
        RelayExecution::NotExecuted(_)
    ));
    wrong = expected.clone();
    wrong.approval_process = Uuid::new_v4();
    assert!(matches!(
        receive(&a, &wrong, &req, std::slice::from_ref(&mismatch_proof), ct).await,
        RelayExecution::NotExecuted(_)
    ));
    assert_eq!(a.oauth2_relay_identity().await.unwrap(), expected);
    assert!(matches!(
        receive(&a, &expected, &req, &[], ct).await,
        RelayExecution::Executed(Err(TokenEndpointError::InvalidDpopProof))
    ));
    let proof = key.proof(&endpoint, ct, "nonce", None).into_bytes();
    let RelayExecution::Executed(Err(TokenEndpointError::UseDpopNonce(nonce))) =
        receive(&a, &expected, &req, &[proof], ct).await
    else {
        panic!("challenge");
    };
    let proof = key
        .proof(&endpoint, ct, "settle", Some(&nonce))
        .into_bytes();
    // These complete nonce-bearing proofs would spend the pending code if the
    // identity fence ran too late. The exact same proof succeeds afterwards,
    // establishing that every committed NotExecuted reserved no proof ID.
    for target in 0..3 {
        let mut wrong = a.oauth2_relay_identity().await.unwrap();
        match target {
            0 => wrong.domain = Uuid::new_v4(),
            1 => wrong.server = Uuid::new_v4(),
            _ => wrong.approval_process = Uuid::new_v4(),
        }
        assert!(matches!(
            receive(&a, &wrong, &req, std::slice::from_ref(&proof), ct).await,
            RelayExecution::NotExecuted(_)
        ));
    }
    let RelayExecution::Executed(Ok(tokens)) = receive(&a, &expected, &req, &[proof], ct).await
    else {
        panic!("settle");
    };
    replicate(&a, &b, ct).await;
    let refresh = request(&client, bound::refresh_request(&tokens));
    assert!(matches!(
        prepare(
            &b,
            &refresh,
            &[key.proof(&endpoint, ct, "absent", None).into_bytes()],
            ct
        )
        .await,
        Preparation::ExecuteLocal
    ));
    let proof = key.proof(&endpoint, ct, "route", Some(&nonce)).into_bytes();
    let Preparation::Relay(candidate) =
        prepare(&b, &refresh, std::slice::from_ref(&proof), ct).await
    else {
        panic!("foreign nonce route");
    };
    assert_eq!(
        candidate.target(),
        &RoutingTarget::Refresh {
            nonce: nonce.clone()
        }
    );
    assert!(matches!(
        prepare(&a, &refresh, std::slice::from_ref(&proof), ct).await,
        Preparation::ExecuteLocal
    ));
    let wrong_key = dpop::TestKey::new();
    assert!(matches!(
        prepare(
            &b,
            &refresh,
            &[wrong_key
                .proof(&endpoint, ct, "wrong-key", Some(&nonce))
                .into_bytes()],
            ct
        )
        .await,
        Preparation::ExecuteLocal
    ));
    let mut wrong_scope = request(&client, bound::refresh_request(&tokens));
    let GrantTypeReq::RefreshToken { scope, .. } = &mut wrong_scope.grant_type else {
        unreachable!()
    };
    *scope = Some(scopes("write"));
    assert!(matches!(
        prepare(&b, &wrong_scope, std::slice::from_ref(&proof), ct).await,
        Preparation::ExecuteLocal
    ));
    assert!(matches!(
        receive(
            &a,
            &expected,
            &wrong_scope,
            std::slice::from_ref(&proof),
            ct
        )
        .await,
        RelayExecution::Executed(Err(TokenEndpointError::OAuth2(Oauth2Error::InvalidScope)))
    ));
    let RelayExecution::Executed(Ok(renewed)) = receive(
        &a,
        &a.oauth2_relay_identity().await.unwrap(),
        &refresh,
        std::slice::from_ref(&proof),
        ct,
    )
    .await
    else {
        panic!("refresh");
    };
    assert_eq!(renewed.refresh_token, tokens.refresh_token);
    assert!(matches!(
        receive(&a, &expected, &refresh, &[proof], ct).await,
        RelayExecution::Executed(Err(TokenEndpointError::InvalidDpopProof))
    ));
    // Unknown nonce remains a verified candidate only; core must match authenticated metadata,
    // otherwise the ordinary local executor issues its own nonce challenge.
    let proof = key
        .proof(&endpoint, ct, "unknown", Some("unknown-process"))
        .into_bytes();
    assert!(matches!(
        prepare(&b, &refresh, std::slice::from_ref(&proof), ct).await,
        Preparation::Relay(_)
    ));
    assert!(matches!(
        receive(
            &b,
            &b.oauth2_relay_identity().await.unwrap(),
            &refresh,
            &[proof],
            ct
        )
        .await,
        RelayExecution::Executed(Err(TokenEndpointError::UseDpopNonce(_)))
    ));
    // Metadata-to-execution races check the receiver's actual new process/SID,
    // rather than accepting an old authenticated metadata snapshot as authority.
    let grant = introspect(&a, &tokens, ct).await.jti;
    let before = stored_session(&a, grant).await;
    let old_process = a.oauth2_relay_identity().await.unwrap();
    let replacement_proof = key
        .proof(&endpoint, ct, "replacement-rejection", Some(&nonce))
        .into_bytes();
    let restarted = replica(server_a).await;
    let new_process = restarted.oauth2_relay_identity().await.unwrap();
    assert_eq!(old_process.server, new_process.server);
    assert_ne!(old_process.approval_process, new_process.approval_process);
    assert!(matches!(
        receive(
            &restarted,
            &old_process,
            &refresh,
            std::slice::from_ref(&replacement_proof),
            ct
        )
        .await,
        RelayExecution::NotExecuted(_)
    ));
    assert_eq!(stored_session(&restarted, grant).await, before);
    let mut tx = restarted.proxy_write(ct).await.unwrap();
    tx.qs_write.reset_server_uuid().unwrap();
    tx.commit().unwrap();
    let replaced = restarted.oauth2_relay_identity().await.unwrap();
    assert_ne!(replaced.server, new_process.server);
    assert_eq!(replaced.approval_process, new_process.approval_process);
    assert!(matches!(
        receive(
            &restarted,
            &new_process,
            &refresh,
            std::slice::from_ref(&replacement_proof),
            ct
        )
        .await,
        RelayExecution::NotExecuted(_)
    ));
    assert_eq!(stored_session(&restarted, grant).await, before);
}

#[qs_pair_test(oauth2_dcr_test_fixture = true)]
async fn preparation_requires_local_state_eligibility_and_legacy_writer(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    let ct = duration_from_epoch_now();
    let (a, b, logins) = replicas(server_a, server_b, ct).await;
    modify(&a, STAFF, join(SAM), ct).await;
    enable(&a, &logins, SERVICE, [STAFF], ct).await;
    let client = register(&a, ct).await;
    replicate(&a, &b, ct).await;
    let pkce = PkceS256Secret::default();
    let code = bound::service::bound_code(&a, &logins, &client, &pkce, ct).await;
    let endpoint = a
        .proxy_read()
        .await
        .unwrap()
        .oauth2rs
        .inner
        .rs_from_uuid(&SERVICE)
        .unwrap()
        .token_endpoint
        .clone();
    let proof = dpop::TestKey::new()
        .proof(&endpoint, ct, "state-required", None)
        .into_bytes();
    let req = request(&client, code_grant(&code, &pkce));
    // Known registration, absent approval: no reconstruction or invented lag.
    assert!(matches!(
        prepare(&b, &req, std::slice::from_ref(&proof), ct).await,
        Preparation::ExecuteLocal
    ));
    let expected = b.oauth2_relay_identity().await.unwrap();
    assert!(matches!(
        receive(&b, &expected, &req, std::slice::from_ref(&proof), ct).await,
        RelayExecution::Executed(Err(TokenEndpointError::OAuth2(Oauth2Error::InvalidGrant)))
    ));
    replicate(&a, &b, ct).await;
    assert!(matches!(
        prepare(&b, &req, std::slice::from_ref(&proof), ct).await,
        Preparation::Relay(_)
    ));
    let grant = list(&a, &logins.admin, None, false, None, 10, ct)
        .await
        .grants[0]
        .grant;
    modify(&b, STAFF, leave(SAM), ct).await;
    assert!(matches!(
        prepare(&b, &req, std::slice::from_ref(&proof), ct).await,
        Preparation::ExecuteLocal
    ));
    let before = stored_session(&b, grant).await;
    assert!(matches!(before.state, SessionState::RevokedAt(_)));
    assert!(matches!(
        receive(&b, &expected, &req, std::slice::from_ref(&proof), ct).await,
        RelayExecution::Executed(Err(TokenEndpointError::OAuth2(Oauth2Error::InvalidGrant)))
    ));
    assert_eq!(stored_session(&b, grant).await, before);
    // A separate direct-eligibility policy remains usable on non-owner B;
    // the positive control makes missing-writer handling observable here.
    enable(&a, &logins, OTHER, [SAM], ct).await;
    let other_client = register_with(&a, "other", &metadata(), ct)
        .await
        .unwrap()
        .client_id;
    let other_code = bound::service::bound_code(&a, &logins, &other_client, &pkce, ct).await;
    let other_grant = fixtures::sessions(&a)
        .await
        .into_iter()
        .find(|(_, session)| session.rs_uuid == OTHER)
        .unwrap()
        .0;
    replicate(&a, &b, ct).await;
    let other_req = request(&other_client, code_grant(&other_code, &pkce));
    assert!(matches!(
        prepare(&b, &other_req, std::slice::from_ref(&proof), ct).await,
        Preparation::Relay(_)
    ));
    let mut legacy = stored_session(&b, other_grant).await;
    legacy.dynamic.as_mut().unwrap().writer = None;
    legacy.state =
        SessionState::ExpiresAt(legacy.state.expires().unwrap() + Duration::from_secs(1));
    modify(
        &b,
        SAM,
        Modify::Present(
            Attribute::OAuth2Session,
            Value::OAuth2Session(other_grant, legacy.clone()),
        ),
        ct,
    )
    .await;
    assert!(matches!(
        prepare(&b, &other_req, std::slice::from_ref(&proof), ct).await,
        Preparation::ExecuteLocal
    ));
    assert!(matches!(
        receive(
            &b,
            &b.oauth2_relay_identity().await.unwrap(),
            &other_req,
            &[proof],
            ct
        )
        .await,
        RelayExecution::Executed(Err(TokenEndpointError::OAuth2(Oauth2Error::InvalidGrant)))
    ));
    assert_eq!(stored_session(&b, other_grant).await, legacy);
}

#[idm_test(oauth2_dcr_test_fixture = true)]
async fn synthetic_large_oidc_claim_is_real_signed_and_variable(
    idms: &IdmServer,
    _delayed: &mut IdmServerDelayed,
) {
    let ct = duration_from_epoch_now();
    let fixture = fixtures::Fixture::initialise(idms, ct).await;
    let client = fixture.enable_and_register(idms, ct).await;
    let endpoint = idms
        .proxy_read()
        .await
        .unwrap()
        .oauth2rs
        .inner
        .rs_from_uuid(&SERVICE)
        .unwrap()
        .token_endpoint
        .clone();
    let key = fixtures::TestKey::new();
    for (index, bytes) in [40 * 1024, 16].into_iter().enumerate() {
        fixture.set_large_name_claim(idms, bytes, ct).await.unwrap();
        let req = fixture
            .bound_request_with_scopes(idms, &client, "read openid", ct)
            .await;
        let signed = key
            .proof(
                &endpoint,
                ct,
                &format!("large-name-challenge-{index}"),
                None,
            )
            .into_bytes();
        let expected = idms.oauth2_relay_identity().await.unwrap();
        let RelayExecution::Executed(Err(TokenEndpointError::UseDpopNonce(nonce))) =
            receive(idms, &expected, &req, &[signed], ct).await
        else {
            panic!("standard nonce challenge");
        };
        let signed = key
            .proof(
                &endpoint,
                ct,
                &format!("large-name-spend-{index}"),
                Some(&nonce),
            )
            .into_bytes();
        let RelayExecution::Executed(Ok(tokens)) =
            receive(idms, &expected, &req, &[signed], ct).await
        else {
            panic!("ordinary bound public exchange");
        };
        let id_token = tokens.id_token.as_ref().unwrap();
        let parsed = JwsCompact::from_str(id_token).unwrap();
        let tx = idms.proxy_read().await.unwrap();
        let verified = tx
            .oauth2rs
            .inner
            .rs_from_uuid(&SERVICE)
            .unwrap()
            .key_object
            .jws_verify(&parsed)
            .unwrap();
        let oidc: OidcToken = verified.from_json().unwrap();
        assert_eq!(
            oidc.s_claims.name.as_deref(),
            Some("x".repeat(bytes).as_str())
        );
        assert_eq!(id_token.len() > 32 * 1024, bytes > 32 * 1024);
        assert_eq!(
            serde_json::to_vec(&tokens).unwrap().len() > 32 * 1024,
            bytes > 32 * 1024
        );
    }
}

#[idm_test]
async fn synthetic_large_name_claim_rejects_a_normal_instance(
    idms: &IdmServer,
    _delayed: &mut IdmServerDelayed,
) {
    let ct = duration_from_epoch_now();
    let (fixture_server, _, _) =
        crate::testkit::setup_idm_test(crate::testkit::TestConfiguration {
            oauth2_dcr_test_fixture: true,
            ..Default::default()
        })
        .await;
    let fixture = fixtures::Fixture::initialise(&fixture_server, ct).await;
    assert!(matches!(
        fixture.set_large_name_claim(idms, 40 * 1024, ct).await,
        Err(OperationError::AccessDenied)
    ));
    let tx = idms.proxy_read().await.unwrap();
    assert!(!tx.qs_read.oauth2_dcr_test_fixture());
}
