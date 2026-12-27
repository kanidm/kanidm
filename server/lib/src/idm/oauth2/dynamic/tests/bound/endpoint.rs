//! Exercise the exact service method called by the HTTP actor. Profile
//! selection in this test uses the synthetic fixture.
use super::super::super::bound::BoundTokenError;
use super::*;

pub(super) async fn submit(
    server: &IdmServer,
    client: &str,
    grant_type: GrantTypeReq,
    headers: &[Vec<u8>],
    ct: Duration,
) -> Result<AccessTokenResponse, BoundTokenError> {
    let mut tx = server.proxy_write(ct).await.unwrap();
    let request = AccessTokenRequest {
        grant_type,
        client_post_auth: (client, None).into(),
    };
    let result =
        tx.check_oauth2_token_exchange_with_dpop(&ClientAuthInfo::none(), &request, headers, ct);
    if matches!(
        result,
        Ok(_) | Err(BoundTokenError::OAuth2(Oauth2Error::InvalidGrant))
    ) {
        tx.commit().unwrap();
    }
    result
}

#[qs_pair_test(oauth2_dcr_test_fixture = true)]
async fn endpoint_challenges_preserve_code_and_process_reservations(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    let ct = duration_from_epoch_now();
    let (a, b, logins) = replicas(server_a, server_b, ct).await;
    enable(&a, &logins, SERVICE, [SAM], ct).await;
    let client = register(&a, ct).await;
    let pkce = PkceS256Secret::default();
    let code = service::bound_code(&a, &logins, &client, &pkce, ct).await;
    let grant = list(
        &a,
        &logins.admin,
        Some(registration_of(&client)),
        false,
        None,
        2,
        ct,
    )
    .await
    .grants[0]
        .grant;
    let pending = stored_session(&a, grant).await;
    replicate(&a, &b, ct).await;
    assert!(matches!(
        submit(&b, &client, code_grant(&code, &pkce), &[], ct).await,
        Err(BoundTokenError::OAuth2(Oauth2Error::InvalidGrant))
    ));
    assert_eq!(stored_session(&b, grant).await, pending);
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
    let initial = key.proof(&endpoint, ct, "initial", None);
    for headers in [
        vec![],
        vec![b"bad".to_vec()],
        vec![vec![0xff]],
        vec![initial.as_bytes().to_vec(), initial.as_bytes().to_vec()],
        vec![format!("{initial}, {initial}").into_bytes()],
    ] {
        assert!(matches!(
            submit(&a, &client, code_grant(&code, &pkce), &headers, ct).await,
            Err(BoundTokenError::InvalidDpopProof)
        ));
        assert_eq!(stored_session(&a, grant).await, pending);
    }
    let error = submit(
        &a,
        &client,
        code_grant(&code, &pkce),
        &[initial.into_bytes()],
        ct,
    )
    .await
    .unwrap_err();
    let BoundTokenError::UseDpopNonce(nonce) = error else {
        panic!("expected nonce challenge")
    };
    assert!(!nonce.is_empty());
    assert_eq!(stored_session(&a, grant).await, pending);
    // The challenge reserved neither the code nor this proof identifier.
    let proof = key.proof(&endpoint, ct, "initial", Some(&nonce));
    let mut targeted = code_grant(&code, &pkce);
    let GrantTypeReq::AuthorizationCode { resource, .. } = &mut targeted else {
        unreachable!()
    };
    *resource = vec!["https://resource.example.com".to_string()];
    assert!(matches!(
        submit(&a, &client, targeted, &[proof.as_bytes().to_vec()], ct).await,
        Err(BoundTokenError::OAuth2(Oauth2Error::InvalidTarget))
    ));
    assert_eq!(stored_session(&a, grant).await, pending);
    // The targeted denial also leaves the exact proof reusable with the
    // approved default audience. No resource policy is implied by parsing it.
    let tokens = submit(
        &a,
        &client,
        code_grant(&code, &pkce),
        &[proof.into_bytes()],
        ct,
    )
    .await
    .unwrap();
    assert!(is_active(&a, &tokens, ct).await);
    replicate(&a, &b, ct).await;
    let active = stored_session(&b, grant).await;
    // B supplies its own process nonce; it does not depend on the approving A.
    let proof = key.proof(&endpoint, ct, "refresh", Some(&nonce));
    let error = submit(
        &b,
        &client,
        refresh_request(&tokens),
        &[proof.into_bytes()],
        ct,
    )
    .await
    .unwrap_err();
    let BoundTokenError::UseDpopNonce(peer_nonce) = error else {
        panic!("expected peer nonce")
    };
    assert_ne!(peer_nonce, nonce);
    assert_eq!(stored_session(&b, grant).await, active);
    let proof = key.proof(&endpoint, ct, "refresh", Some(&peer_nonce));
    let request = AccessTokenRequest {
        grant_type: refresh_request(&tokens),
        client_post_auth: (client.as_str(), None).into(),
    };
    let mut tx = b.proxy_write(ct).await.unwrap();
    tx.check_oauth2_token_exchange_with_dpop(
        &ClientAuthInfo::none(),
        &request,
        &[proof.as_bytes().to_vec()],
        ct,
    )
    .unwrap();
    drop(tx);
    // A new transaction cannot reuse a proof spent in the rolled-back one.
    assert!(matches!(
        submit(
            &b,
            &client,
            refresh_request(&tokens),
            &[proof.into_bytes()],
            ct
        )
        .await,
        Err(BoundTokenError::InvalidDpopProof)
    ));
    assert_eq!(stored_session(&b, grant).await, active);
    let proof = key.proof(&endpoint, ct, "fresh-refresh", Some(&peer_nonce));
    let renewed = submit(
        &b,
        &client,
        refresh_request(&tokens),
        &[proof.into_bytes()],
        ct,
    )
    .await
    .unwrap();
    assert!(renewed.refresh_token == tokens.refresh_token);
    assert_eq!(stored_session(&b, grant).await, active);
    // A committed replication identity change within the same process also
    // replaces its cache. It cannot keep challenging with the old host's nonce.
    let mut tx = b.proxy_write(ct).await.unwrap();
    tx.qs_write.reset_server_uuid().unwrap();
    tx.commit().unwrap();
    let proof = key.proof(&endpoint, ct, "identity-change", Some(&peer_nonce));
    let error = submit(
        &b,
        &client,
        refresh_request(&tokens),
        &[proof.into_bytes()],
        ct,
    )
    .await
    .unwrap_err();
    let BoundTokenError::UseDpopNonce(peer_nonce) = error else {
        panic!("expected changed-identity nonce")
    };
    let proof = key.proof(&endpoint, ct, "identity-change", Some(&peer_nonce));
    let renewed = submit(
        &b,
        &client,
        refresh_request(&tokens),
        &[proof.into_bytes()],
        ct,
    )
    .await
    .unwrap();
    assert!(renewed.refresh_token == tokens.refresh_token);
    assert_eq!(stored_session(&b, grant).await, active);
    // Reconstructing the service over the same database invalidates old nonce
    // proofs, even though the persisted grant remains eligible.
    drop(b);
    let restarted = replica(server_b).await;
    let proof = key.proof(&endpoint, ct, "after-restart", Some(&peer_nonce));
    let error = submit(
        &restarted,
        &client,
        refresh_request(&tokens),
        &[proof.into_bytes()],
        ct,
    )
    .await
    .unwrap_err();
    let BoundTokenError::UseDpopNonce(new_nonce) = error else {
        panic!("expected restart nonce")
    };
    assert_ne!(new_nonce, peer_nonce);
    let proof = key.proof(&endpoint, ct, "after-restart", Some(&new_nonce));
    let renewed = submit(
        &restarted,
        &client,
        refresh_request(&tokens),
        &[proof.into_bytes()],
        ct,
    )
    .await
    .unwrap();
    assert!(renewed.refresh_token == tokens.refresh_token);
    assert_eq!(stored_session(&restarted, grant).await, active);
}

#[qs_pair_test(oauth2_dcr_test_fixture = true)]
async fn endpoint_preserves_manual_and_unbound_clients(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    let ct = duration_from_epoch_now();
    let (a, _b, logins) = replicas(server_a, server_b, ct).await;
    enable(&a, &logins, SERVICE, [SAM], ct).await;
    let ignored = [vec![0xff], b"bad".to_vec()];
    let manual = manual_code(&a, &logins.sam, ct).await;
    let tokens = submit(&a, "service", manual, &ignored, ct).await.unwrap();
    assert!(stored_session(&a, introspect(&a, &tokens, ct).await.jti)
        .await
        .dynamic
        .is_none());
    let client = register(&a, ct).await;
    let pkce = PkceS256Secret::default();
    let code = approve(&a, &logins.sam, &client, "read", &pkce, ct).await;
    let tokens = submit(&a, &client, code_grant(&code, &pkce), &ignored, ct)
        .await
        .unwrap();
    let grant = stored_session(&a, introspect(&a, &tokens, ct).await.jti).await;
    assert!(grant.dynamic.unwrap().binding.is_none());
}

#[qs_pair_test(oauth2_dcr_test_fixture = true)]
async fn endpoint_uses_validation_time_after_transaction_allocation(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    let ct = duration_from_epoch_now();
    let (a, _b, logins) = replicas(server_a, server_b, ct).await;
    enable(&a, &logins, SERVICE, [SAM], ct).await;
    let client = register(&a, ct).await;
    let pkce = PkceS256Secret::default();
    let code = service::bound_code(&a, &logins, &client, &pkce, ct).await;
    let grant = list(
        &a,
        &logins.admin,
        Some(registration_of(&client)),
        false,
        None,
        2,
        ct,
    )
    .await
    .grants[0]
        .grant;
    let pending = stored_session(&a, grant).await;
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
    let proof = key.proof(&endpoint, ct, "clock", None);
    let error = submit(
        &a,
        &client,
        code_grant(&code, &pkce),
        &[proof.into_bytes()],
        ct,
    )
    .await
    .unwrap_err();
    let BoundTokenError::UseDpopNonce(nonce) = error else {
        panic!("expected nonce")
    };
    let request = AccessTokenRequest {
        grant_type: code_grant(&code, &pkce),
        client_post_auth: (client.as_str(), None).into(),
    };
    let stale_proof = key.proof(&endpoint, ct, "clock", Some(&nonce));
    let later = ct + Duration::from_secs(61);
    let mut tx = a.proxy_write(ct).await.unwrap();
    // The actor can acquire a transaction allocated with the queued time and
    // then supplies a newly sampled time. This deterministic check does not
    // claim to wait 61 seconds or exercise the actor's lock itself.
    assert!(matches!(
        tx.check_oauth2_token_exchange_with_dpop(
            &ClientAuthInfo::none(),
            &request,
            &[stale_proof.into_bytes()],
            later
        ),
        Err(BoundTokenError::InvalidDpopProof)
    ));
    drop(tx);
    assert_eq!(stored_session(&a, grant).await, pending);
    let expired_code_time = ct + Duration::from_secs(CODE_LIFETIME + 1);
    let proof = key.proof(&endpoint, expired_code_time, "clock", Some(&nonce));
    let mut tx = a.proxy_write(ct).await.unwrap();
    assert!(matches!(
        tx.check_oauth2_token_exchange_with_dpop(
            &ClientAuthInfo::none(),
            &request,
            &[proof.into_bytes()],
            expired_code_time
        ),
        Err(BoundTokenError::OAuth2(Oauth2Error::InvalidRequest))
    ));
    drop(tx);
    assert_eq!(stored_session(&a, grant).await, pending);
    // Neither denial consumed the pending code at its valid time.
    let proof = key.proof(&endpoint, later, "clock", Some(&nonce));
    let tokens = submit(
        &a,
        &client,
        code_grant(&code, &pkce),
        &[proof.into_bytes()],
        later,
    )
    .await
    .unwrap();
    let active = stored_session(&a, grant).await;
    let deadline = active.dynamic.as_ref().unwrap().binding.unwrap().deadline;
    let expired = Duration::from_secs(deadline + 1);
    let proof = key.proof(&endpoint, expired, "deadline", Some(&nonce));
    let request = AccessTokenRequest {
        grant_type: refresh_request(&tokens),
        client_post_auth: (client.as_str(), None).into(),
    };
    let mut tx = a.proxy_write(later).await.unwrap();
    assert!(matches!(
        tx.check_oauth2_token_exchange_with_dpop(
            &ClientAuthInfo::none(),
            &request,
            &[proof.into_bytes()],
            expired
        ),
        Err(BoundTokenError::OAuth2(Oauth2Error::InvalidGrant))
    ));
    tx.commit().unwrap();
    assert_eq!(stored_session(&a, grant).await, active);
}
