//! Local restore veto regressions. Imports remain held until an explicit
//! synthetic reconciliation step, independent of schema or caller identity.
use super::*;
use crate::idm::oauth2::dynamic::relay::{NotExecutedReason, Preparation, RelayExecution};

async fn hold(server: &IdmServer, ct: Duration) {
    let refresh = server
        .proxy_read()
        .await
        .unwrap()
        .qs_read
        .supplier_provide_refresh()
        .unwrap();
    let mut tx = server.proxy_write(ct).await.unwrap();
    tx.qs_write.consumer_apply_refresh(refresh).unwrap();
    assert!(matches!(
        tx.qs_write.dcr_restore_status().unwrap(),
        DcrRestoreStatus::Held { .. }
    ));
    tx.commit().unwrap();
}

async fn hold_without_import(server: &IdmServer, ct: Duration) {
    let mut tx = server.proxy_write(ct).await.unwrap();
    let owner = tx.qs_write.get_server_uuid();
    tx.qs_write
        .be_txn
        .hold_dcr_restore_for_synthetic_fixture()
        .unwrap();
    assert!(matches!(
        tx.qs_write.dcr_restore_status().unwrap(),
        DcrRestoreStatus::Held { .. }
    ));
    assert_eq!(tx.qs_write.get_server_uuid(), owner);
    tx.commit().unwrap();
}

async fn denied_token_commit(
    server: &IdmServer,
    client: &str,
    grant_type: GrantTypeReq,
    ct: Duration,
) {
    let request = AccessTokenRequest {
        client_post_auth: (client, None).into(),
        grant_type,
    };
    let mut tx = server.proxy_write(ct).await.unwrap();
    assert!(matches!(
        tx.check_oauth2_token_exchange(&ClientAuthInfo::none(), &request, ct),
        Err(Oauth2Error::TemporarilyUnavailable)
    ));
    // Even an actor which commits a denial must not persist consumption/reuse.
    tx.commit().unwrap();
    let mut tx = server.proxy_write(ct).await.unwrap();
    assert!(matches!(
        tx.check_oauth2_token_exchange_with_dpop(&ClientAuthInfo::none(), &request, &[], ct),
        Err(TokenEndpointError::OAuth2(
            Oauth2Error::TemporarilyUnavailable
        ))
    ));
    tx.commit().unwrap();
}

#[test]
fn unreadable_restore_status_is_temporary_not_a_dead_grant() {
    for state in [
        Ok(DcrRestoreStatus::Invalid),
        Err(OperationError::SqliteError),
    ] {
        assert!(matches!(
            serving_status(&state),
            Err(OperationError::TemporarilyUnavailable)
        ));
    }
    assert!(serving_status(&Ok(DcrRestoreStatus::Unheld)).is_ok());
}

#[idm_test(oauth2_dcr_test_fixture = true)]
async fn held_denials_preserve_pending_settled_and_manual_grants(
    idms: &IdmServer,
    _delayed: &mut IdmServerDelayed,
) {
    let ct = duration_from_epoch_now();
    let logins = setup(idms, ct).await;
    enable(idms, &logins, SERVICE, [SAM], ct).await;
    let client = register(idms, ct).await;
    let pkce = PkceS256Secret::default();
    let settled_code = approve(idms, &logins.sam, &client, "openid read", &pkce, ct).await;
    let tokens = token(idms, &client, code_grant(&settled_code, &pkce), ct)
        .await
        .unwrap();
    let pending = approve(idms, &logins.sam, &client, "read", &pkce, ct).await;
    let request = authorisation(&client, "read", &pkce);
    let consent = consent_token(authorise(idms, &logins.sam, &request, ct).await);
    let browser_auth = browser(idms, &logins.sam, ct).await;
    let transaction = AuthoriseTransaction::new(request.clone(), ct);
    let AuthoriseStep::DynamicConsent {
        consent_token: transaction_consent,
        ..
    } = browser_step(idms, &browser_auth, &transaction, ct).await
    else {
        panic!("expected dynamic consent");
    };
    let manual = connect_manually(idms, &logins.sam, ct).await;
    let discovery = idms
        .proxy_read()
        .await
        .unwrap()
        .oauth2_openid_discovery_effective("service")
        .unwrap();
    let ct = ct + Duration::from_secs(1);
    let rotated = refresh(idms, &client, &tokens, ct).await.unwrap();
    hold_without_import(idms, ct).await;
    let before = sessions(idms).await;
    let person = stored_person(idms, SAM).await;
    let attr = Attribute::from(oauth2_dcr::ELIGIBILITY_STATE);
    let evidence = person.get_ava_set(&attr).cloned();
    assert!(matches!(
        register_with(idms, "service", &metadata(), ct).await,
        Err(RegistrationError::TemporarilyUnavailable)
    ));
    for unsupported in ["other", "missing"] {
        assert!(matches!(
            register_with(idms, unsupported, &metadata(), ct).await,
            Err(RegistrationError::Unavailable)
        ));
    }
    assert!(matches!(
        authorise(idms, &logins.sam, &request, ct).await,
        Err(Oauth2Error::TemporarilyUnavailable)
    ));
    assert!(matches!(
        idms.proxy_read().await.unwrap().check_oauth2_transaction(
            browser_auth.clone(),
            &transaction,
            ct
        ),
        Err(OperationError::TemporarilyUnavailable)
    ));
    assert!(matches!(
        browser_permit(idms, &browser_auth, &transaction, &transaction_consent, ct).await,
        Err(OperationError::TemporarilyUnavailable)
    ));
    let sam = ident(idms, &logins.sam, ct).await;
    let mut tx = idms.proxy_write(ct).await.unwrap();
    assert!(matches!(
        tx.check_oauth2_dynamic_permit(&sam, &consent, ct),
        Err(OperationError::TemporarilyUnavailable)
    ));
    tx.commit().unwrap();
    denied_token_commit(idms, &client, code_grant(&pending, &pkce), ct).await;
    // Used code must not trigger revoke-on-reuse while the replica is held.
    denied_token_commit(idms, &client, code_grant(&settled_code, &pkce), ct).await;
    // The old refresh would revoke this same-writer grant if reuse ran.
    denied_token_commit(idms, &client, bound::refresh_request(&tokens), ct).await;
    denied_token_commit(idms, &client, bound::refresh_request(&rotated), ct).await;
    let mut tx = idms.proxy_read().await.unwrap();
    assert!(matches!(
        tx.check_oauth2_token_introspect(&tokens.access_token.clone().into(), ct),
        Err(Oauth2Error::TemporarilyUnavailable)
    ));
    let auth = JwsCompact::from_str(&tokens.access_token)
        .map(ClientAuthInfo::from)
        .unwrap_or_else(|_| JweCompact::from_str(&tokens.access_token).unwrap().into());
    assert!(matches!(
        tx.oauth2_openid_userinfo("service", &auth, ct),
        Err(Oauth2Error::TemporarilyUnavailable)
    ));
    assert_eq!(
        serde_json::to_value(tx.oauth2_openid_discovery_effective("service").unwrap()).unwrap(),
        serde_json::to_value(discovery).unwrap()
    );
    drop(tx);
    assert_eq!(sessions(idms).await, before);
    assert_eq!(
        stored_person(idms, SAM).await.get_ava_set(&attr),
        evidence.as_ref()
    );
    assert!(is_active(idms, &manual, ct).await);
    assert!(refresh(idms, "service", &manual, ct).await.is_ok());
    // Same writer: removing only the local veto proves the denied pending
    // code was not consumed, and reuse did not revoke the settled grant.
    recover_synthetic_fixture(idms, ct).await;
    assert!(token(idms, &client, code_grant(&pending, &pkce), ct)
        .await
        .is_ok());
    assert!(refresh(idms, &client, &rotated, ct).await.is_ok());
}

#[idm_test(oauth2_dcr_test_fixture = true)]
async fn held_keeps_containment_and_loss_observation_available(
    idms: &IdmServer,
    _delayed: &mut IdmServerDelayed,
) {
    let ct = duration_from_epoch_now();
    let logins = setup(idms, ct).await;
    modify(idms, STAFF, join(SAM), ct).await;
    let generation = enable(idms, &logins, SERVICE, [STAFF], ct).await;
    let client = register(idms, ct).await;
    let by_client = connect(idms, &logins.sam, &client, ct).await;
    let by_admin = connect(idms, &logins.sam, &client, ct).await;
    let by_loss = connect(idms, &logins.sam, &client, ct).await;
    let admin_grant = introspect(idms, &by_admin, ct).await.jti;
    let loss_grant = introspect(idms, &by_loss, ct).await.jti;
    let client_grant = introspect(idms, &by_client, ct).await.jti;
    hold(idms, ct).await;
    assert_eq!(
        list(idms, &logins.admin, None, false, None, 10, ct)
            .await
            .grants
            .len(),
        3
    );
    let request = TokenRevokeRequest {
        token: by_client.refresh_token.unwrap(),
        token_type_hint: None,
        client_post_auth: ClientPostAuth::default(),
    };
    let mut tx = idms.proxy_write(ct).await.unwrap();
    tx.oauth2_token_revoke(&request, ct).unwrap();
    tx.commit().unwrap();
    assert!(matches!(
        stored_session(idms, client_grant).await.state,
        SessionState::RevokedAt(_)
    ));
    mutate(
        idms,
        &logins.admin,
        SERVICE,
        Command::RevokeGrant {
            person: SAM,
            grant: admin_grant,
        },
        ct,
    )
    .await
    .unwrap();
    assert!(matches!(
        stored_session(idms, admin_grant).await.state,
        SessionState::RevokedAt(_)
    ));
    let before = recorded_losses(stored_person(idms, SAM).await.as_ref(), generation);
    modify(idms, STAFF, leave(SAM), ct + Duration::from_secs(1)).await;
    assert!(matches!(
        stored_session(idms, loss_grant).await.state,
        SessionState::RevokedAt(_)
    ));
    assert_ne!(
        recorded_losses(stored_person(idms, SAM).await.as_ref(), generation),
        before
    );
    mutate(
        idms,
        &logins.admin,
        SERVICE,
        Command::Disable { generation },
        ct + Duration::from_secs(2),
    )
    .await
    .unwrap();
    assert!(status(idms, &logins, ct + Duration::from_secs(2))
        .await
        .policy
        .is_none());
}

#[qs_pair_test(oauth2_dcr_test_fixture = true)]
async fn held_relay_stays_local_and_receiver_rechecks_fresh_status(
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
    let request = AccessTokenRequest {
        client_post_auth: (client.as_str(), None).into(),
        grant_type: code_grant(&code, &pkce),
    };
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
    let headers = [key.proof(&endpoint, ct, "held-routing", None).into_bytes()];
    let auth = ClientAuthInfo::new(
        Source::Https("127.0.0.1".parse().unwrap()),
        None,
        None,
        None,
        None,
    );
    assert!(matches!(
        b.proxy_read()
            .await
            .unwrap()
            .prepare_oauth2_token_relay(&auth, &request, &headers, ct),
        Preparation::Relay(_)
    ));
    let before_import = a.oauth2_relay_identity().await.unwrap();
    hold(&b, ct).await;
    assert!(matches!(
        b.proxy_read()
            .await
            .unwrap()
            .prepare_oauth2_token_relay(&auth, &request, &headers, ct),
        Preparation::ExecuteLocal
    ));
    hold(&a, ct).await;
    let expected = a.oauth2_relay_identity().await.unwrap();
    let before = sessions(&a).await;
    let mut tx = a.proxy_write(ct).await.unwrap();
    assert!(matches!(
        tx.receive_oauth2_token_relay(&before_import, &auth, &request, &headers, ct),
        RelayExecution::NotExecuted(NotExecutedReason::TargetMismatch)
    ));
    let mut wrong = expected.clone();
    wrong.approval_process = Uuid::new_v4();
    assert!(matches!(
        tx.receive_oauth2_token_relay(&wrong, &auth, &request, &headers, ct),
        RelayExecution::NotExecuted(NotExecutedReason::TargetMismatch)
    ));
    assert!(matches!(
        tx.receive_oauth2_token_relay(&expected, &auth, &request, &headers, ct),
        RelayExecution::Executed(Err(TokenEndpointError::OAuth2(
            Oauth2Error::TemporarilyUnavailable
        )))
    ));
    tx.commit().unwrap();
    assert_eq!(sessions(&a).await, before);
    assert_eq!(a.oauth2_relay_identity().await.unwrap(), expected);
}

#[idm_test(oauth2_dcr_test_fixture = true)]
async fn held_bound_refresh_and_code_preserve_grants_after_denied_commit(
    idms: &IdmServer,
    _delayed: &mut IdmServerDelayed,
) {
    use crate::idm::oauth2::dynamic::bound::ProofReservations;
    let ct = duration_from_epoch_now();
    let logins = setup(idms, ct).await;
    enable(idms, &logins, SERVICE, [SAM], ct).await;
    let client = register(idms, ct).await;
    let pkce = PkceS256Secret::default();
    let code = bound::service::bound_code(idms, &logins, &client, &pkce, ct).await;
    let host = idms
        .proxy_write(ct)
        .await
        .unwrap()
        .qs_write
        .get_server_uuid();
    let deciding = ProofReservations::new(host);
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
    let key = dpop::TestKey::new();
    let proof = key.proof(&endpoint, ct, "bound-settle", Some(deciding.nonce()));
    let mut tx = idms.proxy_write(ct).await.unwrap();
    let request = AccessTokenRequest {
        client_post_auth: (client.as_str(), None).into(),
        grant_type: code_grant(&code, &pkce),
    };
    let tokens = tx
        .check_oauth2_bound_token(&ClientAuthInfo::none(), &request, &[&proof], &deciding, ct)
        .unwrap();
    tx.commit().unwrap();
    let pending = bound::service::bound_code(idms, &logins, &client, &pkce, ct).await;
    hold_without_import(idms, ct).await;
    let sam = ident(idms, &logins.sam, ct).await;
    let mut tx = idms.proxy_read().await.unwrap();
    assert!(matches!(
        tx.check_oauth2_bound_authorisation(&sam, &authorisation(&client, "read", &pkce), &[], ct),
        Err(Oauth2Error::TemporarilyUnavailable)
    ));
    drop(tx);
    let before = sessions(idms).await;
    let proof = key.proof(
        &endpoint,
        ct,
        "not-reserved-under-hold",
        Some(deciding.nonce()),
    );
    for grant_type in [
        bound::refresh_request(&tokens),
        code_grant(&pending, &pkce),
        code_grant(&code, &pkce),
    ] {
        let mut tx = idms.proxy_write(ct).await.unwrap();
        let request = AccessTokenRequest {
            client_post_auth: (client.as_str(), None).into(),
            grant_type,
        };
        assert!(matches!(
            tx.check_oauth2_bound_token(
                &ClientAuthInfo::none(),
                &request,
                &[&proof],
                &deciding,
                ct
            ),
            Err(Oauth2Error::TemporarilyUnavailable)
        ));
        tx.commit().unwrap();
    }
    denied_token_commit(idms, &client, bound::refresh_request(&tokens), ct).await;
    assert_eq!(sessions(idms).await, before);
    recover_synthetic_fixture(idms, ct).await;
    let mut tx = idms.proxy_write(ct).await.unwrap();
    let request = AccessTokenRequest {
        client_post_auth: (client.as_str(), None).into(),
        grant_type: code_grant(&pending, &pkce),
    };
    // The same proof accepted after recovery proves held requests did not reserve it.
    tx.check_oauth2_bound_token(&ClientAuthInfo::none(), &request, &[&proof], &deciding, ct)
        .unwrap();
    tx.commit().unwrap();
}

#[qs_pair_test(oauth2_dcr_test_fixture = true)]
async fn idm_server_reconstruction_preserves_import_hold(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    let ct = duration_from_epoch_now();
    let (a, _b, logins) = replicas(server_a, server_b, ct).await;
    enable(&a, &logins, SERVICE, [SAM], ct).await;
    let client = register(&a, ct).await;
    let tokens = connect(&a, &logins.sam, &client, ct).await;
    let grant = introspect(&a, &tokens, ct).await.jti;
    let settled = stored_session(&a, grant).await;
    let writer_before = a.proxy_write(ct).await.unwrap().qs_write.get_server_uuid();
    hold(&a, ct).await;
    let writer_after = a.proxy_write(ct).await.unwrap().qs_write.get_server_uuid();
    assert_ne!(writer_before, writer_after);
    assert_eq!(stored_session(&a, grant).await, settled);
    let status = a
        .proxy_write(ct)
        .await
        .unwrap()
        .qs_write
        .dcr_restore_status()
        .unwrap();
    drop(a);
    let a = replica(server_a).await;
    assert_eq!(
        a.proxy_write(ct).await.unwrap().qs_write.get_server_uuid(),
        writer_after
    );
    assert_eq!(stored_session(&a, grant).await, settled);
    assert_eq!(
        a.proxy_write(ct)
            .await
            .unwrap()
            .qs_write
            .dcr_restore_status()
            .unwrap(),
        status
    );
    assert!(matches!(
        refresh(&a, &client, &tokens, ct).await,
        Err(Oauth2Error::TemporarilyUnavailable)
    ));
    // Releasing only the hold after a real import does not restore the old SID.
    recover_synthetic_fixture(&a, ct).await;
    assert!(matches!(
        refresh(&a, &client, &tokens, ct).await,
        Err(Oauth2Error::InvalidGrant)
    ));
    assert_eq!(stored_session(&a, grant).await, settled);
}

#[idm_test(oauth2_dcr_test_fixture = true)]
async fn invalid_restore_metadata_denies_serving_without_revoking_grants(
    idms: &IdmServer,
    _delayed: &mut IdmServerDelayed,
) {
    let ct = duration_from_epoch_now();
    let logins = setup(idms, ct).await;
    enable(idms, &logins, SERVICE, [SAM], ct).await;
    let client = register(idms, ct).await;
    let tokens = connect(idms, &logins.sam, &client, ct).await;
    let pkce = PkceS256Secret::default();
    let request = authorisation(&client, "read", &pkce);
    let consent = consent_token(authorise(idms, &logins.sam, &request, ct).await);
    let mut tx = idms.proxy_write(ct).await.unwrap();
    tx.qs_write
        .be_txn
        .invalidate_dcr_restore_hold_for_synthetic_fixture()
        .unwrap();
    assert_eq!(
        tx.qs_write.dcr_restore_status().unwrap(),
        DcrRestoreStatus::Invalid
    );
    tx.commit().unwrap();
    let before = sessions(idms).await;
    assert!(matches!(
        register_with(idms, "service", &metadata(), ct).await,
        Err(RegistrationError::TemporarilyUnavailable)
    ));
    assert!(matches!(
        authorise(idms, &logins.sam, &request, ct).await,
        Err(Oauth2Error::TemporarilyUnavailable)
    ));
    assert!(matches!(
        permit(idms, &logins.sam, &consent, ct).await,
        Err(OperationError::TemporarilyUnavailable)
    ));
    denied_token_commit(idms, &client, bound::refresh_request(&tokens), ct).await;
    let mut tx = idms.proxy_read().await.unwrap();
    assert!(matches!(
        tx.check_oauth2_token_introspect(&tokens.access_token.into(), ct),
        Err(Oauth2Error::TemporarilyUnavailable)
    ));
    drop(tx);
    assert_eq!(sessions(idms).await, before);
}

#[idm_test(oauth2_dcr_test_fixture = true)]
async fn authenticated_introspection_preserves_hold_and_caller_errors(
    idms: &IdmServer,
    _delayed: &mut IdmServerDelayed,
) {
    let ct = duration_from_epoch_now();
    let logins = setup(idms, ct).await;
    enable(idms, &logins, SERVICE, [SAM], ct).await;
    let client = register(idms, ct).await;
    let dynamic = connect(idms, &logins.sam, &client, ct).await;
    let manual = connect_manually(idms, &logins.sam, ct).await;
    let Reply::IntrospectionCredential { client_id, secret } = mutate(
        idms,
        &logins.admin,
        SERVICE,
        Command::IssueIntrospectionCredential,
        ct,
    )
    .await
    .unwrap() else {
        panic!("expected credential")
    };
    let auth = ClientAuthInfo {
        basic_authz: Some(general_purpose::STANDARD.encode(format!("{client_id}:{secret}"))),
        ..ClientAuthInfo::none()
    };
    hold(idms, ct).await;
    let before = sessions(idms).await;
    let mut tx = idms.proxy_read().await.unwrap();
    assert!(matches!(
        tx.check_oauth2_token_introspect_caller(&auth, &dynamic.access_token.clone().into(), ct),
        Err(Oauth2Error::TemporarilyUnavailable)
    ));
    assert!(matches!(
        tx.check_oauth2_token_introspect_caller(
            &ClientAuthInfo::none(),
            &dynamic.access_token.clone().into(),
            ct
        ),
        Ok(Introspection::Unauthenticated)
    ));
    assert!(
        matches!(tx.check_oauth2_token_introspect_caller(&auth, &manual.access_token.into(), ct), Ok(Introspection::Response(response)) if response.active)
    );
    drop(tx);
    assert_eq!(sessions(idms).await, before);
}

#[idm_test]
async fn held_disabled_parent_keeps_registration_unsupported(
    idms: &IdmServer,
    _delayed: &mut IdmServerDelayed,
) {
    let ct = duration_from_epoch_now();
    let mut tx = idms.proxy_write(ct).await.unwrap();
    tx.qs_write
        .internal_create(vec![resource_server(SERVICE, "service")])
        .unwrap();
    tx.commit().unwrap();
    assert!(matches!(
        register_with(idms, "service", &metadata(), ct).await,
        Err(RegistrationError::Unavailable)
    ));
    hold_without_import(idms, ct).await;
    assert!(matches!(
        register_with(idms, "service", &metadata(), ct).await,
        Err(RegistrationError::Unavailable)
    ));
}

#[idm_test(oauth2_dcr_test_fixture = true)]
async fn transaction_status_read_failure_denies_dynamic_but_allows_manual(
    idms: &IdmServer,
    _delayed: &mut IdmServerDelayed,
) {
    let ct = duration_from_epoch_now();
    let logins = setup(idms, ct).await;
    enable(idms, &logins, SERVICE, [SAM], ct).await;
    let client = register(idms, ct).await;
    let tokens = connect(idms, &logins.sam, &client, ct).await;
    let manual = manual_code(idms, &logins.sam, ct).await;
    let before = sessions(idms).await;
    let mut tx = idms.proxy_write(ct).await.unwrap();
    tx.qs_write
        .be_txn
        .fail_dcr_restore_read_for_synthetic_fixture()
        .unwrap();
    assert!(tx.qs_write.dcr_restore_status().is_err());
    let request = AccessTokenRequest {
        client_post_auth: (client.as_str(), None).into(),
        grant_type: bound::refresh_request(&tokens),
    };
    assert!(matches!(
        tx.check_oauth2_token_exchange(&ClientAuthInfo::none(), &request, ct),
        Err(Oauth2Error::TemporarilyUnavailable)
    ));
    let manual_retry = serde_json::from_value(serde_json::to_value(&manual).unwrap()).unwrap();
    let request = AccessTokenRequest {
        client_post_auth: ("service", None).into(),
        grant_type: manual,
    };
    tx.check_oauth2_token_exchange(&ClientAuthInfo::none(), &request, ct)
        .unwrap();
    // Never commit deliberately damaged fixture metadata or the manual exchange.
    drop(tx);
    assert_eq!(sessions(idms).await, before);
    assert_eq!(
        idms.proxy_write(ct)
            .await
            .unwrap()
            .qs_write
            .dcr_restore_status()
            .unwrap(),
        DcrRestoreStatus::Unheld
    );
    assert!(token(idms, "service", manual_retry, ct).await.is_ok());
}
