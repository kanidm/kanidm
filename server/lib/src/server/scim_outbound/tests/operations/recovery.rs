//! The public recovery commands use the ordinary caller and a fresh full inventory.
use super::allowed_domains::{domains_block, with_extra_domain};
use super::*;
use kanidm_proto::scim_outbound::{AllowedDomainsBlock, RecoveryReview};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};

async fn health(lab: &Lab) -> Health {
    Health::read(&mut lab.server.read().await.unwrap(), DEST).unwrap()
}

async fn designate_unreachable_writer(lab: &Lab) {
    let mut tx = write(&lab.server).await;
    change(&mut tx, Change::Designate(Uuid::new_v4()));
    tx.commit().unwrap();
}

async fn require_recovery(lab: &Lab) -> Identity {
    lab.pass().await;
    designate_unreachable_writer(lab).await;
    lab.designate_and_activate().await;
    let actor = lab.operator().await;
    assert!(lab.status(&actor).await.health.recovery_required);
    actor
}

async fn review(lab: &Lab, actor: &Identity) -> RecoveryReview {
    let status = lab.status(actor).await;
    let Reply::RecoveryReview(Some(review)) = lab
        .administer(
            actor,
            Command::ReviewRecovery {
                revision: status.revision,
                generation: status.designation.unwrap().generation,
            },
        )
        .await
        .unwrap()
    else {
        unreachable!()
    };
    assert_eq!(review.destination, DEST);
    review
}

fn finish(review: &RecoveryReview) -> Command {
    Command::FinishRecovery {
        review: review.clone(),
        previous_writer_isolated: true,
        inflight_work_accounted_for: true,
    }
}

#[qs_test]
async fn recovery_requires_both_attestations_and_preserves_unresolved(server: &QueryServer) {
    let lab = Lab::start(server, Behaviour::default()).await;
    let actor = require_recovery(&lab).await;
    let foreign = assignment_id(DEST, Uuid::new_v4(), STAFF);
    lab.fixture
        .add_local_user("unresolved@example.org", Some(&foreign.to_string()));
    let unrelated = Uuid::new_v4();
    lab.fixture
        .add_local_user("unrelated@example.org", Some(&unrelated.to_string()));
    let accepted = review(&lab, &actor).await;
    assert_eq!(accepted.unresolved, 1);
    let before = health(&lab).await;
    let requests = lab.proxy.events().len();
    for (isolated, accounted) in [(false, false), (false, true), (true, false)] {
        assert!(matches!(
            lab.administer(
                &actor,
                Command::FinishRecovery {
                    review: accepted.clone(),
                    previous_writer_isolated: isolated,
                    inflight_work_accounted_for: accounted,
                }
            )
            .await,
            Err(OperationError::InvalidValueState)
        ));
    }
    assert_eq!(health(&lab).await, before);
    assert_eq!(lab.proxy.events().len(), requests);
    assert!(matches!(
        lab.administer(&actor, finish(&accepted)).await,
        Ok(Reply::RecoveryFinished)
    ));
    assert!(!lab.status(&actor).await.health.recovery_required);
    let report = lab.writer.reconcile(DEST).await;
    assert_eq!(report.unresolved, 1);
    assert!(!report.assignments.contains_key(&unrelated));
    assert_eq!(
        report.assignments.get(&foreign),
        Some(&Status::Held(Hold::Issues(vec![
            Issue::UnverifiedOwnership
        ])))
    );
    assert_eq!(lab.fixture.count(&foreign.to_string()), 1);
    assert_eq!(lab.forwarded("POST"), 2);
    let status = lab.status(&actor).await;
    assert!(matches!(
        lab.administer(
            &actor,
            Command::ReviewRecovery {
                revision: status.revision,
                generation: status.designation.unwrap().generation,
            }
        )
        .await,
        Ok(Reply::RecoveryReview(None))
    ));
}

#[qs_test]
async fn finished_recovery_preserves_allowed_domain_blockers(server: &QueryServer) {
    let lab = with_extra_domain(server).await;
    let actor = require_recovery(&lab).await;
    assert_eq!(lab.status(&actor).await.health.unresolved, 0);
    let foreign = assignment_id(DEST, Uuid::new_v4(), STAFF);
    lab.fixture
        .add_local_user("unresolved@new.example.org", Some(&foreign.to_string()));
    let accepted = review(&lab, &actor).await;
    assert_eq!(accepted.unresolved, 1);
    assert!(matches!(
        lab.administer(&actor, finish(&accepted)).await,
        Ok(Reply::RecoveryFinished)
    ));
    let status = lab.status(&actor).await;
    assert!(!status.health.recovery_required);
    assert_eq!(
        domains_block(
            &lab,
            &actor,
            status.revision,
            &["example.org", "consulting.example.org"],
        )
        .await,
        AllowedDomainsBlock::UnlinkedAccounts(1)
    );
    assert_eq!(status.health.unresolved, 1);
}

/// The review shows that a suspended User is active again. Nothing may forget that, even if the User
/// disappears before the next pass.
async fn check_recovery_of_a_reactivated_user(server: &QueryServer, is_stale: bool) {
    let lab = Lab::start(server, Behaviour::default()).await;
    lab.only_staff().await;
    lab.pass().await;
    lab.leave_staff().await;
    assert_eq!(lab.pass().await[&STAFF_ID], Status::Settled);
    let actor = require_recovery(&lab).await;
    let id = provider_id(&lab.row(STAFF_ID).await);
    if is_stale {
        // Finishing sees the User active, but the review didn't.
        let stale = review(&lab, &actor).await;
        lab.fixture.reactivate(&id);
        let reply = lab.administer(&actor, finish(&stale)).await;
        assert!(!matches!(reply, Ok(Reply::RecoveryFinished)), "{reply:?}");
        lab.fixture.remove(&STAFF_ID.to_string());
    } else {
        lab.fixture.reactivate(&id);
    }
    let accepted = review(&lab, &actor).await;
    let reply = lab.administer(&actor, finish(&accepted)).await;
    assert!(matches!(reply, Ok(Reply::RecoveryFinished)), "{reply:?}");
    lab.fixture.remove(&STAFF_ID.to_string());
    let missing = Status::Held(Hold::Issues(vec![Issue::MissingLinkedUser]));
    assert_eq!(lab.pass().await[&STAFF_ID], missing);
}

#[qs_test]
async fn recovery_records_that_a_suspended_user_is_active(server: &QueryServer) {
    check_recovery_of_a_reactivated_user(server, false).await;
}

#[qs_test]
async fn stale_recovery_records_that_a_suspended_user_is_active(server: &QueryServer) {
    check_recovery_of_a_reactivated_user(server, true).await;
}

#[qs_test]
async fn recovery_rejects_stale_full_inventory_and_qualification(server: &QueryServer) {
    let lab = Lab::start(server, Behaviour::default()).await;
    let actor = require_recovery(&lab).await;
    let accepted = review(&lab, &actor).await;
    assert_eq!(accepted.unresolved, 0);
    assert!(matches!(
        lab.administer(
            &actor,
            Command::FinishRecovery {
                review: accepted.clone(),
                previous_writer_isolated: true,
                inflight_work_accounted_for: false,
            }
        )
        .await,
        Err(OperationError::InvalidValueState)
    ));

    // Even a linked resource changing, with the same unresolved count, invalidates review.
    let id = provider_id(&lab.row(STAFF_ID).await);
    lab.fixture.hold(&id);
    assert!(matches!(
        lab.administer(&actor, finish(&accepted)).await,
        Ok(Reply::WriterBlocked(WriterBlock::Changed))
    ));
    assert!(lab.status(&actor).await.health.recovery_required);
    let accepted = review(&lab, &actor).await;
    let revision = lab.revision().await;
    lab.modify(CONTRACTORS, m_purge(Attribute::Member)).await;
    assert_eq!(lab.revision().await, revision);
    assert!(matches!(
        lab.administer(&actor, finish(&accepted)).await,
        Ok(Reply::WriterBlocked(WriterBlock::Changed))
    ));
    assert!(lab.status(&actor).await.health.recovery_required);
    let accepted = review(&lab, &actor).await;
    lab.fixture
        .set_behaviour(|behaviour| behaviour.list_fault = Some(ListFault::ShortAfter(1)));
    assert!(matches!(
        lab.administer(&actor, finish(&accepted)).await,
        Ok(Reply::WriterBlocked(WriterBlock::Unavailable))
    ));
    assert!(lab.status(&actor).await.health.recovery_required);
    lab.fixture
        .set_behaviour(|behaviour| behaviour.list_fault = None);
    assert!(matches!(
        lab.administer(&actor, finish(&accepted)).await,
        Ok(Reply::RecoveryFinished)
    ));
}

#[qs_test]
async fn recovery_checks_identity_visibility_revision_and_generation(server: &QueryServer) {
    let lab = Lab::start(server, Behaviour::default()).await;
    let actor = require_recovery(&lab).await;
    let status = lab.status(&actor).await;
    let generation = status.designation.unwrap().generation;
    let command = || Command::ReviewRecovery {
        revision: status.revision,
        generation,
    };
    let before = health(&lab).await;
    let requests = lab.proxy.events().len();
    for (revision, generation) in [
        (Uuid::new_v4(), generation),
        (status.revision, Uuid::new_v4()),
    ] {
        assert!(matches!(
            lab.administer(
                &actor,
                Command::ReviewRecovery {
                    revision,
                    generation
                }
            )
            .await,
            Err(OperationError::InvalidState)
        ));
    }
    let readonly = actor.project_with_scope(AccessScope::ReadOnly);
    assert!(matches!(
        lab.administer(&readonly, command()).await,
        Err(OperationError::AccessDenied)
    ));
    {
        let mut tx = write(server).await;
        grant(&mut tx, READ, "scimoutboundretry");
        assert!(matches!(
            admin::mutate(&mut tx, &actor, mutation(command()), |_| None),
            Err(OperationError::AccessDenied)
        ));
    }
    {
        let mut tx = write(server).await;
        grant(&mut tx, "uuid scimoutboundstatus scimoutboundrules", WRITE);
        assert!(matches!(
            admin::mutate(&mut tx, &actor, mutation(command()), |_| None),
            Err(OperationError::AccessDenied)
        ));
    }
    assert_eq!(health(&lab).await, before);
    assert_eq!(lab.proxy.events().len(), requests);
    let accepted = review(&lab, &actor).await;
    for field in [
        "destination",
        "revision",
        "generation",
        "evidence",
        "unresolved",
    ] {
        let mut changed = accepted.clone();
        match field {
            "destination" => changed.destination = Uuid::new_v4(),
            "revision" => changed.revision = Uuid::new_v4(),
            "generation" => changed.generation = Uuid::new_v4(),
            "unresolved" => changed.unresolved += 1,
            _ => changed.evidence.push('x'),
        }
        assert!(!matches!(
            lab.administer(&actor, finish(&changed)).await,
            Ok(Reply::RecoveryFinished)
        ));
    }
    assert_eq!(health(&lab).await, before);
}

#[qs_test]
async fn recovery_before_write_failure_leaves_health_unchanged(server: &QueryServer) {
    let lab = Lab::start(server, Behaviour::default()).await;
    let actor = require_recovery(&lab).await;
    let accepted = review(&lab, &actor).await;
    let request = recovery_dispatch(&lab, &actor, &accepted).await;
    let before = health(&lab).await;
    let read_requests = lab.proxy.events().len();
    let calls = Arc::new(AtomicUsize::new(0));
    let observed = calls.clone();
    let server = server.clone();
    let reply = lab
        .writer
        .dispatch_before_write(
            request,
            move || {
                let server = server.clone();
                async move { current_operator(&server).await }
            },
            move || {
                observed.fetch_add(1, Ordering::SeqCst);
                async { Err(OperationError::SessionExpired) }
            },
        )
        .await;
    assert!(matches!(reply, Err(OperationError::SessionExpired)));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(lab.proxy.events().len() > read_requests);
    assert_eq!(health(&lab).await, before);
}

async fn current_operator(server: &QueryServer) -> Result<Identity, OperationError> {
    let mut tx = server.read().await?;
    Ok(Identity::from_impersonate_entry_readwrite(
        tx.internal_search_uuid(ADMIN)?,
    ))
}

async fn recovery_dispatch(
    lab: &Lab,
    actor: &Identity,
    accepted: &RecoveryReview,
) -> admin::Dispatch {
    let mut tx = write(&lab.server).await;
    let MutationResult::Dispatch(request) =
        admin::mutate(&mut tx, actor, mutation(finish(accepted)), |id| {
            lab.writer.local_activation(id)
        })
        .unwrap()
    else {
        unreachable!()
    };
    request
}

#[qs_test(domain_level = DOMAIN_LEVEL_1_14)]
async fn recovery_review_after_purge_requires_saved_removal(server: &QueryServer) {
    let lab = Lab::start(server, Behaviour::default()).await;
    let actor = lab.operator().await;
    lab.pass().await;
    remove_during_outage(&lab).await;
    assert!(lab.row(STAFF_ID).await.unwrap().confirmed_removal());
    purge_sam(server).await;
    designate_unreachable_writer(&lab).await;
    lab.designate_and_activate().await;
    let accepted = review(&lab, &actor).await;
    assert_eq!(accepted.unresolved, 0);
    assert!(lab.status(&actor).await.health.recovery_required);
    assert!(matches!(
        lab.administer(&actor, finish(&accepted)).await,
        Ok(Reply::RecoveryFinished)
    ));
    lab.pass().await;
    for id in [STAFF_ID, CONSULTING_ID] {
        assert_eq!(active(&lab.row(id).await), Some(false));
    }
}

#[qs_test]
async fn recovery_rechecks_visibility_after_provider_read(server: &QueryServer) {
    let lab = Lab::start(server, Behaviour::default()).await;
    let actor = require_recovery(&lab).await;
    let accepted = review(&lab, &actor).await;
    let request = recovery_dispatch(&lab, &actor, &accepted).await;
    let before = health(&lab).await;
    let read_requests = lab.proxy.events().len();
    let caller_server = server.clone();
    let server = server.clone();
    let calls = Arc::new(AtomicUsize::new(0));
    let observed = calls.clone();
    let reply = lab
        .writer
        .dispatch_before_write(
            request,
            move || {
                let server = caller_server.clone();
                async move { current_operator(&server).await }
            },
            move || {
                observed.fetch_add(1, Ordering::SeqCst);
                let server = server.clone();
                async move {
                    let mut tx = write(&server).await;
                    grant(&mut tx, "uuid scimoutboundstatus scimoutboundrules", WRITE);
                    tx.commit()
                }
            },
        )
        .await;
    assert!(matches!(reply, Err(OperationError::AccessDenied)));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(lab.proxy.events().len() > read_requests);
    assert_eq!(health(&lab).await, before);
}

#[qs_test]
async fn recovery_rechecks_qualifications_in_final_write_transaction(server: &QueryServer) {
    let lab = Lab::start(server, Behaviour::default()).await;
    let actor = require_recovery(&lab).await;
    let accepted = review(&lab, &actor).await;
    let request = recovery_dispatch(&lab, &actor, &accepted).await;
    let before = health(&lab).await;
    let read_requests = lab.proxy.events().len();
    let caller_server = server.clone();
    let server = server.clone();
    let calls = Arc::new(AtomicUsize::new(0));
    let observed = calls.clone();
    let reply = lab
        .writer
        .dispatch_before_write(
            request,
            move || {
                let server = caller_server.clone();
                async move { current_operator(&server).await }
            },
            move || {
                observed.fetch_add(1, Ordering::SeqCst);
                let server = server.clone();
                async move {
                    let mut tx = write(&server).await;
                    tx.internal_modify_uuid(
                        CONTRACTORS,
                        &ModifyList::new_purge(Attribute::Member),
                    )?;
                    tx.commit()
                }
            },
        )
        .await;
    assert!(matches!(
        reply,
        Ok(Reply::WriterBlocked(WriterBlock::Changed))
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(lab.proxy.events().len() > read_requests);
    assert_eq!(health(&lab).await, before);
    assert_eq!(lab.forwarded("POST"), 2);
    assert_eq!(lab.forwarded("PATCH"), 0);
}

#[qs_test(domain_level = DOMAIN_LEVEL_1_14)]
async fn recovery_review_after_purge_rejects_missing_removal_evidence(server: &QueryServer) {
    let lab = Lab::start(server, Behaviour::default()).await;
    let actor = lab.operator().await;
    lab.pass().await;
    let mut tx = write(server).await;
    tx.internal_delete_uuid(SAM).unwrap();
    tx.commit().unwrap();
    // No reconciliation can record removal before the source disappears.
    purge_sam(server).await;
    assert!(!lab.row(STAFF_ID).await.unwrap().confirmed_removal());
    designate_unreachable_writer(&lab).await;
    lab.designate_and_activate().await;
    let status = lab.status(&actor).await;
    assert!(status.access.configure && !status.access.enable && status.rules.is_some());
    let before = health(&lab).await;
    let requests = lab.proxy.events().len();
    assert!(matches!(
        lab.administer(
            &actor,
            Command::ReviewRecovery {
                revision: status.revision,
                generation: status.designation.unwrap().generation,
            }
        )
        .await,
        Err(OperationError::AccessDenied)
    ));
    assert_eq!(health(&lab).await, before);
    assert_eq!(lab.proxy.events().len(), requests);
}

/// A signed, stored login session traverses the same validator as the HTTP actor.
async fn authenticated_operator(
    lab: &Lab,
    scope: SessionScope,
) -> (Arc<crate::idm::server::IdmServer>, ClientAuthInfo, Uuid) {
    use crate::{
        credential::Credential,
        idm::{accountpolicy::ResolvedAccountPolicy, server::IdmServer},
        value::{AuthType, Session, SessionScope, SessionState},
    };
    use compact_jwt::Jws;
    use kanidm_lib_crypto::CryptoPolicy;
    use time::OffsetDateTime;
    let now = duration_from_epoch_now();
    let mut waiting_server = lab.server.clone();
    waiting_server.test_wait_for_writer = true;
    let (idms, _, _) = IdmServer::new(
        waiting_server,
        &Url::parse("https://example.com").unwrap(),
        true,
        now,
    )
    .await
    .unwrap();
    let idms = Arc::new(idms);
    let mut tx = idms.proxy_write(now).await.unwrap();
    let session_id = Uuid::new_v4();
    let uat = tx
        .target_to_account(ADMIN)
        .unwrap()
        .to_userauthtoken(
            session_id,
            scope,
            now,
            &ResolvedAccountPolicy::test_policy(),
        )
        .unwrap();
    let credential = Credential::new_password_only(
        &CryptoPolicy::danger_test_minimum(),
        "synthetic-password-only",
        OffsetDateTime::UNIX_EPOCH,
    )
    .unwrap();
    let session = Session {
        label: "synthetic-recovery-review".to_string(),
        state: SessionState::ExpiresAt(uat.expiry.unwrap()),
        issued_at: uat.issued_at,
        issued_by: IdentityId::Internal(UUID_SYSTEM),
        cred_id: credential.uuid,
        scope,
        type_: AuthType::Password,
        ext_metadata: Default::default(),
    };
    tx.qs_write
        .internal_modify_uuid(
            ADMIN,
            &ModifyList::new_list(vec![
                Modify::Purged(Attribute::PrimaryCredential),
                Modify::Present(
                    Attribute::PrimaryCredential,
                    Value::Cred("primary".to_string(), credential),
                ),
                Modify::Present(
                    Attribute::UserAuthTokenSession,
                    Value::Session(session_id, session),
                ),
            ]),
        )
        .unwrap();
    let token = tx
        .qs_write
        .get_domain_key_object_handle()
        .unwrap()
        .jws_es256_sign(&Jws::into_json(&uat).unwrap(), duration_from_epoch_now())
        .unwrap();
    tx.commit().unwrap();
    let auth = ClientAuthInfo::from(token);
    use crate::idm::server::IdmServerTransaction;
    let ident = idms
        .proxy_read()
        .await
        .unwrap()
        .validate_client_auth_info_to_ident(auth.clone(), duration_from_epoch_now())
        .unwrap();
    assert_eq!(ident.get_uuid(), ADMIN);
    assert_eq!(
        ident.access_scope(),
        if scope == SessionScope::ReadWrite {
            AccessScope::ReadWrite
        } else {
            AccessScope::ReadOnly
        }
    );
    (idms, auth, session_id)
}

async fn assert_revocation_while_waiting_for_final_writer(
    server: &QueryServer,
    revoke_session: bool,
    credential_probe: bool,
) {
    use crate::idm::account::DestroySessionTokenEvent;
    use std::task::Poll;
    use tokio::sync::Notify;
    let lab = Lab::start(server, Behaviour::default()).await;
    let actor = require_recovery(&lab).await;
    let accepted = review(&lab, &actor).await;
    let request = if credential_probe {
        let mut tx = write(server).await;
        let MutationResult::Dispatch(request) = admin::mutate(
            &mut tx,
            &actor,
            mutation(Command::TestCredential {
                revision: accepted.revision,
            }),
            |id| lab.writer.local_activation(id),
        )
        .unwrap() else {
            unreachable!()
        };
        request
    } else {
        recovery_dispatch(&lab, &actor, &accepted).await
    };
    let (idms, auth, session_id) = authenticated_operator(&lab, SessionScope::ReadWrite).await;
    let before = health(&lab).await;
    let requests = lab.proxy.events().len();
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let arrived = entered.clone();
    let resume = release.clone();
    let mut pending = Box::pin(lab.writer.dispatch_authenticated_before_write(
        request,
        idms.clone(),
        auth.clone(),
        move || {
            let arrived = arrived.clone();
            let resume = resume.clone();
            async move {
                arrived.notify_one();
                resume.notified().await;
                Ok(())
            }
        },
    ));
    // Drive all provider work to the explicit final-write phase, independent of page count.
    tokio::select! {
        _ = entered.notified() => {}
        result = &mut pending => panic!("dispatch ended before final write phase: {result:?}"),
    }
    assert!(lab.proxy.events().len() > requests);
    // Hold the owning writer, then let dispatch queue behind it before committing revocation.
    let mut revoking = idms.proxy_write(duration_from_epoch_now()).await.unwrap();
    if revoke_session {
        revoking
            .account_destroy_session_token(&DestroySessionTokenEvent::new_internal(
                ADMIN, session_id,
            ))
            .unwrap();
    } else {
        revoking
            .qs_write
            .internal_modify_uuid(ADMINS, &ModifyList::new_purge(Attribute::Member))
            .unwrap();
    }
    release.notify_one();
    assert!(matches!(futures::poll!(pending.as_mut()), Poll::Pending));
    revoking.commit().unwrap();
    let result = pending.await;
    if revoke_session {
        assert!(matches!(result, Err(OperationError::SessionExpired)));
    } else {
        assert!(matches!(
            result,
            Err(OperationError::AccessDenied | OperationError::NoMatchingEntries)
        ));
    }
    assert_eq!(health(&lab).await, before);
    assert_eq!(lab.forwarded("POST"), 2);
    assert_eq!(lab.forwarded("PATCH"), 0);
}

#[qs_test]
async fn recovery_revoked_session_while_waiting_for_writer_keeps_recovery(server: &QueryServer) {
    assert_revocation_while_waiting_for_final_writer(server, true, false).await;
}

#[qs_test]
async fn recovery_revoked_role_while_waiting_for_writer_keeps_recovery(server: &QueryServer) {
    assert_revocation_while_waiting_for_final_writer(server, false, false).await;
}

#[qs_test]
async fn credential_probe_revoked_session_while_waiting_for_writer_keeps_health(
    server: &QueryServer,
) {
    assert_revocation_while_waiting_for_final_writer(server, true, true).await;
}

#[qs_test]
async fn recovery_authenticated_session_preserves_original_scope_and_commits(server: &QueryServer) {
    let lab = Lab::start(server, Behaviour::default()).await;
    let actor = require_recovery(&lab).await;
    let accepted = review(&lab, &actor).await;
    let request = recovery_dispatch(&lab, &actor, &accepted).await;
    let before = health(&lab).await;
    let requests = lab.proxy.events().len();
    for scope in [SessionScope::ReadOnly, SessionScope::PrivilegeCapable] {
        let (idms, auth, _) = authenticated_operator(&lab, scope).await;
        assert!(matches!(
            lab.writer
                .dispatch_authenticated(request.clone(), idms, auth)
                .await,
            Err(OperationError::AccessDenied)
        ));
        assert_eq!(health(&lab).await, before);
        assert_eq!(lab.proxy.events().len(), requests);
    }
    let (idms, auth, _) = authenticated_operator(&lab, SessionScope::ReadWrite).await;
    assert!(matches!(
        lab.writer.dispatch_authenticated(request, idms, auth).await,
        Ok(Reply::RecoveryFinished)
    ));
    assert!(!lab.status(&actor).await.health.recovery_required);
    assert_eq!(lab.forwarded("POST"), 2);
    assert_eq!(lab.forwarded("PATCH"), 0);
}

#[qs_test]
async fn local_authority_errors_between_inventory_pages_leave_health_unchanged(
    server: &QueryServer,
) {
    let lab = Lab::start(server, Behaviour::default()).await;
    lab.pass().await;
    for index in 0..101 {
        lab.fixture
            .add_local_user(&format!("page-{index}@example.org"), None);
    }
    for expired in [true, false] {
        let actor = lab.operator().await;
        let revision = lab.revision().await;
        let mut tx = write(server).await;
        let MutationResult::Dispatch(request) =
            admin::mutate(&mut tx, &actor, mutation(super::retry(revision)), |id| {
                lab.writer.local_activation(id)
            })
            .unwrap()
        else {
            unreachable!()
        };
        drop(tx);
        let before = health(&lab).await;
        let requests = lab.proxy.events().len();
        let checked = Arc::new(AtomicUsize::new(0));
        let current = server.clone();
        let result = lab
            .writer
            .dispatch(request, move || {
                let current = current.clone();
                // Initial authority, session, snapshot and first-page checks precede page two.
                let read_page = checked.fetch_add(1, Ordering::SeqCst) >= 4;
                async move {
                    if read_page {
                        Err(if expired {
                            OperationError::SessionExpired
                        } else {
                            OperationError::AccessDenied
                        })
                    } else {
                        current_operator(&current).await
                    }
                }
            })
            .await;
        assert_eq!(
            result.err(),
            Some(if expired {
                OperationError::SessionExpired
            } else {
                OperationError::AccessDenied
            })
        );
        assert_eq!(lab.proxy.events().len(), requests + 1);
        assert_eq!(health(&lab).await, before);
        assert_eq!(lab.forwarded("PATCH"), 0);
    }
}

#[qs_test]
async fn shutdown_between_inventory_pages_leaves_health_unchanged(server: &QueryServer) {
    let lab = Lab::start(server, Behaviour::default()).await;
    lab.pass().await;
    for index in 0..101 {
        lab.fixture
            .add_local_user(&format!("shutdown-{index}@example.org"), None);
    }
    let actor = lab.operator().await;
    let revision = lab.revision().await;
    let mut tx = write(server).await;
    let MutationResult::Dispatch(request) =
        admin::mutate(&mut tx, &actor, mutation(super::retry(revision)), |id| {
            lab.writer.local_activation(id)
        })
        .unwrap()
    else {
        unreachable!()
    };
    drop(tx);
    let before = health(&lab).await;
    let requests = lab.proxy.events().len();
    let writer = Arc::new(writer(server, &lab.ca));
    let checked = Arc::new(AtomicUsize::new(0));
    let current = server.clone();
    let stop = writer.clone();
    let result = writer
        .dispatch(request, move || {
            let current = current.clone();
            let stop = stop.clone();
            let read_page = checked.fetch_add(1, Ordering::SeqCst) == 4;
            async move {
                if read_page {
                    stop.stop_requests();
                }
                current_operator(&current).await
            }
        })
        .await;
    assert!(matches!(
        result,
        Ok(Reply::WriterBlocked(WriterBlock::Unavailable))
    ));
    assert_eq!(lab.proxy.events().len(), requests + 1);
    assert_eq!(health(&lab).await, before);
    assert_eq!(lab.forwarded("PATCH"), 0);
}

#[qs_test]
async fn final_send_gate_checks_expiry_after_waiting_for_authority(server: &QueryServer) {
    let lab = Lab::start(server, Behaviour::default()).await;
    lab.pass().await;
    lab.modify(
        SAM,
        Modify::Set(
            Attribute::DisplayName,
            ValueSetUtf8::new("A new display name".to_string()),
        ),
    )
    .await;
    let actor = lab.operator().await;
    let revision = lab.revision().await;
    let mut tx = write(server).await;
    let MutationResult::Dispatch(request) =
        admin::mutate(&mut tx, &actor, mutation(super::retry(revision)), |id| {
            lab.writer.local_activation(id)
        })
        .unwrap()
    else {
        unreachable!()
    };
    drop(tx);
    let writes = Arc::new(AtomicUsize::new(0));
    let after_prepare = Arc::new(AtomicUsize::new(0));
    let observed = writes.clone();
    let current = server.clone();
    let reply = lab
        .writer
        .dispatch_before_write(
            request,
            move || {
                let current = current.clone();
                let wait = observed.load(Ordering::SeqCst) >= 2
                    && after_prepare.fetch_add(1, Ordering::SeqCst) == 1;
                async move {
                    // Preparation has committed its intent. The final authority callback waits
                    // across a new expiry boundary before allowing the read transaction.
                    if wait {
                        let until = duration_from_epoch_now() + Duration::from_millis(100);
                        {
                            let mut tx = write(&current).await;
                            tx.internal_modify_uuid(
                                SAM,
                                &ModifyList::new_list(vec![Modify::Set(
                                    Attribute::AccountExpire,
                                    ValueSetDateTime::new(OffsetDateTime::UNIX_EPOCH + until),
                                )]),
                            )
                            .unwrap();
                            tx.commit().unwrap();
                        }
                        tokio::time::sleep(
                            until.saturating_sub(duration_from_epoch_now())
                                + Duration::from_millis(20),
                        )
                        .await;
                    }
                    current_operator(&current).await
                }
            },
            move || {
                writes.fetch_add(1, Ordering::SeqCst);
                async { Ok(()) }
            },
        )
        .await;
    assert!(matches!(reply, Ok(Reply::Reconciled)));
    let row = lab.row(STAFF_ID).await.unwrap();
    assert!(row.attempts.iter().any(|attempt| matches!(
        (&attempt.request, &attempt.outcome),
        (Request::UpdateDisplayName { .. }, Outcome::NotSent)
    )));
    assert_eq!(active(&Some(row)), Some(false));
    assert_eq!(lab.forwarded("PATCH"), 1);
}
