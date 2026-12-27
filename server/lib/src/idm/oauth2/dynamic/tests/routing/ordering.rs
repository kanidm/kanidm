//! Closed, disposable three-writer rehearsal. All handles are in one process.
//! Never hold these transactions across network calls. The fixture supplies
//! membership and excludes restored copies. Replication cannot prove either.

use super::*;
use crate::repl::proto::ReplRuvRange;

impl Delivery {
    async fn ordered(
        self,
        writers: [Uuid; 3],
        peers: &[Peer<'_>],
        ct: Duration,
    ) -> Result<AccessTokenResponse, Oauth2Error> {
        // Pin the accepting writers independently of the available connections.
        let expected = set(writers);
        if expected.len() != 3 || peers.len() != 3 || !expected.contains(&self.route.writer) {
            return Err(Oauth2Error::InvalidGrant);
        }
        let mut held = BTreeMap::new();
        for id in expected {
            let peer = peers
                .iter()
                .find(|(uuid, _)| *uuid == id)
                .and_then(|(_, peer)| *peer)
                .ok_or(Oauth2Error::InvalidGrant)?;
            // The test backend tries the normal exclusive writer permit once.
            // Reject contention without waiting or retrying with fewer peers.
            let tx = peer
                .proxy_write(ct)
                .await
                .map_err(Oauth2Error::ServerError)?;
            if tx.qs_write.get_server_uuid() != id {
                return Err(Oauth2Error::InvalidGrant);
            }
            held.insert(id, tx);
        }

        // With all three writers excluded, require the same domain and upper
        // bound for every origin. Lower bounds reflect retained history.
        // Compare the exact session too, without sending credentials to peers.
        let mut first = None;
        for tx in held.values_mut() {
            let ReplRuvRange::V1 {
                domain_uuid,
                ranges,
            } = tx
                .qs_write
                .consumer_get_state()
                .map_err(Oauth2Error::ServerError)?;
            if ranges.is_empty() {
                return Err(Oauth2Error::InvalidGrant);
            }
            let latest: BTreeMap<_, _> = ranges
                .into_iter()
                .map(|(origin, range)| (origin, range.ts_max))
                .collect();
            let person = tx
                .qs_write
                .internal_search_uuid(self.person)
                .map_err(Oauth2Error::ServerError)?;
            let session = person
                .get_ava_as_oauth2session_map(Attribute::OAuth2Session)
                .and_then(|sessions| sessions.get(&self.route.grant))
                .ok_or(Oauth2Error::InvalidGrant)?;
            if matches!(session.state, SessionState::RevokedAt(_)) {
                return Err(Oauth2Error::InvalidGrant);
            }
            let view = (domain_uuid, latest, session.clone());
            if let Some(previous) = &first {
                if previous != &view {
                    return Err(Oauth2Error::InvalidGrant);
                }
            } else {
                first = Some(view);
            }
        }

        // No await between validation and the real owner commit. Drop the
        // other two unmodified transactions only after the outcome is known.
        let owner = held
            .remove(&self.route.writer)
            .ok_or(Oauth2Error::InvalidGrant)?;
        let result = self.commit_on(owner, ct);
        drop(held);
        result
    }
}

#[qs_pair_test(oauth2_dcr_test_fixture = true)]
async fn third_writer_can_block_issuance_before_replication(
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

    enable(&a, &logins, SERVICE, [SAM], ct).await;
    let client = register(&a, ct).await;
    let pkce = PkceS256Secret::default();
    let code = approve(&a, &logins.sam, &client, "read", &pkce, ct).await;
    for peer in [&b, &c] {
        replicate(&a, peer, ct).await;
    }
    // Receiving a policy establishes each replica's own eligibility observation. Converge
    // the observations and their join publications before the strict equal-RUV prerequisite.
    for _ in 0..2 {
        for peer in [&b, &c] {
            replicate(peer, &a, ct).await;
        }
        for peer in [&b, &c] {
            replicate(&a, peer, ct).await;
        }
    }
    let owner = a.proxy_write(ct).await.unwrap().qs_write.get_server_uuid();
    let ingress = b.proxy_write(ct).await.unwrap().qs_write.get_server_uuid();
    let third = c.proxy_write(ct).await.unwrap().qs_write.get_server_uuid();
    let writers = [owner, ingress, third];
    let peers = [(owner, Some(&a)), (ingress, Some(&b)), (third, Some(&c))];

    let code = Delivery::prepare(&b, &client, code_grant(&code, &pkce), ct)
        .await
        .unwrap();
    let grant = code.route.grant;
    let tokens = code.ordered(writers, &peers, ct).await.unwrap();
    for peer in [&b, &c] {
        replicate(&a, peer, ct).await;
    }
    let ct = ct + Duration::from_secs(5);
    let prepare = || Delivery::prepare(&b, &client, refresh_grant(&tokens), ct);
    let active = stored_session(&a, grant).await;
    for available in [
        &peers[..2],
        &[peers[0], peers[1], (third, None)],
        &[peers[0], peers[1], peers[1]],
    ] {
        assert!(matches!(
            prepare()
                .await
                .unwrap()
                .ordered(writers, available, ct)
                .await,
            Err(Oauth2Error::InvalidGrant)
        ));
    }
    let busy = c.proxy_write(ct).await.unwrap();
    assert!(matches!(
        prepare().await.unwrap().ordered(writers, &peers, ct).await,
        Err(Oauth2Error::ServerError(
            OperationError::DatabaseLockAcquisitionTimeout
        ))
    ));
    drop(busy);
    for peer in [&a, &b, &c] {
        assert_eq!(stored_session(peer, grant).await, active);
    }

    // An unrelated edit on the third peer leaves the exact grant unchanged.
    // This deliberately conservative check still refuses an incomplete view.
    modify(&c, STAFF, join(ROBIN), ct).await;
    assert!(matches!(
        prepare().await.unwrap().ordered(writers, &peers, ct).await,
        Err(Oauth2Error::InvalidGrant)
    ));
    for peer in [&a, &b] {
        assert_eq!(stored_session(peer, grant).await, active);
        replicate(&c, peer, ct).await;
    }
    let renewed = prepare()
        .await
        .unwrap()
        .ordered(writers, &peers, ct)
        .await
        .unwrap();
    assert!(is_active(&a, &renewed, ct).await);
    for peer in [&b, &c] {
        replicate(&a, peer, ct).await;
    }
    let ct = ct + Duration::from_secs(5);
    let prepare = || Delivery::prepare(&b, &client, refresh_grant(&renewed), ct);
    let active = stored_session(&a, grant).await;

    // Neither the ingress nor the owner observes the revocation. Even a
    // request prepared before it committed must not consume this grant.
    let delivery = prepare().await.unwrap();
    mutate(
        &c,
        &logins.admin,
        SERVICE,
        Command::RevokeGrant { person: SAM, grant },
        ct,
    )
    .await
    .unwrap();
    let revoked = stored_session(&c, grant).await;
    assert!(matches!(revoked.state, SessionState::RevokedAt(_)));
    assert!(matches!(
        delivery.ordered(writers, &peers, ct).await,
        Err(Oauth2Error::InvalidGrant)
    ));
    assert_eq!(stored_session(&c, grant).await, revoked);
    for peer in [&a, &b] {
        assert_eq!(stored_session(peer, grant).await, active);
        replicate(&c, peer, ct).await;
        assert_eq!(stored_session(peer, grant).await, revoked);
        assert!(!is_active(peer, &renewed, ct).await);
    }
    assert!(matches!(prepare().await, Err(Oauth2Error::InvalidGrant)));
    server_c.clear_cache().await.unwrap();
    assert!(server_c.verify().await.is_empty());
}
