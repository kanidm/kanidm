//! Proof-bound token validation for the gated dynamic-client profile.
//! Its replay reservations and unpredictable nonce belong to one IdmServer
//! lifetime. The resource server must explicitly allow the background profile.
use super::*;
use std::sync::Mutex;

#[cfg(any(test, feature = "test"))]
#[derive(Clone, Copy, Serialize, Deserialize)]
pub(super) struct ProofRequired {
    pub(super) jkt: Option<[u8; 32]>,
}

#[cfg(any(test, feature = "test"))]
impl IdmServerProxyReadTransaction<'_> {
    // The trusted service selects this profile before consent. A client
    // may supply one thumbprint or defer that choice until code exchange.
    pub fn check_oauth2_bound_authorisation(
        &mut self,
        ident: &Identity,
        request: &AuthorisationRequest,
        dpop_jkt: &[&str],
        ct: Duration,
    ) -> Result<AuthoriseResponse, Oauth2Error> {
        if request.unknown_keys.contains_key("dpop_jkt") {
            return Err(Oauth2Error::InvalidRequest);
        }
        let jkt = match dpop_jkt {
            [] => None,
            [encoded] => Some(dpop::parse_jkt(encoded).map_err(|_| Oauth2Error::InvalidRequest)?),
            _ => return Err(Oauth2Error::InvalidRequest),
        };
        let mut client = DynamicClient::start(&mut self.qs_read, &request.client_id, ct)
            .map_err(serving_oauth_error)?
            .ok_or(Oauth2Error::InvalidClientId)?;
        client.0.proof = Some(ProofRequired { jkt });
        self.check_oauth2_authorisation_inner(
            Some(ident),
            request,
            &AuthorisationRequestContext::default(),
            None,
            ct,
            Some(&client),
        )
    }
}

const MAX_KEY_RESERVATIONS: usize = 128;
const MAX_RESERVATIONS: usize = 8192;

#[derive(Default)]
struct Reservations {
    latest: Duration,
    seen: BTreeMap<([u8; 32], String), Duration>,
}

pub(crate) struct ProofReservations {
    host: Uuid,
    nonce: String,
    local: Mutex<Reservations>,
}

/// The DPoP path alone acquires this cache. Its failure cannot block ordinary
/// directory writes, manual OAuth or direct revocations.
#[derive(Default)]
pub(crate) struct ProofCache(Mutex<Option<Arc<ProofReservations>>>);

impl ProofCache {
    pub(super) fn for_host(&self, host: Uuid) -> Result<Arc<ProofReservations>, Oauth2Error> {
        let mut cache = self
            .0
            .lock()
            .map_err(|_| Oauth2Error::TemporarilyUnavailable)?;
        // Full refresh may replace the replication identity within one service
        // lifetime. Never retain an earlier identity's nonce or reservations.
        if cache.as_ref().is_none_or(|cache| cache.host != host) {
            *cache = Some(Arc::new(ProofReservations::new(host)));
        }
        cache
            .as_ref()
            .cloned()
            .ok_or(Oauth2Error::TemporarilyUnavailable)
    }
}

impl ProofCache {
    pub(super) fn current_nonce(&self, host: Uuid) -> Option<String> {
        self.0.lock().ok().and_then(|cache| {
            cache
                .as_ref()
                .filter(|cache| cache.host == host)
                .map(|cache| cache.nonce.clone())
        })
    }
}

impl ProofReservations {
    pub(crate) fn new(host: Uuid) -> Self {
        Self {
            host,
            nonce: Uuid::new_v4().to_string(),
            local: Mutex::default(),
        }
    }

    pub(super) fn nonce(&self) -> &str {
        &self.nonce
    }

    #[cfg(test)]
    pub(super) fn host(&self) -> Uuid {
        self.host
    }

    // Outside the directory transaction: even rollback or a lost response
    // cannot make an accepted proof reusable. Never evict an unexpired ID.
    fn reserve(&self, proof: dpop::VerifiedProof, ct: Duration) -> Result<(), Oauth2Error> {
        let mut local = self
            .local
            .lock()
            .map_err(|_| Oauth2Error::TemporarilyUnavailable)?;
        if ct < local.latest || proof.expires_at <= ct {
            return Err(Oauth2Error::InvalidGrant);
        }
        local.latest = ct;
        local.seen.retain(|_, end| *end > ct);
        let key = (proof.jkt, proof.jti);
        if local.seen.contains_key(&key) {
            return Err(Oauth2Error::InvalidGrant);
        }
        // One active key must not consume the process-wide allowance. The
        // ordered range visits only this key's entries, without another count
        // that expiry or rollback could leave inconsistent.
        let key_reservations = local
            .seen
            .range((proof.jkt, String::new())..)
            .take_while(|((jkt, _), _)| *jkt == proof.jkt)
            .count();
        if key_reservations >= MAX_KEY_RESERVATIONS || local.seen.len() >= MAX_RESERVATIONS {
            return Err(Oauth2Error::TemporarilyUnavailable);
        }
        local.seen.insert(key, proof.expires_at);
        Ok(())
    }
}

/// The token endpoint distinguishes malformed proofs from nonce challenges.
/// A nonce challenge follows proof validation and never reserves a proof ID.
#[derive(Debug)]
pub enum BoundTokenError {
    OAuth2(Oauth2Error),
    InvalidDpopProof,
    UseDpopNonce(String),
}

impl From<Oauth2Error> for BoundTokenError {
    fn from(error: Oauth2Error) -> Self {
        Self::OAuth2(error)
    }
}

#[cfg(test)]
impl BoundTokenError {
    pub(super) fn oauth2(self) -> Oauth2Error {
        match self {
            Self::OAuth2(error) => error,
            Self::InvalidDpopProof | Self::UseDpopNonce(_) => Oauth2Error::InvalidGrant,
        }
    }
}

impl IdmServerProxyWriteTransaction<'_> {
    /// Pass opaque HTTP header bytes to the existing grant owner. Manual
    /// clients and unbound grants keep their existing token behaviour.
    #[instrument(level = "debug", skip_all)]
    pub fn check_oauth2_token_exchange_with_dpop(
        &mut self,
        auth: &ClientAuthInfo,
        request: &AccessTokenRequest,
        headers: &[Vec<u8>],
        ct: Duration,
    ) -> Result<AccessTokenResponse, BoundTokenError> {
        let credentials = get_client_auth(auth, &request.client_post_auth)?;
        if !is_dynamic(&credentials.client_id) {
            return self
                .check_oauth2_token_exchange(auth, request, ct)
                .map_err(Into::into);
        }
        let (client, server) = Client::for_token(
            &mut self.qs_write,
            &self.oauth2rs.inner,
            auth,
            &credentials,
            ct,
        )?;
        let (_, live, token) = client.check_grant(self, &server, &request.grant_type, ct)?;
        let requirement = token.proof_requirement(&live, ct)?;
        if requirement.is_none() || (requirement == Some(CodeProof::None) && headers.is_empty()) {
            return self
                .check_oauth2_token_exchange(auth, request, ct)
                .map_err(Into::into);
        }
        let proofs = headers
            .iter()
            .map(|header| {
                std::str::from_utf8(header).map_err(|_| BoundTokenError::InvalidDpopProof)
            })
            .collect::<Result<Vec<_>, _>>()?;
        // Same transaction, same configured public endpoint and deciding
        // process. A client header cannot choose a peer or weaken the profile.
        let deciding = self.oauth2_dpop.for_host(self.qs_write.get_server_uuid())?;
        self.check_oauth2_bound_token_response(auth, request, &proofs, &deciding, ct)
    }
    #[cfg(test)]
    pub(super) fn check_oauth2_bound_token(
        &mut self,
        auth: &ClientAuthInfo,
        request: &AccessTokenRequest,
        proofs: &[&str],
        deciding: &ProofReservations,
        ct: Duration,
    ) -> Result<AccessTokenResponse, Oauth2Error> {
        self.check_oauth2_bound_token_response(auth, request, proofs, deciding, ct)
            .map_err(BoundTokenError::oauth2)
    }

    pub(super) fn check_oauth2_bound_token_response(
        &mut self,
        auth: &ClientAuthInfo,
        request: &AccessTokenRequest,
        proofs: &[&str],
        deciding: &ProofReservations,
        ct: Duration,
    ) -> Result<AccessTokenResponse, BoundTokenError> {
        let host = self.qs_write.get_server_uuid();
        if deciding.host != host {
            return Err(Oauth2Error::InvalidGrant.into());
        }
        let credentials = get_client_auth(auth, &request.client_post_auth)?;
        let (client, server) = Client::for_token(
            &mut self.qs_write,
            &self.oauth2rs.inner,
            auth,
            &credentials,
            ct,
        )?;
        let (route, mut live, token) =
            client.check_grant(self, &server, &request.grant_type, ct)?;
        let requirement = token
            .proof_requirement(&live, ct)?
            .ok_or(Oauth2Error::InvalidGrant)?;
        let binding = live.grant.binding;
        // This is the local-only executor. Routing preparation runs before
        // acquiring its writer; only the approving owner can challenge a code.
        if let TokenProof::Code(code) = &token {
            self.check_dynamic_code_owner(&route, code)?;
        }
        let proof = dpop::verify(proofs, &server.token_endpoint, ct, Some(deciding.nonce()))
            .map_err(|error| match error {
                dpop::InvalidProof::Invalid => BoundTokenError::InvalidDpopProof,
                dpop::InvalidProof::Nonce => {
                    BoundTokenError::UseDpopNonce(deciding.nonce().to_string())
                }
            })?;
        if requirement
            .jkt()
            .is_some_and(|expected| expected != proof.jkt)
        {
            return Err(BoundTokenError::InvalidDpopProof);
        }
        let resources = request.grant_type.resource_indicators();
        match token {
            TokenProof::Code(code) => {
                if route.writer != host {
                    return Err(Oauth2Error::InvalidGrant.into());
                }
                if let Some(binding) = binding {
                    if !live.grant.pending {
                        return Err(Oauth2Error::InvalidGrant.into());
                    }
                    live.grant.binding = Some(OAuth2ProofBinding {
                        jkt: Some(proof.jkt),
                        ..binding
                    });
                }
                deciding.reserve(proof, ct).map_err(|error| match error {
                    Oauth2Error::InvalidGrant => BoundTokenError::InvalidDpopProof,
                    other => BoundTokenError::OAuth2(other),
                })?;
                self.exchange_dynamic_code(&server, &client, live, code, resources, ct)
                    .map_err(Into::into)
            }
            TokenProof::Refresh(token, requested) => {
                // Require the complete settled grant locally. Never learn the
                // binding from the incoming token or the presented proof.
                let binding = binding.ok_or(Oauth2Error::InvalidGrant)?;
                if binding.jkt != Some(proof.jkt) {
                    return Err(Oauth2Error::InvalidGrant.into());
                }
                let scopes = check_bound_refresh(&live, &token, requested, binding)?;
                let access_resource =
                    server.select_granted_resource(resources, live.grant.resource.as_ref())?;
                let GrantTypeReq::RefreshToken { refresh_token, .. } = &request.grant_type else {
                    return Err(Oauth2Error::InvalidGrant.into());
                };
                deciding.reserve(proof, ct).map_err(|error| match error {
                    Oauth2Error::InvalidGrant => BoundTokenError::InvalidDpopProof,
                    other => BoundTokenError::OAuth2(other),
                })?;
                self.generate_access_token_response(
                    &server,
                    ct,
                    scopes,
                    Some(token.parent_session_id),
                    token.session_id,
                    OAuth2SessionContext {
                        auth_time: token.auth_time,
                        nonce: token.nonce,
                        account_uuid: token.uuid,
                        resource: live.grant.resource.clone(),
                        access_resource,
                        dynamic: Some(DynamicContext {
                            client_id: client.id,
                            grant: live.grant,
                            expires: live.session.state.expires(),
                            stable_refresh: Some(refresh_token.clone()),
                        }),
                        adfs_client_id: None,
                        lasting: None,
                        step: RefreshStep::First,
                    },
                )
                .map_err(Into::into)
            }
        }
    }
}

#[test]
fn proof_reservations_are_atomic_bounded_and_expire_exclusively() {
    let cache = ProofReservations::new(Uuid::new_v4());
    let now = Duration::from_secs(100);
    let end = now + Duration::from_secs(60);
    let proof = |key, id: usize, expires_at| dpop::VerifiedProof {
        nonce: None,
        jkt: [key; 32],
        jti: id.to_string(),
        expires_at,
    };
    std::thread::scope(|scope| {
        let reserve = || cache.reserve(proof(0, 0, end), now);
        let first = scope.spawn(reserve);
        let second = scope.spawn(reserve);
        assert_ne!(
            first.join().unwrap().is_ok(),
            second.join().unwrap().is_ok()
        );
    });
    // Same identifier under another key is independent.
    cache.reserve(proof(1, 0, end), now).unwrap();
    let just_before = end - Duration::from_nanos(1);
    assert!(matches!(
        cache.reserve(proof(0, 0, end), just_before),
        Err(Oauth2Error::InvalidGrant)
    ));
    assert!(cache.reserve(proof(0, 0, end), end).is_err());
    cache.reserve(proof(0, 0, end + now), end).unwrap();
    // A clock rollback cannot resurrect evicted records.
    assert!(cache.reserve(proof(1, 0, end), now).is_err());
}

#[test]
fn proof_reservations_bound_one_key_without_starving_another() {
    let cache = ProofReservations::new(Uuid::new_v4());
    let now = Duration::from_secs(100);
    let end = now + Duration::from_secs(60);
    let proof = |key, id: usize| dpop::VerifiedProof {
        nonce: None,
        jkt: [key; 32],
        jti: id.to_string(),
        expires_at: end,
    };
    for id in 0..MAX_KEY_RESERVATIONS {
        cache.reserve(proof(1, id), now).unwrap();
    }
    assert!(matches!(
        cache.reserve(proof(1, MAX_KEY_RESERVATIONS), now),
        Err(Oauth2Error::TemporarilyUnavailable)
    ));
    assert!(matches!(
        cache.reserve(proof(1, 0), now),
        Err(Oauth2Error::InvalidGrant)
    ));
    // Another key retains the full independent allowance, including identical
    // identifiers. Saturating one key never evicts its earlier reservations.
    for id in 0..MAX_KEY_RESERVATIONS {
        cache.reserve(proof(2, id), now).unwrap();
    }
    assert!(matches!(
        cache.reserve(proof(1, 0), now),
        Err(Oauth2Error::InvalidGrant)
    ));
}

#[test]
fn proof_reservations_global_cap_reclaims_only_expired_entries() {
    let cache = ProofReservations::new(Uuid::new_v4());
    let now = Duration::from_secs(100);
    let end = now + Duration::from_secs(60);
    let later = end + Duration::from_secs(30);
    let proof = |key, id: usize, expires_at| dpop::VerifiedProof {
        nonce: None,
        jkt: [key; 32],
        jti: id.to_string(),
        expires_at,
    };
    assert_eq!(MAX_RESERVATIONS % MAX_KEY_RESERVATIONS, 0);
    let keys = MAX_RESERVATIONS / MAX_KEY_RESERVATIONS;
    for key in 0..keys {
        for id in 0..MAX_KEY_RESERVATIONS {
            cache
                .reserve(
                    proof(key as u8, id, if id % 2 == 0 { end } else { later }),
                    now,
                )
                .unwrap();
        }
    }
    let before = end - Duration::from_nanos(1);
    assert!(matches!(
        cache.reserve(proof(255, 0, later), before),
        Err(Oauth2Error::TemporarilyUnavailable)
    ));
    assert!(matches!(
        cache.reserve(proof(0, 1, later), before),
        Err(Oauth2Error::InvalidGrant)
    ));
    // At the exclusive expiry boundary exactly half the entries become
    // reclaimable. The other half remain protected against replay.
    assert!(matches!(
        cache.reserve(proof(0, 1, later), end),
        Err(Oauth2Error::InvalidGrant)
    ));
    for key in keys..keys + keys / 2 {
        for id in 0..MAX_KEY_RESERVATIONS {
            cache.reserve(proof(key as u8, id, later), end).unwrap();
        }
    }
    assert!(matches!(
        cache.reserve(proof(255, 0, later), end),
        Err(Oauth2Error::TemporarilyUnavailable)
    ));
    for key in 0..keys {
        assert!(matches!(
            cache.reserve(proof(key as u8, 1, later), end),
            Err(Oauth2Error::InvalidGrant)
        ));
    }
    // No unexpired identifier is evicted to admit a new key.
    let after = later + Duration::from_secs(1);
    cache.reserve(proof(255, 0, after), later).unwrap();
    assert!(matches!(
        cache.reserve(proof(255, 0, after), later),
        Err(Oauth2Error::InvalidGrant)
    ));
}

impl TokenProof<'_> {
    pub(super) fn proof_requirement(
        &self,
        live: &LiveGrant,
        ct: Duration,
    ) -> Result<Option<CodeProof>, Oauth2Error> {
        if live.grant.binding.is_some() {
            self.check_bound_binding(live, ct)?;
        } else if self.binding().is_some() {
            return Err(Oauth2Error::InvalidGrant);
        }
        match self {
            TokenProof::Code(code) => {
                if code.profile.is_some() {
                    if !code_proof_valid(code.profile, code.code_proof, code.binding, true) {
                        return Err(Oauth2Error::InvalidGrant);
                    }
                    Ok(code.code_proof)
                } else {
                    Ok(code
                        .binding
                        .map(|binding| binding.jkt.map_or(CodeProof::AnyKey, CodeProof::ExactKey)))
                }
            }
            TokenProof::Refresh(_, _) => Ok(live
                .grant
                .binding
                .map(|binding| binding.jkt.map_or(CodeProof::AnyKey, CodeProof::ExactKey))),
        }
    }

    pub(super) fn check_bound_binding(
        &self,
        live: &LiveGrant,
        ct: Duration,
    ) -> Result<OAuth2ProofBinding, Oauth2Error> {
        let binding = live.grant.binding.ok_or(Oauth2Error::InvalidGrant)?;
        if self.binding() != Some(binding) || binding.deadline <= ct.as_secs() {
            return Err(Oauth2Error::InvalidGrant);
        }
        Ok(binding)
    }
}

pub(super) fn check_bound_refresh(
    live: &LiveGrant,
    token: &DynamicRefresh,
    requested: Option<&BTreeSet<String>>,
    binding: OAuth2ProofBinding,
) -> Result<BTreeSet<String>, Oauth2Error> {
    if binding.jkt.is_none()
        || token.exp != binding.deadline as i64
        || live.session.state.expires().map(|t| t.unix_timestamp()) != Some(token.exp)
        || live.session.issued_at.unix_timestamp() != token.iat
        || token.scopes != live.grant.scopes
    {
        return Err(Oauth2Error::InvalidGrant);
    }
    match requested {
        Some(subset) if subset.is_subset(&token.scopes) => Ok(subset.clone()),
        Some(_) => Err(Oauth2Error::InvalidScope),
        None => Ok(token.scopes.clone()),
    }
}
