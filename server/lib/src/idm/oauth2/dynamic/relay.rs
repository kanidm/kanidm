//! Read-only routing evidence and local-only execution for the DCR relay.
//! Core owns configured endpoints, authenticated metadata and network I/O. No
//! directory transaction, identity or validated grant may cross that boundary.
use super::*;
use crate::idm::{authentication::PreValidationStatus, server::IdmServer};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayIdentity {
    pub domain: Uuid,
    pub server: Uuid,
    /// Code approval fencing, independent of the DPoP cache/nonce lifecycle.
    pub approval_process: Uuid,
    pub dpop_nonce: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RoutingTarget {
    Code {
        server: Uuid,
        approval_process: Uuid,
    },
    /// Match only to metadata authenticated by core; unknown nonces run locally.
    Refresh { nonce: String },
}

/// Opaque evidence of local validation, never accepted by the token executor.
#[derive(Debug)]
pub struct RoutingCandidate {
    target: RoutingTarget,
    resources: Option<Vec<String>>,
}
impl RoutingCandidate {
    pub fn target(&self) -> &RoutingTarget {
        &self.target
    }

    /// What is left of the grant, if the request doesn't name a resource and one is already removed
    /// here. The request that is relayed must name these, as the owner may not know that yet.
    /// Otherwise the owner decides, which can know of a removal that this replica doesn't.
    pub fn resources(&self) -> Option<&[String]> {
        self.resources.as_deref()
    }
}

#[derive(Debug)]
pub enum Preparation {
    ExecuteLocal,
    Relay(RoutingCandidate),
}

#[derive(Debug, PartialEq, Eq)]
pub enum NotExecutedReason {
    TargetMismatch,
}

#[derive(Debug)]
pub enum RelayExecution {
    NotExecuted(NotExecutedReason),
    Executed(Result<AccessTokenResponse, TokenEndpointError>),
}

fn public_auth(auth: &ClientAuthInfo) -> bool {
    matches!(auth.source, Source::Https(_))
        && auth.client_cert.is_none()
        && auth.basic_authz.is_none()
        && auth.bearer_token_jws.is_none()
        && auth.bearer_token_jwe.is_none()
        && matches!(auth.pre_validated_token, PreValidationStatus::None)
}

impl IdmServer {
    /// Snapshot only. Metadata never creates a nonce or reserves a proof.
    pub async fn oauth2_relay_identity(&self) -> Result<RelayIdentity, OperationError> {
        Ok(self.proxy_read().await?.oauth2_relay_identity())
    }
}

impl IdmServerProxyReadTransaction<'_> {
    pub fn oauth2_relay_identity(&self) -> RelayIdentity {
        let server = self.qs_read.s_uuid;
        RelayIdentity {
            domain: self.qs_read.get_domain_uuid(),
            server,
            approval_process: self.oauth2_approval_process,
            dpop_nonce: self.oauth2_dpop.current_nonce(server),
        }
    }

    /// Every failure selects the complete local writer. Preparation never emits
    /// a terminal OAuth error, so InvalidGrant/reuse accounting remains intact.
    pub fn prepare_oauth2_token_relay(
        &mut self,
        auth: &ClientAuthInfo,
        request: &AccessTokenRequest,
        headers: &[Vec<u8>],
        ct: Duration,
    ) -> Preparation {
        self.routing_candidate(auth, request, headers, ct)
            .map(Preparation::Relay)
            .unwrap_or(Preparation::ExecuteLocal)
    }

    fn routing_candidate(
        &mut self,
        auth: &ClientAuthInfo,
        request: &AccessTokenRequest,
        headers: &[Vec<u8>],
        ct: Duration,
    ) -> Option<RoutingCandidate> {
        if !public_auth(auth) || request.client_post_auth.client_secret.is_some() {
            return None;
        }
        let credentials = get_client_auth(auth, &request.client_post_auth).ok()?;
        if !is_dynamic(&credentials.client_id) {
            return None;
        }
        let [header] = headers else {
            return None;
        };
        let raw = std::str::from_utf8(header).ok()?;
        let (client, server) = Client::for_token(
            &mut self.qs_read,
            &self.oauth2rs.inner,
            auth,
            &credentials,
            ct,
        )
        .ok()?;
        let (route, live, token) = client
            .check_grant(self, &server, &request.grant_type, ct)
            .ok()?;
        let requirement = token.proof_requirement(&live, ct).ok()??;
        let verified = dpop::verify_without_nonce(&[raw], &server.token_endpoint, ct).ok()?;
        if requirement.jkt().is_some_and(|jkt| jkt != verified.jkt) {
            return None;
        }
        let resources = if request.grant_type.resource_indicators().is_empty() {
            server
                .current_resource(live.grant.resource.as_ref())
                .ok()?
                .filter(|left| live.grant.resource.as_ref() != Some(left))
                .map(|left| BTreeSet::from(left).into_iter().collect())
        } else {
            None
        };
        let target = match token {
            TokenProof::Code(code) => {
                // Used and legacy codes stay local, preserving baseline accounting.
                if !live.grant.pending
                    || code.approval_process.is_nil()
                    || route.writer == self.qs_read.s_uuid
                {
                    return None;
                }
                RoutingTarget::Code {
                    server: route.writer,
                    approval_process: code.approval_process,
                }
            }
            TokenProof::Refresh(token, requested) => {
                let binding = live.grant.binding?;
                bound::check_bound_refresh(&live, &token, requested, binding).ok()?;
                let nonce = verified.nonce.filter(|nonce| !nonce.is_empty())?;
                if self
                    .oauth2_dpop
                    .current_nonce(self.qs_read.s_uuid)
                    .as_deref()
                    == Some(nonce.as_str())
                {
                    return None;
                }
                RoutingTarget::Refresh { nonce }
            }
        };
        Some(RoutingCandidate { target, resources })
    }
}

impl IdmServerProxyWriteTransaction<'_> {
    /// Check the actual identity inside the owning writer before executing.
    /// An ordinary OAuth failure after this boundary is always Executed.
    pub fn receive_oauth2_token_relay(
        &mut self,
        expected: &RelayIdentity,
        auth: &ClientAuthInfo,
        request: &AccessTokenRequest,
        headers: &[Vec<u8>],
        ct: Duration,
    ) -> RelayExecution {
        if expected.domain != self.qs_write.get_domain_uuid()
            || expected.server != self.qs_write.get_server_uuid()
            || expected.approval_process != self.oauth2_approval_process
        {
            return RelayExecution::NotExecuted(NotExecutedReason::TargetMismatch);
        }
        RelayExecution::Executed(
            self.check_oauth2_token_exchange_with_dpop(auth, request, headers, ct),
        )
    }
}
