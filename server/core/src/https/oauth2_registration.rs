//! The endpoint for dynamic client registration, and its administration.
//!
//! Registration needs no authentication, so everything that a caller can cause is bounded here.
//! That is the size of a request, the signatures, and what is remembered about callers.
use super::{
    errors::WebError,
    extractors::{ClientConnInfo, VerifiedClientInformation},
    middleware::KOpId,
    ServerState,
};
use axum::{
    extract::{rejection::JsonRejection, DefaultBodyLimit, Path, State},
    http::{header::RETRY_AFTER, StatusCode},
    response::{IntoResponse, Response},
    routing::post,
    Extension, Json, Router,
};
use kanidm_proto::{
    constants::APPLICATION_JSON,
    internal::OperationError,
    oauth2::ErrorResponse,
    oauth2_registration::{Command, Query, RegistrationRequest, Reply},
};
use kanidmd_lib::idm::oauth2::dynamic::RegistrationError;
use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv6Addr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

const MAX_REQUEST_BYTES: usize = 16 * 1024;
const WINDOW: Duration = Duration::from_secs(60);
/// An application registers about once for each installation. This leaves room for many people
/// behind one address.
const MAX_PER_SOURCE: u32 = 30;
/// For each replica. Reaching this can't affect sign-in or refresh.
const MAX_TOTAL: u32 = 300;

#[derive(Default)]
struct Window {
    started: Option<Instant>,
    total: u32,
    /// At most [`MAX_TOTAL`] entries, because only a permitted request can add one.
    sources: BTreeMap<IpAddr, u32>,
}

#[derive(Clone, Default)]
struct RateLimit(Arc<Mutex<Window>>);

impl RateLimit {
    /// Count a request, or return how long the caller has to wait.
    fn check(&self, source: IpAddr, now: Instant) -> Result<(), Duration> {
        // One host usually has a whole IPv6 network of this size.
        let source = match source.to_canonical() {
            IpAddr::V6(ip) => IpAddr::V6(Ipv6Addr::from_bits(ip.to_bits() & (u128::MAX << 64))),
            source => source,
        };
        // A panic can't leave the counters in a state that matters.
        let mut window = self
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let elapsed = window
            .started
            .map(|started| now.saturating_duration_since(started));
        let remaining = match elapsed.and_then(|elapsed| WINDOW.checked_sub(elapsed)) {
            Some(remaining) if !remaining.is_zero() => remaining,
            _ => {
                *window = Window {
                    started: Some(now),
                    ..Default::default()
                };
                WINDOW
            }
        };

        let count = window.sources.get(&source).copied().unwrap_or_default();
        if window.total >= MAX_TOTAL || count >= MAX_PER_SOURCE {
            return Err(remaining);
        }
        window.total += 1;
        window.sources.insert(source, count + 1);
        Ok(())
    }
}

fn registration_error(status: StatusCode, error: &str, description: Option<&str>) -> Response {
    (
        status,
        Json(ErrorResponse {
            error: error.to_string(),
            error_description: description.map(str::to_string),
            error_uri: None,
        }),
    )
        .into_response()
}

/// <https://www.rfc-editor.org/rfc/rfc7591.html#section-3.2.2>
fn rejection(err: RegistrationError) -> Response {
    match err {
        RegistrationError::Unavailable => {
            WebError::from(OperationError::NoMatchingEntries).into_response()
        }
        RegistrationError::TemporarilyUnavailable => registration_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "temporarily_unavailable",
            None,
        ),
        RegistrationError::InvalidRedirectUri => registration_error(
            StatusCode::BAD_REQUEST,
            "invalid_redirect_uri",
            Some("Only loopback addresses and private schemes from a reversed domain name are supported"),
        ),
        RegistrationError::InvalidClientMetadata(description) => registration_error(
            StatusCode::BAD_REQUEST,
            "invalid_client_metadata",
            Some(description),
        ),
        RegistrationError::Server(err) => WebError::from(err).into_response(),
    }
}

async fn register(
    State(state): State<ServerState>,
    Extension(limit): Extension<RateLimit>,
    Extension(kopid): Extension<KOpId>,
    Extension(ClientConnInfo { client_ip_addr, .. }): Extension<ClientConnInfo>,
    Path(resource_server): Path<String>,
    body: Result<Json<RegistrationRequest>, JsonRejection>,
) -> Response {
    if let Err(remaining) = limit.check(client_ip_addr, Instant::now()) {
        // The caller controls how often this happens, so it isn't a security event.
        debug!("Registration rate limit reached");
        let mut response = registration_error(
            StatusCode::TOO_MANY_REQUESTS,
            "temporarily_unavailable",
            None,
        );
        // Round up, so that a retry after exactly this time isn't too early.
        let seconds = remaining.as_secs() + 1;
        response.headers_mut().insert(RETRY_AFTER, seconds.into());
        return response;
    }
    let request = match body {
        Ok(Json(request)) => request,
        Err(rejection) => {
            let status = match rejection.status() {
                StatusCode::PAYLOAD_TOO_LARGE => StatusCode::PAYLOAD_TOO_LARGE,
                _ => StatusCode::BAD_REQUEST,
            };
            return registration_error(
                status,
                "invalid_client_metadata",
                Some("The request isn't valid"),
            );
        }
    };
    match state
        .qe_r_ref
        .handle_oauth2_register(&resource_server, &request, kopid.eventid)
        .await
    {
        Ok(response) => (StatusCode::CREATED, Json(response)).into_response(),
        Err(err) => rejection(err),
    }
}

pub(super) fn route_setup() -> Router<ServerState> {
    Router::new()
        // ⚠️  ⚠️   WARNING  ⚠️  ⚠️
        // IF YOU CHANGE THESE VALUES YOU MUST UPDATE OIDC DISCOVERY URLS
        //
        // Like the other endpoints of the OAuth2 protocol, this isn't part of the documented API.
        .route("/oauth2/openid/{client_id}/register", post(register)) // skip_route_check
        .layer(DefaultBodyLimit::max(MAX_REQUEST_BYTES))
        .layer(Extension(RateLimit::default()))
}

fn admin_error(err: OperationError) -> Response {
    match err {
        OperationError::InvalidState => (StatusCode::CONFLICT, Json(err)).into_response(),
        OperationError::InvalidValueState => (StatusCode::BAD_REQUEST, Json(err)).into_response(),
        _ => WebError::from(err).into_response(),
    }
}

#[utoipa::path(
    post,
    path = "/v1/oauth2/{rs_name}/_registration/_query",
    params(("rs_name" = String, Path, description = "Resource server UUID or name")),
    request_body(content = Query, content_type = APPLICATION_JSON),
    responses(
        (status = 200, body = Reply, content_type = APPLICATION_JSON, description = "Policy status or a page of grant observations"),
        (status = 400, body = OperationError, description = "Page limit outside 1 to 100"),
        (status = 401, description = "Authentication required"),
        (status = 403, description = "Access denied"),
        (status = 404, description = "Administration unavailable or resource server not visible"),
        (status = 422, description = "Invalid request body"),
    ),
    security(("token_jwt" = []), ("bearer_cookie" = [])),
    tag = "oauth2",
    operation_id = "oauth2_registration_query",
)]
/// Read dynamic registration policy or grants on this replica.
pub(super) async fn query(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(auth): VerifiedClientInformation,
    Path(rs_name): Path<String>,
    Json(query): Json<Query>,
) -> Result<Json<Reply>, Response> {
    state
        .qe_r_ref
        .handle_oauth2_registration_query(auth, &rs_name, query, kopid.eventid)
        .await
        .map(Json)
        .map_err(admin_error)
}

#[utoipa::path(
    post,
    path = "/v1/oauth2/{rs_name}/_registration",
    params(("rs_name" = String, Path, description = "Resource server UUID or name")),
    request_body(content = Command, content_type = APPLICATION_JSON),
    responses(
        (status = 200, body = Reply, content_type = APPLICATION_JSON, description = "Committed command result"),
        (status = 400, body = OperationError, description = "Invalid command values"),
        (status = 401, description = "Authentication required"),
        (status = 403, description = "Access denied or current session lacks write privileges"),
        (status = 404, description = "Administration unavailable or target not visible"),
        (status = 409, body = OperationError, description = "Conflict with current policy or grant state"),
        (status = 422, description = "Invalid request body"),
    ),
    security(("token_jwt" = []), ("bearer_cookie" = [])),
    tag = "oauth2",
    operation_id = "oauth2_registration_mutate",
)]
/// Change dynamic registration policy or revoke grants after rechecking access.
pub(super) async fn mutate(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(auth): VerifiedClientInformation,
    Path(rs_name): Path<String>,
    Json(command): Json<Command>,
) -> Result<Json<Reply>, Response> {
    state
        .qe_w_ref
        .handle_oauth2_registration_mutate(auth, &rs_name, command, kopid.eventid)
        .await
        .map(Json)
        .map_err(admin_error)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[tokio::test]
    async fn registration_error_mapping_preserves_temporary_and_unsupported_responses() {
        let response = rejection(RegistrationError::TemporarilyUnavailable);
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(!response.headers().contains_key(RETRY_AFTER));
        let body = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["error"], "temporarily_unavailable");
        assert_eq!(
            rejection(RegistrationError::Unavailable).status(),
            StatusCode::NOT_FOUND
        );
    }

    fn address(n: u32) -> IpAddr {
        IpAddr::V4(Ipv4Addr::from_bits(n))
    }

    #[test]
    fn each_source_has_a_limit() {
        let limit = RateLimit::default();
        let now = Instant::now();
        for _ in 0..MAX_PER_SOURCE {
            assert!(limit.check(address(1), now).is_ok());
        }
        assert_eq!(limit.check(address(1), now), Err(WINDOW));
        assert!(limit.check(address(2), now).is_ok());
        // Being refused doesn't extend the wait.
        let later = now + WINDOW / 2;
        assert_eq!(limit.check(address(1), later), Err(WINDOW / 2));
        assert!(limit.check(address(1), now + WINDOW).is_ok());
    }

    #[test]
    fn the_total_and_its_memory_are_bounded() {
        let limit = RateLimit::default();
        let now = Instant::now();
        let permitted = (0..MAX_TOTAL * 10)
            .filter(|n| limit.check(address(*n), now).is_ok())
            .count();
        assert_eq!(permitted, MAX_TOTAL as usize);
        assert_eq!(limit.0.lock().unwrap().sources.len(), MAX_TOTAL as usize);
        assert!(limit.check(address(0), now + WINDOW).is_ok());
        assert_eq!(limit.0.lock().unwrap().sources.len(), 1);
    }

    #[test]
    fn an_ipv6_network_is_one_source() {
        let limit = RateLimit::default();
        let now = Instant::now();
        let ip = |network: u128, host: u128| {
            IpAddr::V6(Ipv6Addr::from_bits(
                (0x2001_0db8 << 96) | (network << 64) | host,
            ))
        };
        for host in 0..MAX_PER_SOURCE {
            assert!(limit.check(ip(1, host.into()), now).is_ok());
        }
        assert!(limit.check(ip(1, 1 << 32), now).is_err());
        assert!(limit.check(ip(2, 0), now).is_ok());
    }

    #[test]
    fn errors_have_the_registered_codes() {
        for (err, code) in [
            (RegistrationError::Unavailable, StatusCode::NOT_FOUND),
            (
                RegistrationError::InvalidRedirectUri,
                StatusCode::BAD_REQUEST,
            ),
            (
                RegistrationError::InvalidClientMetadata("scope"),
                StatusCode::BAD_REQUEST,
            ),
            (
                RegistrationError::Server(OperationError::Backend),
                StatusCode::INTERNAL_SERVER_ERROR,
            ),
        ] {
            assert_eq!(rejection(err).status(), code);
        }
        for (err, code) in [
            (OperationError::InvalidState, StatusCode::CONFLICT),
            (OperationError::InvalidValueState, StatusCode::BAD_REQUEST),
            (OperationError::AccessDenied, StatusCode::FORBIDDEN),
            (OperationError::NoMatchingEntries, StatusCode::NOT_FOUND),
        ] {
            assert_eq!(admin_error(err).status(), code);
        }
    }
}
