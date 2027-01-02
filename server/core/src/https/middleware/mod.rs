use crate::https::{extractors::ClientConnInfo, LoggerType, ServerState};
use axum::{
    body::Body,
    extract::{connect_info::ConnectInfo, State},
    http::{header::HeaderName, HeaderValue, Request, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    RequestExt,
};
use kanidm_proto::constants::{KOPID, KVERSION, X_FORWARDED_FOR};
use std::net::IpAddr;
use uuid::Uuid;

#[allow(clippy::declare_interior_mutable_const)]
const X_FORWARDED_FOR_HEADER: HeaderName = HeaderName::from_static(X_FORWARDED_FOR);

pub(crate) mod caching;
pub(crate) mod origin_check;
pub(crate) mod security_headers;

// the version middleware injects
const KANIDM_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Injects a header into the response with "X-KANIDM-VERSION" matching the version of the package.
pub async fn version_middleware(request: Request<Body>, next: Next) -> Response {
    let mut response = next.run(request).await;
    response
        .headers_mut()
        .insert(KVERSION, HeaderValue::from_static(KANIDM_VERSION));
    response
}

#[cfg(any(test, debug_assertions))]
/// This is a debug middleware to ensure that /v1/ endpoints only return JSON, except for images.
#[instrument(level = "trace", name = "are_we_json_yet", skip_all)]
pub async fn are_we_json_yet(request: Request<Body>, next: Next) -> Response {
    let uri = request.uri().path().to_string();

    let response = next.run(request).await;

    let is_image = uri == "/v1/site/image"
        || uri
            .strip_prefix("/v1/site/branding/")
            .is_some_and(|digest| !digest.is_empty() && !digest.contains('/'))
        || (uri.starts_with("/v1/oauth2/") && uri.ends_with("/_image"));

    if uri.starts_with("/v1") && !is_image && response.status().is_success() {
        let headers = response.headers();
        assert!(headers.contains_key(axum::http::header::CONTENT_TYPE));
        assert!(
            headers.get(axum::http::header::CONTENT_TYPE)
                == Some(&HeaderValue::from_static(
                    kanidm_proto::constants::APPLICATION_JSON
                ))
        );
    }

    response
}

#[derive(Clone, Debug)]
/// For holding onto the event ID and other handy request-based things
pub struct KOpId {
    /// The event correlation ID
    pub eventid: Uuid,
}

/// This runs at the start of the request, adding an extension with `KOpId` which has useful things inside it.
#[instrument(level = "trace", name = "kopid_middleware", skip_all)]
pub async fn kopid_middleware(
    state: State<ServerState>,
    mut request: Request<Body>,
    next: Next,
) -> Response {
    // generate the event ID
    let eventid = match state.logging_pipeline {
        LoggerType::TracingForest => sketching::tracing_forest::id(),
        LoggerType::OpenTelemetry => {
            // try to the current span ID and fail back to generating a Uuid
            tracing::Span::current()
                .id()
                .map(|id| Uuid::from_u64_pair(0, id.into_u64()))
                .unwrap_or(Uuid::new_v4())
        }
    };

    // insert the extension so we can pull it out later
    request.extensions_mut().insert(KOpId { eventid });
    let mut response = next.run(request).await;

    // This conversion *should never* fail. If it does, rather than panic, we warn and
    // just don't put the id in the response.
    let _ = HeaderValue::from_str(&eventid.as_hyphenated().to_string())
        .map(|hv| response.headers_mut().insert(KOPID, hv))
        .map_err(|err| {
            warn!(?err, "An invalid operation id was encountered");
        });

    response
}

// This middleware extracts the ip_address and client information, and stores it
// in the request extensions for future layers to use it.
pub async fn ip_address_middleware(
    State(state): State<ServerState>,
    mut request: Request<Body>,
    next: Next,
) -> Response {
    match ip_address_middleware_inner(&state, &mut request).await {
        Ok(trusted_client_ip) => {
            // By this point, proxy-v2 AND x-forward-for have resolved, so we can finally insert this information.
            request.extensions_mut().insert(trusted_client_ip);
            next.run(request).await
        }
        Err(err_status_and_reason) => err_status_and_reason.into_response(),
    }
}

async fn ip_address_middleware_inner(
    state: &ServerState,
    request: &mut Request<Body>,
) -> Result<ClientConnInfo, (StatusCode, &'static str)> {
    // Extract the IP and insert it to the request.
    let ConnectInfo(ClientConnInfo {
        connection_addr,
        client_ip_addr,
        client_cert,
    }) = request
        .extract_parts::<ConnectInfo<ClientConnInfo>>()
        .await
        .map_err(|_| {
            error!("Connect info contains invalid data");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "connect info contains invalid data",
            )
        })?;

    // to_canonical maps linux ipv4 in ipv6 to an ipv4 addr.
    let connection_ip_addr = connection_addr.ip().to_canonical();

    let trust_x_forward_for = state
        .trust_x_forward_for_ips
        .as_ref()
        .map(|range| range.contains(&connection_ip_addr))
        .unwrap_or_default();

    let maybe_x_forward_for = request.headers().get(X_FORWARDED_FOR_HEADER);

    let client_ip_addr = if trust_x_forward_for {
        if let Some(x_forward_for) = maybe_x_forward_for {
            debug!("processing {} header", X_FORWARDED_FOR);
            // X forward for may be comma separated.
            let first = x_forward_for
                .to_str()
                .map(|s|
                    // Split on an optional comma, return the first result.
                    s.split(',').next().unwrap_or(s))
                .map_err(|_| {
                    error!("{} contains invalid data structure", X_FORWARDED_FOR);
                    (
                        StatusCode::BAD_REQUEST,
                        "x-forwarded-for contains invalid data structure",
                    )
                })?;

            first.parse::<IpAddr>().map_err(|_| {
                error!("{} contains invalid ip address", X_FORWARDED_FOR);
                (
                    StatusCode::BAD_REQUEST,
                    "X-Forwarded-For contains invalid ip address",
                )
            })?
        } else {
            debug!(
                "{} header not present from a trusted connection",
                X_FORWARDED_FOR
            );
            client_ip_addr
        }
    } else {
        if maybe_x_forward_for.is_some() {
            debug!("Ignoring {} from untrusted connection", X_FORWARDED_FOR);
        }
        // This can either be the client_addr == connection_addr if there are
        // no ip address trust sources, or this is the value as reported by
        // proxy protocol header. If the proxy protocol header is used, then
        // trust_x_forward_for can never have been true so we catch here.
        client_ip_addr
    };

    Ok(ClientConnInfo {
        connection_addr,
        client_ip_addr,
        client_cert,
    })
}
