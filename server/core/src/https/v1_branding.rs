use super::{
    errors::WebError,
    extractors::{DomainInfo, VerifiedClientInformation},
    middleware::{
        caching::{dont_cache_me, set_dont_cache},
        KOpId,
    },
    ServerState,
};
use axum::{
    extract::{
        rejection::{JsonRejection, PathRejection},
        DefaultBodyLimit, Path, State,
    },
    http::{header, HeaderMap, HeaderValue, StatusCode},
    middleware::from_fn,
    response::{IntoResponse, Response},
    routing::get,
    Extension, Json, Router,
};
use kanidm_proto::internal::{BrandingAdminInfo, BrandingPut, BRANDING_MAX_REQUEST_BYTES};
use kanidmd_lib::{
    prelude::*,
    server::branding::{valid_digest, BrandingSnapshot},
};

#[utoipa::path(
    get,
    path = "/v1/domain/_branding",
    responses(
        (status = 200, body = BrandingAdminInfo),
        (status = 401, body = OperationError),
        (status = 403, body = OperationError),
    ),
    security(("token_jwt" = []), ("bearer_cookie" = [])),
    tag = "domain",
    operation_id = "domain_branding_get",
)]
pub(crate) async fn domain_branding_get(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(auth): VerifiedClientInformation,
) -> Result<Json<BrandingAdminInfo>, WebError> {
    state
        .qe_r_ref
        .handle_branding_get(auth, kopid.eventid)
        .await
        .map(Json)
        .map_err(WebError::from)
}

#[utoipa::path(
    put,
    path = "/v1/domain/_branding",
    request_body = BrandingPut,
    responses(
        (status = 200, body = BrandingAdminInfo),
        (status = 400, body = OperationError),
        (status = 401, body = OperationError),
        (status = 403, body = OperationError),
        (status = 409, body = OperationError),
        (status = 413, body = OperationError),
        (status = 415, body = OperationError),
        (status = 503, body = OperationError),
    ),
    security(("token_jwt" = []), ("bearer_cookie" = [])),
    tag = "domain",
    operation_id = "domain_branding_put",
)]
pub(crate) async fn domain_branding_put(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(auth): VerifiedClientInformation,
    payload: Result<Json<Box<serde_json::value::RawValue>>, JsonRejection>,
) -> Response {
    let Json(payload) = match payload {
        Ok(payload) => payload,
        Err(rejection) => {
            let status = match rejection.status() {
                StatusCode::PAYLOAD_TOO_LARGE => StatusCode::PAYLOAD_TOO_LARGE,
                StatusCode::UNSUPPORTED_MEDIA_TYPE => StatusCode::UNSUPPORTED_MEDIA_TYPE,
                _ => StatusCode::BAD_REQUEST,
            };
            return (status, Json(OperationError::InvalidValueState)).into_response();
        }
    };
    let payload = match BrandingPut::from_json(payload.get().as_bytes()) {
        Ok(payload) => payload,
        Err(error) => return (StatusCode::BAD_REQUEST, Json(error)).into_response(),
    };
    match state
        .qe_w_ref
        .handle_branding_put(auth, payload, kopid.eventid)
        .await
    {
        Ok(Some(result)) => Json(result).into_response(),
        Ok(None) => WebError::Conflict(OperationError::InvalidState).into_response(),
        Err(OperationError::InvalidValueState) => (
            StatusCode::BAD_REQUEST,
            Json(OperationError::InvalidValueState),
        )
            .into_response(),
        Err(error) => WebError::from(error).into_response(),
    }
}

#[utoipa::path(
    get,
    path = "/v1/site/branding/{digest}",
    params(("digest" = String, Path, description = "Lowercase SHA-256 of a published branding image")),
    responses(
        (status = 200, description = "Published image", content(
            (Vec<u8> = "image/png"),
            (Vec<u8> = "image/webp"),
        )),
        (status = 304, description = "Current local asset matches If-None-Match"),
        (status = 404, description = "No current local asset has this digest"),
    ),
    tag = "site",
    operation_id = "site_branding_image_get",
)]
pub(crate) async fn site_branding_image_get(
    path: Result<Path<String>, PathRejection>,
    DomainInfo(domain): DomainInfo,
    headers: HeaderMap,
) -> Response {
    let asset = match (domain.branding(), path) {
        (BrandingSnapshot::Ready(ready), Ok(Path(digest))) if valid_digest(&digest) => {
            ready.asset(&digest).map(|asset| (digest, asset))
        }
        _ => None,
    };
    let Some((digest, asset)) = asset else {
        let mut response = StatusCode::NOT_FOUND.into_response();
        set_dont_cache(&mut response);
        return response;
    };
    let tag = format!("\"{digest}\"");
    let matches = headers
        .get_all(header::IF_NONE_MATCH)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .map(str::trim)
        .any(|value| value == "*" || value.strip_prefix("W/").unwrap_or(value) == tag);

    let mut response = if matches {
        StatusCode::NOT_MODIFIED.into_response()
    } else {
        (
            [(header::CONTENT_TYPE, asset.media_type.as_str())],
            asset.data.clone(),
        )
            .into_response()
    };
    let headers = response.headers_mut();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, max-age=3600, immutable"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; sandbox; frame-ancestors 'none'"),
    );
    if let Ok(tag) = HeaderValue::from_str(&tag) {
        headers.insert(header::ETAG, tag);
    }
    response
}

pub(crate) fn route_setup() -> Router<ServerState> {
    Router::new()
        .route(
            "/v1/domain/_branding",
            get(domain_branding_get).put(domain_branding_put),
        )
        .layer(DefaultBodyLimit::max(BRANDING_MAX_REQUEST_BYTES))
        .layer(from_fn(dont_cache_me))
        .route("/v1/site/branding/{digest}", get(site_branding_image_get))
}
