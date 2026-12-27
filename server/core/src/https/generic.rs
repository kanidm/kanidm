use axum::{
    extract::State,
    http::header::{CONTENT_SECURITY_POLICY, CONTENT_TYPE},
    response::{IntoResponse, Redirect, Response},
    Extension, Json,
};
use kanidm_proto::internal::ImageValue;
use kanidmd_lib::{prelude::APPLICATION_JSON, status::StatusRequestEvent};
use url::Url;

use super::{middleware::KOpId, ServerState};

pub(super) const WELL_KNOWN_CHANGE_PASSWORD_PATH: &str = "/.well-known/change-password";
pub(super) const WELL_KNOWN_PASSKEY_ENDPOINTS_PATH: &str = "/.well-known/passkey-endpoints";

/// The page of the web client to manage credentials.
const CREDENTIALS_PATH: &str = "/ui/credentials";

/// A person who opens an uploaded SVG by its address would otherwise see it as a document of this
/// site. This policy has no effect on how pages show the image.
const IMAGE_SECURITY_POLICY: &str =
    "default-src 'none'; style-src 'unsafe-inline'; img-src data:; sandbox";

/// Return an image that somebody has uploaded.
pub(crate) fn image_response(image: ImageValue) -> Response {
    (
        [
            (CONTENT_TYPE, image.filetype.as_content_type_str()),
            (CONTENT_SECURITY_POLICY, IMAGE_SECURITY_POLICY),
        ],
        image.contents,
    )
        .into_response()
}

#[utoipa::path(
    get,
    path = "/status",
    responses(
        (status = 200, description = "Ok", content_type = APPLICATION_JSON, body=bool),
    ),
    tag = "system",
    operation_id = "status"

)]
/// Status endpoint used for health checks, returns true when the server is up.
pub async fn status(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
) -> Json<bool> {
    state
        .status_ref
        .handle_request(StatusRequestEvent {
            eventid: kopid.eventid,
        })
        .await
        .into()
}

#[utoipa::path(
    get,
    path = "/robots.txt",
    responses(
        (status = 200, description = "Ok"),
    ),
    tag = "ui",
    operation_id = "robots_txt",

)]
pub async fn robots_txt() -> impl IntoResponse {
    (
        [(CONTENT_TYPE, "text/plain;charset=utf-8")],
        axum::response::Html(
            r#"User-agent: *
        Disallow: /
"#,
        ),
    )
}

#[utoipa::path(
    get,
    path = WELL_KNOWN_CHANGE_PASSWORD_PATH,
    responses(
        (status = 303, description = "See other"),
    ),
    tag = "ui",
)]
pub async fn redirect_to_update_credentials() -> impl IntoResponse {
    Redirect::to(CREDENTIALS_PATH)
}

#[serde_with::skip_serializing_none]
#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct WellKnownPasskeyEndpoints {
    enroll: Option<Url>,
    manage: Option<Url>,
    prf_usage_details: Option<Url>,
}

pub async fn passkey_endpoints(State(state): State<ServerState>) -> impl IntoResponse {
    let mut manage = state.origin;
    manage.set_path(CREDENTIALS_PATH);

    Json(WellKnownPasskeyEndpoints {
        enroll: None,
        manage: Some(manage),
        prf_usage_details: None,
    })
}
