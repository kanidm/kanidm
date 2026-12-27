use std::collections::{BTreeMap, BTreeSet};

use super::{errors::WebError, middleware::KOpId, ServerState};
use crate::https::extractors::AuthorisationHeaders;
use axum::{
    body::Body,
    extract::{Path, Query, State},
    http::{
        header::{
            ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_ORIGIN,
            ACCESS_CONTROL_EXPOSE_HEADERS, CONTENT_TYPE, WWW_AUTHENTICATE,
        },
        HeaderMap, HeaderValue, StatusCode,
    },
    middleware::from_fn,
    response::{IntoResponse, Response},
    routing::{get, post},
    Extension, Form, Json, Router,
};
use axum_macros::debug_handler;
use kanidm_proto::{constants::APPLICATION_JSON, oauth2::DpopJktCapture};
use kanidmd_lib::{
    idm::oauth2::{
        dynamic::{admin::Introspection, TokenEndpointError},
        AccessTokenIntrospectRequest, AccessTokenRequest, AuthorisationRequest, ErrorResponse,
        Oauth2Error, TokenRevokeRequest,
    },
    prelude::{f_eq, *},
    value::PartialValue,
};
use serde::{Deserialize, Serialize};
use serde_with::{formats::CommaSeparator, serde_as, StringWithSeparator};

#[cfg(feature = "dev-oauth2-device-flow")]
use kanidm_proto::oauth2::DeviceAuthorizationResponse;

#[cfg(feature = "dev-oauth2-device-flow")]
use uri::OAUTH2_AUTHORISE_DEVICE;
use uri::{OAUTH2_TOKEN_ENDPOINT, OAUTH2_TOKEN_INTROSPECT_ENDPOINT, OAUTH2_TOKEN_REVOKE_ENDPOINT};

// == Oauth2 Configuration Endpoints ==

/// Capture only the extension's shape here. Its meaning belongs to the service
/// after registration verification. Bound retained strings before signing a
/// browser transaction; an oversized value remains an invalid, ignored extension
/// for manual and legacy clients.
#[derive(Default)]
struct JktCapture {
    value: Option<DpopJktCapture>,
}

impl JktCapture {
    fn member(&mut self, value: Option<&str>) {
        if value == Some("") {
            return;
        }
        self.value = Some(if self.value.is_some() {
            DpopJktCapture::Duplicate
        } else {
            match value {
                Some(value) if value.len() <= 43 => DpopJktCapture::Single(value.to_string()),
                _ => DpopJktCapture::Invalid,
            }
        });
    }

    fn finish(self) -> DpopJktCapture {
        self.value.unwrap_or(DpopJktCapture::Absent)
    }
}

pub(crate) fn capture_authorisation_query(
    mut request: AuthorisationRequest,
    raw: Option<&str>,
) -> (AuthorisationRequest, DpopJktCapture) {
    let (resources, capture) = authorisation_query_fields(raw);
    if resources.is_empty() {
        request.unknown_keys.remove("resource");
    } else {
        request
            .unknown_keys
            .insert("resource".into(), serde_json::Value::Array(resources));
    }
    (request, capture)
}

fn authorisation_query_fields(raw: Option<&str>) -> (Vec<serde_json::Value>, DpopJktCapture) {
    let pairs = match serde_urlencoded::from_str::<Vec<(String, String)>>(raw.unwrap_or_default()) {
        Ok(pairs) => pairs,
        Err(_) => return (Vec::new(), DpopJktCapture::Invalid),
    };
    let mut capture = JktCapture::default();
    let mut resources = Vec::new();
    for (key, value) in pairs {
        match key.as_str() {
            "dpop_jkt" => capture.member(Some(&value)),
            "resource" if !value.is_empty() => resources.push(serde_json::Value::String(value)),
            _ => {}
        }
    }
    (resources, capture.finish())
}

/// Get a filter matching a given OAuth2 Resource Server, by its name or UUID. No name has the form of
/// a UUID.
pub(crate) fn oauth2_id(id: &str) -> Filter<FilterInvalid> {
    let id = match Uuid::parse_str(id) {
        Ok(uuid) => f_eq(Attribute::Uuid, PartialValue::Uuid(uuid)),
        Err(_) => f_eq(Attribute::Name, PartialValue::new_iname(id)),
    };
    filter_all!(f_and!([
        f_eq(Attribute::Class, EntryClass::OAuth2ResourceServer.into()),
        id
    ]))
}

// == OAUTH2 PROTOCOL FLOW HANDLERS ==
//
// oauth2 (partial)
// https://tools.ietf.org/html/rfc6749
// oauth2 pkce
// https://tools.ietf.org/html/rfc7636
//
// TODO
// oauth2 token introspection
// https://tools.ietf.org/html/rfc7662
// oauth2 bearer token
// https://tools.ietf.org/html/rfc6750
//
// From https://datatracker.ietf.org/doc/html/rfc6749#section-4.1
//
//       +----------+
//       | Resource |
//       |   Owner  |
//       |          |
//       +----------+
//            ^
//            |
//           (B)
//       +----|-----+          Client Identifier      +---------------+
//       |         -+----(A)-- & Redirection URI ---->|               |
//       |  User-   |                                 | Authorization |
//       |  Agent  -+----(B)-- User authenticates --->|     Server    |
//       |          |                                 |               |
//       |         -+----(C)-- Authorization Code ---<|               |
//       +-|----|---+                                 +---------------+
//         |    |                                         ^      v
//        (A)  (C)                                        |      |
//         |    |                                         |      |
//         ^    v                                         |      |
//       +---------+                                      |      |
//       |         |>---(D)-- Authorization Code ---------'      |
//       |  Client |          & Redirection URI                  |
//       |         |                                             |
//       |         |<---(E)----- Access Token -------------------'
//       +---------+       (w/ Optional Refresh Token)
//
//     Note: The lines illustrating steps (A), (B), and (C) are broken into
//     two parts as they pass through the user-agent.
//
//  In this diagram, kanidm is the authorisation server. Each step is handled by:
//
//  * Client Identifier  A)  api_authorise::authorise_begin_get
//  * User authenticates B)  api_authorise::authorise_next_post, and the normal kanidm auth flow
//  * Authorization Code C)  api_authorise::authorise_permit_post
//                           api_authorise::authorise_reject_post
//  * Authorization Code / Access Token
//                     D/E)  oauth2_token_post
//
//  These functions appear stateless, but the state is managed through encrypted
//  tokens transmitted in the responses of this flow. This is because in a HA setup
//  we can not guarantee that the User-Agent or the Resource Server (client) will
//  access the same Kanidm instance, and we can not rely on replication in these
//  cases. As a result, we must have our state in localised tokens so that any
//  valid Kanidm instance in the topology can handle these request.
//
/// Keep repeated RFC 8707 indicators instead of letting the ordinary form
/// decoder reject duplicates or discard an unknown grant parameter. Existing
/// single-valued grant parameters retain the ordinary decoder's checks.
fn parse_access_token_request(
    mut form: Vec<(String, String)>,
) -> Result<AccessTokenRequest, Oauth2Error> {
    let collect_resources = form.iter().any(|(key, value)| {
        key == "grant_type"
            && matches!(
                value.as_str(),
                "authorization_code"
                    | "refresh_token"
                    | "client_credentials"
                    | "urn:ietf:params:oauth:grant-type:device_code"
            )
    });
    let mut resources = Vec::new();
    if collect_resources {
        form.retain(|(key, value)| {
            if key == "resource" {
                if !value.is_empty() {
                    resources.push(value.clone());
                }
                false
            } else {
                true
            }
        });
    }
    let encoded = serde_urlencoded::to_string(form).map_err(|_| Oauth2Error::InvalidRequest)?;
    let mut request: AccessTokenRequest =
        serde_urlencoded::from_str(&encoded).map_err(|_| Oauth2Error::InvalidRequest)?;
    match &mut request.grant_type {
        kanidm_proto::oauth2::GrantTypeReq::AuthorizationCode { resource, .. }
        | kanidm_proto::oauth2::GrantTypeReq::RefreshToken { resource, .. }
        | kanidm_proto::oauth2::GrantTypeReq::ClientCredentials { resource, .. }
        | kanidm_proto::oauth2::GrantTypeReq::DeviceCode { resource, .. } => *resource = resources,
        _ => {}
    }
    Ok(request)
}

#[axum_macros::debug_handler]
#[instrument(skip(state, kopid, client_auth_info, headers, form), level = "DEBUG")]
pub async fn oauth2_token_post(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    AuthorisationHeaders(client_auth_info): AuthorisationHeaders,
    headers: HeaderMap,
    Form(form): Form<Vec<(String, String)>>,
) -> impl IntoResponse {
    let tok_req = match parse_access_token_request(form) {
        Ok(request) => request,
        // Preserve the form extractor's existing rejection status. Do not
        // include decoded credentials or token parameters in an error body.
        Err(_) => {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                "Failed to deserialize form body",
            )
                .into_response()
        }
    };

    // This is called directly by the resource server, where we then issue
    // the token to the caller.

    // Do we change the method/path we take here based on the type of requested
    // grant? Should we cease the delayed/async session update here and just opt
    // for a wr txn?
    // Preserve every raw value. Decoding and validation belong to the grant
    // path, so an ignored extension cannot change a manual client's behaviour.
    let dpop = dpop_headers(&headers);
    // Any Authorization field stays on the original local path, including
    // malformed fields the extractor may not represent. Never strip credentials
    // while transforming a request into the narrow public relay form.
    if headers.contains_key(axum::http::header::AUTHORIZATION) {
        return token_endpoint_response(
            state
                .qe_w_ref
                .handle_oauth2_token_exchange(client_auth_info, tok_req, dpop, kopid.eventid)
                .await,
        );
    }
    state
        .qe_w_ref
        .handle_oauth2_token_request(client_auth_info, tok_req, dpop, kopid.eventid)
        .await
        .into_response()
}

fn dpop_headers(headers: &HeaderMap) -> Vec<Vec<u8>> {
    headers
        .get_all("dpop")
        .iter()
        .map(|value| value.as_bytes().to_vec())
        .collect()
}

/// Keep ordinary local responses on their original mapper without a relay
/// body limit or a second serialisation pass.
pub(crate) enum TokenEndpointOutcome {
    Local(Result<kanidm_proto::oauth2::AccessTokenResponse, TokenEndpointError>),
    Relayed(PublicTokenResponse),
}
impl IntoResponse for TokenEndpointOutcome {
    fn into_response(self) -> Response {
        match self {
            Self::Local(result) => token_endpoint_response(result),
            Self::Relayed(response) => response.into_response(),
        }
    }
}

/// The public response projection is shared with the private relay. Conversion
/// starts from the ordinary owning mapper below so status/error rules stay in
/// one place. Cache headers remain the public router middleware's responsibility.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PublicTokenResponse {
    pub status: u16,
    #[serde(with = "relay_body")]
    pub body: Vec<u8>,
    pub json: bool,
    pub dpop_nonce: Option<String>,
    pub bearer_challenge: bool,
}

pub(crate) const RELAY_TOKEN_BODY_MAX_BYTES: usize = 32 * 1024;

/// Match Json's compact serialization without allocating the body or doing I/O.
/// Only the private receiver uses this before commit; local HTTP stays uncapped.
pub(crate) fn relay_token_body_fits(tokens: &kanidm_proto::oauth2::AccessTokenResponse) -> bool {
    struct Counter(usize);
    impl std::io::Write for Counter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if bytes.len() > RELAY_TOKEN_BODY_MAX_BYTES.saturating_sub(self.0) {
                return Err(std::io::Error::other("relay token response limit"));
            }
            self.0 += bytes.len();
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    serde_json::to_writer(&mut Counter(0), tokens).is_ok()
}

// A byte array's JSON representation expands each octet to a decimal number.
// Base64 gives a fixed upper bound: the 32 KiB public body plus the response
// envelope fits the relay's 64 KiB outer frame even at the maximum boundary.
mod relay_body {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use serde::{de::Error, Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&STANDARD.encode(bytes))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        let encoded = String::deserialize(deserializer)?;
        if encoded.len() > 43_692 {
            return Err(D::Error::custom("relay response body limit"));
        }
        let body = STANDARD
            .decode(encoded)
            .map_err(|_| D::Error::custom("relay response body encoding"))?;
        if body.len() > 32 * 1024 {
            return Err(D::Error::custom("relay response body limit"));
        }
        Ok(body)
    }
}

impl PublicTokenResponse {
    pub(crate) async fn from_result(
        result: Result<kanidm_proto::oauth2::AccessTokenResponse, TokenEndpointError>,
    ) -> Self {
        let response = token_endpoint_response(result);
        let status = response.status().as_u16();
        let json = response
            .headers()
            .get(CONTENT_TYPE)
            .is_some_and(|v| v == APPLICATION_JSON);
        let dpop_nonce = response
            .headers()
            .get("dpop-nonce")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let bearer_challenge = response
            .headers()
            .get(WWW_AUTHENTICATE)
            .is_some_and(|v| v == "Bearer");
        match axum::body::to_bytes(response.into_body(), RELAY_TOKEN_BODY_MAX_BYTES).await {
            Ok(body) => Self {
                status,
                body: body.to_vec(),
                json,
                dpop_nonce,
                bearer_challenge,
            },
            Err(_) => Self::server_failure(),
        }
    }
    pub(crate) fn server_failure() -> Self {
        Self {
            status: 500,
            body: Vec::new(),
            json: false,
            dpop_nonce: None,
            bearer_challenge: false,
        }
    }
}
impl IntoResponse for PublicTokenResponse {
    fn into_response(self) -> Response {
        // This finite set is the public token mapper's status contract. A private
        // peer cannot turn the relay into an arbitrary redirect/header service.
        let status = match self.status {
            200 | 400 | 401 | 500 | 503 => {
                StatusCode::from_u16(self.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
            }
            _ => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        };
        let mut response = Response::new(Body::from(self.body));
        *response.status_mut() = status;
        response
            .headers_mut()
            .insert(ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
        if self.json {
            response
                .headers_mut()
                .insert(CONTENT_TYPE, HeaderValue::from_static(APPLICATION_JSON));
        }
        if self.bearer_challenge {
            response
                .headers_mut()
                .insert(WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        }
        if let Some(nonce) = self.dpop_nonce {
            let Ok(nonce) = HeaderValue::from_str(&nonce) else {
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            };
            response.headers_mut().insert("dpop-nonce", nonce);
            response.headers_mut().insert(
                ACCESS_CONTROL_EXPOSE_HEADERS,
                HeaderValue::from_static("DPoP-Nonce"),
            );
        }
        response
    }
}

fn token_endpoint_response(
    result: Result<kanidm_proto::oauth2::AccessTokenResponse, TokenEndpointError>,
) -> Response {
    // The OAuth router's existing dont_cache_me middleware owns cache policy.
    match result {
        Ok(tok_res) => (
            StatusCode::OK,
            [(ACCESS_CONTROL_ALLOW_ORIGIN, "*")],
            Json(tok_res),
        )
            .into_response(),
        Err(TokenEndpointError::OAuth2(error)) => WebError::OAuth2(error).into_response(),
        Err(TokenEndpointError::InvalidDpopProof) => (
            StatusCode::BAD_REQUEST,
            [(ACCESS_CONTROL_ALLOW_ORIGIN, "*")],
            Json(ErrorResponse {
                error: "invalid_dpop_proof".to_string(),
                ..Default::default()
            }),
        )
            .into_response(),
        Err(TokenEndpointError::UseDpopNonce(nonce)) => {
            // Only a fully verified proof can produce this challenge. Never
            // derive its nonce from a request header or expose a malformed one.
            let Ok(nonce) = HeaderValue::from_str(&nonce) else {
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            };
            let mut response = (
                StatusCode::BAD_REQUEST,
                [
                    (ACCESS_CONTROL_ALLOW_ORIGIN, "*"),
                    (ACCESS_CONTROL_EXPOSE_HEADERS, "DPoP-Nonce"),
                ],
                Json(ErrorResponse {
                    error: "use_dpop_nonce".to_string(),
                    ..Default::default()
                }),
            )
                .into_response();
            response.headers_mut().insert("dpop-nonce", nonce);
            response
        }
    }
}

// For future openid integration
pub async fn oauth2_openid_discovery_get(
    State(state): State<ServerState>,
    Path(client_id): Path<String>,
    Extension(kopid): Extension<KOpId>,
) -> impl IntoResponse {
    let res = state
        .qe_r_ref
        .handle_oauth2_openid_discovery(client_id, kopid.eventid)
        .await;

    match res {
        Ok(dsc) => (
            StatusCode::OK,
            [(ACCESS_CONTROL_ALLOW_ORIGIN, "*")],
            Json(dsc),
        )
            .into_response(),
        Err(e) => {
            error!(err = ?e, "Unable to access discovery info");
            WebError::from(e).response_with_access_control_origin_header()
        }
    }
}

#[derive(Deserialize)]
pub struct Oauth2OpenIdWebfingerQuery {
    resource: String,
}

pub async fn oauth2_openid_webfinger_get(
    State(state): State<ServerState>,
    Path(client_id): Path<String>,
    Query(query): Query<Oauth2OpenIdWebfingerQuery>,
    Extension(kopid): Extension<KOpId>,
) -> impl IntoResponse {
    let Oauth2OpenIdWebfingerQuery { resource } = query;

    let cleaned_resource = resource.strip_prefix("acct:").unwrap_or(&resource);

    let res = state
        .qe_r_ref
        .handle_oauth2_webfinger_discovery(&client_id, cleaned_resource, kopid.eventid)
        .await;

    match res {
        Ok(mut dsc) => (
            StatusCode::OK,
            [
                (ACCESS_CONTROL_ALLOW_ORIGIN, "*"),
                (CONTENT_TYPE, "application/jrd+json"),
            ],
            Json({
                dsc.subject = resource;
                dsc
            }),
        )
            .into_response(),
        Err(e) => {
            error!(err = ?e, "Unable to access discovery info");
            WebError::from(e).response_with_access_control_origin_header()
        }
    }
}

pub async fn oauth2_rfc8414_metadata_get(
    State(state): State<ServerState>,
    Path(client_id): Path<String>,
    Extension(kopid): Extension<KOpId>,
) -> impl IntoResponse {
    let res = state
        .qe_r_ref
        .handle_oauth2_rfc8414_metadata(client_id, kopid.eventid)
        .await;

    match res {
        Ok(dsc) => (
            StatusCode::OK,
            [(ACCESS_CONTROL_ALLOW_ORIGIN, "*")],
            Json(dsc),
        )
            .into_response(),
        Err(e) => {
            error!(err = ?e, "Unable to access discovery info");
            WebError::from(e).response_with_access_control_origin_header()
        }
    }
}

#[debug_handler]
pub async fn oauth2_openid_userinfo_get(
    State(state): State<ServerState>,
    Path(client_id): Path<String>,
    Extension(kopid): Extension<KOpId>,
    AuthorisationHeaders(client_auth_info): AuthorisationHeaders,
) -> Response {
    // The token we want to inspect is in the authorisation header.
    let res = state
        .qe_r_ref
        .handle_oauth2_openid_userinfo(client_id, &client_auth_info, kopid.eventid)
        .await;

    match res {
        Ok(uir) => (
            StatusCode::OK,
            [(ACCESS_CONTROL_ALLOW_ORIGIN, "*")],
            Json(uir),
        )
            .into_response(),
        Err(e) => WebError::OAuth2(e).into_response(),
    }
}

pub async fn oauth2_openid_publickey_get(
    State(state): State<ServerState>,
    Path(client_id): Path<String>,
    Extension(kopid): Extension<KOpId>,
) -> Response {
    let res = state
        .qe_r_ref
        .handle_oauth2_openid_publickey(client_id, kopid.eventid)
        .await
        .map(Json::from)
        .map_err(WebError::from);

    match res {
        Ok(jsn) => (StatusCode::OK, [(ACCESS_CONTROL_ALLOW_ORIGIN, "*")], jsn).into_response(),
        Err(web_err) => web_err.response_with_access_control_origin_header(),
    }
}

/// This is called directly by the resource server, where we then issue
/// information about this token to the caller.
pub async fn oauth2_token_introspect_post(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    AuthorisationHeaders(client_auth_info): AuthorisationHeaders,
    Form(intr_req): Form<AccessTokenIntrospectRequest>,
) -> Response {
    let res = state
        .qe_r_ref
        .handle_oauth2_token_introspect(client_auth_info, intr_req, kopid.eventid)
        .await;

    match res {
        Ok(Introspection::Inactive) => (
            [(ACCESS_CONTROL_ALLOW_ORIGIN, "*")],
            Json(serde_json::json!({ "active": false })),
        )
            .into_response(),
        Ok(Introspection::Unauthenticated) => (
            StatusCode::UNAUTHORIZED,
            [
                (ACCESS_CONTROL_ALLOW_ORIGIN, "*"),
                (WWW_AUTHENTICATE, "Basic realm=\"OAuth2 introspection\""),
            ],
            Json(ErrorResponse {
                error: "invalid_client".to_string(),
                ..Default::default()
            }),
        )
            .into_response(),
        Ok(Introspection::Response(atr)) => {
            let body = match serde_json::to_string(&atr) {
                Ok(val) => val,
                Err(e) => {
                    admin_warn!("Failed to serialize introspect response: original_data=\"{:?}\" serialization_error=\"{:?}\"", atr, e);
                    format!("{atr:?}")
                }
            };
            #[allow(clippy::unwrap_used)]
            Response::builder()
                .header(ACCESS_CONTROL_ALLOW_ORIGIN, "*")
                .header(CONTENT_TYPE, APPLICATION_JSON)
                .body(Body::from(body))
                .unwrap()
        }
        Err(Oauth2Error::AuthenticationRequired) => {
            // This will trigger our ui to auth and retry.
            #[allow(clippy::expect_used)]
            Response::builder()
                .header(ACCESS_CONTROL_ALLOW_ORIGIN, "*")
                .status(StatusCode::UNAUTHORIZED)
                .body(Body::empty())
                .expect("Failed to generate an unauthorized response")
        }
        Err(Oauth2Error::TemporarilyUnavailable) => {
            WebError::OAuth2(Oauth2Error::TemporarilyUnavailable).into_response()
        }
        Err(e) => {
            // https://datatracker.ietf.org/doc/html/rfc6749#section-5.2
            let err = ErrorResponse {
                error: e.to_string(),
                ..Default::default()
            };

            let body = match serde_json::to_string(&err) {
                Ok(val) => val,
                Err(e) => {
                    format!("{e:?}")
                }
            };
            #[allow(clippy::expect_used)]
            Response::builder()
                .status(StatusCode::BAD_REQUEST)
                .header(ACCESS_CONTROL_ALLOW_ORIGIN, "*")
                .body(Body::from(body))
                .expect("Failed to generate an error response")
        }
    }
}

/// This is called directly by the resource server, where we then revoke
/// the token identified by this request.
pub async fn oauth2_token_revoke_post(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    Form(intr_req): Form<TokenRevokeRequest>,
) -> impl IntoResponse {
    let res = state
        .qe_w_ref
        .handle_oauth2_token_revoke(intr_req, kopid.eventid)
        .await;

    match res {
        Ok(()) => (StatusCode::OK, [(ACCESS_CONTROL_ALLOW_ORIGIN, "*")], "").into_response(),
        Err(Oauth2Error::AuthenticationRequired) => {
            // This will trigger our ui to auth and retry.
            (
                StatusCode::UNAUTHORIZED,
                [(ACCESS_CONTROL_ALLOW_ORIGIN, "*")],
                "",
            )
                .into_response()
        }
        Err(Oauth2Error::TemporarilyUnavailable) => {
            WebError::OAuth2(Oauth2Error::TemporarilyUnavailable).into_response()
        }
        Err(e) => {
            // https://datatracker.ietf.org/doc/html/rfc6749#section-5.2
            let err = ErrorResponse {
                error: e.to_string(),
                ..Default::default()
            };
            (
                StatusCode::BAD_REQUEST,
                [(ACCESS_CONTROL_ALLOW_ORIGIN, "*")],
                serde_json::to_string(&err).unwrap_or("".to_string()),
            )
                .into_response()
        }
    }
}

// Some requests from browsers require preflight so that CORS works.
pub async fn oauth2_preflight_options() -> Response {
    (
        StatusCode::OK,
        [
            (ACCESS_CONTROL_ALLOW_ORIGIN, "*"),
            (ACCESS_CONTROL_ALLOW_HEADERS, "Authorization, DPoP"),
        ],
        String::new(),
    )
        .into_response()
}

// 1.90 incorrectly thinks this is dead code - it's literally used in the function below.
#[allow(dead_code)]
#[serde_as]
#[derive(Deserialize, Debug, Serialize)]
pub(crate) struct DeviceFlowForm {
    client_id: String,
    #[serde_as(as = "Option<StringWithSeparator::<CommaSeparator, String>>")]
    scope: Option<BTreeSet<String>>,
    #[serde(flatten)]
    extra: BTreeMap<String, String>, // catches any extra nonsense that gets sent through
}

/// Device flow! [RFC8628](https://datatracker.ietf.org/doc/html/rfc8628)
#[cfg(feature = "dev-oauth2-device-flow")]
#[instrument(level = "info", skip_all, fields(uuid = ?kopid.eventid, client_id = ?form.client_id))]
pub(crate) async fn oauth2_authorise_device_post(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    AuthorisationHeaders(client_auth_info): AuthorisationHeaders,
    Form(form): Form<DeviceFlowForm>,
) -> Result<Json<DeviceAuthorizationResponse>, WebError> {
    state
        .qe_w_ref
        .handle_oauth2_device_flow_start(
            client_auth_info,
            &form.client_id,
            &form.scope,
            kopid.eventid,
        )
        .await
        .map(Json::from)
        .map_err(WebError::OAuth2)
}

pub fn route_setup(state: ServerState) -> Router<ServerState> {
    // this has all the openid-related routes
    let openid_router = Router::new()
        // // ⚠️  ⚠️   WARNING  ⚠️  ⚠️
        // // IF YOU CHANGE THESE VALUES YOU MUST UPDATE OIDC DISCOVERY URLS
        .route(
            "/oauth2/openid/{client_id}/.well-known/openid-configuration",
            get(oauth2_openid_discovery_get).options(oauth2_preflight_options),
        )
        .route(
            "/oauth2/openid/{client_id}/.well-known/webfinger",
            get(oauth2_openid_webfinger_get).options(oauth2_preflight_options),
        )
        .route(
            "/.well-known/openid-configuration/oauth2/openid/{client_id}",
            get(oauth2_openid_discovery_get).options(oauth2_preflight_options),
        )
        .route(
            "/.well-known/webfinger/oauth2/openid/{client_id}",
            get(oauth2_openid_webfinger_get).options(oauth2_preflight_options),
        )
        // // ⚠️  ⚠️   WARNING  ⚠️  ⚠️
        // // IF YOU CHANGE THESE VALUES YOU MUST UPDATE OIDC DISCOVERY URLS
        .route(
            "/oauth2/openid/{client_id}/userinfo",
            get(oauth2_openid_userinfo_get)
                .post(oauth2_openid_userinfo_get)
                .options(oauth2_preflight_options),
        )
        // // ⚠️  ⚠️   WARNING  ⚠️  ⚠️
        // // IF YOU CHANGE THESE VALUES YOU MUST UPDATE OIDC DISCOVERY URLS
        .route(
            "/oauth2/openid/{client_id}/public_key.jwk",
            get(oauth2_openid_publickey_get).options(oauth2_preflight_options),
        )
        // // ⚠️  ⚠️   WARNING  ⚠️  ⚠️
        // // IF YOU CHANGE THESE VALUES YOU MUST UPDATE OAUTH2 DISCOVERY URLS
        .route(
            "/oauth2/openid/{client_id}/.well-known/oauth-authorization-server",
            get(oauth2_rfc8414_metadata_get).options(oauth2_preflight_options),
        )
        .route(
            "/.well-known/oauth-authorization-server/oauth2/openid/{client_id}",
            get(oauth2_rfc8414_metadata_get).options(oauth2_preflight_options),
        )
        .with_state(state.clone());

    let mut router = Router::new().route("/oauth2", get(super::v1_oauth2::oauth2_get));
    // ⚠️  ⚠️   WARNING  ⚠️  ⚠️
    // IF YOU CHANGE THESE VALUES YOU MUST UPDATE OIDC DISCOVERY URLS
    #[cfg(feature = "dev-oauth2-device-flow")]
    {
        router = router.route(OAUTH2_AUTHORISE_DEVICE, post(oauth2_authorise_device_post))
    }
    // ⚠️  ⚠️   WARNING  ⚠️  ⚠️
    // IF YOU CHANGE THESE VALUES YOU MUST UPDATE OIDC DISCOVERY URLS
    router = router
        .route(
            OAUTH2_TOKEN_ENDPOINT,
            post(oauth2_token_post).options(oauth2_preflight_options),
        )
        // ⚠️  ⚠️   WARNING  ⚠️  ⚠️
        // IF YOU CHANGE THESE VALUES YOU MUST UPDATE OIDC DISCOVERY URLS
        .route(
            OAUTH2_TOKEN_INTROSPECT_ENDPOINT,
            post(oauth2_token_introspect_post),
        )
        .route(OAUTH2_TOKEN_REVOKE_ENDPOINT, post(oauth2_token_revoke_post))
        .merge(openid_router)
        .merge(super::oauth2_registration::route_setup())
        .with_state(state)
        .layer(from_fn(super::middleware::caching::dont_cache_me));

    router
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authorisation_capture_preserves_raw_occurrences_and_bounds_state() {
        use DpopJktCapture::{Absent, Duplicate, Invalid, Single};
        for (query, expected) in [
            ("", Absent),
            ("dpop_jkt=&dpop_jkt=", Absent),
            ("dpop_jkt=&dpop_jkt=x", Single("x".into())),
            ("dpop%5Fjkt=x", Single("x".into())),
            ("dpop_jkt=x&dpop_jkt=x", Duplicate),
            ("dpop_jkt=x&dpop_jkt=y", Duplicate),
        ] {
            assert_eq!(authorisation_query_fields(Some(query)).1, expected);
        }
        assert_eq!(
            authorisation_query_fields(Some(&format!("dpop_jkt={}", "x".repeat(4096)))).1,
            Invalid
        );
    }

    #[tokio::test]
    async fn ordinary_local_token_response_keeps_large_claims_without_relay_limit() {
        let result = kanidm_proto::oauth2::AccessTokenResponse {
            access_token: "synthetic-access-token".to_string(),
            token_type: kanidm_proto::oauth2::AccessTokenType::Bearer,
            issued_token_type: None,
            expires_in: 3600,
            refresh_token: None,
            scope: Default::default(),
            id_token: Some("x".repeat(64 * 1024)),
        };
        let response = TokenEndpointOutcome::Local(Ok(result)).into_response();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), 128 * 1024)
            .await
            .unwrap();
        assert!(bytes.len() > 64 * 1024);
    }

    #[tokio::test]
    async fn relay_projection_matches_public_status_body_and_allowed_headers() {
        fn result(
            case: usize,
        ) -> Result<kanidm_proto::oauth2::AccessTokenResponse, TokenEndpointError> {
            match case {
                0 => Ok(kanidm_proto::oauth2::AccessTokenResponse {
                    access_token: "synthetic-access".to_string(),
                    token_type: kanidm_proto::oauth2::AccessTokenType::Bearer,
                    issued_token_type: None,
                    expires_in: 3600,
                    refresh_token: Some("synthetic-refresh".to_string()),
                    scope: ["read".to_string()].into(),
                    id_token: None,
                }),
                1 => Err(TokenEndpointError::UseDpopNonce(
                    "synthetic-nonce".to_string(),
                )),
                2 => Err(TokenEndpointError::InvalidDpopProof),
                3 => Err(Oauth2Error::InvalidGrant.into()),
                4 => Err(Oauth2Error::AuthenticationRequired.into()),
                _ => Err(Oauth2Error::TemporarilyUnavailable.into()),
            }
        }
        for case in 0..6 {
            let local = token_endpoint_response(result(case));
            let relayed = PublicTokenResponse::from_result(result(case))
                .await
                .into_response();
            if case == 5 {
                assert_eq!(local.status(), StatusCode::SERVICE_UNAVAILABLE);
            }
            assert_eq!(local.status(), relayed.status());
            for header in [
                CONTENT_TYPE,
                WWW_AUTHENTICATE,
                ACCESS_CONTROL_ALLOW_ORIGIN,
                ACCESS_CONTROL_EXPOSE_HEADERS,
                axum::http::header::HeaderName::from_static("dpop-nonce"),
            ] {
                assert_eq!(local.headers().get(&header), relayed.headers().get(&header));
            }
            assert!(relayed.headers().get("set-cookie").is_none());
            assert!(relayed.headers().get("retry-after").is_none());
            let local = axum::body::to_bytes(local.into_body(), 4096).await.unwrap();
            let relayed = axum::body::to_bytes(relayed.into_body(), 4096)
                .await
                .unwrap();
            assert_eq!(local, relayed);
        }
    }

    #[test]
    fn relay_response_size_check_matches_exact_json_boundary() {
        let mut tokens = kanidm_proto::oauth2::AccessTokenResponse {
            access_token: String::new(),
            token_type: kanidm_proto::oauth2::AccessTokenType::Bearer,
            issued_token_type: None,
            expires_in: 3600,
            refresh_token: None,
            scope: Default::default(),
            id_token: None,
        };
        let overhead = serde_json::to_vec(&tokens).unwrap().len();
        tokens.access_token = "x".repeat(RELAY_TOKEN_BODY_MAX_BYTES - overhead);
        assert_eq!(
            serde_json::to_vec(&tokens).unwrap().len(),
            RELAY_TOKEN_BODY_MAX_BYTES
        );
        assert!(relay_token_body_fits(&tokens));
        tokens.access_token.push('x');
        assert_eq!(
            serde_json::to_vec(&tokens).unwrap().len(),
            RELAY_TOKEN_BODY_MAX_BYTES + 1
        );
        assert!(!relay_token_body_fits(&tokens));
    }

    #[test]
    fn token_proof_headers_preserve_every_raw_field() {
        let mut headers = HeaderMap::new();
        assert!(dpop_headers(&headers).is_empty());
        headers.append("DPoP", HeaderValue::from_static("first"));
        headers.append("dpop", HeaderValue::from_static("second, combined"));
        headers.append("dPoP", HeaderValue::from_bytes(&[0xff]).unwrap());
        assert_eq!(
            dpop_headers(&headers),
            [b"first".to_vec(), b"second, combined".to_vec(), vec![0xff]]
        );
    }

    #[tokio::test]
    async fn token_proof_errors_use_the_authorisation_server_contract() {
        let response = token_endpoint_response(Err(TokenEndpointError::UseDpopNonce(
            "opaque-process-nonce".to_string(),
        )));
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            response.headers().get("dpop-nonce").unwrap(),
            "opaque-process-nonce"
        );
        assert_eq!(
            response
                .headers()
                .get(ACCESS_CONTROL_EXPOSE_HEADERS)
                .unwrap(),
            "DPoP-Nonce"
        );
        assert_eq!(
            response.headers().get(ACCESS_CONTROL_ALLOW_ORIGIN).unwrap(),
            "*"
        );
        assert!(response.headers().get(WWW_AUTHENTICATE).is_none());
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["error"], "use_dpop_nonce");
        assert!(body.get("access_token").is_none());
        let response = token_endpoint_response(Err(TokenEndpointError::InvalidDpopProof));
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert!(response.headers().get("dpop-nonce").is_none());
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["error"], "invalid_dpop_proof");
        let manual = token_endpoint_response(Err(TokenEndpointError::OAuth2(
            Oauth2Error::AuthenticationRequired,
        )));
        assert_eq!(manual.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(manual.headers().get(WWW_AUTHENTICATE).unwrap(), "Bearer");
        let invalid_nonce = token_endpoint_response(Err(TokenEndpointError::UseDpopNonce(
            "bad\r\nnonce".to_string(),
        )));
        assert_eq!(invalid_nonce.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(invalid_nonce.headers().get("dpop-nonce").is_none());
        let preflight = oauth2_preflight_options().await;
        assert_eq!(
            preflight
                .headers()
                .get(ACCESS_CONTROL_ALLOW_HEADERS)
                .unwrap(),
            "Authorization, DPoP"
        );
    }

    #[test]
    fn token_form_ignores_empty_resources_and_preserves_other_values() {
        for grant in [
            "grant_type=authorization_code&code=code&redirect_uri=com.example.mail%3A%2Fcallback",
            "grant_type=refresh_token&refresh_token=refresh",
        ] {
            let encoded = format!("{grant}&resource=imaps%3A%2F%2Fmail.example.com&resource=https%3A%2F%2Fmail.example.com%2Fjmap%2F&resource=&resource=relative%23fragment&resource=not+a+URI");
            let form: Vec<(String, String)> = serde_urlencoded::from_str(&encoded).unwrap();
            let request = parse_access_token_request(form).unwrap();
            assert_eq!(
                request.grant_type.resource_indicators(),
                [
                    "imaps://mail.example.com",
                    "https://mail.example.com/jmap/",
                    "relative#fragment",
                    "not a URI"
                ]
            );
            let valueless = format!("{grant}&resource=&resource");
            let form: Vec<(String, String)> = serde_urlencoded::from_str(&valueless).unwrap();
            let request = parse_access_token_request(form).unwrap();
            assert!(request.grant_type.resource_indicators().is_empty());
        }
        let form = serde_urlencoded::from_str("grant_type=refresh_token&refresh_token=a&refresh_token=b&resource=imaps%3A%2F%2Fmail.example.com").unwrap();
        assert!(matches!(
            parse_access_token_request(form),
            Err(Oauth2Error::InvalidRequest)
        ));
        // RFC 8693 token exchange keeps its existing, single-valued resource.
        let form = serde_urlencoded::from_str("grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange&subject_token=token&subject_token_type=type&resource=unchanged").unwrap();
        let request = parse_access_token_request(form).unwrap();
        assert!(
            matches!(request.grant_type, kanidm_proto::oauth2::GrantTypeReq::TokenExchange { resource: Some(value), .. } if value == "unchanged")
        );
    }
}
