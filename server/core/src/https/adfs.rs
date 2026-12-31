//! Endpoints for applications that only work with AD FS.
//!
//! These only serve OAuth2 clients for which an administrator enabled it. See
//! `kanidmd_lib::idm::oauth2` for what is different from the standard endpoints.

use super::{
    api_authorise, cookies,
    errors::WebError,
    extractors::VerifiedClientInformation,
    middleware::{caching::dont_cache_me, KOpId},
    oauth2::{oauth2_preflight_options, parse_access_token_request, token_endpoint_response},
    ServerState,
};
use axum::{
    extract::{
        rejection::{QueryRejection, RawFormRejection},
        DefaultBodyLimit, Query, RawForm, State,
    },
    http::{
        header::{ACCESS_CONTROL_ALLOW_ORIGIN, CONTENT_SECURITY_POLICY},
        StatusCode,
    },
    middleware::from_fn,
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
    Extension, Form, Json, Router,
};
use axum_extra::extract::cookie::CookieJar;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use crypto_glue::{s256::Sha256, traits::Digest};
use kanidm_proto::{
    constants::{
        uri::{
            ADFS_AUTHORISE, ADFS_COMMON_OPENID_CONFIGURATION, ADFS_FORM_RESPONSE, ADFS_KEYS,
            ADFS_OAUTH2_OPENID_CONFIGURATION, ADFS_OPENID_CONFIGURATION, ADFS_TOKEN_ENDPOINT,
            ADFS_V2_AUTHORISE, ADFS_V2_OPENID_CONFIGURATION, ADFS_V2_TOKEN_ENDPOINT,
        },
        APPLICATION_JSON,
    },
    internal::COOKIE_AUTHORISE_RESPONSE,
};
use kanidmd_lib::{
    idm::oauth2::{AuthoriseStep, AuthoriseTransaction, FormResponse},
    prelude::*,
};
use serde::{Deserialize, Serialize};

fn public_response(result: Result<impl Serialize, OperationError>) -> Response {
    match result {
        Ok(body) => ([(ACCESS_CONTROL_ALLOW_ORIGIN, "*")], Json(body)).into_response(),
        Err(err) => WebError::from(err).response_with_access_control_origin_header(),
    }
}

#[utoipa::path(
    get,
    path = "/adfs/.well-known/openid-configuration",
    responses((status = 200, description = "Ok", content_type = APPLICATION_JSON), (status = 404)),
    security(()),
    tag = "oauth2",
    operation_id = "adfs_discovery_get"
)]
/// OpenID Connect discovery for OAuth2 clients with ADFS compatibility. This is not found if there
/// are none.
pub(crate) async fn adfs_discovery_get(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
) -> Response {
    public_response(
        state
            .qe_r_ref
            .handle_oauth2_adfs_discovery(kopid.eventid)
            .await,
    )
}

#[utoipa::path(
    get,
    path = "/adfs/oauth2/.well-known/openid-configuration",
    responses((status = 200, description = "Ok", content_type = APPLICATION_JSON), (status = 404)),
    security(()),
    tag = "oauth2",
    operation_id = "adfs_oauth2_discovery_get"
)]
/// The same as `/adfs/.well-known/openid-configuration`, for applications that expect it here.
pub(crate) async fn adfs_oauth2_discovery_get(
    state: State<ServerState>,
    kopid: Extension<KOpId>,
) -> Response {
    adfs_discovery_get(state, kopid).await
}

#[utoipa::path(
    get,
    path = "/adfs/v2.0/.well-known/openid-configuration",
    responses((status = 200, description = "Ok", content_type = APPLICATION_JSON), (status = 404)),
    security(()),
    tag = "oauth2",
    operation_id = "adfs_v2_discovery_get"
)]
/// The same as `/adfs/.well-known/openid-configuration`, for applications that expect it here.
pub(crate) async fn adfs_v2_discovery_get(
    state: State<ServerState>,
    kopid: Extension<KOpId>,
) -> Response {
    adfs_discovery_get(state, kopid).await
}

#[utoipa::path(
    get,
    path = "/common/v2.0/.well-known/openid-configuration",
    responses((status = 200, description = "Ok", content_type = APPLICATION_JSON), (status = 404)),
    security(()),
    tag = "oauth2",
    operation_id = "adfs_common_discovery_get"
)]
/// The same as `/adfs/.well-known/openid-configuration`, for applications that treat this server as
/// Entra ID.
pub(crate) async fn adfs_common_discovery_get(
    state: State<ServerState>,
    kopid: Extension<KOpId>,
) -> Response {
    adfs_discovery_get(state, kopid).await
}

#[utoipa::path(
    get,
    path = "/adfs/discovery/keys",
    responses((status = 200, description = "Ok", content_type = APPLICATION_JSON), (status = 404)),
    security(()),
    tag = "oauth2",
    operation_id = "adfs_publickey_get"
)]
/// The keys that sign the tokens of OAuth2 clients with ADFS compatibility.
pub(crate) async fn adfs_publickey_get(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
) -> Response {
    public_response(
        state
            .qe_r_ref
            .handle_oauth2_adfs_publickey(kopid.eventid)
            .await,
    )
}

/// Begin an authorisation request, with the parameters in the query or in a form.
async fn authorise(
    state: &ServerState,
    jar: CookieJar,
    client_auth_info: ClientAuthInfo,
    parameters: Result<RawForm, RawFormRejection>,
    eventid: Uuid,
) -> Response {
    let transaction = parameters
        .ok()
        .and_then(|RawForm(parameters)| String::from_utf8(parameters.into()).ok())
        .ok_or(OperationError::UI0003InvalidOauth2Resume)
        .and_then(|parameters| {
            AuthoriseTransaction::from_adfs(&parameters, duration_from_epoch_now())
        });
    api_authorise::begin(state, jar, client_auth_info, transaction, eventid).await
}

#[utoipa::path(
    get,
    path = "/adfs/oauth2/authorize",
    responses((status = 303, description = "As for `/oauth2/authorise`")),
    security((), ("bearer_cookie" = [])),
    tag = "oauth2",
    operation_id = "adfs_authorise_get"
)]
/// An application sends the browser here with the parameters of an authorisation request.
pub(crate) async fn adfs_authorise_get(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    jar: CookieJar,
    parameters: Result<RawForm, RawFormRejection>,
) -> Response {
    authorise(&state, jar, client_auth_info, parameters, kopid.eventid).await
}

#[utoipa::path(
    post,
    path = "/adfs/oauth2/authorize",
    responses((status = 303, description = "As for `/oauth2/authorise`")),
    security((), ("bearer_cookie" = [])),
    tag = "oauth2",
    operation_id = "adfs_authorise_post"
)]
/// As with `GET`, for an application that sends the parameters as a form.
pub(crate) async fn adfs_authorise_post(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    jar: CookieJar,
    parameters: Result<RawForm, RawFormRejection>,
) -> Response {
    authorise(&state, jar, client_auth_info, parameters, kopid.eventid).await
}

#[utoipa::path(
    get,
    path = "/adfs/oauth2/v2.0/authorize",
    responses((status = 303, description = "As for `/oauth2/authorise`")),
    security((), ("bearer_cookie" = [])),
    tag = "oauth2",
    operation_id = "adfs_v2_authorise_get"
)]
/// The same as `/adfs/oauth2/authorize`.
pub(crate) async fn adfs_v2_authorise_get(
    state: State<ServerState>,
    kopid: Extension<KOpId>,
    client: VerifiedClientInformation,
    jar: CookieJar,
    parameters: Result<RawForm, RawFormRejection>,
) -> Response {
    adfs_authorise_get(state, kopid, client, jar, parameters).await
}

#[utoipa::path(
    post,
    path = "/adfs/oauth2/v2.0/authorize",
    responses((status = 303, description = "As for `/oauth2/authorise`")),
    security((), ("bearer_cookie" = [])),
    tag = "oauth2",
    operation_id = "adfs_v2_authorise_post"
)]
/// The same as `/adfs/oauth2/authorize`.
pub(crate) async fn adfs_v2_authorise_post(
    state: State<ServerState>,
    kopid: Extension<KOpId>,
    client: VerifiedClientInformation,
    jar: CookieJar,
    parameters: Result<RawForm, RawFormRejection>,
) -> Response {
    adfs_authorise_post(state, kopid, client, jar, parameters).await
}

/// If the application asked for a form, keep the response for [`adfs_response_get`], and send the
/// browser there. The code is then never in an address.
pub(super) fn store_form_response(
    state: &ServerState,
    jar: CookieJar,
    transaction: &AuthoriseTransaction,
    step: AuthoriseStep,
) -> Result<(CookieJar, AuthoriseStep), OperationError> {
    let AuthoriseStep::Redirect { location } = &step else {
        return Ok((jar, step));
    };
    let Some(response) = transaction.form_response(location) else {
        return Ok((jar, step));
    };
    let jar = cookies::add_authorise_response(jar, state, &response)?;
    let mut location = state.origin.clone();
    location.set_path(ADFS_FORM_RESPONSE);
    location.set_query(Some(&format!("tx={}", response.id)));
    Ok((jar, AuthoriseStep::Redirect { location }))
}

#[derive(Deserialize)]
pub(crate) struct ResponseQuery {
    tx: Uuid,
}

const SUBMIT_FORM: &str = "document.forms.hiddenform.submit();";

fn escape(text: &str) -> String {
    text.chars().fold(String::new(), |mut escaped, c| {
        match c {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            c => escaped.push(c),
        }
        escaped
    })
}

/// Outlook on Windows doesn't let the form go anywhere, and reads the fields of the one that has this
/// name.
fn form_page(response: &FormResponse) -> String {
    let fields: String = response
        .fields
        .iter()
        .map(|(name, value)| {
            format!(
                r#"<input type="hidden" name="{}" value="{}">"#,
                escape(name),
                escape(value)
            )
        })
        .collect();
    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Return to the application</title></head>
<body>
<form name="hiddenform" method="post" action="{action}">
{fields}
<button>Return to the application</button>
</form>
<script>{SUBMIT_FORM}</script>
</body>
</html>
"#,
        action = escape(response.action.as_str()),
    )
}

#[utoipa::path(
    get,
    path = "/adfs/oauth2/response",
    params(("tx" = Uuid, Query, description = "The transaction that the response is for")),
    responses(
        (status = 200, description = "A page that posts the response to the application", content_type = "text/html"),
        (status = 303, description = "To `/ui/authorise/failed?opid={opid}` if the browser has no response"),
    ),
    security(()),
    tag = "oauth2",
    operation_id = "adfs_response_get"
)]
/// The end of an authorisation request with `response_mode=form_post`. This needs the cookie that the
/// end of the transaction set, and removes it. A browser has only the last response, so another
/// tab can replace it. The page then never has that of another transaction.
pub(crate) async fn adfs_response_get(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    jar: CookieJar,
    query: Result<Query<ResponseQuery>, QueryRejection>,
) -> Response {
    let Some(response) =
        cookies::get_signed::<FormResponse>(&state, &jar, COOKIE_AUTHORISE_RESPONSE)
            .filter(|response| query.is_ok_and(|Query(query)| query.tx == response.id))
    else {
        warn!(eventid = ?kopid.eventid, "The browser has no response for an application");
        return Redirect::to(&api_authorise::failed_path(kopid.eventid)).into_response();
    };
    // The application can redirect the browser again, so this can't be only its own origin.
    let policy = format!(
        "default-src 'none'; script-src 'sha256-{}'; base-uri 'none'; form-action {}:; frame-ancestors 'none'",
        STANDARD.encode(Sha256::digest(SUBMIT_FORM)),
        response.action.scheme(),
    );
    (
        cookies::destroy_authorise_response(jar, &state),
        [(CONTENT_SECURITY_POLICY, policy)],
        Html(form_page(&response)),
    )
        .into_response()
}

#[utoipa::path(
    post,
    path = "/adfs/oauth2/token",
    responses((status = 200, description = "Ok", content_type = APPLICATION_JSON), (status = 400), (status = 401), (status = 413), (status = 422)),
    security(()),
    tag = "oauth2",
    operation_id = "adfs_token_post"
)]
/// Exchange a code or a refresh token of an OAuth2 client with ADFS compatibility.
pub(crate) async fn adfs_token_post(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let scope = form
        .iter()
        .find_map(|(name, value)| (name == "scope").then(|| value.clone()))
        .unwrap_or_default();
    let Ok(request) = parse_access_token_request(form) else {
        return (
            StatusCode::UNPROCESSABLE_ENTITY,
            "Failed to deserialize form body",
        )
            .into_response();
    };
    token_endpoint_response(
        state
            .qe_w_ref
            .handle_oauth2_adfs_token(request, scope, kopid.eventid)
            .await
            .map_err(Into::into),
    )
}

#[utoipa::path(
    post,
    path = "/adfs/oauth2/v2.0/token",
    responses((status = 200, description = "Ok", content_type = APPLICATION_JSON), (status = 400), (status = 401), (status = 413), (status = 422)),
    security(()),
    tag = "oauth2",
    operation_id = "adfs_v2_token_post"
)]
/// The same as `/adfs/oauth2/token`.
pub(crate) async fn adfs_v2_token_post(
    state: State<ServerState>,
    kopid: Extension<KOpId>,
    form: Form<Vec<(String, String)>>,
) -> Response {
    adfs_token_post(state, kopid, form).await
}

/// No request that can succeed is longer, and anybody can send one.
const MAX_BODY_LENGTH: usize = 64 * 1024;

pub(super) fn route_setup() -> Router<ServerState> {
    Router::new()
        // ⚠️  ⚠️   WARNING  ⚠️  ⚠️
        // IF YOU CHANGE THESE VALUES YOU MUST UPDATE OIDC DISCOVERY URLS
        .route(
            ADFS_OPENID_CONFIGURATION,
            get(adfs_discovery_get).options(oauth2_preflight_options),
        )
        .route(
            ADFS_OAUTH2_OPENID_CONFIGURATION,
            get(adfs_oauth2_discovery_get).options(oauth2_preflight_options),
        )
        .route(
            ADFS_V2_OPENID_CONFIGURATION,
            get(adfs_v2_discovery_get).options(oauth2_preflight_options),
        )
        .route(
            ADFS_COMMON_OPENID_CONFIGURATION,
            get(adfs_common_discovery_get).options(oauth2_preflight_options),
        )
        .route(
            ADFS_KEYS,
            get(adfs_publickey_get).options(oauth2_preflight_options),
        )
        .route(
            ADFS_TOKEN_ENDPOINT,
            post(adfs_token_post).options(oauth2_preflight_options),
        )
        .route(
            ADFS_V2_TOKEN_ENDPOINT,
            post(adfs_v2_token_post).options(oauth2_preflight_options),
        )
        .layer(from_fn(dont_cache_me))
        .layer(DefaultBodyLimit::max(MAX_BODY_LENGTH))
}

/// These need the pages of the web client.
pub(super) fn authorise_route_setup() -> Router<ServerState> {
    Router::new()
        .route(
            ADFS_AUTHORISE,
            get(adfs_authorise_get).post(adfs_authorise_post),
        )
        .route(
            ADFS_V2_AUTHORISE,
            get(adfs_v2_authorise_get).post(adfs_v2_authorise_post),
        )
        .route(ADFS_FORM_RESPONSE, get(adfs_response_get))
        .layer(from_fn(dont_cache_me))
        .layer(DefaultBodyLimit::max(MAX_BODY_LENGTH))
}

#[cfg(test)]
mod tests {
    use super::*;
    use url::Url;

    #[test]
    fn the_form_can_only_contain_text() {
        let page = form_page(&FormResponse {
            id: Uuid::new_v4(),
            action: Url::parse("ms-appx-web://Microsoft.AAD.BrokerPlugin/app?a=1&b='2'").unwrap(),
            fields: vec![(
                "state".to_string(),
                r#""><script>alert('&amp;')</script>"#.to_string(),
            )],
        });
        assert!(page.contains(
            r#"<form name="hiddenform" method="post" action="ms-appx-web://Microsoft.AAD.BrokerPlugin/app?a=1&amp;b=&#39;2&#39;">"#
        ), "{page}");
        assert!(page.contains(
            r#"<input type="hidden" name="state" value="&quot;&gt;&lt;script&gt;alert(&#39;&amp;amp;&#39;)&lt;/script&gt;">"#
        ), "{page}");
        assert_eq!(page.matches("<script>").count(), 1);
    }
}
