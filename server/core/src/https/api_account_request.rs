//! Requests for an account or for a recovery email, by people who can't log in yet.
//!
//! See "Slice 4: self-service and public account pages" in the web client and HTTP API design.

use super::{
    apidocs::response_schema::ApiResponseWithout200,
    csrf::{self, CsrfSolution},
    errors::WebError,
    extractors::{DomainInfo, DomainInfoRead},
    middleware::{caching::dont_cache_me, KOpId},
    ServerState,
};
use axum::{
    extract::State,
    middleware::from_fn,
    response::{IntoResponse, Response},
    routing::post,
    Extension, Json, Router,
};
use axum_extra::extract::cookie::CookieJar;
use crypto_glue::hex;
use kanidm_proto::{constants::APPLICATION_JSON, internal::CUIntentToken};
use kanidmd_lib::prelude::*;
use serde::{Deserialize, Serialize};
use std::future::Future;
use tokio::time::{sleep_until, Instant};
use utoipa::ToSchema;

/// Every request receives its response after this time, so that the time doesn't tell whether an
/// account exists.
const RESPONSE_DEADLINE: Duration = Duration::from_millis(500);

/// Work that the client has to do before it can send a request. The nonce is also in a cookie.
#[derive(Serialize, ToSchema)]
pub(crate) struct AccountRequestChallenge {
    nonce_hex: String,
    mask_hex: String,
    /// The time of this server, which is part of the solution. It is accepted for 30 seconds.
    timestamp_hex: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct SignupRequest {
    username: String,
    display_name: String,
    email: String,
    solution: CsrfSolution,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct RecoverRequest {
    email: String,
    solution: CsrfSolution,
}

/// The account that a person is about to create.
#[derive(Serialize, ToSchema)]
pub(crate) struct SignupInfo {
    username: String,
    display_name: String,
}

fn check_enabled(enabled: bool) -> Result<(), WebError> {
    if enabled {
        Ok(())
    } else {
        info!("Refusing an account request, as this feature is disabled");
        Err(OperationError::AccessDenied.into())
    }
}

fn check_signup_enabled(domain_info: &DomainInfoRead) -> Result<(), WebError> {
    check_enabled(domain_info.allow_account_signup())
}

/// Perform the action if the solution is valid. The response is the same in every case, so that it
/// doesn't disclose whether an account exists. It doesn't tell spammers about a wrong solution.
async fn answer_alike<T>(
    state: &ServerState,
    jar: &CookieJar,
    email: &str,
    solution: &CsrfSolution,
    action: impl Future<Output = Result<T, OperationError>>,
) -> Json<()> {
    let deadline = Instant::now() + RESPONSE_DEADLINE;

    let verified = csrf::verify_parameters(
        state,
        jar,
        email.as_bytes(),
        solution,
        duration_from_epoch_now(),
    );
    if verified.is_err() {
        warn!("Ignoring an account request without a valid solution to its challenge");
    } else if let Err(err) = action.await {
        warn!(
            ?err,
            "Account request failed. The response doesn't say so, for privacy"
        );
    }

    sleep_until(deadline).await;
    Json(())
}

#[utoipa::path(
    post,
    path = "/v1/account_request/_challenge",
    responses(
        (status = 200, body=AccountRequestChallenge, content_type=APPLICATION_JSON),
        ApiResponseWithout200,
    ),
    tag = "account_request",
    operation_id = "account_request_challenge_post"
)]
/// Create a challenge for `_signup` or `_recover`, and set its cookie.
pub(crate) async fn challenge_post(
    State(state): State<ServerState>,
    DomainInfo(domain_info): DomainInfo,
    jar: CookieJar,
) -> Result<Response, WebError> {
    check_enabled(domain_info.allow_account_signup() || domain_info.allow_account_recovery())?;

    let timestamp = u64::try_from(duration_from_epoch_now().as_millis())
        .map_err(|_| OperationError::InvalidState)?;
    let (jar, csrf) =
        csrf::generate_parameters(&state, jar).map_err(|()| OperationError::CryptographyError)?;
    let challenge = AccountRequestChallenge {
        nonce_hex: csrf.nonce_hex,
        mask_hex: csrf.mask_hex,
        timestamp_hex: hex::encode(timestamp.to_be_bytes()),
    };
    Ok((jar, Json(challenge)).into_response())
}

#[utoipa::path(
    post,
    path = "/v1/account_request/_signup",
    request_body = SignupRequest,
    responses(
        (status = 200, description = "The request was received. This doesn't mean that it was accepted", content_type=APPLICATION_JSON),
        ApiResponseWithout200,
    ),
    tag = "account_request",
    operation_id = "account_request_signup_post"
)]
/// Request an account. If the details can be used, this sends an email to confirm the request.
pub(crate) async fn signup_post(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    DomainInfo(domain_info): DomainInfo,
    jar: CookieJar,
    Json(request): Json<SignupRequest>,
) -> Result<Json<()>, WebError> {
    check_signup_enabled(&domain_info)?;

    let SignupRequest {
        username,
        display_name,
        email,
        solution,
    } = request;
    let action =
        state
            .qe_w_ref
            .action_account_signup(username, display_name, email.clone(), kopid.eventid);
    Ok(answer_alike(&state, &jar, &email, &solution, action).await)
}

#[utoipa::path(
    post,
    path = "/v1/account_request/_recover",
    request_body = RecoverRequest,
    responses(
        (status = 200, description = "The request was received. This doesn't mean that the account exists", content_type=APPLICATION_JSON),
        ApiResponseWithout200,
    ),
    tag = "account_request",
    operation_id = "account_request_recover_post"
)]
/// Request a link to set new credentials. If the address belongs to an account, this sends an
/// email with the link.
pub(crate) async fn recover_post(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    DomainInfo(domain_info): DomainInfo,
    jar: CookieJar,
    Json(RecoverRequest { email, solution }): Json<RecoverRequest>,
) -> Result<Json<()>, WebError> {
    check_enabled(domain_info.allow_account_recovery())?;

    let action = state
        .qe_w_ref
        .action_account_recovery(email.clone(), kopid.eventid);
    Ok(answer_alike(&state, &jar, &email, &solution, action).await)
}

#[utoipa::path(
    post,
    path = "/v1/account_request/_verify_info",
    request_body(content = String, content_type = APPLICATION_JSON),
    responses(
        (status = 200, body=SignupInfo, content_type=APPLICATION_JSON),
        (status = 404, description = "The token is not known, or was used"),
        ApiResponseWithout200,
    ),
    tag = "account_request",
    operation_id = "account_request_verify_info_post"
)]
/// The details of an account request, for the person to confirm. The body is the token from the
/// email. This changes nothing.
pub(crate) async fn verify_info_post(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    DomainInfo(domain_info): DomainInfo,
    Json(token): Json<String>,
) -> Result<Json<SignupInfo>, WebError> {
    check_signup_enabled(&domain_info)?;

    let info = state
        .qe_r_ref
        .action_account_signup_display(token, kopid.eventid)
        .await?;
    Ok(Json(SignupInfo {
        username: info.username,
        display_name: info.display_name,
    }))
}

#[utoipa::path(
    post,
    path = "/v1/account_request/_verify",
    request_body(content = String, content_type = APPLICATION_JSON),
    responses(
        (status = 200, body=CUIntentToken, content_type=APPLICATION_JSON),
        (status = 404, description = "The token is not known, or was used"),
        ApiResponseWithout200,
    ),
    tag = "account_request",
    operation_id = "account_request_verify_post"
)]
/// Create the account. The body is the token from the email. The response has the token to set its
/// credentials with, for `/v1/credential/_exchange_intent`.
pub(crate) async fn verify_post(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    DomainInfo(domain_info): DomainInfo,
    Json(token): Json<String>,
) -> Result<Json<CUIntentToken>, WebError> {
    check_signup_enabled(&domain_info)?;

    state
        .qe_w_ref
        .action_account_signup_verify(token, kopid.eventid)
        .await
        .map(Json)
        .map_err(WebError::from)
}

pub(crate) fn route_setup() -> Router<ServerState> {
    Router::new()
        .route("/v1/account_request/_challenge", post(challenge_post))
        .route("/v1/account_request/_signup", post(signup_post))
        .route("/v1/account_request/_recover", post(recover_post))
        .route("/v1/account_request/_verify_info", post(verify_info_post))
        .route("/v1/account_request/_verify", post(verify_post))
        .layer(from_fn(dont_cache_me))
}
