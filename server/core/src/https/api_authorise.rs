//! OAuth2 sign-in and consent for browsers.
//!
//! See "Slice 3: OAuth2 sign-in and consent" in the web client and HTTP API design.

use super::{
    adfs,
    apidocs::response_schema::ApiResponseWithout200,
    cookies,
    errors::WebError,
    extractors::VerifiedClientInformation,
    middleware::{caching::dont_cache_me, KOpId},
    oauth2, ServerState,
};
use axum::{
    extract::{
        rejection::{PathRejection, QueryRejection},
        Path, Query, RawQuery, State,
    },
    http::StatusCode,
    middleware::from_fn,
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
    Extension, Json, Router,
};
use axum_extra::extract::cookie::CookieJar;
use kanidm_proto::{
    constants::{uri::OAUTH2_AUTHORISE, APPLICATION_JSON},
    internal::COOKIE_AUTHORISE,
};
use kanidmd_lib::{
    idm::oauth2::{
        AuthorisationRequest, AuthoriseStep, AuthoriseTransaction, AUTHORISE_TRANSACTION_TIMEOUT,
    },
    prelude::*,
};
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};
use utoipa::ToSchema;

/// The page of the web client that continues a transaction.
pub(super) const AUTHORISE_PATH: &str = "/ui/authorise";

/// The page of the web client for a request that can't begin.
pub(super) const AUTHORISE_FAILED_PATH: &str = "/ui/authorise/failed";

pub(super) fn failed_path(eventid: Uuid) -> String {
    format!("{AUTHORISE_FAILED_PATH}?opid={eventid}")
}

/// Transactions that issued a code after consent, or were declined, and when that was. A browser
/// could still send their cookie, for example because two requests were made at the same time.
///
/// The cookies are signed with a key that only exists in this process, so it is sufficient for
/// this to be in memory as well.
#[derive(Clone, Default)]
pub(crate) struct EndedTransactions(Arc<Mutex<BTreeMap<Uuid, u64>>>);

impl EndedTransactions {
    fn lock(&self) -> MutexGuard<'_, BTreeMap<Uuid, u64>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn contains(&self, id: Uuid) -> bool {
        self.lock().contains_key(&id)
    }

    /// End a transaction. This is false if it already has. Only one of several requests that are
    /// made at the same time can succeed.
    fn end(&self, id: Uuid, now: Duration) -> bool {
        let now = now.as_secs();
        let mut ended = self.lock();
        // The cookies of these have expired.
        ended.retain(|_, ended_at| now.saturating_sub(*ended_at) <= AUTHORISE_TRANSACTION_TIMEOUT);
        ended.insert(id, now).is_none()
    }

    /// The transaction did not end, as the request that would have ended it was refused.
    fn restore(&self, id: Uuid) {
        self.lock().remove(&id);
    }
}

/// What the user decided about.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct ConsentDecision {
    /// From the `consent` or `dynamic_consent` step of the same transaction.
    consent_token: String,
}

fn error_response(err: OperationError) -> Response {
    let status = match err {
        // Begin again from the application.
        OperationError::UI0003InvalidOauth2Resume
        // Ask for the next step, and for consent again.
        | OperationError::InvalidSessionState => StatusCode::BAD_REQUEST,
        OperationError::SessionMayNotReauth => StatusCode::FORBIDDEN,
        err => return WebError::from(err).into_response(),
    };
    (status, Json(err)).into_response()
}

/// The transaction that the address names, which must be the one that the browser has.
fn current_transaction(
    state: &ServerState,
    jar: &CookieJar,
    tx: Result<Path<Uuid>, PathRejection>,
) -> Result<AuthoriseTransaction, OperationError> {
    let transaction = cookies::get_signed::<AuthoriseTransaction>(state, jar, COOKIE_AUTHORISE);

    let reason = match (transaction, tx) {
        (None, _) => "the browser has no valid transaction",
        (_, Err(_)) => "the address does not contain a transaction",
        (Some(transaction), Ok(Path(id))) => {
            if transaction.id() != id {
                "the browser has another transaction"
            } else if !transaction.is_current(duration_from_epoch_now()) {
                "it has expired"
            } else if state.ended_transactions.contains(id) {
                "it has ended"
            } else {
                return Ok(transaction);
            }
        }
    };
    info!(%reason, "Unable to continue an authorisation request");
    Err(OperationError::UI0003InvalidOauth2Resume)
}

#[utoipa::path(
    get,
    path = "/oauth2/authorise",
    responses(
        (status = 303, description = "To the application if the request is complete, to `/ui/authorise?tx={tx}` with a transaction cookie if the user has to do something, or to `/ui/authorise/failed?opid={opid}` if the request is not valid"),
    ),
    security((), ("bearer_cookie" = [])),
    tag = "oauth2",
    operation_id = "authorise_begin_get"
)]
/// An application sends the browser here with the parameters of an OAuth2 or OpenID Connect
/// authorisation request. A request that is not valid never returns to the application.
pub(crate) async fn authorise_begin_get(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    jar: CookieJar,
    auth_req: Result<Query<AuthorisationRequest>, QueryRejection>,
    RawQuery(raw): RawQuery,
) -> Response {
    let transaction = match auth_req {
        Ok(Query(auth_req)) => {
            let (auth_req, capture) = oauth2::capture_authorisation_query(auth_req, raw.as_deref());
            Ok(
                AuthoriseTransaction::new(auth_req, duration_from_epoch_now())
                    .with_dpop_jkt(capture),
            )
        }
        Err(_) => {
            // The reason can contain the values of the parameters.
            warn!("A parameter of the authorisation request is missing or malformed");
            Err(OperationError::UI0003InvalidOauth2Resume)
        }
    };
    begin(&state, jar, client_auth_info, transaction, kopid.eventid).await
}

/// Send the browser to the first step of a request, or to an error page if there isn't one.
pub(super) async fn begin(
    state: &ServerState,
    jar: CookieJar,
    client_auth_info: ClientAuthInfo,
    transaction: Result<AuthoriseTransaction, OperationError>,
    eventid: Uuid,
) -> Response {
    let result = match transaction {
        Ok(transaction) => {
            begin_transaction(state, jar, client_auth_info, transaction, eventid).await
        }
        Err(err) => Err(err),
    };
    result.unwrap_or_else(|err| {
        warn!(?eventid, ?err, "Unable to begin an authorisation request");
        Redirect::to(&failed_path(eventid)).into_response()
    })
}

async fn begin_transaction(
    state: &ServerState,
    jar: CookieJar,
    client_auth_info: ClientAuthInfo,
    transaction: AuthoriseTransaction,
    eventid: Uuid,
) -> Result<Response, OperationError> {
    let (transaction, step) = state
        .qe_r_ref
        .handle_oauth2_transaction_begin(client_auth_info, transaction, eventid)
        .await?;
    let (jar, step) = adfs::store_form_response(state, jar, &transaction, step)?;

    match step {
        AuthoriseStep::Redirect { location } => {
            Ok((jar, Redirect::to(location.as_str())).into_response())
        }
        AuthoriseStep::Login { .. }
        | AuthoriseStep::Verify { .. }
        | AuthoriseStep::Consent { .. }
        | AuthoriseStep::DynamicConsent { .. }
        | AuthoriseStep::Denied { .. } => {
            let jar = cookies::add_authorise(jar, state, &transaction).inspect_err(|_| {
                warn!(
                    transaction = %transaction.id(),
                    "Unable to store the authorisation request. Its state, nonce and other parameters may be too long"
                );
            })?;
            let location = format!("{AUTHORISE_PATH}?tx={}", transaction.id());
            Ok((jar, Redirect::to(&location)).into_response())
        }
    }
}

#[utoipa::path(
    post,
    path = "/v1/authorise/{tx}/_next",
    params(("tx" = Uuid, Path, description = "The transaction from the address of `/ui/authorise`")),
    responses(
        (status = 200, body=AuthoriseStep, content_type=APPLICATION_JSON),
        ApiResponseWithout200,
    ),
    security((), ("bearer_cookie" = [])),
    tag = "oauth2",
    operation_id = "authorise_next_post"
)]
/// What the user has to do next to complete an authorisation request. This needs the transaction
/// cookie, and can be repeated. The error `ui0003invalidoauth2resume` means that the user has to
/// begin again from the application.
pub(crate) async fn authorise_next_post(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    jar: CookieJar,
    tx: Result<Path<Uuid>, PathRejection>,
) -> Result<(CookieJar, Json<AuthoriseStep>), Response> {
    let transaction = current_transaction(&state, &jar, tx).map_err(error_response)?;
    let step = state
        .qe_r_ref
        .handle_oauth2_transaction(client_auth_info, &transaction, kopid.eventid)
        .await
        .map_err(error_response)?;

    // A decision that was made in the meantime gives the application a code, and ends the
    // transaction. It is recorded as ended first, so this can't miss it.
    if matches!(step, AuthoriseStep::Redirect { .. })
        && state.ended_transactions.contains(transaction.id())
    {
        info!("Unable to continue an authorisation request, it has just ended");
        return Err(error_response(OperationError::UI0003InvalidOauth2Resume));
    }

    // Somebody who is denied can also log in, as another user.
    if matches!(
        step,
        AuthoriseStep::Login { .. } | AuthoriseStep::Verify { .. } | AuthoriseStep::Denied { .. }
    ) {
        if let Some(delay) = transaction.login_delay(duration_from_epoch_now()) {
            tokio::time::sleep(delay).await;
        }
    }
    let (jar, step) =
        adfs::store_form_response(&state, jar, &transaction, step).map_err(error_response)?;
    Ok((jar, Json(step)))
}

#[utoipa::path(
    post,
    path = "/v1/authorise/{tx}/_permit",
    params(("tx" = Uuid, Path, description = "The transaction from the address of `/ui/authorise`")),
    request_body = ConsentDecision,
    responses(
        (status = 200, body=AuthoriseStep, content_type=APPLICATION_JSON),
        ApiResponseWithout200,
    ),
    security(("bearer_cookie" = [])),
    tag = "oauth2",
    operation_id = "authorise_permit_post"
)]
/// Give the application access. The response is always a `redirect` step, and ends the transaction.
/// The error `invalidsessionstate` means that the user has to be asked for their consent again.
pub(crate) async fn authorise_permit_post(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    jar: CookieJar,
    tx: Result<Path<Uuid>, PathRejection>,
    Json(decision): Json<ConsentDecision>,
) -> Response {
    let action = async |transaction: &AuthoriseTransaction| {
        state
            .qe_w_ref
            .handle_oauth2_transaction_permit(
                client_auth_info,
                transaction,
                &decision.consent_token,
                kopid.eventid,
            )
            .await
    };
    end_transaction(&state, jar, tx, action).await
}

#[utoipa::path(
    post,
    path = "/v1/authorise/{tx}/_reject",
    params(("tx" = Uuid, Path, description = "The transaction from the address of `/ui/authorise`")),
    request_body = ConsentDecision,
    responses(
        (status = 200, body=AuthoriseStep, content_type=APPLICATION_JSON),
        ApiResponseWithout200,
    ),
    security(("bearer_cookie" = [])),
    tag = "oauth2",
    operation_id = "authorise_reject_post"
)]
/// Decline access. The responses and errors are those of `_permit`, but the address tells the
/// application that the user declined.
pub(crate) async fn authorise_reject_post(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    jar: CookieJar,
    tx: Result<Path<Uuid>, PathRejection>,
    Json(decision): Json<ConsentDecision>,
) -> Response {
    let action = async |transaction: &AuthoriseTransaction| {
        state
            .qe_r_ref
            .handle_oauth2_transaction_reject(
                client_auth_info,
                transaction,
                &decision.consent_token,
                kopid.eventid,
            )
            .await
    };
    end_transaction(&state, jar, tx, action).await
}

/// Perform an action that can only succeed once for each transaction.
async fn end_transaction(
    state: &ServerState,
    jar: CookieJar,
    tx: Result<Path<Uuid>, PathRejection>,
    action: impl AsyncFnOnce(&AuthoriseTransaction) -> Result<AuthoriseStep, OperationError>,
) -> Response {
    let transaction = match current_transaction(state, &jar, tx) {
        Ok(transaction) => transaction,
        Err(err) => return error_response(err),
    };

    // This comes first, so that a second request can't begin while the first is in progress. If the
    // browser disconnects during the action, it may have succeeded, so the transaction has ended.
    if !state
        .ended_transactions
        .end(transaction.id(), duration_from_epoch_now())
    {
        info!("Unable to continue an authorisation request, it has ended");
        return error_response(OperationError::UI0003InvalidOauth2Resume);
    }

    let result = action(&transaction)
        .await
        .and_then(|step| adfs::store_form_response(state, jar, &transaction, step));
    match result {
        Ok((jar, step)) => (cookies::destroy_authorise(jar, state), Json(step)).into_response(),
        Err(err) => {
            state.ended_transactions.restore(transaction.id());
            error_response(err)
        }
    }
}

/// Only a server that has the pages of the web client can serve these.
pub(crate) fn route_setup() -> Router<ServerState> {
    Router::new()
        // IF YOU CHANGE THIS VALUE YOU MUST UPDATE OAUTH2 AND OIDC DISCOVERY URLS
        .route(OAUTH2_AUTHORISE, get(authorise_begin_get))
        .route("/v1/authorise/{tx}/_next", post(authorise_next_post))
        .route("/v1/authorise/{tx}/_permit", post(authorise_permit_post))
        .route("/v1/authorise/{tx}/_reject", post(authorise_reject_post))
        .layer(from_fn(dont_cache_me))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ended_transactions() {
        let ended = EndedTransactions::default();
        let time = |seconds| Duration::from_secs(1000 + seconds);
        let (first, second) = (Uuid::new_v4(), Uuid::new_v4());

        assert!(!ended.contains(first));
        assert!(ended.end(first, time(0)));
        assert!(ended.contains(first));
        assert!(!ended.end(first, time(1)));

        // One that did not end can continue.
        assert!(ended.end(second, time(1)));
        ended.restore(second);
        assert!(!ended.contains(second));
        assert!(ended.contains(first));

        // This is kept for as long as the cookie could be valid.
        assert!(ended.end(second, time(AUTHORISE_TRANSACTION_TIMEOUT)));
        assert!(ended.contains(first));
        ended.restore(second);
        assert!(ended.end(second, time(AUTHORISE_TRANSACTION_TIMEOUT + 2)));
        assert!(!ended.contains(first));
    }
}
