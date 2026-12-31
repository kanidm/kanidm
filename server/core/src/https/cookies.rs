//! Support Utilities for interacting with cookies.

use crate::https::ServerState;
use axum::{
    http::{header::SET_COOKIE, HeaderName},
    response::{AppendHeaders, IntoResponseParts},
};
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use compact_jwt::{Jws, JwsSigner};
use kanidm_proto::internal::{
    COOKIE_AUTHORISE, COOKIE_AUTHORISE_RESPONSE, COOKIE_AUTH_SESSION_ID, COOKIE_BEARER_TOKEN,
    COOKIE_LOGIN,
};
use kanidmd_lib::{
    constants::AUTH_SESSION_TIMEOUT, idm::oauth2::AUTHORISE_TRANSACTION_TIMEOUT,
    prelude::OperationError,
};
use serde::{de::DeserializeOwned, Serialize};
use time::Duration;

/// The in-progress login cookie of API clients that receive a token is only needed by `/v1/auth`.
const API_AUTH_SESSION_PATH: &str = "/v1";

/// Browsers silently ignore a cookie that is larger than this. They differ in whether the
/// attributes count, so we include them.
const COOKIE_MAX_LENGTH: usize = 4096;

/// The browser follows the redirect to the page that needs this immediately, and a code is not valid
/// for longer.
const AUTHORISE_RESPONSE_TIMEOUT: Duration = Duration::minutes(1);

/// A cookie that is only sent to the host that set it.
fn new_host_cookie<'a>(state: &'_ ServerState, ck_id: &'a str, value: String) -> Cookie<'a> {
    let mut token_cookie = Cookie::new(ck_id, value);
    token_cookie.set_secure(state.secure_cookies);
    token_cookie.set_same_site(SameSite::Lax);
    // Prevent Document.cookie accessing this. Still works with fetch.
    token_cookie.set_http_only(true);
    token_cookie.set_path("/");
    token_cookie
}

fn new_cookie<'a>(state: &'_ ServerState, ck_id: &'a str, value: String) -> Cookie<'a> {
    let mut token_cookie = new_host_cookie(state, ck_id, value);
    // We set a domain here because it allows subdomains
    // of the idm to share the cookie. If domain was incorrect
    // then webauthn won't work anyway!
    token_cookie.set_domain(state.domain.clone());
    token_cookie
}

/// Turn a cookie into its own removal. Browsers identify a cookie by name, domain and path, so
/// a removal must be built from the same constructor that set the cookie.
fn into_removal(mut cookie: Cookie<'_>) -> Cookie<'_> {
    cookie.make_removal();
    cookie
}

fn new_bearer(state: &ServerState, token: String) -> Cookie<'static> {
    new_host_cookie(state, COOKIE_BEARER_TOKEN, token)
}

/// Earlier versions set the bearer cookie for the whole domain. A browser can keep it beside the
/// host-only cookie, and send both.
fn new_domain_bearer(state: &ServerState) -> Cookie<'static> {
    new_cookie(state, COOKIE_BEARER_TOKEN, String::new())
}

fn new_api_auth_session(state: &ServerState, token: String) -> Cookie<'static> {
    let mut cookie = new_host_cookie(state, COOKIE_AUTH_SESSION_ID, token);
    cookie.set_same_site(SameSite::Strict);
    cookie.set_path(API_AUTH_SESSION_PATH);
    cookie
}

/// This is needed by both `/v1` and `/oauth2/callback`, and its prefix requires the path `/`.
fn new_login(state: &ServerState, token: String) -> Cookie<'static> {
    let mut cookie = new_host_cookie(state, COOKIE_LOGIN, token);
    cookie.set_max_age(Duration::seconds(AUTH_SESSION_TIMEOUT as i64));
    cookie
}

/// Only the web client needs this, for requests to `/v1`. It is never needed when another site
/// opens one of our addresses.
fn new_authorise(state: &ServerState, token: String) -> Cookie<'static> {
    let mut cookie = new_host_cookie(state, COOKIE_AUTHORISE, token);
    cookie.set_same_site(SameSite::Strict);
    cookie.set_max_age(Duration::seconds(AUTHORISE_TRANSACTION_TIMEOUT as i64));
    cookie
}

/// Another site can begin the request that ends with this, so it can't be strict.
fn new_authorise_response(state: &ServerState, token: String) -> Cookie<'static> {
    let mut cookie = new_host_cookie(state, COOKIE_AUTHORISE_RESPONSE, token);
    cookie.set_max_age(AUTHORISE_RESPONSE_TIMEOUT);
    cookie
}

/// Set the bearer cookie. This is the only function that sets it.
///
/// This also removes the domain-wide cookie of earlier versions. Browsers differ in which of the two
/// they send last, which is the one that we use, so the earlier session could otherwise replace the
/// new one. The removal is a separate header because a jar can only hold one cookie for each name. It
/// comes first, as a browser that treats the two as one cookie would otherwise lose the new one.
pub(crate) fn add_bearer(
    jar: CookieJar,
    state: &ServerState,
    token: String,
) -> impl IntoResponseParts {
    // The token does not need a signed cookie as it has its own signature.
    let mut cookie = new_bearer(state, token);
    // Can be permanent as the token has its own expiration time internally.
    cookie.make_permanent();
    let removal = into_removal(new_domain_bearer(state)).to_string();
    (AppendHeaders([(SET_COOKIE, removal)]), jar.add(cookie))
}

/// Set the in-progress login cookie of API clients that receive a token.
pub(crate) fn add_api_auth_session(
    jar: CookieJar,
    state: &ServerState,
    token: String,
) -> CookieJar {
    jar.add(new_api_auth_session(state, token))
}

/// Set the in-progress login cookie of a login that issues a cookie.
pub(crate) fn add_login<T: Serialize>(
    jar: CookieJar,
    state: &ServerState,
    value: &T,
) -> Result<CookieJar, OperationError> {
    sign(state, value)
        .map(|token| jar.add(new_login(state, token)))
        .ok_or(OperationError::InvalidSessionState)
}

/// Remove the in-progress login cookie of a login that issues a cookie.
pub(crate) fn destroy_login(jar: CookieJar, state: &ServerState) -> CookieJar {
    jar.add(into_removal(new_login(state, String::new())))
}

/// Store an authorisation request. This replaces an earlier one. An application chooses part of the
/// content, so this fails if a browser would ignore the cookie.
pub(crate) fn add_authorise<T: Serialize>(
    jar: CookieJar,
    state: &ServerState,
    value: &T,
) -> Result<CookieJar, OperationError> {
    sign(state, value)
        .map(|token| new_authorise(state, token))
        .ok_or(OperationError::InvalidSessionState)
        .and_then(|cookie| add_limited(jar, cookie))
}

fn add_limited(jar: CookieJar, cookie: Cookie<'static>) -> Result<CookieJar, OperationError> {
    let length = cookie.to_string().len();
    if length > COOKIE_MAX_LENGTH {
        warn!(%length, limit = %COOKIE_MAX_LENGTH, "Refusing to set a cookie that is too large");
        return Err(OperationError::ResourceLimit);
    }
    Ok(jar.add(cookie))
}

/// Remove an authorisation request that has ended.
pub(crate) fn destroy_authorise(jar: CookieJar, state: &ServerState) -> CookieJar {
    jar.add(into_removal(new_authorise(state, String::new())))
}

/// Store the response to an authorisation request until the browser posts it to the application. This
/// also fails if a browser would ignore the cookie.
pub(crate) fn add_authorise_response<T: Serialize>(
    jar: CookieJar,
    state: &ServerState,
    value: &T,
) -> Result<CookieJar, OperationError> {
    sign(state, value)
        .map(|token| new_authorise_response(state, token))
        .ok_or(OperationError::InvalidSessionState)
        .and_then(|cookie| add_limited(jar, cookie))
}

/// Remove a response that the browser is about to post.
pub(crate) fn destroy_authorise_response(jar: CookieJar, state: &ServerState) -> CookieJar {
    jar.add(into_removal(new_authorise_response(state, String::new())))
}

/// Remove every cookie that belongs to a session. The cookies are removed even if the request
/// did not include them, because some of them are not sent to every path.
///
/// This returns headers and not a [CookieJar] as some of these cookies have the same name and a
/// different domain or path, and a jar can only hold one cookie for each name.
pub(crate) fn destroy_session_cookies(
    state: &ServerState,
) -> AppendHeaders<Vec<(HeaderName, String)>> {
    AppendHeaders(
        [
            new_bearer(state, String::new()),
            new_domain_bearer(state),
            new_login(state, String::new()),
            new_authorise(state, String::new()),
            new_authorise_response(state, String::new()),
            new_api_auth_session(state, String::new()),
        ]
        .into_iter()
        .map(|cookie| (SET_COOKIE, into_removal(cookie).to_string()))
        .collect(),
    )
}

fn sign<T: Serialize>(state: &ServerState, value: &T) -> Option<String> {
    let kref = &state.jws_signer;

    let jws = Jws::into_json(value)
        .map_err(|e| {
            error!(?e);
        })
        .ok()?;

    // Get the header token ready.
    kref.sign(&jws)
        .map(|jwss| jwss.to_string())
        .map_err(|e| {
            error!(?e);
        })
        .ok()
}

pub fn make_signed<'a, T: Serialize>(
    state: &'_ ServerState,
    ck_id: &'a str,
    value: &'_ T,
) -> Option<Cookie<'a>> {
    sign(state, value).map(|token| new_cookie(state, ck_id, token))
}

pub fn get_signed<T: DeserializeOwned>(
    state: &ServerState,
    jar: &CookieJar,
    ck_id: &str,
) -> Option<T> {
    jar.get(ck_id)
        .map(|c| c.value())
        .and_then(|s| state.deserialise_from_str::<T>(s))
}
