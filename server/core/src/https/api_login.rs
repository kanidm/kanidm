//! Logins of the HTTP API that issue a cookie, and logins through an external provider.
//!
//! See "Slice 2: login and elevation" in the web client and HTTP API design.

use super::{cookies, middleware::KOpId, ServerState};
use crate::https::extractors::VerifiedClientInformation;
use axum::{
    extract::{rejection::QueryRejection, Query, State},
    response::{IntoResponse, Redirect, Response},
    Extension, Json,
};
use axum_extra::extract::cookie::CookieJar;
use compact_jwt::JwsCompact;
use kanidm_proto::{
    internal::COOKIE_LOGIN,
    oauth2::{
        AccessTokenIntrospectRequest, AccessTokenIntrospectResponse, AccessTokenRequest,
        AccessTokenResponse, AuthorisationRequest,
    },
    v1::{AuthIssueSession, AuthResponse, AuthState as ProtoAuthState},
};
use kanidmd_lib::{
    constants::AUTH_SESSION_TIMEOUT,
    idm::{
        authentication::{AuthCredential, AuthExternal, AuthState, AuthStep},
        event::AuthResult,
    },
    prelude::*,
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::time::Duration;
use utoipa::IntoParams;

/// The page of the web client for every failure of a login through an external provider.
pub(super) const EXTERNAL_FAILED_PATH: &str = "/ui/login/external-failed";

/// How long to wait for a request to an external provider.
const PROVIDER_TIMEOUT: Duration = Duration::from_secs(30);

/// A cookie that is too large is ignored by browsers, and the destination is stored in one.
const RETURN_TO_MAX_LENGTH: usize = 2048;

/// Where the web client continues after an external provider returned the browser. This is always
/// a path of the web client, and is validated whenever it is deserialised.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub(crate) struct ReturnTo(String);

impl Default for ReturnTo {
    fn default() -> Self {
        ReturnTo("/ui/".to_string())
    }
}

impl From<ReturnTo> for String {
    fn from(value: ReturnTo) -> Self {
        value.0
    }
}

impl TryFrom<String> for ReturnTo {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        let lowercase = value.to_ascii_lowercase();
        let path = value.split('?').next().unwrap_or_default();
        let lowercase_path = lowercase.split('?').next().unwrap_or_default();

        let is_valid = value.len() <= RETURN_TO_MAX_LENGTH
            && (path == "/ui" || path.starts_with("/ui/"))
            // No spaces or control characters. Quotes would need escaping in the cookie, which
            // could then be too large.
            && value.bytes().all(|b| b.is_ascii_graphic() && !matches!(b, b'\\' | b'#' | b'"'))
            && !["%0", "%1", "%7f", "%5c"]
                .iter()
                .any(|encoded| lowercase.contains(encoded))
            && !path.split('/').any(|segment| matches!(segment, "." | ".."))
            // An encoded dot, slash or percent sign could hide a dot segment, and the web client
            // has no path that needs one.
            && !["%2e", "%2f", "%25"]
                .iter()
                .any(|encoded| lowercase_path.contains(encoded));

        if is_valid {
            Ok(ReturnTo(value))
        } else {
            Err("invalid return destination")
        }
    }
}

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub(crate) struct LoginQuery {
    /// Where to continue after an external provider returns the browser. This is only used by
    /// `init2` with `"issue": "cookie"`. It must be `/ui` or a path below it, and may
    /// have a query. The default is `/ui/`.
    #[param(value_type = Option<String>)]
    pub(crate) return_to: Option<ReturnTo>,
    /// The `sessionid` of the login that this step belongs to. Every step after the first needs it
    /// if the login began with `"issue": "cookie"`.
    pub(crate) sessionid: Option<Uuid>,
}

/// The content of the in-progress login cookie. The browser can read this, so it must never
/// contain a credential.
#[derive(Debug, Serialize, Deserialize)]
// Other values are signed with the same key. None of them may be accepted here.
#[serde(deny_unknown_fields)]
pub(crate) struct LoginContext {
    session_id: Uuid,
    /// Seconds since the epoch.
    created_at: u64,
    return_to: ReturnTo,
}

impl LoginContext {
    fn is_current(&self, now: Duration) -> bool {
        now.as_secs()
            .checked_sub(self.created_at)
            .is_some_and(|age| age < AUTH_SESSION_TIMEOUT)
    }

    fn from_jar(state: &ServerState, jar: &CookieJar) -> Option<Self> {
        cookies::get_signed::<Self>(state, jar, COOKIE_LOGIN)
            .filter(|context| context.is_current(duration_from_epoch_now()))
    }
}

/// A login that issues a cookie. Its state is in [COOKIE_LOGIN], which `kanidm_client` and other
/// API clients never receive.
pub(crate) enum CookieLogin {
    Begin(ReturnTo),
    Continue(LoginContext),
}

impl CookieLogin {
    /// The login that the browser has in progress, if any. The step must name the same one. Tabs
    /// share the cookie, and a credential must never reach a login that began in another tab.
    pub(crate) fn from_jar(
        state: &ServerState,
        jar: &CookieJar,
        sessionid: Option<Uuid>,
    ) -> Result<Option<Self>, OperationError> {
        match (LoginContext::from_jar(state, jar), sessionid) {
            (None, None) => Ok(None),
            (Some(context), Some(sessionid)) if context.session_id == sessionid => {
                Ok(Some(CookieLogin::Continue(context)))
            }
            _ => {
                info!("The step does not belong to the login that the browser has in progress");
                Err(OperationError::InvalidSessionState)
            }
        }
    }

    pub(crate) fn session_id(&self) -> Option<Uuid> {
        match self {
            CookieLogin::Begin(_) => None,
            CookieLogin::Continue(context) => Some(context.session_id),
        }
    }

    pub(crate) fn into_response(
        self,
        state: &ServerState,
        mut jar: CookieJar,
        result: AuthResult,
    ) -> Result<Response, OperationError> {
        let AuthResult {
            sessionid,
            state: auth_state,
        } = result;

        if let CookieLogin::Begin(return_to) = self {
            let context = LoginContext {
                session_id: sessionid,
                created_at: duration_from_epoch_now().as_secs(),
                return_to,
            };
            jar = cookies::add_login(jar, state, &context)?;
        }

        let auth_state = match auth_state {
            AuthState::Choose(mechs) => ProtoAuthState::Choose(mechs),
            AuthState::Continue(allowed) => ProtoAuthState::Continue(allowed),
            AuthState::External(AuthExternal::OAuth2AuthorisationRequest {
                authorisation_url,
                request,
            }) => ProtoAuthState::External {
                location: provider_location(authorisation_url, &request)?,
            },
            AuthState::External(_) | AuthState::Success(_, AuthIssueSession::Token) => {
                error!("Impossible state in a login that issues a cookie");
                return Err(OperationError::InvalidState);
            }
            AuthState::Success(token, AuthIssueSession::Cookie) => {
                jar = cookies::destroy_login(jar, state);
                let response = AuthResponse {
                    sessionid,
                    // The browser must never be able to read the token, so it is only present in
                    // the cookie.
                    state: ProtoAuthState::Success(String::new()),
                };
                let bearer = cookies::add_bearer(jar, state, token.to_string());
                return Ok((bearer, Json(response)).into_response());
            }
            AuthState::Denied(reason) => {
                jar = cookies::destroy_login(jar, state);
                ProtoAuthState::Denied(reason)
            }
        };

        let response = AuthResponse {
            sessionid,
            state: auth_state,
        };
        Ok((jar, Json(response)).into_response())
    }
}

/// The address at which the user continues with an external provider.
pub(crate) fn provider_location(
    mut authorisation_url: Url,
    request: &AuthorisationRequest,
) -> Result<Url, OperationError> {
    // The web client navigates here, so this must not be able to run a script.
    if !matches!(authorisation_url.scheme(), "https" | "http") {
        error!(scheme = %authorisation_url.scheme(), "The authorisation endpoint of an external provider is not a web address");
        return Err(OperationError::InvalidState);
    }

    let encoded = serde_urlencoded::to_string(request).map_err(|err| {
        error!(?err, "Unable to encode request, THIS IS A BUG!!!");
        OperationError::InvalidState
    })?;

    authorisation_url.set_query(Some(&encoded));
    Ok(authorisation_url)
}

/// Make the next request from this server to an external provider, and continue the login with
/// the answer.
pub(crate) async fn provider_exchange(
    state: &ServerState,
    kopid: &KOpId,
    client_auth_info: ClientAuthInfo,
    sessionid: Uuid,
    external: AuthExternal,
) -> Result<AuthState, OperationError> {
    let auth_cred = match external {
        AuthExternal::OAuth2AuthorisationRequest { .. } => {
            error!("The user must continue with the external provider, this is not a request that the server can make");
            return Err(OperationError::InvalidState);
        }
        AuthExternal::OAuth2AccessTokenRequest {
            token_url,
            client_id,
            client_secret,
            request,
        } => submit_provider_request::<AccessTokenRequest, AccessTokenResponse>(
            &token_url,
            &client_id,
            &client_secret,
            &request,
        )
        .await
        .map(|response| AuthCredential::OAuth2AccessTokenResponse { response })?,
        AuthExternal::OAuth2AccessTokenIntrospectionRequest {
            introspection_url,
            client_id,
            client_secret,
            request,
        } => {
            submit_provider_request::<AccessTokenIntrospectRequest, AccessTokenIntrospectResponse>(
                &introspection_url,
                &client_id,
                &client_secret,
                &request,
            )
            .await
            .map(|response| AuthCredential::OAuth2AccessTokenIntrospectResponse { response })?
        }
    };

    state
        .qe_r_ref
        .handle_auth(
            Some(sessionid),
            AuthStep::Cred(auth_cred),
            kopid.eventid,
            client_auth_info,
        )
        .await
        .map(|result| result.state)
}

async fn submit_provider_request<Request: Serialize, Response: DeserializeOwned>(
    url: &Url,
    client_id: &str,
    client_secret: &str,
    request: &Request,
) -> Result<Response, OperationError> {
    // TODO: Lots of settings we need to be able to configure here,
    // but for a proof of concept defaults are okay.
    //
    // We would probably move the client into the auth server state
    // if anything.
    let client = reqwest::ClientBuilder::new()
        .timeout(PROVIDER_TIMEOUT)
        // These requests contain codes and tokens, which are only for the configured address.
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|err| {
            error!(?err, "Invalid oauth2 http client builder parameters");
            OperationError::InvalidState
        })?;

    let response = client
        .post(url.as_str())
        .basic_auth(client_id, Some(client_secret))
        .form(request)
        .send()
        .await
        .map_err(|err| {
            error!(
                ?err,
                %url,
                ?client_id,
                "Unable to submit request to external provider"
            );
            OperationError::InvalidState
        })?;

    if response.status() != reqwest::StatusCode::OK {
        error!(status = ?response.status(), %url, "Request to external provider failed");
        return Err(OperationError::InvalidState);
    }

    let body = response.bytes().await.map_err(|err| {
        error!(?err, %url, "Unable to read response of external provider");
        OperationError::InvalidState
    })?;

    serde_json::from_slice(&body).map_err(|err| {
        // The error itself can contain values of the response, such as a token.
        error!(
            category = ?err.classify(),
            line = err.line(),
            column = err.column(),
            %url,
            "Response of external provider was not valid"
        );
        OperationError::InvalidState
    })
}

/// What an external provider adds to the callback address. All of it is untrusted.
#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub(crate) struct ProviderResponse {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

#[utoipa::path(
    get,
    path = "/oauth2/callback",
    params(ProviderResponse),
    responses(
        (status = 303, description = "To the return destination of the login with a session cookie, or to `/ui/login/external-failed`"),
    ),
    tag = "auth",
    operation_id = "oauth2_callback_get"
)]
/// An external provider returns the browser here. This is a navigation from another site, so it
/// can't log in without the in-progress login cookie and the state value of the same login. Any
/// failure clears that cookie, and the login has to begin again.
pub(crate) async fn oauth2_callback_get(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    jar: CookieJar,
    provider_response: Result<Query<ProviderResponse>, QueryRejection>,
) -> Response {
    let result = complete_external_login(
        &state,
        &kopid,
        client_auth_info,
        &jar,
        provider_response.ok().map(|Query(response)| response),
    )
    .await;

    // The login has ended in every case.
    let jar = cookies::destroy_login(jar, &state);

    match result {
        Ok((token, ReturnTo(return_to))) => (
            cookies::add_bearer(jar, &state, token.to_string()),
            Redirect::to(&return_to),
        )
            .into_response(),
        Err(reason) => {
            let eventid = kopid.eventid;
            warn!(?eventid, %reason, "Login through an external provider failed");
            let location = format!("{EXTERNAL_FAILED_PATH}?opid={eventid}");
            (jar, Redirect::to(&location)).into_response()
        }
    }
}

/// Returns the new session token and where to continue, or a reason for the log.
async fn complete_external_login(
    state: &ServerState,
    kopid: &KOpId,
    client_auth_info: ClientAuthInfo,
    jar: &CookieJar,
    provider_response: Option<ProviderResponse>,
) -> Result<(Box<JwsCompact>, ReturnTo), String> {
    let LoginContext {
        session_id,
        return_to,
        ..
    } = LoginContext::from_jar(state, jar).ok_or("no login is in progress in this browser")?;

    let ProviderResponse {
        code,
        state: csrf_state,
        error,
    } = provider_response.ok_or("the response of the provider is malformed")?;

    if let Some(error) = error {
        return Err(format!("the provider returned the error {error:?}"));
    }
    let code = code.ok_or("the response of the provider has no code")?;

    let mut auth_state = state
        .qe_r_ref
        .handle_auth(
            Some(session_id),
            AuthStep::Cred(AuthCredential::OAuth2AuthorisationResponse {
                code,
                state: csrf_state,
            }),
            kopid.eventid,
            client_auth_info.clone(),
        )
        .await
        .map_err(|err| format!("{err:?}"))?
        .state;

    while let AuthState::External(external) = auth_state {
        auth_state =
            provider_exchange(state, kopid, client_auth_info.clone(), session_id, external)
                .await
                .map_err(|err| format!("{err:?}"))?;
    }

    match auth_state {
        AuthState::Success(token, AuthIssueSession::Cookie) => Ok((token, return_to)),
        AuthState::Denied(reason) => Err(reason),
        _ => Err("the login is not complete".to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn return_destination() {
        let is_valid = |value: &str| ReturnTo::try_from(value.to_string()).is_ok();

        for value in [
            "/ui",
            "/ui/",
            "/ui?tab=1",
            "/ui/people/alice%40example.com",
            "/ui/authorise?tx=4b7e6f0a-3c1d-4f5e-9a2b-8c7d6e5f4a3b",
            "/ui/people?filter=a%20b&sort=%25name",
            "/ui/a?next=https://example.com/../x%2f..",
            "/ui/..a/b..",
            "/ui/.well-known",
        ] {
            assert!(is_valid(value), "{value}");
        }

        for value in [
            "",
            "ui",
            "/",
            "/uia",
            "/UI/",
            "/v1/logout",
            "https://idm.example.com/ui/",
            "//example.com/ui/",
            "///ui/",
            "/\\example.com/ui/",
            "\\ui\\",
            " /ui/",
            "/ui/ a",
            "/ui/a\\b",
            "/ui/a%5cb",
            "/ui/?a%5Cb",
            "/ui/a\nb",
            "/ui/a%0ab",
            "/ui/a%0D%0Ab",
            "/ui/?a%00",
            "/ui/a%1fb",
            "/ui/a%7Fb",
            "/ui/a\u{7f}",
            "/ui/\u{e9}",
            "/ui/#a",
            "/ui/?a=\"b\"",
            "/ui/..",
            "/ui/../v1/logout",
            "/ui/a/../../v1/logout",
            "/ui/./a",
            "/ui/%2e%2e/v1/logout",
            "/ui/.%2E/v1/logout",
            "/ui/%2e./v1/logout",
            "/ui/..%2fv1/logout",
            "/ui/%252e%252e/v1/logout",
            "/ui/a/..?b",
        ] {
            assert!(!is_valid(value), "{value}");
        }

        let at_limit = format!("/ui/{}", "a".repeat(RETURN_TO_MAX_LENGTH - 4));
        assert!(is_valid(&at_limit));
        assert!(!is_valid(&format!("{at_limit}a")));
        assert!(is_valid(&String::from(ReturnTo::default())));
    }

    #[test]
    fn login_context() {
        let context = serde_json::json!({
            "session_id": Uuid::new_v4(),
            "created_at": 1000,
            "return_to": "/ui/a",
        });
        let parse =
            |value: &serde_json::Value| serde_json::from_value::<LoginContext>(value.clone()).ok();

        let current = parse(&context).expect("Invalid context");
        let is_current = |now| current.is_current(Duration::from_secs(now));
        assert!(!is_current(999));
        assert!(is_current(1000));
        assert!(is_current(1000 + AUTH_SESSION_TIMEOUT - 1));
        assert!(!is_current(1000 + AUTH_SESSION_TIMEOUT));

        // The destination is validated again when it is used.
        let mut invalid = context.clone();
        invalid["return_to"] = "//example.com/".into();
        assert!(parse(&invalid).is_none());

        // Other signed values are not accepted.
        let mut invalid = context;
        invalid["u"] = "alice".into();
        assert!(parse(&invalid).is_none());
        assert!(parse(&Uuid::new_v4().to_string().into()).is_none());
    }

    #[test]
    fn provider_location_scheme() {
        let request: AuthorisationRequest = serde_json::from_value(serde_json::json!({
            "response_type": "code",
            "client_id": "test",
            "redirect_uri": "https://idm.example.com/oauth2/callback",
            "scope": "openid",
        }))
        .expect("Invalid request");
        let location =
            |url: &str| provider_location(Url::parse(url).expect("Invalid address"), &request);

        let location_https = location("https://provider.example/authorise").expect("Not accepted");
        assert_eq!(location_https.path(), "/authorise");
        assert!(location_https.query().is_some());
        assert!(location("javascript:alert(1)//").is_err());
        assert!(location("data:text/html,test").is_err());
    }
}
