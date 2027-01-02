//! Endpoints that tell the web client about the site and the current session.

use super::{
    apidocs::response_schema::ApiResponseWithout200,
    errors::WebError,
    extractors::{DomainInfo, VerifiedClientInformation},
    middleware::{caching::dont_cache_me, KOpId},
    v1_domain, ServerState,
};
use axum::{extract::State, middleware::from_fn, routing::get, Extension, Json, Router};
use kanidm_proto::{
    constants::APPLICATION_JSON,
    internal::{SiteBranding, UiHint},
};
use kanidmd_lib::prelude::*;
use kanidmd_lib_bindings::session::{AuthenticatedSessionMetadata, PrivilegesActive};
use serde::Serialize;
use std::collections::BTreeSet;
use time::OffsetDateTime;
use utoipa::ToSchema;

/// What an unauthenticated visitor may know about this site.
#[derive(Serialize, ToSchema)]
pub(crate) struct SiteInfo {
    display_name: String,
    /// If true, the image is available from `/v1/site/image`.
    has_image: bool,
    signup_enabled: bool,
    recovery_enabled: bool,
    /// If true, people can sign in with an email address of their account.
    email_login_enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = SiteBranding, required = false)]
    branding: Option<SiteBranding>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(tag = "state", rename_all = "snake_case")]
pub(crate) enum SessionInfo {
    Authenticated {
        /// The id of this session among the login sessions of the account.
        session_id: Uuid,
        uuid: Uuid,
        spn: String,
        display_name: String,
        ui_hints: BTreeSet<UiHint>,
        /// `null` if the session has no expiry.
        #[serde(with = "time::serde::rfc3339::option")]
        expires_at: Option<OffsetDateTime>,
        privilege: SessionPrivilege,
    },
    /// The request had no session, or one that this server does not recognise.
    Anonymous,
    /// The session has expired or was revoked.
    Expired,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(tag = "state", rename_all = "snake_case")]
pub(crate) enum SessionPrivilege {
    Active {
        #[serde(with = "time::serde::rfc3339")]
        expires_at: OffsetDateTime,
    },
    ReauthRequired,
    ReadOnly,
}

impl From<PrivilegesActive> for SessionPrivilege {
    fn from(privileges: PrivilegesActive) -> Self {
        match privileges {
            PrivilegesActive::True { expiry } => SessionPrivilege::Active { expires_at: expiry },
            PrivilegesActive::ReauthRequired => SessionPrivilege::ReauthRequired,
            PrivilegesActive::False => SessionPrivilege::ReadOnly,
        }
    }
}

impl From<&AuthenticatedSessionMetadata> for SessionInfo {
    fn from(session: &AuthenticatedSessionMetadata) -> Self {
        SessionInfo::Authenticated {
            session_id: session.session_id,
            uuid: session.uuid,
            spn: session.spn.clone(),
            display_name: session.displayname.clone(),
            ui_hints: session.ui_hints.clone(),
            expires_at: session.expiry,
            privilege: session.privileges.into(),
        }
    }
}

#[utoipa::path(
    get,
    path = "/v1/site",
    responses(
        (status = 200, body=SiteInfo, content_type=APPLICATION_JSON),
    ),
    tag = "site",
    operation_id = "site_get"
)]
/// Public information about this site that is needed to display a login page.
pub(crate) async fn site_get(DomainInfo(domain_info): DomainInfo) -> Json<SiteInfo> {
    Json(SiteInfo {
        display_name: domain_info.display_name().to_string(),
        has_image: domain_info.has_custom_image(),
        signup_enabled: domain_info.allow_account_signup(),
        recovery_enabled: domain_info.allow_account_recovery(),
        email_login_enabled: domain_info.allow_email_login(),
        branding: domain_info.branding().site(),
    })
}

#[utoipa::path(
    get,
    path = "/v1/session",
    responses(
        (status = 200, body=SessionInfo, content_type=APPLICATION_JSON),
        ApiResponseWithout200,
    ),
    security((), ("token_jwt" = []), ("bearer_cookie" = [])),
    tag = "auth",
    operation_id = "session_get"
)]
/// The state of the current interactive session. A missing or expired session is a normal
/// response and not an error. API tokens are not interactive sessions, and are not authorised.
pub(crate) async fn session_get(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
) -> Result<Json<SessionInfo>, WebError> {
    // The session metadata only proves that we issued the token. This checks that the account
    // and its session are still valid, and must come first.
    let session_valid = state
        .qe_r_ref
        .handle_auth_valid(client_auth_info.clone(), kopid.eventid)
        .await;

    match session_valid {
        Ok(()) => client_auth_info
            .pre_validated_session_metadata()
            .map(|session| Json(session.into()))
            .map_err(WebError::from),
        Err(OperationError::NotAuthenticated) => Ok(Json(SessionInfo::Anonymous)),
        Err(OperationError::SessionExpired) => Ok(Json(SessionInfo::Expired)),
        Err(err) => Err(WebError::from(err)),
    }
}

pub(crate) fn route_setup() -> Router<ServerState> {
    Router::new()
        .route("/v1/site", get(site_get))
        .route("/v1/site/image", get(v1_domain::image_get))
        .route("/v1/session", get(session_get))
        .layer(from_fn(dont_cache_me))
}
