//! Authorisation requests that a browser completes in several steps, through the HTTP API.
//!
//! See "Slice 3: OAuth2 sign-in and consent" in the web client and HTTP API design.

use super::{
    is_dynamic, AuthorisationRequest, AuthorisationRequestContext, AuthoriseReject,
    AuthoriseResponse, ConsentToken, DynamicClient, Oauth2Error, Oauth2RS, Oauth2RSInner,
    ResponseMode, SupportedResponseMode,
};
use crate::{
    idm::{
        authentication::ClientAuthInfo,
        server::{
            IdmServerProxyReadTransaction, IdmServerProxyWriteTransaction, IdmServerTransaction,
        },
    },
    prelude::*,
};
use compact_jwt::JweCompact;
use kanidm_proto::{
    constants::OAUTH2_SCOPE_EMAIL,
    oauth2::{AuthorisationRequestOidc, Prompt},
};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, str::FromStr, time::Duration};
use url::Url;
use utoipa::ToSchema;

/// How long the user has to complete an authorisation request, in seconds.
pub const AUTHORISE_TRANSACTION_TIMEOUT: u64 = 15 * 60;

/// A browser that opens an address with one of these can run a script in our origin, or show
/// content that is not from the application. No application needs to be returned to them. Schemes
/// that an application registers for itself are not affected.
const REFUSED_REDIRECT_SCHEMES: [&str; 8] = [
    "javascript",
    "vbscript",
    "data",
    "blob",
    "filesystem",
    "about",
    "view-source",
    "file",
];

/// A stored authorisation request. The caller must keep this so that the browser can't change it.
///
/// This does not have a debug format, as the request contains values that don't belong in a log.
#[derive(Clone, Serialize, Deserialize)]
// Other values can be signed with the same key. None of them may be accepted here.
#[serde(deny_unknown_fields)]
pub struct AuthoriseTransaction {
    id: Uuid,
    /// Seconds since the epoch.
    created_at: u64,
    request: AuthorisationRequest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    dpop_jkt: Option<kanidm_proto::oauth2::DpopJktCapture>,
    /// The request came from the ADFS endpoints, which have other checks.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    adfs: bool,
}

/// The account that a step was decided for. The session of the browser can change at any time, so
/// the client can't find out by asking for it separately.
#[derive(Serialize, ToSchema)]
pub struct AuthoriseAccount {
    uuid: Uuid,
    spn: String,
}

impl TryFrom<Option<&Identity>> for AuthoriseAccount {
    type Error = OperationError;

    fn try_from(ident: Option<&Identity>) -> Result<Self, Self::Error> {
        ident
            .and_then(|ident| ident.get_user_entry())
            .and_then(|entry| {
                Some(AuthoriseAccount {
                    uuid: entry.get_uuid(),
                    spn: entry.get_ava_single_proto_string(Attribute::Spn)?,
                })
            })
            .ok_or(OperationError::InvalidState)
    }
}

/// What the user has to do next to complete an authorisation request.
#[derive(Serialize, ToSchema)]
#[serde(tag = "step", rename_all = "snake_case")]
pub enum AuthoriseStep {
    /// Log in, even if there is already a session.
    Login {
        client_name: String,
        /// The username to begin with, if one is known.
        login_hint: Option<String>,
    },
    /// Confirm the credentials of the current session.
    Verify {
        client_name: String,
        account: AuthoriseAccount,
    },
    /// Decide whether the application may have access.
    Consent {
        client_name: String,
        account: AuthoriseAccount,
        scopes: BTreeSet<String>,
        pii_scopes: BTreeSet<String>,
        /// The address that the application will receive, if it asked for one and there is one.
        email: Option<String>,
        /// The only resources that the access token will be for, if the application asked for any.
        resources: BTreeSet<String>,
        consent_token: String,
    },
    /// Explicit consent for a self-registered application. Only service_name is administrator supplied.
    DynamicConsent {
        service_name: String,
        unverified_label: Option<String>,
        registration: Uuid,
        account: AuthoriseAccount,
        scopes: BTreeSet<String>,
        pii_scopes: BTreeSet<String>,
        background_access: bool,
        /// The only resources that the access token will be for, if the application asked for any.
        resources: BTreeSet<String>,
        consent_token: String,
    },
    /// Return to the application. This is the only address that may be opened.
    Redirect {
        #[schema(value_type = String)]
        location: Url,
    },
    /// The user may not use this application.
    Denied {
        client_name: String,
        account: AuthoriseAccount,
    },
}

/// These are in JSON, as the cookie contains it. They leave room for the rest of the code, whose length
/// also depends on the scopes.
const FORM_STATE_MAX_LENGTH: usize = 1024;
const FORM_NONCE_MAX_LENGTH: usize = 256;

/// Whether a response in a form would fit in a cookie, and arrive without changes. It is better to
/// refuse this at the start than once the user has consented.
fn fits_in_form(request: &AuthorisationRequest) -> bool {
    let is_short = |value: &str, max_length| {
        serde_json::to_string(value).is_ok_and(|json| json.len() <= max_length)
    };
    let state = request.state.as_deref().unwrap_or_default();
    let nonce = request.nonce.as_deref().unwrap_or_default();
    // RFC 6749 appendix A.5 has no control characters, and a form would change some of them.
    !state.contains(char::is_control)
        && is_short(state, FORM_STATE_MAX_LENGTH)
        && is_short(nonce, FORM_NONCE_MAX_LENGTH)
}

/// A response to an authorisation request that isn't in the address.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FormResponse {
    /// The transaction that this is for.
    pub id: Uuid,
    pub action: Url,
    pub fields: Vec<(String, String)>,
}

fn is_refused_scheme(url: &Url) -> bool {
    REFUSED_REDIRECT_SCHEMES.contains(&url.scheme())
}

fn redirect(location: Url) -> Result<AuthoriseStep, OperationError> {
    if is_refused_scheme(&location) {
        error!(scheme = %location.scheme(), "Refusing to redirect to an address of this type");
        Err(OperationError::InvalidState)
    } else {
        Ok(AuthoriseStep::Redirect { location })
    }
}

impl AuthoriseTransaction {
    pub fn new(request: AuthorisationRequest, ct: Duration) -> Self {
        // Keep only what is used, as the space for this is limited.
        let AuthorisationRequest {
            response_type,
            response_mode,
            client_id,
            state,
            pkce_request,
            redirect_uri,
            scope,
            nonce,
            oidc_ext: AuthorisationRequestOidc { login_hint, .. },
            max_age,
            prompt,
            ui_locales: _,
            mut unknown_keys,
        } = request;
        // Policy validates the target before the transaction is stored for authentication or consent.
        unknown_keys.retain(|name, _| name == "resource");
        if let Some(serde_json::Value::Array(resources)) = unknown_keys.get_mut("resource") {
            let mut seen = BTreeSet::new();
            resources.retain(|resource| {
                resource
                    .as_str()
                    .is_none_or(|resource| seen.insert(resource.to_string()))
            });
        }

        AuthoriseTransaction {
            id: Uuid::new_v4(),
            created_at: ct.as_secs(),
            dpop_jkt: None,
            adfs: false,
            request: AuthorisationRequest {
                response_type,
                response_mode,
                client_id,
                state,
                pkce_request,
                redirect_uri,
                scope,
                nonce,
                oidc_ext: AuthorisationRequestOidc {
                    login_hint,
                    ..Default::default()
                },
                max_age,
                prompt,
                ui_locales: Default::default(),
                unknown_keys,
            },
        }
    }

    /// Read the parameters of a request to the ADFS endpoints, which are not decoded. The error
    /// never contains their values.
    pub fn from_adfs(parameters: &str, ct: Duration) -> Result<Self, OperationError> {
        super::adfs::authorisation_request(parameters)
            .map(|request| AuthoriseTransaction {
                adfs: true,
                ..Self::new(request, ct)
            })
            .map_err(|err| {
                warn!(%err, "The ADFS authorisation request is not valid");
                OperationError::UI0003InvalidOauth2Resume
            })
    }

    pub fn with_dpop_jkt(mut self, capture: kanidm_proto::oauth2::DpopJktCapture) -> Self {
        self.dpop_jkt = Some(capture);
        self
    }

    /// This identifies the transaction. It is not a secret, and does not grant anything.
    pub fn id(&self) -> Uuid {
        self.id
    }

    pub fn client_id(&self) -> &str {
        &self.request.client_id
    }

    pub fn is_current(&self, ct: Duration) -> bool {
        ct.as_secs()
            .checked_sub(self.created_at)
            .is_some_and(|age| age < AUTHORISE_TRANSACTION_TIMEOUT)
    }

    /// How long to wait before asking the user to log in or verify.
    ///
    /// Sessions only record the second in which the credentials were verified. A login in the same
    /// second as the request could be an earlier one, so [Self::is_fresh] refuses it. The user must
    /// therefore not begin until that second has passed, or a fast login would have to be repeated.
    pub fn login_delay(&self, ct: Duration) -> Option<Duration> {
        (self.requested_max_age() == Some(0))
            .then(|| Duration::from_secs(self.created_at.saturating_add(1)))
            .and_then(|next_second| next_second.checked_sub(ct))
            .filter(|delay| !delay.is_zero())
    }

    /// OIDC Core 1.0 §3.1.2.1 - `prompt=login` is the same as a maximum age of zero.
    fn requested_max_age(&self) -> Option<i64> {
        if self.request.prompt.contains(&Prompt::Login) {
            Some(0)
        } else {
            self.request
                .max_age
                .map(|max_age| max_age.clamp(0, OAUTH2_OIDC_MAX_AGE_CLAMP))
        }
    }

    /// If the application requires a recent login, were the credentials of this session verified
    /// recently enough before the request, or at any time after it?
    ///
    /// Only the time of the verification is evidence. That the user returned from the login page
    /// is not.
    fn is_fresh(&self, ident: &Identity, has_certificate: bool) -> bool {
        let Some(max_age) = self.requested_max_age() else {
            return true;
        };
        let Ok(created_at) = i64::try_from(self.created_at) else {
            return false;
        };

        ident
            .last_verified_at()
            // Both are whole seconds. The second itself is excluded, as the login could have been
            // earlier in it.
            .map(|verified_at| verified_at.unix_timestamp())
            // A certificate always has the current time, without the user doing anything. It must
            // not appear to be a login after the request.
            .map(|verified_at| {
                if has_certificate {
                    verified_at.min(created_at)
                } else {
                    verified_at
                }
            })
            .is_some_and(|verified_at| verified_at > created_at.saturating_sub(max_age))
    }

    /// `prompt=none` - the user must not see a page.
    fn is_silent(&self) -> bool {
        self.request.prompt.contains(&Prompt::None)
    }

    /// Return to the application without access. The address must already have been checked.
    fn reject(
        &self,
        error: Oauth2Error,
        issuer: Option<Url>,
    ) -> Result<AuthoriseStep, OperationError> {
        let response_mode = match self.request.get_response_mode() {
            Some(ResponseMode::Fragment) => SupportedResponseMode::Fragment,
            _ => SupportedResponseMode::Query,
        };
        redirect(
            AuthoriseReject {
                issuer,
                redirect_uri: self.request.redirect_uri.clone(),
                state: self.request.state.clone(),
                error,
                response_mode,
            }
            .build_redirect_uri(),
        )
    }

    /// What the browser has to post to the application, if that asked for a form. `location` is the
    /// address from the [`AuthoriseStep::Redirect`] of this transaction, which has the parameters of
    /// the response after those of the registered address. The standard endpoints don't support this.
    pub fn form_response(&self, location: &Url) -> Option<FormResponse> {
        (self.adfs && self.request.response_mode == Some(ResponseMode::FormPost)).then(|| {
            let mut action = self.request.redirect_uri.clone();
            action.set_fragment(None);
            let fields = location
                .query_pairs()
                .skip(action.query_pairs().count())
                .map(|(name, value)| (name.into_owned(), value.into_owned()))
                .collect();
            FormResponse {
                id: self.id,
                action,
                fields,
            }
        })
    }

    /// Checks that apply before the client and the user are known.
    fn check_request(&self) -> Result<(), OperationError> {
        if is_refused_scheme(&self.request.redirect_uri) {
            warn!(
                transaction = %self.id,
                scheme = %self.request.redirect_uri.scheme(),
                "Invalid OAuth2 redirect_uri, an address of this type is never allowed"
            );
            return Err(OperationError::UI0003InvalidOauth2Resume);
        }

        // These clients ask for scopes that we don't have, or for none.
        if self.adfs {
            if self.request.response_mode == Some(ResponseMode::FormPost)
                && !fits_in_form(&self.request)
            {
                warn!(transaction = %self.id, "Invalid OAuth2 request, a form can't have its state or nonce");
                return Err(OperationError::UI0003InvalidOauth2Resume);
            }
            return Ok(());
        }

        // These are otherwise only checked once the user has logged in.
        if self.request.scope.is_empty() {
            warn!(transaction = %self.id, "Invalid OAuth2 request, it has no scopes");
            return Err(OperationError::UI0003InvalidOauth2Resume);
        }
        super::validate_scopes(&self.request.scope)
            .map_err(|_| OperationError::UI0003InvalidOauth2Resume)
    }
}

impl Oauth2RSInner {
    /// Check that a decision is valid at this time, and belongs to this transaction. The client can
    /// have been changed or replaced since the user was asked.
    ///
    /// If only the consent token is not valid, the error is always the same, after which the user can
    /// be asked for their consent again.
    fn check_transaction_decision(
        &self,
        consent_token: &str,
        transaction: &AuthoriseTransaction,
        ct: Duration,
    ) -> Result<(ConsentToken, &Oauth2RS), OperationError> {
        transaction.check_request()?;
        let client = self.rs_for_authorisation(transaction.client_id(), transaction.adfs);
        let o2rs = client.ok_or_else(|| {
            warn!(
                client_id = %transaction.client_id(),
                "The OAuth2 client was removed after the user was asked for their consent"
            );
            OperationError::UI0003InvalidOauth2Resume
        })?;
        if transaction.adfs {
            o2rs.check_adfs_authorisation_request(&transaction.request)
        } else {
            o2rs.check_authorisation_request(&transaction.request, None)
        }
        .map_err(|_| OperationError::UI0003InvalidOauth2Resume)?;

        let consent_req: Option<ConsentToken> = JweCompact::from_str(consent_token)
            .ok()
            .and_then(|jwe| self.consent_key.decipher(&jwe).ok())
            .and_then(|jwe| jwe.from_json().ok());

        match consent_req {
            Some(consent_req)
                if consent_req.transaction == Some(transaction.id)
                    && consent_req.client_uuid == o2rs.uuid
                    && consent_req.expiry > ct.as_secs() =>
            {
                Ok((consent_req, o2rs))
            }
            Some(_) => {
                security_info!(
                    "Consent token has expired, or is of another transaction or application"
                );
                Err(OperationError::InvalidSessionState)
            }
            None => {
                security_info!("Consent token is not valid");
                Err(OperationError::InvalidSessionState)
            }
        }
    }
}

impl IdmServerProxyReadTransaction<'_> {
    /// After a successful initial check, retain capture only where the verified
    /// registration requires it. Ignored extensions must not enlarge historical
    /// browser cookies. Call in the same read transaction, before signing.
    pub fn normalise_oauth2_transaction_capture(
        &mut self,
        mut transaction: AuthoriseTransaction,
        ct: Duration,
    ) -> Result<AuthoriseTransaction, OperationError> {
        let retain = if is_dynamic(transaction.client_id()) {
            DynamicClient::start(&mut self.qs_read, transaction.client_id(), ct)?
                .ok_or(OperationError::UI0003InvalidOauth2Resume)?
                .requires_capture()
        } else {
            false
        };
        if !retain {
            transaction.dpop_jkt = None;
        }
        Ok(transaction)
    }

    /// Decide what the user has to do next. This has no effect on the transaction, so it can be
    /// repeated. It issues a code if nothing remains to be done.
    ///
    /// [OperationError::UI0003InvalidOauth2Resume] means that the request is not valid. It must
    /// never cause a redirect to the application.
    #[instrument(level = "debug", skip_all)]
    pub fn check_oauth2_transaction(
        &mut self,
        client_auth_info: ClientAuthInfo,
        transaction: &AuthoriseTransaction,
        ct: Duration,
    ) -> Result<AuthoriseStep, OperationError> {
        let has_certificate = client_auth_info.client_cert.is_some();
        let ident = match self.validate_client_auth_info_to_ident(client_auth_info, ct) {
            Ok(ident) => Some(ident),
            Err(OperationError::NotAuthenticated | OperationError::SessionExpired) => None,
            Err(err) => return Err(err),
        };
        self.check_oauth2_transaction_ident(ident.as_ref(), has_certificate, transaction, ct)
    }

    pub(super) fn check_oauth2_transaction_ident(
        &mut self,
        maybe_ident: Option<&Identity>,
        has_certificate: bool,
        transaction: &AuthoriseTransaction,
        ct: Duration,
    ) -> Result<AuthoriseStep, OperationError> {
        transaction.check_request()?;

        // Where the session is not fresh, the usual check applies. Its limit is later than ours, so
        // it can't be fresh there either.
        let mut auth_req_ctx =
            if maybe_ident.is_some_and(|ident| transaction.is_fresh(ident, has_certificate)) {
                AuthorisationRequestContext::resumed_session()
            } else {
                AuthorisationRequestContext::default()
            };
        auth_req_ctx.adfs = transaction.adfs;

        // Check the start window at the time of the signed request. Each step still reads the
        // current policy and checks the registration signature and key again.
        let dynamic = if is_dynamic(transaction.client_id()) {
            Some(
                DynamicClient::start(
                    &mut self.qs_read,
                    transaction.client_id(),
                    Duration::from_secs(transaction.created_at),
                )?
                .ok_or(OperationError::UI0003InvalidOauth2Resume)?
                .capture(transaction.dpop_jkt.as_ref())
                .map_err(|_| OperationError::UI0003InvalidOauth2Resume)?,
            )
        } else {
            None
        };

        let response = self.check_oauth2_authorisation_inner(
            maybe_ident,
            &transaction.request,
            &auth_req_ctx,
            Some(transaction.id),
            ct,
            dynamic.as_ref(),
        );

        // Silent errors assembled here must identify the same verified parent as consent.
        let resource_server = || {
            match &dynamic {
                Some(client) => self.oauth2rs.inner.rs_from_uuid(&client.resource_server()),
                None => self
                    .oauth2rs
                    .inner
                    .rs_for_authorisation(transaction.client_id(), transaction.adfs),
            }
            .ok_or(OperationError::InvalidState)
        };
        let mut reject = |error| {
            let o2rs = resource_server()?;
            let issuer = if dynamic.is_some() {
                o2rs.response_issuer()
            } else if transaction.adfs {
                None
            } else {
                o2rs.manual_response_issuer(&mut self.qs_read)
            };
            transaction.reject(error, issuer)
        };

        match response {
            Ok(AuthoriseResponse::Permitted(success)) => redirect(success.build_redirect_uri()),
            Ok(AuthoriseResponse::Reject(rejection)) => redirect(rejection.build_redirect_uri()),
            Ok(AuthoriseResponse::ConsentRequested {
                client_name,
                scopes,
                pii_scopes,
                resources,
                consent_token,
            }) => Ok(AuthoriseStep::Consent {
                client_name,
                account: maybe_ident.try_into()?,
                // The scopes decide this when claims are issued. The PII scopes don't have it if
                // the request was not for OpenID Connect.
                email: maybe_ident
                    .filter(|_| scopes.contains(OAUTH2_SCOPE_EMAIL))
                    .and_then(|ident| ident.get_user_entry())
                    .and_then(|entry| {
                        entry
                            .get_ava_mail_primary(Attribute::Mail)
                            .map(str::to_string)
                    }),
                scopes,
                pii_scopes,
                resources,
                consent_token,
            }),
            Ok(AuthoriseResponse::DynamicConsentRequested {
                service_name,
                unverified_label,
                registration,
                account: _,
                scopes,
                pii_scopes,
                background_access,
                resources,
                consent_token,
            }) => Ok(AuthoriseStep::DynamicConsent {
                service_name,
                unverified_label,
                registration,
                account: maybe_ident.try_into()?,
                scopes,
                pii_scopes,
                background_access,
                resources,
                consent_token,
            }),
            Ok(AuthoriseResponse::AuthenticationRequired {
                client_name,
                login_hint,
            }) => Ok(AuthoriseStep::Login {
                client_name,
                login_hint,
            }),
            Ok(AuthoriseResponse::ReauthenticationRequired { .. }) if transaction.is_silent() => {
                reject(Oauth2Error::LoginRequired)
            }
            Ok(AuthoriseResponse::ReauthenticationRequired { client_name }) => {
                Self::new_login_step(maybe_ident, has_certificate, client_name)
            }
            Err(Oauth2Error::AccessDenied) if transaction.is_silent() => {
                reject(Oauth2Error::AccessDenied)
            }
            Err(Oauth2Error::AccessDenied) => {
                let o2rs = resource_server()?;
                Ok(AuthoriseStep::Denied {
                    client_name: o2rs.displayname.clone(),
                    account: maybe_ident.try_into()?,
                })
            }
            Err(Oauth2Error::ServerError(err)) => Err(err),
            Err(Oauth2Error::TemporarilyUnavailable) => Err(OperationError::TemporarilyUnavailable),
            Err(err) => {
                warn!(
                    transaction = %transaction.id,
                    %err,
                    "Unable to authorise, the request is not valid"
                );
                Err(OperationError::UI0003InvalidOauth2Resume)
            }
        }
    }

    /// How does this user log in again? A session that can't be verified has to be replaced.
    fn new_login_step(
        maybe_ident: Option<&Identity>,
        has_certificate: bool,
        client_name: String,
    ) -> Result<AuthoriseStep, OperationError> {
        let ident = maybe_ident.ok_or(OperationError::InvalidState)?;

        if ident.get_uuid() == UUID_ANONYMOUS {
            // Logging in again would not help.
            Ok(AuthoriseStep::Denied {
                client_name,
                account: maybe_ident.try_into()?,
            })
        } else if has_certificate {
            // The certificate has precedence over any other login, so there is nothing that the
            // user could do.
            security_info!("A client certificate can't satisfy a request for a new login");
            Err(OperationError::SessionMayNotReauth)
        } else if ident
            .get_session()
            .is_some_and(|session| matches!(session.scope, SessionScope::PrivilegeCapable))
        {
            Ok(AuthoriseStep::Verify {
                client_name,
                account: maybe_ident.try_into()?,
            })
        } else {
            // Reauthentication refuses every other session. These are from an external provider,
            // always have privileges, are API tokens, or are not recorded yet.
            let login_hint = ident.get_user_entry().and_then(|entry| {
                entry
                    .get_ava_single_iname(Attribute::Name)
                    .map(str::to_string)
            });
            Ok(AuthoriseStep::Login {
                client_name,
                login_hint,
            })
        }
    }

    /// The user declines. The caller must ensure that this ends the transaction.
    #[instrument(level = "debug", skip_all)]
    pub fn check_oauth2_transaction_reject(
        &mut self,
        client_auth_info: ClientAuthInfo,
        transaction: &AuthoriseTransaction,
        consent_token: &str,
        ct: Duration,
    ) -> Result<AuthoriseStep, OperationError> {
        let ident = self.validate_client_auth_info_to_ident(client_auth_info, ct)?;
        self.check_oauth2_transaction_reject_ident(&ident, transaction, consent_token, ct)
    }

    fn check_oauth2_transaction_reject_ident(
        &mut self,
        ident: &Identity,
        transaction: &AuthoriseTransaction,
        consent_token: &str,
        ct: Duration,
    ) -> Result<AuthoriseStep, OperationError> {
        if is_dynamic(transaction.client_id()) {
            transaction.check_request()?;
            self.check_oauth2_dynamic_reject_inner(ident, consent_token, Some(transaction), ct)
                .map_err(|err| match err {
                    OperationError::InvalidRequestState => {
                        OperationError::UI0003InvalidOauth2Resume
                    }
                    err => err,
                })
        } else {
            self.oauth2rs
                .inner
                .check_transaction_decision(consent_token, transaction, ct)?;
            self.check_oauth2_authorise_reject_inner(ident, consent_token, Some(transaction.id), ct)
        }
        .and_then(|rejection| redirect(rejection.build_redirect_uri()))
    }
}

impl IdmServerProxyWriteTransaction<'_> {
    /// The user consents, which is recorded, and a code is issued. The caller must ensure that this
    /// ends the transaction.
    #[instrument(level = "debug", skip_all)]
    pub fn check_oauth2_transaction_permit(
        &mut self,
        client_auth_info: ClientAuthInfo,
        transaction: &AuthoriseTransaction,
        consent_token: &str,
        ct: Duration,
    ) -> Result<AuthoriseStep, OperationError> {
        let has_certificate = client_auth_info.client_cert.is_some();
        let ident = self.validate_client_auth_info_to_ident(client_auth_info, ct)?;
        self.check_oauth2_transaction_permit_ident(
            &ident,
            has_certificate,
            transaction,
            consent_token,
            ct,
        )
    }

    pub(super) fn check_oauth2_transaction_permit_ident(
        &mut self,
        ident: &Identity,
        has_certificate: bool,
        transaction: &AuthoriseTransaction,
        consent_token: &str,
        ct: Duration,
    ) -> Result<AuthoriseStep, OperationError> {
        // These come before the consent is recorded.
        // Verifying a session does not change its ID, so the consent token alone does not show that
        // this is still the verified one.
        if !transaction.is_fresh(ident, has_certificate) {
            security_info!("The session is not the one that was verified for this transaction");
            return Err(OperationError::InvalidSessionState);
        }

        // Dynamic grants use the registration's scope ceiling and current eligibility. They
        // never inherit supplemental scopes or update the manual client's consent map.
        if is_dynamic(transaction.client_id()) {
            transaction.check_request()?;
            return self
                .check_oauth2_dynamic_permit_inner(ident, consent_token, Some(transaction), ct)
                .map_err(|err| match err {
                    OperationError::InvalidRequestState => {
                        OperationError::UI0003InvalidOauth2Resume
                    }
                    OperationError::AccessDenied => OperationError::InvalidSessionState,
                    err => err,
                })
                .and_then(|success| redirect(success.build_redirect_uri()));
        }

        let (consent_req, o2rs) =
            self.oauth2rs
                .inner
                .check_transaction_decision(consent_token, transaction, ct)?;

        // The consent token is valid for several minutes, in which the access of the user or the
        // resource could have been changed or removed.
        let granted_scopes = if transaction.adfs {
            o2rs.adfs_scopes(ident, &transaction.request.scope)
        } else {
            super::process_requested_scopes_for_identity(
                o2rs,
                ident,
                Some(&transaction.request.scope),
            )
            .map(|(_, granted_scopes)| granted_scopes)
        };
        let has_same_access = granted_scopes.is_ok_and(|scopes| scopes == consent_req.scopes);
        let has_same_resource = if transaction.adfs {
            o2rs.permits_adfs_resource(consent_req.resource.as_ref())
        } else {
            o2rs.permits_resource(consent_req.resource.as_ref())
        };
        if !has_same_access || !has_same_resource {
            security_info!("The access of the user has changed since they were asked for consent");
            return Err(OperationError::InvalidSessionState);
        }

        self.check_oauth2_authorise_permit_inner(ident, consent_token, Some(transaction.id), ct)
            .and_then(|success| redirect(success.build_redirect_uri()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        idm::{
            account::Account,
            accountpolicy::ResolvedAccountPolicy,
            oauth2::{
                tests::{auth_req_with_prompt, setup_oauth2_resource_server_basic},
                PkceS256Secret,
            },
        },
        value::{AuthType, Session, SessionState},
    };
    use kanidm_proto::{
        internal::UserAuthToken,
        oauth2::{PkceRequest, ResponseType},
    };
    use time::OffsetDateTime;

    /// The time of each request, in seconds.
    const NOW: u64 = 6000;

    fn seconds(seconds: u64) -> Duration {
        Duration::from_secs(seconds)
    }

    fn request(prompt: &[Prompt], max_age: Option<i64>) -> AuthorisationRequest {
        AuthorisationRequest {
            max_age,
            ..auth_req_with_prompt(PkceS256Secret::default().to_request(), prompt.to_vec())
        }
    }

    fn transaction(prompt: &[Prompt], max_age: Option<i64>) -> AuthoriseTransaction {
        // Almost a second has passed since the time that is stored.
        AuthoriseTransaction::new(
            request(prompt, max_age),
            seconds(NOW) + Duration::from_millis(999),
        )
    }

    /// Record another session of the test person.
    async fn add_session(idms: &IdmServer, scope: SessionScope) -> UserAuthToken {
        let ct = seconds(NOW);
        let mut idms_prox_write = idms.proxy_write(ct).await.unwrap();
        let session_id = Uuid::new_v4();
        let uat = idms_prox_write
            .target_to_account(UUID_TESTPERSON_1)
            .and_then(|account| {
                account
                    .to_userauthtoken(session_id, scope, ct, &ResolvedAccountPolicy::test_policy())
                    .ok_or(OperationError::InvalidState)
            })
            .unwrap();
        let cred_id = idms_prox_write
            .qs_write
            .internal_search_uuid(UUID_TESTPERSON_1)
            .unwrap()
            .get_ava_single_credential(Attribute::PrimaryCredential)
            .unwrap()
            .uuid;
        let session = Value::Session(
            session_id,
            Session {
                label: "label".to_string(),
                state: uat
                    .expiry
                    .map(SessionState::ExpiresAt)
                    .unwrap_or(SessionState::NeverExpires),
                issued_at: OffsetDateTime::UNIX_EPOCH + ct,
                issued_by: IdentityId::Internal(UUID_SYSTEM),
                cred_id,
                scope,
                type_: AuthType::Password,
                ext_metadata: Default::default(),
            },
        );
        idms_prox_write
            .qs_write
            .internal_modify_uuid(
                UUID_TESTPERSON_1,
                &ModifyList::new_append(Attribute::UserAuthTokenSession, session),
            )
            .unwrap();
        idms_prox_write.commit().unwrap();
        uat
    }

    /// A session of an account that does not have a record of it.
    async fn unrecorded_session(idms: &IdmServer, account: Uuid) -> UserAuthToken {
        let ct = seconds(NOW);
        let mut idms_prox_read = idms.proxy_read().await.unwrap();
        let entry = idms_prox_read
            .qs_read
            .internal_search_uuid(account)
            .unwrap();
        Account::try_from_entry_ro(&entry, &mut idms_prox_read.qs_read)
            .unwrap()
            .to_userauthtoken(
                Uuid::new_v4(),
                SessionScope::PrivilegeCapable,
                ct,
                &ResolvedAccountPolicy::test_policy(),
            )
            .unwrap()
    }

    /// The identity of a session whose credentials were verified at this time.
    fn ident_at<'a>(
        idms_prox: &mut impl IdmServerTransaction<'a>,
        uat: &UserAuthToken,
        verified_at: u64,
    ) -> Identity {
        let uat = UserAuthToken {
            issued_at: OffsetDateTime::UNIX_EPOCH + seconds(verified_at),
            ..uat.clone()
        };
        idms_prox
            .process_uat_to_identity(&uat, seconds(NOW), Source::Internal)
            .unwrap()
    }

    async fn next(
        idms: &IdmServer,
        uat: Option<(&UserAuthToken, u64)>,
        transaction: &AuthoriseTransaction,
    ) -> Result<AuthoriseStep, OperationError> {
        let mut idms_prox_read = idms.proxy_read().await.unwrap();
        let ident = uat.map(|(uat, verified_at)| ident_at(&mut idms_prox_read, uat, verified_at));
        idms_prox_read.check_oauth2_transaction_ident(
            ident.as_ref(),
            false,
            transaction,
            seconds(NOW + 10),
        )
    }

    async fn consent_token(
        idms: &IdmServer,
        uat: (&UserAuthToken, u64),
        transaction: &AuthoriseTransaction,
    ) -> String {
        match next(idms, Some(uat), transaction).await {
            Ok(AuthoriseStep::Consent { consent_token, .. }) => consent_token,
            other => panic!("expected consent, got {}", describe(&other)),
        }
    }

    async fn permit(
        idms: &IdmServer,
        (uat, verified_at): (&UserAuthToken, u64),
        transaction: &AuthoriseTransaction,
        consent_token: &str,
        ct: Duration,
    ) -> Result<AuthoriseStep, OperationError> {
        let mut idms_prox_write = idms.proxy_write(ct).await.unwrap();
        let ident = ident_at(&mut idms_prox_write, uat, verified_at);
        idms_prox_write
            .check_oauth2_transaction_permit_ident(&ident, false, transaction, consent_token, ct)
            .and_then(|step| idms_prox_write.commit().map(|()| step))
    }

    async fn reject(
        idms: &IdmServer,
        (uat, verified_at): (&UserAuthToken, u64),
        transaction: &AuthoriseTransaction,
        consent_token: &str,
        ct: Duration,
    ) -> Result<AuthoriseStep, OperationError> {
        let mut idms_prox_read = idms.proxy_read().await.unwrap();
        let ident = ident_at(&mut idms_prox_read, uat, verified_at);
        idms_prox_read.check_oauth2_transaction_reject_ident(&ident, transaction, consent_token, ct)
    }

    async fn modify(idms: &IdmServer, target: Uuid, changes: Vec<Modify>) {
        let mut idms_prox_write = idms.proxy_write(seconds(NOW + 10)).await.unwrap();
        idms_prox_write
            .qs_write
            .internal_modify_uuid(target, &ModifyList::new_list(changes))
            .unwrap();
        idms_prox_write.commit().unwrap();
    }

    async fn has_consented(idms: &IdmServer, uat: &UserAuthToken, rs_uuid: Uuid) -> bool {
        let mut idms_prox_read = idms.proxy_read().await.unwrap();
        ident_at(&mut idms_prox_read, uat, NOW)
            .get_oauth2_consent(rs_uuid)
            .is_some()
    }

    fn describe(result: &Result<AuthoriseStep, OperationError>) -> String {
        match result {
            Ok(step) => serde_json::to_string(step).unwrap(),
            Err(err) => format!("{err:?}"),
        }
    }

    /// The value of a parameter of the address that the user is returned to.
    fn returned(result: &Result<AuthoriseStep, OperationError>, name: &str) -> Option<String> {
        let Ok(AuthoriseStep::Redirect { location }) = result else {
            panic!("expected a redirect, got {}", describe(result));
        };
        location
            .query_pairs()
            .find_map(|(key, value)| (key == name).then(|| value.into_owned()))
    }

    #[test]
    fn storage() {
        let mut stored = request(&[Prompt::Login, Prompt::Consent], Some(30));
        stored.oidc_ext.login_hint = Some("testperson1".to_string());
        stored.oidc_ext.id_token_hint = Some("id_token".to_string());
        stored.ui_locales = vec!["de".to_string()];
        stored
            .unknown_keys
            .insert("claims_locales".to_string(), "value".into());
        let challenge = |request: &AuthorisationRequest| match &request.pkce_request {
            Some(PkceRequest { code_challenge, .. }) => code_challenge.clone(),
            None => panic!("the code challenge is missing"),
        };
        let expected_challenge = challenge(&stored);
        // Each one takes space in the cookie.
        stored.unknown_keys.insert(
            "resource".to_string(),
            serde_json::json!([
                "https://b.example.com",
                "a.example.com",
                "https://b.example.com"
            ]),
        );

        let first = AuthoriseTransaction::new(stored.clone(), seconds(NOW));
        let json = serde_json::to_string(&first).unwrap();
        for unused in ["id_token", "\"de\"", "claims_locales"] {
            assert!(!json.contains(unused), "{unused}");
        }

        let read: AuthoriseTransaction = serde_json::from_str(&json).unwrap();
        assert_eq!(read.id(), first.id());
        assert_eq!(read.created_at, NOW);
        assert_eq!(read.client_id(), "test_resource_server");
        assert_eq!(
            read.request.unknown_keys["resource"],
            serde_json::json!(["https://b.example.com", "a.example.com"])
        );
        assert_eq!(read.request.response_type, ResponseType::Code);
        assert_eq!(read.request.state.as_deref(), Some("123"));
        assert_eq!(read.request.nonce.as_deref(), Some("abcdef"));
        assert_eq!(challenge(&read.request), expected_challenge);
        assert_eq!(read.request.redirect_uri, stored.redirect_uri);
        assert_eq!(read.request.scope, stored.scope);
        assert_eq!(read.request.max_age, Some(30));
        assert_eq!(read.request.prompt, stored.prompt);
        assert_eq!(
            read.request.oidc_ext.login_hint.as_deref(),
            Some("testperson1")
        );

        // The same request is a new transaction each time.
        let second = AuthoriseTransaction::new(stored.clone(), seconds(NOW));
        assert_ne!(first.id(), second.id());

        // Other values that the server signs are not transactions.
        let request = serde_json::to_string(&stored).unwrap();
        assert!(serde_json::from_str::<AuthoriseTransaction>(&request).is_err());
        let mut other = serde_json::to_value(&first).unwrap();
        other["other"] = true.into();
        assert!(serde_json::from_value::<AuthoriseTransaction>(other).is_err());
    }

    #[test]
    fn expiry() {
        let transaction = transaction(&[], None);
        assert!(transaction.is_current(seconds(NOW)));
        assert!(transaction.is_current(seconds(NOW + AUTHORISE_TRANSACTION_TIMEOUT - 1)));
        assert!(!transaction.is_current(seconds(NOW + AUTHORISE_TRANSACTION_TIMEOUT)));
        assert!(!transaction.is_current(seconds(NOW - 1)));
    }

    #[test]
    fn login_delay() {
        let half = Duration::from_millis(500);
        let next_second = seconds(NOW + 1);

        for new_login in [
            transaction(&[Prompt::Login], None),
            transaction(&[Prompt::Login], Some(60)),
            transaction(&[], Some(0)),
            transaction(&[], Some(-1)),
        ] {
            assert_eq!(new_login.login_delay(seconds(NOW) + half), Some(half));
            assert_eq!(new_login.login_delay(next_second), None);
            assert_eq!(new_login.login_delay(next_second + half), None);
        }
        for other in [transaction(&[], None), transaction(&[], Some(1))] {
            assert_eq!(other.login_delay(seconds(NOW) + half), None);
        }
    }

    #[idm_test]
    async fn freshness(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
        let (_, uat, _, _) =
            setup_oauth2_resource_server_basic(idms, seconds(NOW), true, false).await;
        let mut idms_prox_read = idms.proxy_read().await.unwrap();

        let clamp = OAUTH2_OIDC_MAX_AGE_CLAMP as u64;
        let mut check = |prompt: &[Prompt], max_age, verified_at, expect| {
            let ident = ident_at(&mut idms_prox_read, &uat, verified_at);
            assert_eq!(
                transaction(prompt, max_age).is_fresh(&ident, false),
                expect,
                "{prompt:?} {max_age:?} {verified_at}"
            );
        };

        // Any session is sufficient.
        check(&[], None, 1, true);

        // An earlier login in the same second as the request is not a new login. The first one that
        // is accepted is in the next second, which is when the user is first asked to log in.
        for (prompt, max_age) in [
            (&[Prompt::Login][..], None),
            (&[Prompt::Login][..], Some(3600)),
            (&[][..], Some(0)),
            (&[][..], Some(-10)),
        ] {
            check(prompt, max_age, NOW - 1, false);
            check(prompt, max_age, NOW, false);
            check(prompt, max_age, NOW + 1, true);
        }

        // The age is that at the time of the request. It can't pass while the user is on the page.
        check(&[], Some(10), NOW - 10, false);
        check(&[], Some(10), NOW - 9, true);
        check(&[], Some(10), NOW, true);
        check(&[], Some(10), NOW + 1, true);

        // The limit of the server applies.
        let late = AuthoriseTransaction::new(request(&[], Some(i64::MAX)), seconds(NOW + clamp));
        for (verified_at, expect) in [(NOW, false), (NOW + 1, true)] {
            let ident = ident_at(&mut idms_prox_read, &uat, verified_at);
            assert_eq!(late.is_fresh(&ident, false), expect);
        }

        // A certificate always appears to have been verified now, but the user did nothing.
        let ident = ident_at(&mut idms_prox_read, &uat, NOW + 10);
        assert!(!transaction(&[Prompt::Login], None).is_fresh(&ident, true));
        assert!(!transaction(&[], Some(0)).is_fresh(&ident, true));
        assert!(transaction(&[], Some(10)).is_fresh(&ident, true));
        assert!(transaction(&[], None).is_fresh(&ident, true));

        let new_login = transaction(&[Prompt::Login], None);
        assert_eq!(
            describe(&idms_prox_read.check_oauth2_transaction_ident(
                Some(&ident),
                true,
                &new_login,
                seconds(NOW + 10)
            )),
            describe(&Err(OperationError::SessionMayNotReauth))
        );
    }

    #[idm_test]
    async fn steps(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
        let ct = seconds(NOW + 10);
        let (_, _, _, rs_uuid) =
            setup_oauth2_resource_server_basic(idms, seconds(NOW), true, false).await;
        let uat = add_session(idms, SessionScope::PrivilegeCapable).await;
        let login_required = |step: &Result<AuthoriseStep, OperationError>, hint: Option<&str>| {
            assert!(
                matches!(step, Ok(AuthoriseStep::Login { client_name, login_hint })
                    if client_name == "test_resource_server" && login_hint.as_deref() == hint),
                "{}",
                describe(step)
            )
        };

        // No session.
        let mut first = transaction(&[], None);
        login_required(&next(idms, None, &first).await, None);
        first.request.oidc_ext.login_hint = Some("hint".to_string());
        login_required(&next(idms, None, &first).await, Some("hint"));

        // Returning without having logged in again is not sufficient, however often it is tried.
        let new_login = transaction(&[Prompt::Login], None);
        for verified_at in [NOW - 100, NOW, NOW] {
            let step = next(idms, Some((&uat, verified_at)), &new_login).await;
            assert!(
                matches!(&step, Ok(AuthoriseStep::Verify { client_name, account })
                    if client_name == "test_resource_server"
                        && account.uuid == UUID_TESTPERSON_1),
                "{}",
                describe(&step)
            );
        }

        // Sessions that can't be verified have to be replaced.
        for uat in [
            add_session(idms, SessionScope::ReadOnly).await,
            add_session(idms, SessionScope::ReadWrite).await,
            unrecorded_session(idms, UUID_TESTPERSON_1).await,
        ] {
            let step = next(idms, Some((&uat, NOW)), &new_login).await;
            login_required(&step, Some("testperson1"));
            let step = next(idms, Some((&uat, NOW + 1)), &new_login).await;
            assert!(
                matches!(step, Ok(AuthoriseStep::Consent { .. })),
                "{}",
                describe(&step)
            );
        }

        // Asking for consent can be repeated, and does not record it.
        let fresh = (&uat, NOW + 1);
        let earlier_token = consent_token(idms, fresh, &new_login).await;
        let token = consent_token(idms, fresh, &new_login).await;
        assert!(!has_consented(idms, &uat, rs_uuid).await);

        // The session has to be fresh when the user consents, not only when they are asked.
        let result = permit(idms, (&uat, NOW), &new_login, &token, ct).await;
        assert!(matches!(result, Err(OperationError::InvalidSessionState)));
        assert!(!has_consented(idms, &uat, rs_uuid).await);

        let result = permit(idms, fresh, &new_login, &earlier_token, ct).await;
        assert!(returned(&result, "code").is_some());
        assert_eq!(returned(&result, "state").as_deref(), Some("123"));
        assert!(has_consented(idms, &uat, rs_uuid).await);

        // Now this is not needed again, but a new login still is.
        let result = next(idms, Some(fresh), &new_login).await;
        assert!(returned(&result, "code").is_some());
        let result = next(idms, Some((&uat, NOW)), &transaction(&[], None)).await;
        assert!(returned(&result, "code").is_some());
        let step = next(idms, Some((&uat, NOW)), &new_login).await;
        assert!(matches!(step, Ok(AuthoriseStep::Verify { .. })));
    }

    #[idm_test]
    async fn silent(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
        let ct = seconds(NOW + 10);
        let (_, uat, _, _) =
            setup_oauth2_resource_server_basic(idms, seconds(NOW), true, false).await;
        let silent = transaction(&[Prompt::None], None);
        let silent_new_login = transaction(&[Prompt::None], Some(0));
        let error = |result: &Result<AuthoriseStep, OperationError>| {
            assert_eq!(returned(result, "state").as_deref(), Some("123"));
            returned(result, "error").unwrap()
        };

        let result = next(idms, None, &silent).await;
        assert_eq!(error(&result), "login_required");
        let result = next(idms, Some((&uat, NOW)), &silent).await;
        assert_eq!(error(&result), "interaction_required");
        let result = next(idms, Some((&uat, NOW)), &silent_new_login).await;
        assert_eq!(error(&result), "login_required");

        let mut denied = transaction(&[Prompt::None], None);
        denied.request.scope = btreeset!["not_permitted".to_string()];
        let result = next(idms, Some((&uat, NOW)), &denied).await;
        assert_eq!(error(&result), "access_denied");

        // The error uses the response mode of the request.
        denied.request.response_mode = Some(ResponseMode::Fragment);
        let Ok(AuthoriseStep::Redirect { location }) = next(idms, Some((&uat, NOW)), &denied).await
        else {
            panic!("expected a redirect");
        };
        assert!(location.query().is_none());
        assert_eq!(location.fragment(), Some("error=access_denied&state=123"));

        let first = transaction(&[], None);
        let token = consent_token(idms, (&uat, NOW), &first).await;
        permit(idms, (&uat, NOW), &first, &token, ct).await.unwrap();

        let result = next(idms, Some((&uat, NOW)), &silent).await;
        assert!(returned(&result, "code").is_some());
        let result = next(idms, Some((&uat, NOW)), &silent_new_login).await;
        assert_eq!(error(&result), "login_required");
    }

    #[idm_test]
    async fn denied(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
        let (_, uat, _, rs_uuid) =
            setup_oauth2_resource_server_basic(idms, seconds(NOW), true, false).await;
        let is_denied = |step: &Result<AuthoriseStep, OperationError>| {
            assert!(
                matches!(step, Ok(AuthoriseStep::Denied { client_name, .. })
                    if client_name == "test_resource_server"),
                "{}",
                describe(step)
            )
        };

        let mut not_permitted = transaction(&[], None);
        not_permitted.request.scope = btreeset!["not_permitted".to_string()];
        is_denied(&next(idms, Some((&uat, NOW)), &not_permitted).await);

        // Logging in again as anonymous would not help.
        let anonymous = unrecorded_session(idms, UUID_ANONYMOUS).await;
        for transaction in [transaction(&[], None), transaction(&[Prompt::Login], None)] {
            is_denied(&next(idms, Some((&anonymous, NOW)), &transaction).await);
        }
        assert!(!has_consented(idms, &uat, rs_uuid).await);
        assert!(!has_consented(idms, &anonymous, rs_uuid).await);
    }

    #[idm_test]
    async fn consent_token_binding(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
        let ct = seconds(NOW + 10);
        let (_, uat, ident, rs_uuid) =
            setup_oauth2_resource_server_basic(idms, seconds(NOW), true, false).await;
        let session = (&uat, NOW);
        let first = transaction(&[], None);
        let second = transaction(&[], None);
        let token = consent_token(idms, session, &first).await;
        let is_refused = |result: Result<AuthoriseStep, OperationError>| {
            assert!(
                matches!(result, Err(OperationError::InvalidSessionState)),
                "{}",
                describe(&result)
            )
        };

        // Another transaction, with a token that is otherwise valid.
        is_refused(permit(idms, session, &second, &token, ct).await);
        // Another session of the same user.
        let other_session = add_session(idms, SessionScope::ReadWrite).await;
        is_refused(permit(idms, (&other_session, NOW), &first, &token, ct).await);
        // Another user.
        let other_user = unrecorded_session(idms, UUID_ADMIN).await;
        is_refused(permit(idms, (&other_user, NOW), &first, &token, ct).await);
        // Too late. The token is issued at 10 seconds, and is valid for 300.
        is_refused(permit(idms, session, &first, &token, seconds(NOW + 310)).await);
        // Altered, or not a token.
        is_refused(permit(idms, session, &first, &format!("{token}A"), ct).await);
        is_refused(permit(idms, session, &first, "", ct).await);

        // The current endpoints do not know about transactions, so they must refuse this token.
        {
            let mut idms_prox_write = idms.proxy_write(ct).await.unwrap();
            assert_eq!(
                idms_prox_write
                    .check_oauth2_authorise_permit(&ident, &token, ct)
                    .err(),
                Some(OperationError::InvalidSessionState)
            );
        }
        let earlier_token = {
            let mut idms_prox_read = idms.proxy_read().await.unwrap();
            assert_eq!(
                idms_prox_read
                    .check_oauth2_authorise_reject(&ident, &token, ct)
                    .err(),
                Some(OperationError::InvalidSessionState)
            );
            match idms_prox_read.check_oauth2_authorisation(
                Some(&ident),
                &first.request,
                &AuthorisationRequestContext::default(),
                ct,
            ) {
                Ok(AuthoriseResponse::ConsentRequested { consent_token, .. }) => consent_token,
                _ => panic!("expected consent"),
            }
        };
        // Their tokens do not belong to a transaction.
        is_refused(permit(idms, session, &first, &earlier_token, ct).await);

        assert!(!has_consented(idms, &uat, rs_uuid).await);
        permit(idms, session, &first, &token, ct).await.unwrap();
        assert!(has_consented(idms, &uat, rs_uuid).await);
    }

    #[idm_test]
    async fn redirect_addresses(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
        let ct = seconds(NOW + 10);
        let (_, uat, _, rs_uuid) =
            setup_oauth2_resource_server_basic(idms, seconds(NOW), true, false).await;
        let session = (&uat, NOW);

        // An administrator could have registered one of these.
        let refused = [
            "javascript:alert(1)",
            "JavaScript:alert(1)",
            "vbscript:alert",
            "data:text/html,content",
            "blob:https://demo.example.com/id",
            "filesystem:https://demo.example.com/temporary/id",
            "about:blank",
            "view-source:https://demo.example.com/",
            "file:///etc/hosts",
        ];
        {
            let mut idms_prox_write = idms.proxy_write(ct).await.unwrap();
            let modlist = ModifyList::new_list(
                refused
                    .iter()
                    .chain(["com.example.app:/callback"].iter())
                    .map(|url| {
                        Modify::Present(Attribute::OAuth2RsOrigin, Value::new_urln_s(url).unwrap())
                    })
                    .collect(),
            );
            idms_prox_write
                .qs_write
                .internal_modify_uuid(rs_uuid, &modlist)
                .unwrap();
            idms_prox_write.commit().unwrap();
        }

        let with_redirect_uri = |redirect_uri: &str| {
            let mut transaction = transaction(&[], None);
            transaction.request.redirect_uri = Url::parse(redirect_uri).unwrap();
            transaction
        };

        for redirect_uri in refused.iter().chain(&[
            "https://demo.example.com/oauth2/result/other",
            "https://demo.example.com/oauth2/result?other",
            "http://demo.example.com/oauth2/result",
            "https://attacker.example.com/oauth2/result",
            "app://other",
        ]) {
            let transaction = with_redirect_uri(redirect_uri);
            for uat in [None, Some(session)] {
                let result = next(idms, uat, &transaction).await;
                assert!(
                    matches!(result, Err(OperationError::UI0003InvalidOauth2Resume)),
                    "{redirect_uri}: {}",
                    describe(&result)
                );
            }
        }
        // Only the location is checked here, as a second barrier.
        for location in refused {
            assert!(redirect(Url::parse(location).unwrap()).is_err());
        }
        assert!(!has_consented(idms, &uat, rs_uuid).await);

        // Those of an application continue to work.
        for redirect_uri in ["app://cheese", "com.example.app:/callback"] {
            let transaction = with_redirect_uri(redirect_uri);
            let result = match next(idms, Some(session), &transaction).await {
                Ok(AuthoriseStep::Consent { consent_token, .. }) => {
                    permit(idms, session, &transaction, &consent_token, ct).await
                }
                other => other,
            };
            assert!(returned(&result, "code").is_some());
            assert!(describe(&result).contains(redirect_uri));
        }
    }

    /// A registered address can have a query, which the application needs in every response.
    #[idm_test]
    async fn redirect_query(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
        let ct = seconds(NOW + 10);
        let (_, uat, _, _) =
            setup_oauth2_resource_server_basic(idms, seconds(NOW), true, false).await;
        let session = (&uat, NOW);

        for response_mode in [ResponseMode::Query, ResponseMode::Fragment] {
            let mut transaction = transaction(&[], None);
            transaction.request.redirect_uri =
                Url::parse("https://portal.example.com/?custom=foo").unwrap();
            transaction.request.response_mode = Some(response_mode.clone());
            let token = consent_token(idms, session, &transaction).await;

            let result = reject(idms, session, &transaction, &token, ct).await;
            let Ok(AuthoriseStep::Redirect { location }) = result else {
                panic!("expected a redirect, got {}", describe(&result));
            };
            assert_eq!(
                location.as_str(),
                match response_mode {
                    ResponseMode::Fragment =>
                        "https://portal.example.com/?custom=foo#error=access_denied&state=123",
                    _ => "https://portal.example.com/?custom=foo&error=access_denied&state=123",
                }
            );
        }

        // The user is only asked once, so the code comes last.
        let mut transaction = transaction(&[], None);
        transaction.request.redirect_uri =
            Url::parse("https://portal.example.com/?custom=foo").unwrap();
        transaction.request.response_mode = Some(ResponseMode::Fragment);
        let token = consent_token(idms, session, &transaction).await;
        let result = permit(idms, session, &transaction, &token, ct).await;
        assert_eq!(returned(&result, "custom").as_deref(), Some("foo"));
        assert!(returned(&result, "code").is_none());
        assert!(describe(&result).contains("/?custom=foo#code="));
    }

    /// An administrator can change the application while the user is asked for their consent.
    #[idm_test]
    async fn changed_application(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
        let ct = seconds(NOW + 10);
        let (_, uat, _, rs_uuid) =
            setup_oauth2_resource_server_basic(idms, seconds(NOW), false, false).await;
        let session = (&uat, NOW);

        // Each of these requests is valid until the change.
        let usual = transaction(&[], None);
        let usual_token = consent_token(idms, session, &usual).await;
        let mut without_pkce = transaction(&[], None);
        without_pkce.request.pkce_request = None;
        let without_pkce_token = consent_token(idms, session, &without_pkce).await;

        // Now PKCE is required.
        modify(
            idms,
            rs_uuid,
            vec![Modify::Purged(
                Attribute::OAuth2AllowInsecureClientDisablePkce,
            )],
        )
        .await;
        for result in [
            next(idms, Some(session), &without_pkce).await,
            permit(idms, session, &without_pkce, &without_pkce_token, ct).await,
            reject(idms, session, &without_pkce, &without_pkce_token, ct).await,
        ] {
            assert!(
                matches!(result, Err(OperationError::UI0003InvalidOauth2Resume)),
                "{}",
                describe(&result)
            );
        }
        let result = reject(idms, session, &usual, &usual_token, ct).await;
        assert!(returned(&result, "error").is_some());

        // The address is not registered any more.
        modify(
            idms,
            rs_uuid,
            vec![Modify::Removed(
                Attribute::OAuth2RsOrigin,
                PartialValue::new_url_s("https://demo.example.com/oauth2/result").unwrap(),
            )],
        )
        .await;
        for result in [
            next(idms, Some(session), &usual).await,
            permit(idms, session, &usual, &usual_token, ct).await,
            reject(idms, session, &usual, &usual_token, ct).await,
        ] {
            assert!(
                matches!(result, Err(OperationError::UI0003InvalidOauth2Resume)),
                "{}",
                describe(&result)
            );
        }
        assert!(!has_consented(idms, &uat, rs_uuid).await);
    }

    /// The user consented to another application, which had the same name.
    #[idm_test]
    async fn replaced_application(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
        let ct = seconds(NOW + 10);
        let (_, uat, _, first_uuid) =
            setup_oauth2_resource_server_basic(idms, seconds(NOW), true, false).await;
        let session = (&uat, NOW);
        let transaction = transaction(&[], None);
        let token = consent_token(idms, session, &transaction).await;

        let second_uuid = Uuid::new_v4();
        {
            let mut idms_prox_write = idms.proxy_write(ct).await.unwrap();
            let qs_write = &mut idms_prox_write.qs_write;
            qs_write
                .internal_modify_uuid(
                    first_uuid,
                    &ModifyList::new_purge_and_set(Attribute::Name, Value::new_iname("renamed")),
                )
                .unwrap();
            let scope_map =
                |scopes| Value::new_oauthscopemap(UUID_IDM_ALL_ACCOUNTS, scopes).unwrap();
            qs_write
                .internal_create(vec![entry_init!(
                    (Attribute::Class, EntryClass::Object.to_value()),
                    (Attribute::Class, EntryClass::Account.to_value()),
                    (
                        Attribute::Class,
                        EntryClass::OAuth2ResourceServer.to_value()
                    ),
                    (
                        Attribute::Class,
                        EntryClass::OAuth2ResourceServerBasic.to_value()
                    ),
                    (Attribute::Uuid, Value::Uuid(second_uuid)),
                    (Attribute::Name, Value::new_iname("test_resource_server")),
                    (Attribute::DisplayName, Value::new_utf8s("replacement")),
                    (
                        Attribute::OAuth2RsOriginLanding,
                        Value::new_url_s("https://demo.example.com").unwrap()
                    ),
                    (
                        Attribute::OAuth2RsOrigin,
                        Value::new_urln_s("https://demo.example.com/oauth2/result").unwrap()
                    ),
                    // The scopes are the same.
                    (
                        Attribute::OAuth2RsScopeMap,
                        scope_map(btreeset![OAUTH2_SCOPE_OPENID.to_string()])
                    ),
                    (
                        Attribute::OAuth2RsSupScopeMap,
                        scope_map(btreeset!["supplement".to_string()])
                    )
                )])
                .unwrap();
            idms_prox_write.commit().unwrap();
        }

        for result in [
            permit(idms, session, &transaction, &token, ct).await,
            reject(idms, session, &transaction, &token, ct).await,
        ] {
            assert!(
                matches!(result, Err(OperationError::InvalidSessionState)),
                "{}",
                describe(&result)
            );
        }
        assert!(!has_consented(idms, &uat, first_uuid).await);
        assert!(!has_consented(idms, &uat, second_uuid).await);

        // The user can still consent to the new one.
        let token = consent_token(idms, session, &transaction).await;
        let result = permit(idms, session, &transaction, &token, ct).await;
        assert!(returned(&result, "code").is_some());
        assert!(has_consented(idms, &uat, second_uuid).await);
    }

    /// These requests are not valid for any user, so nobody should have to log in first.
    #[idm_test]
    async fn invalid_requests(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
        setup_oauth2_resource_server_basic(idms, seconds(NOW), true, false).await;

        let changes: [(&str, fn(&mut AuthorisationRequest)); 8] = [
            ("client", |request| request.client_id = "other".to_string()),
            ("pkce", |request| request.pkce_request = None),
            ("scopes", |request| request.scope.clear()),
            ("scope", |request| {
                request.scope = btreeset!["not a scope".to_string()]
            }),
            ("response type", |request| {
                request.response_type = ResponseType::Token
            }),
            ("response mode", |request| {
                request.response_mode = Some(ResponseMode::Invalid)
            }),
            ("prompt", |request| {
                request.prompt = vec![Prompt::Invalid("other".to_string())]
            }),
            ("prompts", |request| {
                request.prompt = vec![Prompt::None, Prompt::Login]
            }),
        ];
        for (name, change) in changes {
            let mut transaction = transaction(&[], None);
            change(&mut transaction.request);
            let result = next(idms, None, &transaction).await;
            assert!(
                matches!(result, Err(OperationError::UI0003InvalidOauth2Resume)),
                "{name}: {}",
                describe(&result)
            );
        }
    }
}
