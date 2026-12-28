//! Outbound SCIM provisioning.
//!
//! This module is the HTTP client. [`Writer`] uses it to reconcile a destination, if this host has
//! an activation in its [`ActivationStore`]. The server doesn't start the writer yet.
//!
//! The client reports what a provider's responses prove. It uses the configured email mode to
//! identify routing evidence, while the caller decides what addresses to assign. It uses
//! [RFC 7643](https://www.rfc-editor.org/rfc/rfc7643.html) and
//! [RFC 7644](https://www.rfc-editor.org/rfc/rfc7644.html) for SCIM transport.
//!
//! The client doesn't check whether this server may write to the destination. The caller must check
//! that before each call. It must also persist its intent before a call that
//! changes a User, because dropping the future doesn't stop a request that was already sent.
//!
//! Each call that changes a User sends one request, and never repeats it. A [`ScimClient::lookup`]
//! can send many, but they only read.

// The tests of `kanidmd_lib` also compile these modules, because the storage only works there until
// a release registers its schema. They can't use `crate`.
mod activation;
mod evidence;
mod response;
mod writer;

pub use activation::{ActivationError, ActivationStore};
pub use response::{EntityTag, ErrorResponse, ObservedUser, ProviderId};
pub use writer::{
    DestinationMonitor, Hold, Monitor, RecoveryReview, Report, Status, Stopped, Writer,
};

use kanidm_proto::scim_outbound::EmailMode;
use kanidmd_lib::prelude::{duration_from_epoch_now, Uuid};
use reqwest::{
    header::{
        HeaderMap, HeaderValue, ACCEPT, AGE, AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, ETAG,
        IF_MATCH, LOCATION,
    },
    Certificate, Method, RequestBuilder, StatusCode,
};
use response::{
    has_dot_segments, parse_date, parse_json, same_ignoring_case, single_header, MAX_IDENTIFIER,
};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fmt,
    future::Future,
    time::{Duration, SystemTime},
};
use url::Url;

const CORRELATION_ID: &str = "x-correlation-id";
const SCIM_JSON: &str = "application/scim+json";
const USER_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
const LIST_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
const PATCH_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";

const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// This includes the TLS handshake. It must be shorter, because only a failure to connect proves
/// that a request was never sent.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// For all pages of a lookup, including when they are read again.
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(300);

/// The page size for lookups that should have at most one match. A second match must be visible.
const MATCH_PAGE_SIZE: usize = 10;
const INVENTORY_PAGE_SIZE: usize = 100;
/// Stop reading a provider that never finishes its pages.
const MAX_PAGES: usize = 1000;
const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const MAX_LOOKUP_BYTES: usize = 64 * 1024 * 1024;

/// The same clock as the writer and the storage, because their times are compared.
fn now() -> SystemTime {
    SystemTime::UNIX_EPOCH + duration_from_epoch_now()
}

/// Why a client can't be configured. This never contains the values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigError {
    /// The endpoint must be an HTTPS URL that only has an origin and a path, without a trailing
    /// slash.
    InvalidEndpoint,
    InvalidToken,
    InvalidCertificate,
    /// The TLS or HTTP library couldn't be initialised.
    Unavailable,
}

/// A bearer token that is only ever sent to the endpoint it was approved for.
#[derive(Clone)]
pub struct Credential {
    endpoint: Url,
    /// The endpoint's collection of Users.
    users: Url,
    authorization: HeaderValue,
}

impl Credential {
    /// `endpoint` is the SCIM base URL, such as `https://scim.example.org/scim/v2`. It can also be
    /// a whole origin.
    ///
    /// Store the endpoint together with the token, and pass them both from there. Combining a
    /// stored token with a new endpoint would send it to a provider that it wasn't approved for.
    pub fn bind(endpoint: Url, token: &str) -> Result<Self, ConfigError> {
        let path = endpoint.path();
        if endpoint.scheme() != "https"
            || (path != "/" && path.ends_with('/'))
            || has_dot_segments(path)
            || endpoint.query().is_some()
            || endpoint.fragment().is_some()
            || has_user_info(&endpoint)
        {
            return Err(ConfigError::InvalidEndpoint);
        }
        if token.is_empty() || !token.bytes().all(|byte| byte.is_ascii_graphic()) {
            return Err(ConfigError::InvalidToken);
        }
        let mut authorization = HeaderValue::try_from(format!("Bearer {token}"))
            .map_err(|_| ConfigError::InvalidToken)?;
        authorization.set_sensitive(true);
        let users = child(&endpoint, "Users").ok_or(ConfigError::InvalidEndpoint)?;
        Ok(Credential {
            endpoint,
            users,
            authorization,
        })
    }

    pub fn endpoint(&self) -> &Url {
        &self.endpoint
    }

    /// Whether the token may be sent to this URL.
    fn approves(&self, url: &Url) -> bool {
        url.origin() == self.endpoint.origin()
            // These would replace the token.
            && !has_user_info(url)
            && url
                .path()
                .strip_prefix(self.endpoint.path().trim_end_matches('/'))
                .is_some_and(|rest| rest.starts_with('/') && !has_dot_segments(rest))
    }

    /// A location that the provider returned, unless it is elsewhere.
    fn approved_location(&self, headers: &HeaderMap) -> Option<Url> {
        let location = single_header(headers, &LOCATION)?;
        let location = self.users.join(location).ok()?;
        (location.as_str().len() <= MAX_IDENTIFIER && self.approves(&location)).then_some(location)
    }
}

impl fmt::Debug for Credential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credential")
            .field("endpoint", &self.endpoint.as_str())
            .finish_non_exhaustive()
    }
}

fn has_user_info(url: &Url) -> bool {
    !url.username().is_empty() || url.password().is_some()
}

/// The URL with one more segment, which is encoded.
fn child(url: &Url, segment: &str) -> Option<Url> {
    let mut url = url.clone();
    url.path_segments_mut().ok()?.pop_if_empty().push(segment);
    Some(url)
}

/// Which CAs may issue the provider's certificate.
#[derive(Clone, Copy)]
pub enum TrustedCas<'a> {
    System,
    /// Only the certificates in this PEM bundle.
    Only(&'a [u8]),
}

/// The values for a new User. The provider chooses its `id`.
#[derive(Clone)]
pub struct NewUser {
    /// The assignment's UUID.
    pub external_id: String,
    pub user_name: String,
    pub display_name: Option<String>,
    pub emails: Vec<String>,
}

/// This omits everything that can identify a person.
impl fmt::Debug for NewUser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NewUser").finish_non_exhaustive()
    }
}

#[derive(Clone, Copy)]
pub enum Query<'a> {
    ExternalId(&'a str),
    UserName(&'a str),
    /// Every User that the provider shows to this credential.
    All,
}

impl Query<'_> {
    fn filter(self) -> Option<String> {
        // SCIM filters use JSON strings.
        match self {
            Query::ExternalId(value) => Some(format!("externalId eq {}", json!(value))),
            Query::UserName(value) => Some(format!("userName eq {}", json!(value))),
            Query::All => None,
        }
    }

    fn accepts(self, user: &ObservedUser) -> bool {
        match self {
            Query::ExternalId(value) => user.external_id.as_deref() == Some(value),
            Query::UserName(value) => same_ignoring_case(&user.user_name, value),
            Query::All => true,
        }
    }

    fn page_size(self) -> usize {
        match self {
            Query::ExternalId(_) | Query::UserName(_) => MATCH_PAGE_SIZE,
            Query::All => INVENTORY_PAGE_SIZE,
        }
    }
}

/// The result of reading every page of a query.
#[derive(Clone, Debug)]
pub struct Lookup {
    /// When this started, by the local clock.
    pub started_at: SystemTime,
    /// The `Date` of the first page, in seconds since the epoch by the provider's clock.
    pub provider_time: Option<i64>,
    /// All matches. An empty list shows that the provider had none, but not that an earlier create
    /// request can't still succeed. An error says nothing about matches, even if some pages had
    /// arrived.
    pub users: Result<Vec<ObservedUser>, ReadError>,
    /// Filtered lookups may prove identity without proving the User's addresses.
    incomplete_addresses: bool,
}

/// Why a read has no usable result. None of these is evidence that a User doesn't exist.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReadError {
    /// No connection was established, or the URL is outside the approved endpoint.
    NotSent,
    /// The connection failed or the time ran out before the whole response arrived.
    Interrupted,
    Status(ErrorResponse),
    /// A cache answered without asking the provider.
    Cached,
    /// The response or the number of pages exceeds this client's limits.
    TooLarge,
    /// The response isn't valid, or is ambiguous because it repeats an attribute name.
    Malformed,
    /// The provider returned a User that doesn't match, so it may have ignored the filter.
    FilterIgnored,
    /// The response contradicts the requested identity or another page.
    Inconsistent,
    /// The provider did not return all the address evidence required by managed alias mode.
    IncompleteAddresses,
}

// Keep local authority and shutdown stops out of provider health observations.
enum CheckedReadError {
    Provider(ReadError),
    Local(Stopped),
}

impl From<ReadError> for CheckedReadError {
    fn from(error: ReadError) -> Self {
        Self::Provider(error)
    }
}

/// One User, read on its own.
#[derive(Clone, Debug)]
pub struct Snapshot {
    pub user: ObservedUser,
    /// The version for a conditional update, if the provider has usable ones.
    pub etag: Option<EntityTag>,
    aliases_compatible: bool,
}

impl Snapshot {
    fn confirms_emails(&self, changes: &EmailChanges) -> bool {
        let has = |value: &String| {
            self.user
                .emails
                .iter()
                .any(|email| same_ignoring_case(email, value))
        };
        self.aliases_compatible && changes.add.iter().all(has) && !changes.remove.iter().any(has)
    }
}

/// What is known after attempting to create a User.
#[derive(Clone, Debug)]
pub enum CreateOutcome {
    /// No connection was established, so the request was never sent.
    NotSent,
    /// The provider refused the request, so the attempt has ended.
    Rejected(ErrorResponse),
    /// The request may have been applied, or may still be.
    Uncertain(Uncertainty),
    /// The provider created a User, but only returned its location. Persist this and call
    /// [`ScimClient::verify_created`]. Until then the attempt remains uncertain.
    Unverified { location: Url },
    /// The provider returned the User that was requested.
    Created(Box<Snapshot>),
}

/// What is known after attempting to change a User.
#[derive(Clone, Debug)]
pub enum UpdateOutcome {
    /// No connection was established, or there was nothing to change. The request was never sent.
    NotSent,
    /// The User no longer has the expected version, so nothing changed. Read it again and
    /// recompute the change. If a fresh version is refused too, the provider can't use its own
    /// ETags for updates.
    Stale,
    /// The provider refused the request, so the attempt has ended.
    Rejected(ErrorResponse),
    /// The request may have been applied, or may still be.
    Uncertain(Uncertainty),
    /// The provider reported success, but didn't show the result. Read the User to confirm it.
    Unconfirmed,
    /// The provider returned the User with unusable routing evidence. The change is unconfirmed.
    IncompleteAddresses,
    /// The provider returned the User with the requested change.
    Confirmed(Box<Snapshot>),
}

/// Why the outcome of a request is uncertain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Uncertainty {
    /// The connection failed or the time ran out before a response arrived.
    Interrupted,
    /// A provider or gateway error, a redirect or another status that doesn't settle it.
    Status(ErrorResponse),
    /// The provider created something, but didn't identify it.
    Unidentified,
    /// The provider created or returned a User without the requested `externalId` and login.
    Mismatch { id: ProviderId },
}

/// Changes to the values in `emails`. Every other value stays as it is.
#[derive(Clone, Default)]
pub struct EmailChanges {
    pub add: Vec<String>,
    /// The provider refuses the whole request if it doesn't have one of these.
    pub remove: Vec<String>,
}

/// A response with any status.
struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: Result<Value, ReadError>,
    size: usize,
}

impl Reply {
    fn error(&self) -> ErrorResponse {
        ErrorResponse::parse(
            self.status.as_u16(),
            &self.headers,
            self.body.as_ref().ok(),
            now().into(),
        )
    }

    fn snapshot(&self, email_mode: Option<EmailMode>) -> Option<Snapshot> {
        let found = ObservedUser::parse(self.body.as_ref().ok()?, email_mode)?;
        Some(Snapshot {
            user: found.user,
            etag: single_header(&self.headers, &ETAG).and_then(EntityTag::new),
            aliases_compatible: found.aliases_compatible,
        })
    }

    /// The body of a successful read.
    fn read(&self) -> Result<&Value, ReadError> {
        // `Age` means that a cache answered. It can't show that a User is or isn't there.
        if matches!(self.status, StatusCode::OK | StatusCode::NOT_FOUND)
            && self.headers.contains_key(AGE)
        {
            return Err(ReadError::Cached);
        }
        if self.status != StatusCode::OK {
            return Err(ReadError::Status(self.error()));
        }
        self.body.as_ref().map_err(Clone::clone)
    }
}

// Each rehearsal scopes its own pre-I/O counter and simulated egress fence to the
// task running the pass. Other concurrent tests keep their normal transport.
#[cfg(test)]
tokio::task_local! {
    pub(super) static BEFORE_SEND: Box<dyn Fn() -> bool + Send + Sync>;
    // The process tests give each host its own listener for the same replicated HTTPS URL.
    pub(super) static LOCALHOST_PORT: u16;
}

/// A request without a response.
enum SendError {
    NotSent,
    Interrupted,
}

impl From<SendError> for ReadError {
    fn from(error: SendError) -> Self {
        match error {
            SendError::NotSent => ReadError::NotSent,
            SendError::Interrupted => ReadError::Interrupted,
        }
    }
}

/// A request to change something that didn't succeed.
enum ChangeError {
    NotSent,
    Rejected(ErrorResponse),
    Uncertain(Uncertainty),
}

impl From<ChangeError> for CreateOutcome {
    fn from(error: ChangeError) -> Self {
        match error {
            ChangeError::NotSent => CreateOutcome::NotSent,
            ChangeError::Rejected(error) => CreateOutcome::Rejected(error),
            ChangeError::Uncertain(reason) => CreateOutcome::Uncertain(reason),
        }
    }
}

impl From<ChangeError> for UpdateOutcome {
    fn from(error: ChangeError) -> Self {
        match error {
            ChangeError::NotSent => UpdateOutcome::NotSent,
            ChangeError::Rejected(error) => UpdateOutcome::Rejected(error),
            ChangeError::Uncertain(reason) => UpdateOutcome::Uncertain(reason),
        }
    }
}

/// A client for one destination.
///
/// It never repeats, redirects or reuses anything by itself, because each of those would change
/// what a failed request proves. It also ignores proxies from the environment.
#[derive(Clone)]
pub struct ScimClient {
    http: reqwest::Client,
    credential: Credential,
    email_mode: Option<EmailMode>,
}

impl ScimClient {
    pub fn new(credential: Credential, trusted: TrustedCas<'_>) -> Result<Self, ConfigError> {
        Ok(ScimClient {
            http: Self::http_client(trusted)?,
            credential,
            email_mode: None,
        })
    }

    pub(crate) fn validate_ca_bundle(pem: &[u8]) -> Result<(), ConfigError> {
        Self::http_client(TrustedCas::Only(pem)).map(|_| ())
    }

    fn http_client(trusted: TrustedCas<'_>) -> Result<reqwest::Client, ConfigError> {
        let mut builder = reqwest::Client::builder()
            .https_only(true)
            .no_proxy()
            .no_gzip()
            .no_brotli()
            .no_zstd()
            .no_deflate()
            .http1_only()
            .pool_max_idle_per_host(0)
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(REQUEST_TIMEOUT);
        #[cfg(test)]
        if let Ok(port) = LOCALHOST_PORT.try_with(|port| *port) {
            builder = builder.resolve("localhost", (std::net::Ipv4Addr::LOCALHOST, port).into());
        }
        if let TrustedCas::Only(pem) = trusted {
            const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
            const END: &str = "-----END CERTIFICATE-----";

            // The PEM decoder allows arbitrary surrounding text. Require a certificate-only
            // bundle so skipped text, other PEM objects, and nested blocks cannot be overlooked.
            let text = std::str::from_utf8(pem).map_err(|_| ConfigError::InvalidCertificate)?;
            let mut blocks = text.trim().split_inclusive(END);
            let count = blocks.clone().count();
            if !blocks.all(|block| {
                block
                    .trim_start()
                    .strip_prefix(BEGIN)
                    .and_then(|body| body.strip_suffix(END))
                    .is_some_and(|body| !body.contains("-----"))
            }) {
                return Err(ConfigError::InvalidCertificate);
            }
            let certificates = Certificate::from_pem_bundle(pem)
                .ok()
                .filter(|certificates| !certificates.is_empty() && certificates.len() == count)
                .ok_or(ConfigError::InvalidCertificate)?;
            builder = builder.tls_certs_only(certificates);
        }
        builder.build().map_err(|_| ConfigError::Unavailable)
    }

    fn with_email_mode(mut self, email_mode: EmailMode) -> Self {
        self.email_mode = Some(email_mode);
        self
    }

    pub fn endpoint(&self) -> &Url {
        self.credential.endpoint()
    }

    /// Create a User. The provider must be Kanidm's own provisioning domain, because no attribute
    /// shows which client created it.
    pub async fn create(&self, user: &NewUser, correlation_id: Uuid) -> CreateOutcome {
        let mut body = BTreeMap::from([
            ("schemas", json!([USER_SCHEMA])),
            ("externalId", json!(user.external_id)),
            ("userName", json!(user.user_name)),
            ("active", json!(true)),
        ]);
        if let Some(display_name) = &user.display_name {
            body.insert("displayName", json!(display_name));
        }
        if !user.emails.is_empty() {
            body.insert("emails", email_values(&user.emails));
        }
        let request = self
            .request(Method::POST, self.credential.users.clone(), correlation_id)
            .map(|request| with_body(request, &json!(body)));
        let reply = match self.change(request, &[StatusCode::CREATED]).await {
            Ok(reply) => reply,
            Err(error) => return error.into(),
        };
        // The body is optional, but `Location` isn't.
        match (
            reply.snapshot(self.email_mode),
            self.credential.approved_location(&reply.headers),
        ) {
            (Some(created), _) => confirm_created(created, &user.external_id, &user.user_name),
            (None, Some(location)) => CreateOutcome::Unverified { location },
            (None, None) => CreateOutcome::Uncertain(Uncertainty::Unidentified),
        }
    }

    /// Read a User that the provider created, to find out whether it is the requested one. Use the
    /// values that the attempt sent. After an error it is still [`CreateOutcome::Unverified`].
    pub async fn verify_created(
        &self,
        location: &Url,
        external_id: &str,
        user_name: &str,
    ) -> Result<CreateOutcome, ReadError> {
        let created = self.read_url(location.clone()).await?;
        Ok(confirm_created(created, external_id, user_name))
    }

    /// Read one User, or nothing if the provider doesn't have it. That doesn't permit creating it
    /// again.
    pub async fn read(&self, id: &ProviderId) -> Result<Option<Snapshot>, ReadError> {
        let url = self.user_url(id).ok_or(ReadError::NotSent)?;
        match self.read_url(url).await {
            Ok(found) if found.user.id == *id => Ok(Some(found)),
            Ok(_) => Err(ReadError::Inconsistent),
            Err(ReadError::Status(error)) if error.status == StatusCode::NOT_FOUND.as_u16() => {
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }

    /// Set `active` to false. This is a fixed value, so it is safe without a version.
    pub async fn suspend(&self, id: &ProviderId, correlation_id: Uuid) -> UpdateOutcome {
        let operations = json!([{"op": "replace", "path": "active", "value": false}]);
        self.patch(id, None, &operations, correlation_id, false, |found| {
            found.user.active == Some(false)
        })
        .await
    }

    /// Replace `displayName`. The value doesn't depend on the current one, so the version is only
    /// needed to protect other clients' changes to it.
    pub async fn set_display_name(
        &self,
        id: &ProviderId,
        version: Option<&EntityTag>,
        display_name: &str,
        correlation_id: Uuid,
    ) -> UpdateOutcome {
        let operations = json!([{"op": "replace", "path": "displayName", "value": display_name}]);
        self.patch(id, version, &operations, correlation_id, false, |found| {
            found.user.display_name.as_deref() == Some(display_name)
        })
        .await
    }

    /// Add and remove exact values in `emails`, if the User still has the given version. Without
    /// one, other clients' changes could be lost.
    ///
    /// The caller decides which values Kanidm manages. A provider may treat one of them as the
    /// login.
    pub async fn change_emails(
        &self,
        id: &ProviderId,
        version: &EntityTag,
        changes: &EmailChanges,
        correlation_id: Uuid,
    ) -> UpdateOutcome {
        let mut operations: Vec<_> = changes
            .remove
            .iter()
            // Another filter, such as one for the type, could select several values.
            .map(|value| {
                json!({"op": "remove", "path": format!("emails[value eq {}]", json!(value))})
            })
            .collect();
        if !changes.add.is_empty() {
            let values = email_values(&changes.add);
            operations.push(json!({"op": "add", "path": "emails", "value": values}));
        }
        if operations.is_empty() {
            return UpdateOutcome::NotSent;
        }
        self.patch(
            id,
            Some(version),
            &operations.into(),
            correlation_id,
            true,
            |found| found.confirms_emails(changes),
        )
        .await
    }

    /// One uncached, schema-checked read. Never follow pagination for a probe.
    async fn probe(&self) -> Result<(), ReadError> {
        let mut url = self.credential.users.clone();
        url.query_pairs_mut()
            .append_pair("startIndex", "1")
            .append_pair("count", "1");
        let reply = self
            .send(self.request(Method::GET, url, Uuid::new_v4()))
            .await?;
        Pages::default().add(Query::All, reply.read()?, None)?;
        Ok(())
    }

    /// Read all pages of a query.
    ///
    /// Pages are offsets into a result that can change between requests. A User can then be
    /// skipped while the total stays the same, so several pages must read the same twice.
    pub async fn lookup(&self, query: Query<'_>) -> Lookup {
        self.lookup_checked(query, || async { Ok(()) })
            .await
            .unwrap_or_else(|_| Lookup {
                started_at: now(),
                provider_time: None,
                users: Err(ReadError::Interrupted),
                incomplete_addresses: false,
            })
    }

    async fn lookup_checked<F: Future<Output = Result<(), Stopped>>>(
        &self,
        query: Query<'_>,
        allowed: impl Fn() -> F,
    ) -> Result<Lookup, Stopped> {
        let started_at = now();
        let mut provider_time = None;
        let users = tokio::time::timeout(
            LOOKUP_TIMEOUT,
            self.read_consistently(query, &mut provider_time, &allowed),
        )
        .await
        .unwrap_or(Err(CheckedReadError::Provider(ReadError::Interrupted)));
        let (users, incomplete_addresses) = match users {
            Ok(pages) => (
                Ok(pages.users.into_values().collect()),
                pages.incomplete_addresses,
            ),
            Err(CheckedReadError::Provider(error)) => (Err(error), false),
            Err(CheckedReadError::Local(stopped)) => return Err(stopped),
        };
        Ok(Lookup {
            started_at,
            provider_time,
            users,
            incomplete_addresses,
        })
    }

    async fn read_consistently<F: Future<Output = Result<(), Stopped>>>(
        &self,
        query: Query<'_>,
        provider_time: &mut Option<i64>,
        allowed: &impl Fn() -> F,
    ) -> Result<Pages, CheckedReadError> {
        let mut first = self.read_pages(query, provider_time, allowed).await?;
        if first.pages > 1 {
            let second = self.read_pages(query, &mut None, allowed).await?;
            if first.users != second.users {
                return Err(ReadError::Inconsistent.into());
            }
            first.incomplete_addresses |= second.incomplete_addresses;
        }
        Ok(first)
    }

    async fn read_pages<F: Future<Output = Result<(), Stopped>>>(
        &self,
        query: Query<'_>,
        provider_time: &mut Option<i64>,
        allowed: &impl Fn() -> F,
    ) -> Result<Pages, CheckedReadError> {
        let mut pages = Pages::default();
        let mut remaining_bytes = MAX_LOOKUP_BYTES;
        while pages.pages < MAX_PAGES {
            let mut url = self.credential.users.clone();
            {
                let mut pairs = url.query_pairs_mut();
                if let Some(filter) = query.filter() {
                    pairs.append_pair("filter", &filter);
                }
                pairs
                    .append_pair("startIndex", &(pages.users.len() + 1).to_string())
                    .append_pair("count", &query.page_size().to_string());
            }
            allowed().await.map_err(CheckedReadError::Local)?;
            let request = self.request(Method::GET, url, Uuid::new_v4());
            let reply = self.send(request).await.map_err(ReadError::from)?;
            let body = reply.read()?;
            if pages.pages == 0 {
                *provider_time = parse_date(&reply.headers);
            }
            remaining_bytes = remaining_bytes
                .checked_sub(reply.size)
                .ok_or(ReadError::TooLarge)?;
            if pages.add(query, body, self.email_mode)? {
                return Ok(pages);
            }
        }
        Err(ReadError::TooLarge.into())
    }

    async fn read_url(&self, url: Url) -> Result<Snapshot, ReadError> {
        let request = self.request(Method::GET, url, Uuid::new_v4());
        let reply = self.send(request).await?;
        reply.read()?;
        reply.snapshot(self.email_mode).ok_or(ReadError::Malformed)
    }

    fn user_url(&self, id: &ProviderId) -> Option<Url> {
        child(&self.credential.users, id.as_str())
    }

    async fn patch(
        &self,
        id: &ProviderId,
        version: Option<&EntityTag>,
        operations: &Value,
        correlation_id: Uuid,
        needs_addresses: bool,
        is_changed: impl Fn(&Snapshot) -> bool,
    ) -> UpdateOutcome {
        let body = json!({"schemas": [PATCH_SCHEMA], "Operations": operations});
        let request = self
            .user_url(id)
            .and_then(|url| self.request(Method::PATCH, url, correlation_id))
            .map(|request| with_body(request, &body))
            .map(|request| match version {
                Some(version) => request.header(IF_MATCH, version.as_str()),
                None => request,
            });
        match self
            .change(request, &[StatusCode::OK, StatusCode::NO_CONTENT])
            .await
        {
            Ok(reply) => match reply.snapshot(self.email_mode) {
                Some(found)
                    if found.user.id == *id && needs_addresses && !found.aliases_compatible =>
                {
                    UpdateOutcome::IncompleteAddresses
                }
                Some(found) if found.user.id == *id && is_changed(&found) => {
                    UpdateOutcome::Confirmed(Box::new(found))
                }
                _ => UpdateOutcome::Unconfirmed,
            },
            Err(ChangeError::Rejected(error))
                if version.is_some()
                    && error.status == StatusCode::PRECONDITION_FAILED.as_u16() =>
            {
                UpdateOutcome::Stale
            }
            Err(error) => error.into(),
        }
    }

    /// A request with the credential, or nothing if the URL is outside the approved endpoint.
    fn request(&self, method: Method, url: Url, correlation_id: Uuid) -> Option<RequestBuilder> {
        self.credential.approves(&url).then(|| {
            self.http
                .request(method, url)
                .header(AUTHORIZATION, self.credential.authorization.clone())
                .header(ACCEPT, SCIM_JSON)
                // An old response proves nothing about the present.
                .header(CACHE_CONTROL, "no-cache")
                .header(CORRELATION_ID, correlation_id.to_string())
        })
    }

    /// Send one request that changes something, and check whether that settled it.
    async fn change(
        &self,
        request: Option<RequestBuilder>,
        success: &[StatusCode],
    ) -> Result<Reply, ChangeError> {
        let reply = self.send(request).await.map_err(|error| match error {
            SendError::NotSent => ChangeError::NotSent,
            SendError::Interrupted => ChangeError::Uncertain(Uncertainty::Interrupted),
        })?;
        if success.contains(&reply.status) {
            Ok(reply)
        } else if reply.status.is_client_error() && reply.status != StatusCode::REQUEST_TIMEOUT {
            Err(ChangeError::Rejected(reply.error()))
        } else {
            Err(ChangeError::Uncertain(Uncertainty::Status(reply.error())))
        }
    }

    /// Send one request. Errors from the HTTP library can contain the URL, and so a login. They
    /// must not leave this function.
    async fn send(&self, request: Option<RequestBuilder>) -> Result<Reply, SendError> {
        let request = request.ok_or(SendError::NotSent)?;
        #[cfg(test)]
        if matches!(BEFORE_SEND.try_with(|allow| allow()), Ok(false)) {
            return Err(SendError::NotSent);
        }
        let mut response = request.send().await.map_err(|error| {
            if error.is_connect() || error.is_builder() {
                SendError::NotSent
            } else {
                SendError::Interrupted
            }
        })?;
        let mut body = Vec::new();
        let complete = loop {
            match response.chunk().await {
                Ok(Some(chunk)) if body.len() + chunk.len() > MAX_RESPONSE_BYTES => {
                    break Err(ReadError::TooLarge)
                }
                Ok(Some(chunk)) => body.extend_from_slice(&chunk),
                Ok(None) => break Ok(()),
                Err(_) => break Err(ReadError::Interrupted),
            }
        };
        Ok(Reply {
            status: response.status(),
            headers: response.headers().clone(),
            size: body.len(),
            // The status and headers still count if the body is unusable.
            body: complete.and_then(|()| parse_json(&body).ok_or(ReadError::Malformed)),
        })
    }
}

fn with_body(request: RequestBuilder, body: &Value) -> RequestBuilder {
    request
        .header(CONTENT_TYPE, SCIM_JSON)
        .body(body.to_string())
}

fn email_values(values: &[String]) -> Value {
    values.iter().map(|value| json!({"value": value})).collect()
}

fn confirm_created(created: Snapshot, external_id: &str, user_name: &str) -> CreateOutcome {
    if created.user.external_id.as_deref() == Some(external_id)
        && same_ignoring_case(&created.user.user_name, user_name)
    {
        CreateOutcome::Created(Box::new(created))
    } else {
        CreateOutcome::Uncertain(Uncertainty::Mismatch {
            id: created.user.id,
        })
    }
}

/// The pages of a query so far.
#[derive(Default)]
struct Pages {
    users: BTreeMap<ProviderId, ObservedUser>,
    total: Option<u64>,
    pages: usize,
    incomplete_addresses: bool,
}

impl Pages {
    /// Add the next page, and return whether it is the last one.
    fn add(
        &mut self,
        query: Query<'_>,
        page: &Value,
        email_mode: Option<EmailMode>,
    ) -> Result<bool, ReadError> {
        page.get("schemas")
            .and_then(Value::as_array)
            .filter(|schemas| schemas.iter().any(|schema| schema == LIST_SCHEMA))
            .ok_or(ReadError::Malformed)?;
        let total = page
            .get("totalresults")
            .and_then(Value::as_u64)
            .ok_or(ReadError::Malformed)?;
        if *self.total.get_or_insert(total) != total {
            return Err(ReadError::Inconsistent);
        }
        // RFC 7644 allows Resources to be missing only when there are none.
        let resources = match page.get("resources") {
            Some(Value::Array(resources)) => resources.as_slice(),
            None | Some(Value::Null) if total == 0 => &[],
            _ => return Err(ReadError::Malformed),
        };
        let received = resources.len() as u64;
        // It also requires these two when a page isn't the whole result. An empty result can have
        // either start.
        let start = self.users.len() as u64 + 1;
        for (name, expected) in [("startindex", start), ("itemsperpage", received)] {
            match page.get(name) {
                _ if total == 0 => {}
                None | Some(Value::Null) if received == total => {}
                Some(value) if value.as_u64() == Some(expected) => {}
                _ => return Err(ReadError::Inconsistent),
            }
        }
        for resource in resources {
            let found = ObservedUser::parse(resource, email_mode).ok_or(ReadError::Malformed)?;
            let user = found.user;
            if !query.accepts(&user) {
                return Err(ReadError::FilterIgnored);
            }
            // A filtered lookup can still identify the User of an uncertain create.
            if !found.aliases_compatible {
                if matches!(query, Query::All) {
                    return Err(ReadError::IncompleteAddresses);
                }
                self.incomplete_addresses = true;
            }
            if self.users.insert(user.id.clone(), user).is_some() {
                return Err(ReadError::Inconsistent);
            }
        }
        self.pages += 1;
        let count = self.users.len() as u64;
        if count > total || (count < total && received == 0) {
            return Err(ReadError::Inconsistent);
        }
        Ok(count == total)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ENDPOINT: &str = "https://localhost:8443/scim/v2";
    const SECRET: &str = "synthetic-secret";

    fn bind(endpoint: &str) -> Result<Credential, ConfigError> {
        Credential::bind(endpoint.parse().expect("Invalid URL"), SECRET)
    }

    #[test]
    fn a_cache_cannot_show_that_a_user_is_absent() {
        let read = |status, cached| {
            let mut headers = HeaderMap::new();
            if cached {
                headers.insert(AGE, HeaderValue::from_static("60"));
            }
            let reply = Reply {
                status,
                headers,
                body: Ok(Value::Null),
                size: 0,
            };
            reply.read().map(|_| ())
        };
        for status in [StatusCode::OK, StatusCode::NOT_FOUND] {
            assert!(matches!(read(status, true), Err(ReadError::Cached)));
        }
        assert!(matches!(read(StatusCode::OK, false), Ok(())));
        for (status, cached) in [
            (StatusCode::NOT_FOUND, false),
            (StatusCode::UNAUTHORIZED, true),
        ] {
            assert!(matches!(read(status, cached), Err(ReadError::Status(error))
                if error.status == status.as_u16()));
        }
    }

    #[test]
    fn endpoints_are_https_origins_and_paths() {
        for endpoint in [
            ENDPOINT,
            "https://localhost",
            "https://localhost:8443/",
            "https://localhost:8443/scim/foo%2Ebar",
            "https://localhost:8443/scim/%2e/v2",
            "https://localhost:8443/scim/../v2",
        ] {
            assert!(bind(endpoint).is_ok(), "{endpoint}");
        }
        for endpoint in [
            "http://localhost:8443/scim/v2",
            "https://localhost:8443/scim/v2/",
            "https://localhost:8443/scim/..%2Fv2",
            "https://localhost:8443/scim/%2e%2fUsers",
            "https://localhost:8443/scim/%2E%2E%5CUsers",
            "https://localhost:8443/scim/v2%2f..%2fadmin",
            "https://localhost:8443/scim/v2?tenant=1",
            "https://localhost:8443/scim/v2#users",
            "https://user@localhost:8443/scim/v2",
            "https://:password@localhost:8443/scim/v2",
        ] {
            assert_eq!(
                bind(endpoint).err(),
                Some(ConfigError::InvalidEndpoint),
                "{endpoint}"
            );
        }
        for token in ["", "two words", "line\r\nX-Other: 1", "é"] {
            let endpoint = ENDPOINT.parse().expect("Invalid URL");
            assert_eq!(
                Credential::bind(endpoint, token).err(),
                Some(ConfigError::InvalidToken)
            );
        }
    }

    #[test]
    fn credentials_stay_with_their_endpoint() {
        let credential = bind(ENDPOINT).expect("Invalid credential");
        for (url, approved) in [
            ("https://localhost:8443/scim/v2/Users?count=1", true),
            ("https://localhost:8443/scim/v2/Users/a%2Fb", true),
            ("https://localhost:8443/scim/v2", false),
            ("https://localhost:8443/scim/v2/../v1/Users", false),
            ("https://localhost:8443/scim/v2/Users/..%2F..%2Fv1", false),
            (
                "https://localhost:8443/scim/v2/Users/%2e%2E%5c..%5cv1",
                false,
            ),
            ("https://localhost:8443/scim/v20/Users", false),
            ("https://localhost:8444/scim/v2/Users", false),
            ("https://localhost/scim/v2/Users", false),
            ("http://localhost:8443/scim/v2/Users", false),
            ("https://localhost.example.org:8443/scim/v2/Users", false),
            ("https://user:password@localhost:8443/scim/v2/Users", false),
        ] {
            let url = url.parse().expect("Invalid URL");
            assert_eq!(credential.approves(&url), approved, "{url}");
        }
        assert!(!format!("{credential:?}").contains(SECRET));
        assert!(!format!("{:?}", credential.authorization).contains(SECRET));
    }

    #[test]
    fn provider_ids_stay_one_segment() {
        for (endpoint, prefix) in [
            (ENDPOINT, "https://localhost:8443/scim/v2/Users/"),
            ("https://localhost", "https://localhost/Users/"),
        ] {
            let credential = bind(endpoint).expect("Invalid credential");
            for (id, encoded) in [
                ("fixture:1", "fixture:1"),
                ("a/b?c#d", "a%2Fb%3Fc%23d"),
                ("%2e", "%252e"),
                ("a b", "a%20b"),
            ] {
                let url = child(&credential.users, id).expect("Invalid URL");
                assert_eq!(url.as_str(), format!("{prefix}{encoded}"));
                assert!(credential.approves(&url));
            }
        }
    }

    #[test]
    fn trusted_cas_must_be_valid() {
        let credential = bind(ENDPOINT).expect("Invalid credential");
        for pem in [&b""[..], b"not a certificate"] {
            assert_eq!(
                ScimClient::new(credential.clone(), TrustedCas::Only(pem)).err(),
                Some(ConfigError::InvalidCertificate)
            );
        }
    }

    #[test]
    fn filters_quote_their_value() {
        assert_eq!(
            Query::UserName(r#"a" or "\"#).filter().as_deref(),
            Some(r#"userName eq "a\" or \"\\""#)
        );
    }

    #[test]
    fn paginated_inventory_compares_only_address_claims() {
        let users = |mode, emails| {
            let mut inventory = Pages::default();
            for (index, user) in [
                json!({"id": "one", "username": "sam@example.org", "emails": emails}),
                json!({"id": "two", "username": "alex@example.org", "emails": []}),
            ]
            .into_iter()
            .enumerate()
            {
                let page = json!({
                    "schemas": [LIST_SCHEMA],
                    "totalresults": 2,
                    "startindex": index + 1,
                    "itemsperpage": 1,
                    "resources": [user],
                });
                assert_eq!(inventory.add(Query::All, &page, mode), Ok(index == 1));
            }
            inventory.users
        };
        let first = json!([
            {"value": "SAM@example.org", "primary": true},
            {"value": "alias@example.org"},
            {"value": "Alias@example.org"},
            {"value": "alias@example.org"},
        ]);
        let reordered = json!([
            {"value": "alias@example.org"},
            {"value": "Alias@example.org"},
            {"value": "alias@example.org"},
            {"value": "SAM@example.org", "primary": true},
        ]);
        let removed_duplicate = json!([
            {"value": "alias@example.org"},
            {"value": "Alias@example.org"},
            {"value": "SAM@example.org", "primary": true},
        ]);
        let changed = json!([{"value": "other@example.org"}]);
        let contacts = Some(EmailMode::Contacts);
        assert_eq!(users(contacts, first.clone()), users(contacts, changed));

        let routes = Some(EmailMode::ManagedAliases);
        let first = users(routes, first);
        assert_eq!(first, users(routes, reordered));
        assert_ne!(first, users(routes, removed_duplicate));
    }

    #[test]
    fn distinct_primary_only_invalidates_routing_evidence() {
        let user = json!({
            "id": "one",
            "externalid": "assignment",
            "username": "sam@example.org",
            "active": true,
            "emails": [
                {"value": "different@example.org", "primary": true},
                {"value": "alias@example.org"},
            ],
        });
        let page = json!({
            "schemas": [LIST_SCHEMA],
            "totalresults": 1,
            "resources": [user.clone()],
        });
        let routes = Some(EmailMode::ManagedAliases);
        let contacts = Some(EmailMode::Contacts);
        assert_eq!(Pages::default().add(Query::All, &page, contacts), Ok(true));
        assert_eq!(
            Pages::default().add(Query::All, &page, routes),
            Err(ReadError::IncompleteAddresses)
        );
        let mut filtered = Pages::default();
        assert_eq!(
            filtered.add(Query::ExternalId("assignment"), &page, routes),
            Ok(true)
        );
        assert!(filtered.users.values().next().unwrap().emails.is_empty());

        let reply = Reply {
            status: StatusCode::OK,
            headers: HeaderMap::new(),
            body: Ok(user),
            size: 0,
        };
        let found = reply.snapshot(contacts).expect("valid identity");
        assert!(found.aliases_compatible);
        assert!(found.user.emails.is_empty());
        let raw = reply.snapshot(None).expect("valid identity");
        assert_eq!(raw.user.emails.len(), 2);
        let found = reply.snapshot(routes).expect("valid identity");
        assert!(!found.aliases_compatible);
        assert!(found.user.emails.is_empty());
        assert_eq!(found.user.id.as_str(), "one");
        assert_eq!(found.user.external_id.as_deref(), Some("assignment"));
        assert_eq!(found.user.active, Some(true));
    }

    #[test]
    fn alias_removal_requires_complete_email_evidence() {
        let routes = Some(EmailMode::ManagedAliases);
        let changes = EmailChanges {
            add: Vec::new(),
            remove: vec!["formerly-managed@example.org".into()],
        };
        for (emails, compatible) in [
            (Some(json!([])), true),
            (
                Some(json!([{"value": "SAM@example.org", "primary": true}])),
                true,
            ),
            (None, false),
            (Some(Value::Null), false),
            (Some(json!({"value": "alias@example.org"})), false),
            (Some(json!([{"type": "work"}])), false),
            (Some(json!([{"value": null}])), false),
            (Some(json!([{"value": " "}])), false),
            (Some(json!([{"value": 1}])), false),
        ] {
            let mut user = json!({"id": "one", "username": "sam@example.org", "active": true});
            if let Some(emails) = emails {
                user["emails"] = emails;
            }
            let page = json!({
                "schemas": [LIST_SCHEMA],
                "totalresults": 1,
                "resources": [user.clone()],
            });
            let expected = if compatible {
                Ok(true)
            } else {
                Err(ReadError::IncompleteAddresses)
            };
            assert_eq!(Pages::default().add(Query::All, &page, routes), expected);
            assert_eq!(
                Pages::default().add(Query::All, &page, Some(EmailMode::Contacts)),
                Ok(true)
            );

            let reply = Reply {
                status: StatusCode::OK,
                headers: HeaderMap::new(),
                body: Ok(user),
                size: 0,
            };
            let found = reply.snapshot(routes).expect("valid identity");
            assert_eq!(found.user.active, Some(true));
            assert_eq!(found.confirms_emails(&changes), compatible);
        }
    }
}
