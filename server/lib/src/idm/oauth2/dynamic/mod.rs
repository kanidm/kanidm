//! Native public clients that register themselves with a resource server.
//!
//! The client ID is a signed, self-contained registration, so registration writes nothing to the
//! directory. Only the approval of a person does. That grant is an ordinary OAuth2 session with
//! [`OAuth2DynamicGrant`], and everything here fails closed without it. The grace window that
//! manual clients have for sessions that weren't replicated yet never applies.
//!
//! See `book/src/developers/designs/oauth2_dynamic_registration.md`.

use super::*;
use crate::value::OAuth2DynamicProfile;
use crate::{
    be::dcr_restore::DcrRestoreStatus,
    migration_data::oauth2_dcr::{self, DISABLED, ELIGIBLE, PROFILES, REGISTRATION, SCOPE},
    schema::SchemaTransaction,
    value::OAuth2DynamicGrant,
};
use kanidm_proto::{
    oauth2::DpopJktCapture,
    oauth2_registration::{DynamicProfile, RegistrationRequest, RegistrationResponse},
};
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::value::OAuth2ProofBinding;

pub mod admin;
pub(crate) mod bound;
pub mod relay;
pub use bound::BoundTokenError as TokenEndpointError;
pub(crate) mod dpop;
mod enforce;
#[cfg(any(test, feature = "test"))]
#[allow(clippy::unwrap_used, clippy::panic, clippy::expect_used)]
pub mod fixtures;
#[cfg(test)]
mod tests;

/// Names of manually configured clients can't contain a tilde, so these can't collide.
const PREFIX: &str = "dcr~";
const FORMAT: u8 = 2;
const TOKEN_TYPE: &str = "kanidm-dcr+jwt";

/// How long a registration can start new authorisations.
const START_WINDOW: u64 = 24 * 60 * 60;
/// Longer than for manual clients, because a person can take a while to return to the application.
const CODE_LIFETIME: u64 = 10 * 60;
const CONSENT_LIFETIME: u64 = 5 * 60;
/// How far ahead the clock of the replica that issued a registration can be.
const CLOCK_SKEW: u64 = 60;

/// The client ID is part of URLs and tokens, which clients and proxies limit.
const MAX_CLIENT_ID_LEN: usize = 2048;
const MAX_REDIRECT_URIS: usize = 5;
const MAX_REDIRECT_URI_LEN: usize = 255;
const MAX_LABEL_LEN: usize = 64;

/// Whether this belongs to a dynamically registered client. It also applies to consent tokens.
pub fn is_dynamic(id: &str) -> bool {
    id.starts_with(PREFIX)
}

/// Local restore safety is independent of replicated policy and caller identity.
/// Do not put this in `installed`: containment and durable loss observation
/// must keep working while this replica cannot serve dynamic clients.
fn ensure_serving<'a>(tx: &mut impl QueryServerTransaction<'a>) -> Result<(), OperationError> {
    serving_status(&tx.dcr_restore_status())
}

fn serving_status(status: &Result<DcrRestoreStatus, OperationError>) -> Result<(), OperationError> {
    match status {
        Ok(DcrRestoreStatus::Unheld) => Ok(()),
        Ok(DcrRestoreStatus::Held { .. } | DcrRestoreStatus::Invalid) | Err(_) => {
            Err(OperationError::TemporarilyUnavailable)
        }
    }
}

fn serving_oauth_error(error: OperationError) -> Oauth2Error {
    match error {
        OperationError::TemporarilyUnavailable => Oauth2Error::TemporarilyUnavailable,
        error => Oauth2Error::ServerError(error),
    }
}

fn digest(value: &str) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(value.as_bytes());
    hasher.finalize().to_vec()
}

/// The domain level and the code-owned schema establish feature availability. Each parent
/// still needs an explicit policy, and serving dynamic grants also checks the local hold.
pub(crate) fn installed<'a>(tx: &impl QueryServerTransaction<'a>) -> bool {
    static ATTRIBUTES: LazyLock<[SchemaAttribute; 7]> = LazyLock::new(oauth2_dcr::attributes);
    static CLASSES: LazyLock<[SchemaClass; 2]> = LazyLock::new(oauth2_dcr::classes);
    static ELIGIBILITY_STATE: LazyLock<Attribute> =
        LazyLock::new(|| Attribute::from(oauth2_dcr::ELIGIBILITY_STATE));

    if tx.get_domain_version() != DOMAIN_LEVEL_1_14 {
        return false;
    }

    let schema = tx.get_schema();
    ATTRIBUTES.iter().all(|attr| {
        schema
            .get_attributes()
            .get(&attr.name)
            .is_some_and(|current| {
                current.uuid == attr.uuid
                    && current.syntax == attr.syntax
                    && current.multivalue == attr.multivalue
                    && current.unique == attr.unique
                    && current.phantom == attr.phantom
                    && current.sync_allowed == attr.sync_allowed
                    && bool::from(current.replicated) == bool::from(attr.replicated)
                    && current.indexed == attr.indexed
            })
    }) && schema
        .get_classes()
        .get(EntryClass::Person.as_str())
        .is_some_and(|person| {
            person.uuid == UUID_SCHEMA_CLASS_PERSON && person.systemmay.contains(&ELIGIBILITY_STATE)
        })
        && CLASSES.iter().all(|class| {
            schema
                .get_classes()
                .get(&class.name)
                .is_some_and(|current| {
                    current.uuid == class.uuid
                        && current.sync_allowed == class.sync_allowed
                        && current.systemmust == class.systemmust
                        && current.systemmay == class.systemmay
                        && current.systemsupplements == class.systemsupplements
                        && current.systemexcludes == class.systemexcludes
                        && current.must == class.must
                        && current.may == class.may
                        && current.supplements == class.supplements
                        && current.excludes == class.excludes
                })
        })
}

/// What an administrator permits for the dynamic clients of one resource server.
#[derive(Clone, Debug)]
struct Policy {
    parent: Uuid,
    generation: Uuid,
    eligible: BTreeSet<Uuid>,
    scopes: BTreeSet<String>,
    allowed_profiles: Option<BTreeSet<DynamicProfile>>,
}

impl Policy {
    /// This is [`None`] if the policy was disabled, even if something restored its entry since.
    fn from_entry(entry: &EntrySealedCommitted) -> Option<Self> {
        entry.mask_recycled_ts()?;
        if entry.attribute_pres(Attribute::from(DISABLED)) {
            return None;
        }
        let scopes: BTreeSet<String> = entry
            .get_ava_as_oauthscopes(Attribute::from(SCOPE))?
            .map(str::to_string)
            .collect();
        let allowed_profiles = if entry.attribute_pres(Attribute::from(PROFILES)) {
            let values = entry.get_ava_as_iutf8(Attribute::from(PROFILES))?;
            let profiles = values
                .iter()
                .map(|value| DynamicProfile::parse(value))
                .collect::<Option<BTreeSet<_>>>()?;
            if profiles.is_empty() {
                return None;
            }
            Some(profiles)
        } else {
            None
        };
        Some(Policy {
            allowed_profiles,
            parent: entry.get_ava_refer_single(Attribute::Refers)?,
            generation: entry.get_uuid(),
            eligible: entry
                .get_ava_refer(Attribute::from(ELIGIBLE))
                .cloned()
                .unwrap_or_default(),
            scopes,
        })
    }

    /// Everything that is enabled for a resource server.
    fn read_all<'a>(
        tx: &mut impl QueryServerTransaction<'a>,
        parent: Uuid,
    ) -> Result<Vec<Self>, OperationError> {
        if !installed(tx) {
            return Ok(Vec::new());
        }
        let entries = tx.internal_search(filter!(f_and!([
            f_eq(Attribute::Class, PartialValue::new_iutf8(REGISTRATION)),
            f_eq(Attribute::Refers, PartialValue::Refer(parent))
        ])))?;
        Ok(entries
            .iter()
            .filter_map(|entry| Policy::from_entry(entry))
            .collect())
    }

    /// The only policy of a resource server. Two replicas could each have enabled one before they
    /// converged. Neither is then trusted until an administrator disables both.
    fn read<'a>(
        tx: &mut impl QueryServerTransaction<'a>,
        parent: Uuid,
    ) -> Result<Option<Self>, OperationError> {
        let mut policies = Policy::read_all(tx, parent)?;
        if policies.len() > 1 {
            error!(%parent, "Several dynamic registration policies exist, refusing all of them");
            return Err(OperationError::InvalidState);
        }
        Ok(policies.pop())
    }

    /// Effective membership includes nested and dynamic groups.
    fn is_eligible(&self, person: &EntrySealedCommitted) -> bool {
        person.has_class(&EntryClass::Person)
            && (self.eligible.contains(&person.get_uuid())
                || person
                    .get_ava_refer(Attribute::MemberOf)
                    .is_some_and(|groups| !groups.is_disjoint(&self.eligible)))
    }

    /// Whether an existing grant can still be used.
    fn permits<'a>(
        &self,
        tx: &impl QueryServerTransaction<'a>,
        o2rs: &Oauth2RS,
        person: &EntrySealedCommitted,
        grant: &OAuth2DynamicGrant,
    ) -> Result<bool, OperationError> {
        let profile_permitted = match (grant.profile, &self.allowed_profiles) {
            (None, None) => true,
            (Some(profile), Some(allowed)) => {
                profile.valid(grant.binding, grant.pending) && allowed.contains(&profile.profile)
            }
            _ => false,
        };
        Ok(profile_permitted
            && self.generation == grant.generation
            && self.is_eligible(person)
            && enforce::eligibility_matches(person, grant)
            && grant.scopes.is_subset(&self.scopes)
            && grant.scopes.is_subset(&entitled_scopes(o2rs, person))
            && key_is_trusted(tx, self.generation, &grant.key_id)?)
    }
}

/// A key that can't be found was revoked, and its record has since been trimmed. Keys that were
/// only replaced are always kept.
fn key_is_trusted<'a>(
    tx: &impl QueryServerTransaction<'a>,
    generation: Uuid,
    key_id: &str,
) -> Result<bool, OperationError> {
    match tx.get_key_providers().get_key_object_handle(generation) {
        Some(key_object) => key_object.jws_public_jwk(key_id).map(|key| key.is_some()),
        None => Ok(false),
    }
}

/// Unlike for manual clients, this never includes supplemental scopes.
fn entitled_scopes(o2rs: &Oauth2RS, person: &EntrySealedCommitted) -> BTreeSet<String> {
    o2rs.scope_maps
        .iter()
        .filter(|(group, _)| {
            person.attribute_equality(Attribute::MemberOf, &PartialValue::Refer(**group))
        })
        .flat_map(|(_, scopes)| scopes.iter().cloned())
        .collect()
}

/// The signed content of a client ID. This is public, so it has nothing about a person.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Registration {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    profile: Option<DynamicProfile>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    dpop_bound_access_tokens: Option<bool>,
    #[serde(rename = "v")]
    format: u8,
    #[serde(rename = "p")]
    parent: Uuid,
    #[serde(rename = "g")]
    generation: Uuid,
    #[serde(rename = "r")]
    registration: Uuid,
    #[serde(rename = "iat")]
    issued_at: u64,
    /// The end of the start window. Existing grants don't depend on it.
    #[serde(rename = "exp")]
    start_before: u64,
    #[serde(rename = "u")]
    redirect_uris: Vec<Url>,
    #[serde(rename = "s")]
    scopes: BTreeSet<String>,
    #[serde(rename = "n", default, skip_serializing_if = "Option::is_none")]
    label: Option<String>,
}

/// Unverified. This only locates the key that must have signed the rest.
#[derive(Deserialize)]
struct Routing {
    #[serde(rename = "g")]
    generation: Uuid,
}

#[derive(Debug, PartialEq)]
pub enum RegistrationError {
    /// There is no such resource server, or registration isn't enabled for it.
    Unavailable,
    /// Local content replacement requires recovery before serving registrations.
    TemporarilyUnavailable,
    InvalidRedirectUri,
    InvalidClientMetadata(&'static str),
    Server(OperationError),
}

impl From<OperationError> for RegistrationError {
    fn from(err: OperationError) -> Self {
        RegistrationError::Server(err)
    }
}

fn is_loopback_callback(uri: &Url) -> bool {
    uri.scheme() == "http"
        && match uri.host() {
            Some(Host::Ipv4(ip)) => ip == Ipv4Addr::LOCALHOST,
            Some(Host::Ipv6(ip)) => ip == Ipv6Addr::LOCALHOST,
            Some(Host::Domain(_)) | None => false,
        }
}

/// Only the callbacks for native applications in <https://www.rfc-editor.org/rfc/rfc8252>. That
/// is a loopback address without a name, or a private scheme from a reversed domain name.
fn parse_callback(uri: &str) -> Option<Url> {
    if uri.len() > MAX_REDIRECT_URI_LEN {
        return None;
    }
    let url = Url::parse(uri).ok()?;
    let is_private_scheme = url.scheme().contains('.')
        && url.scheme().split('.').all(|label| !label.is_empty())
        && !url.cannot_be_a_base()
        && !uri.contains("://");
    // The response adds these, and the application must not confuse them with its own.
    let has_response_parameter = url
        .query_pairs()
        .any(|(name, _)| matches!(name.as_ref(), "code" | "state" | "error" | "iss"));

    ((is_private_scheme || is_loopback_callback(&url))
        && url.username().is_empty()
        && url.password().is_none()
        && url.fragment().is_none()
        && !has_response_parameter)
        .then_some(url)
}

/// Bound consent labels and reject controls plus known invisible/bidirectional formatting.
/// This is a limited formatting filter, not a general Unicode confusable detector.
fn parse_label(label: &str) -> Result<Option<String>, RegistrationError> {
    let label = label.trim();
    let is_unsafe = |c: char| {
        c.is_control()
            || matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{061c}' | '\u{00ad}' | '\u{180e}' | '\u{e0000}'..='\u{e007f}')
    };
    if label.chars().count() > MAX_LABEL_LEN || label.chars().any(is_unsafe) {
        return Err(RegistrationError::InvalidClientMetadata(
            "client_name is too long or has unsupported characters",
        ));
    }
    Ok((!label.is_empty()).then(|| label.to_string()))
}

/// Code proof is independent of refresh binding and its approval-time deadline.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum CodeProof {
    None,
    AnyKey,
    ExactKey([u8; 32]),
}

impl CodeProof {
    fn jkt(self) -> Option<[u8; 32]> {
        match self {
            Self::ExactKey(jkt) => Some(jkt),
            _ => None,
        }
    }
}

fn code_proof_valid(
    profile: Option<OAuth2DynamicProfile>,
    proof: Option<CodeProof>,
    binding: Option<OAuth2ProofBinding>,
    pending: bool,
) -> bool {
    match profile {
        None => proof.is_none(),
        Some(profile) => {
            profile.valid(binding, pending)
                && match (profile.profile, proof) {
                    (DynamicProfile::Interactive, Some(_)) => true,
                    (
                        DynamicProfile::BackgroundDpop,
                        Some(CodeProof::AnyKey | CodeProof::ExactKey(_)),
                    ) => binding.is_some_and(|binding| {
                        proof.and_then(CodeProof::jkt) == binding.jkt || !pending
                    }),
                    _ => false,
                }
        }
    }
}

/// A client ID that this server issued, under a policy that is still in use.
struct Client {
    #[cfg(any(test, feature = "test"))]
    proof: Option<bound::ProofRequired>,
    code_proof: Option<CodeProof>,
    id: String,
    key_id: String,
    policy: Policy,
    registration: Registration,
}

impl Client {
    fn profile(&self) -> Option<OAuth2DynamicProfile> {
        self.registration
            .profile
            .map(|profile| OAuth2DynamicProfile {
                registration_format: self.registration.format,
                profile,
            })
    }

    fn evidence_matches(&self, profile: Option<OAuth2DynamicProfile>) -> bool {
        self.profile() == profile
    }

    fn effective_scopes(&self, requested: &BTreeSet<String>) -> BTreeSet<String> {
        requested
            .iter()
            .filter(|scope| {
                self.registration.profile != Some(DynamicProfile::Interactive)
                    || scope.as_str() != "offline_access"
            })
            .cloned()
            .collect()
    }

    /// Verify a client ID. This is [`None`] for any that can't be trusted. Only a new
    /// authorisation enforces the start window.
    fn resolve<'a>(
        tx: &mut impl QueryServerTransaction<'a>,
        client_id: &str,
        ct: Duration,
        starts_authorisation: bool,
    ) -> Result<Option<Self>, OperationError> {
        if client_id.len() > MAX_CLIENT_ID_LEN || !installed(tx) {
            return Ok(None);
        }
        let Some(token) = client_id.strip_prefix(PREFIX) else {
            return Ok(None);
        };
        let Some(routing) = token
            .split('.')
            .nth(1)
            .and_then(|payload| general_purpose::URL_SAFE_NO_PAD.decode(payload).ok())
            .and_then(|payload| serde_json::from_slice::<Routing>(&payload).ok())
        else {
            return Ok(None);
        };
        // Everything from here on is only about the generation that must have signed it.
        let policy = match tx.internal_search_uuid(routing.generation) {
            Ok(entry)
                if entry.attribute_equality(
                    Attribute::Class,
                    &PartialValue::new_iutf8(REGISTRATION),
                ) =>
            {
                Policy::from_entry(&entry)
            }
            Ok(_) | Err(OperationError::NoMatchingEntries) => None,
            Err(err) => return Err(err),
        };
        let Some(Policy { parent, .. }) = policy else {
            return Ok(None);
        };
        // There could be another policy for the same resource server.
        let Some(policy) = Policy::read(tx, parent)? else {
            return Ok(None);
        };
        let Some(key_object) = tx
            .get_key_providers()
            .get_key_object_handle(policy.generation)
        else {
            return Ok(None);
        };

        let Ok(jws) = JwsCompact::from_str(token) else {
            return Ok(None);
        };
        // There must be exactly one encoding for each client ID.
        if jws.to_string() != token || jws.header().typ.as_deref() != Some(TOKEN_TYPE) {
            return Ok(None);
        }
        let Some(key_id) = jws.header().kid.clone().map(KeyId::from) else {
            return Ok(None);
        };
        let Some(registration) = key_object
            .jws_verify(&jws)
            .ok()
            .and_then(|jws| jws.from_json::<Registration>().ok())
        else {
            return Ok(None);
        };

        let now = ct.as_secs();
        let profile_valid = match (
            registration.format,
            registration.profile,
            registration.dpop_bound_access_tokens,
            &policy.allowed_profiles,
        ) {
            (1, None, None, None) => true,
            (2, Some(profile), Some(dpop), Some(allowed)) => {
                allowed.contains(&profile) && (profile != DynamicProfile::BackgroundDpop || dpop)
            }
            _ => false,
        };
        let valid = profile_valid
            && registration.parent == policy.parent
            && registration.generation == policy.generation
            && registration.issued_at <= now.saturating_add(CLOCK_SKEW)
            && registration
                .start_before
                .saturating_sub(registration.issued_at)
                <= START_WINDOW
            && (!starts_authorisation || now < registration.start_before);

        Ok(valid.then(|| Client {
            code_proof: None,
            #[cfg(any(test, feature = "test"))]
            proof: None,
            id: client_id.to_string(),
            key_id: key_id.to_string(),
            policy,
            registration,
        }))
    }

    /// The port of a loopback callback can change with each authorisation. Everything else must
    /// match exactly.
    fn permits_redirect(&self, requested: &Url) -> bool {
        self.registration.redirect_uris.iter().any(|registered| {
            if registered == requested {
                return true;
            }
            let without_port = |uri: &Url| {
                let mut uri = uri.clone();
                uri.set_port(None).is_ok().then_some(uri)
            };
            is_loopback_callback(registered)
                && is_loopback_callback(requested)
                && without_port(registered) == without_port(requested)
        })
    }

    /// Permit all of the requested scopes, or nothing.
    fn check_scopes(
        &self,
        o2rs: &Oauth2RS,
        person: &EntrySealedCommitted,
        requested: &BTreeSet<String>,
    ) -> Result<(), Oauth2Error> {
        if !self.policy.is_eligible(person) {
            security_info!(
                person = %person.get_uuid(),
                resource_server = %o2rs.uuid,
                registration = %self.registration.registration,
                "Not eligible to authorise dynamically registered clients"
            );
            return Err(Oauth2Error::AccessDenied);
        }
        if requested.is_empty() {
            return Err(Oauth2Error::InvalidRequest);
        }
        validate_scopes(requested)?;
        if !requested.is_subset(&self.registration.scopes)
            || !requested.is_subset(&self.policy.scopes)
        {
            return Err(Oauth2Error::InvalidScope);
        }
        if !requested.is_subset(&entitled_scopes(o2rs, person)) {
            return Err(Oauth2Error::AccessDenied);
        }
        Ok(())
    }
}

#[serde_as]
#[derive(Serialize, Deserialize)]
struct Consent {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    resource: Option<ResourceSet>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    profile: Option<OAuth2DynamicProfile>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    code_proof: Option<CodeProof>,
    // A parent rename preserves its UUID but changes its issuer.
    issuer: Url,
    #[cfg(any(test, feature = "test"))]
    #[serde(skip_serializing_if = "Option::is_none")]
    proof: Option<bound::ProofRequired>,
    // An API consent has no browser transaction and can't complete one, or vice versa.
    transaction: Option<Uuid>,
    client_id: String,
    session_id: Uuid,
    ident_id: IdentityId,
    expiry: u64,
    state: Option<String>,
    #[serde_as(as = "serde_with::base64::Base64<serde_with::base64::UrlSafe, formats::Unpadded>")]
    code_challenge: Vec<u8>,
    redirect_uri: Url,
    scopes: BTreeSet<String>,
    nonce: Option<String>,
    response_mode: SupportedResponseMode,
}

impl Consent {
    fn decode(
        key: &JweA256KWEncipher,
        ident: &Identity,
        token: &str,
        transaction: Option<&AuthoriseTransaction>,
        ct: Duration,
    ) -> Result<Self, OperationError> {
        let consent: Consent = token
            .strip_prefix(PREFIX)
            .and_then(|token| JweCompact::from_str(token).ok())
            .ok_or(OperationError::InvalidSessionState)
            .and_then(|jwe| {
                key.decipher(&jwe)
                    .map_err(|_| OperationError::CryptographyError)
            })
            .and_then(|jwe| jwe.from_json().map_err(|_| OperationError::SerdeJsonError))
            .map_err(|err| {
                if transaction.is_some() {
                    OperationError::InvalidSessionState
                } else {
                    err
                }
            })?;
        if consent.transaction != transaction.map(AuthoriseTransaction::id)
            || transaction.is_some_and(|tx| tx.client_id() != consent.client_id)
        {
            security_info!("The consent request belongs to another authorisation");
            return Err(OperationError::InvalidSessionState);
        }
        if consent.ident_id != ident.get_event_origin_id()
            || consent.session_id != ident.get_session_id()
        {
            security_info!("The consent request is for another person or session");
            return Err(OperationError::InvalidSessionState);
        }
        if consent.expiry <= ct.as_secs() {
            return Err(if transaction.is_some() {
                OperationError::InvalidSessionState
            } else {
                OperationError::CryptographyError
            });
        }
        Ok(consent)
    }
}

/// The fields differ from [`TokenExchangeCode`], so that neither can be read as the other.
#[serde_as]
#[derive(Serialize, Deserialize)]
struct Code {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    resource: Option<ResourceSet>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    profile: Option<OAuth2DynamicProfile>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    code_proof: Option<CodeProof>,
    /// Required inside the protected code: missing/legacy codes must fail closed.
    /// Only the approving local executor compares this with its process lifetime.
    approval_process: Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    binding: Option<OAuth2ProofBinding>,
    person: Uuid,
    /// The OAuth2 session that waits for this code. It makes the code single use.
    grant: Uuid,
    parent_session: Uuid,
    code_expiry: u64,
    #[serde_as(as = "serde_with::base64::Base64<serde_with::base64::UrlSafe, formats::Unpadded>")]
    challenge: Vec<u8>,
    redirect_uri: Url,
    nonce: Option<String>,
    auth_time: Option<OffsetDateTime>,
}

/// An access token for a dynamic client. The exact client ID can't be recovered from the grant.
#[derive(Serialize, Deserialize, Debug)]
pub(crate) struct DynamicAccess {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) resource: Option<ResourceSet>,
    pub client_id: String,
    pub scopes: BTreeSet<String>,
    pub session_id: Uuid,
    pub parent_session_id: Uuid,
    pub uuid: Uuid,
    pub exp: i64,
    pub iat: i64,
    pub nbf: i64,
    pub nonce: Option<String>,
    pub auth_time: Option<i64>,
}

#[derive(Serialize, Deserialize, Debug)]
pub(crate) struct DynamicRefresh {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) resource: Option<ResourceSet>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) profile: Option<OAuth2DynamicProfile>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) binding: Option<OAuth2ProofBinding>,
    pub scopes: BTreeSet<String>,
    pub session_id: Uuid,
    pub parent_session_id: Uuid,
    pub uuid: Uuid,
    pub exp: i64,
    pub iat: i64,
    pub nonce: Option<String>,
    pub auth_time: Option<OffsetDateTime>,
}

/// What token issuance needs in addition for a dynamic client.
pub(super) struct DynamicContext {
    pub(super) stable_refresh: Option<String>,
    pub client_id: String,
    pub grant: OAuth2DynamicGrant,
    /// When the stored session currently expires.
    pub expires: Option<OffsetDateTime>,
}

/// Whether a code or refresh token is from this grant. The grant only ever loses resources, so an
/// earlier token can have more. If only one of them has the default audience, they don't match.
fn is_from_grant(token: Option<&ResourceSet>, grant: Option<&ResourceSet>) -> bool {
    match (token, grant) {
        (Some(token), Some(grant)) => grant.is_subset(token.as_ref()),
        (None, None) => true,
        (Some(_), None) | (None, Some(_)) => false,
    }
}

/// The resources of an access token that its grant still has. The outer [`None`] is a token that
/// has nothing in common with the grant, the inner one is the default audience.
fn within_grant(
    token: Option<&ResourceSet>,
    grant: Option<&ResourceSet>,
) -> Option<Option<ResourceSet>> {
    match (token, grant) {
        (Some(token), Some(grant)) => token.intersection(grant.as_ref()).map(Some),
        (None, None) => Some(None),
        (Some(_), None) | (None, Some(_)) => None,
    }
}

struct LiveGrant {
    entry: Arc<EntrySealedCommitted>,
    session: OAuth2Session,
    grant: OAuth2DynamicGrant,
}

/// Load a grant and check everything that it depends on. This is [`None`] if it can't be used
/// now. That is never a reason to revoke it, because this replica could be behind.
fn live_grant<'a>(
    tx: &mut impl IdmServerTransaction<'a>,
    o2rs: &Oauth2RS,
    person: Uuid,
    session_id: Uuid,
    parent_session_id: Uuid,
    client_id: &str,
    ct: Duration,
) -> Result<Option<LiveGrant>, OperationError> {
    ensure_serving(tx.get_qs_txn())?;
    // An issue time of zero excludes the grace window.
    let entry = match tx.check_oauth2_account_uuid_valid(
        person,
        session_id,
        Some(parent_session_id),
        0,
        ct,
    ) {
        Ok(Some(entry)) => entry,
        Ok(None) | Err(OperationError::NoMatchingEntries) => return Ok(None),
        Err(err) => return Err(err),
    };
    let Some(session) = entry
        .get_ava_as_oauth2session_map(Attribute::OAuth2Session)
        .and_then(|sessions| sessions.get(&session_id))
        .cloned()
    else {
        return Ok(None);
    };
    let Some(grant) = session.dynamic.as_deref().cloned() else {
        return Ok(None);
    };

    let is_client: bool = grant
        .client_digest
        .as_slice()
        .ct_eq(digest(client_id).as_slice())
        .into();
    let has_expired = session
        .state
        .expires()
        .is_none_or(|expires| expires <= OffsetDateTime::UNIX_EPOCH + ct);
    let profile_deadline_valid = grant.profile.is_none_or(|profile| match profile.profile {
        DynamicProfile::Interactive => grant.binding.is_none(),
        DynamicProfile::BackgroundDpop => grant.binding.is_some_and(|binding| {
            binding.deadline > ct.as_secs()
                && (grant.pending
                    || session
                        .state
                        .expires()
                        .map(|expiry| expiry.unix_timestamp())
                        == Some(binding.deadline as i64))
        }),
    });
    if !is_client || has_expired || !profile_deadline_valid || session.rs_uuid != o2rs.uuid {
        security_info!(%person, grant = %session_id, "The dynamic grant isn't valid for this request");
        return Ok(None);
    }

    let qs = tx.get_qs_txn();
    let Some(policy) = Policy::read(qs, o2rs.uuid)? else {
        return Ok(None);
    };
    if !policy.permits(qs, o2rs, &entry, &grant)? {
        security_info!(%person, grant = %session_id, registration = %grant.registration, "The dynamic grant is blocked by the current policy, key or eligibility");
        return Ok(None);
    }
    Ok(Some(LiveGrant {
        entry,
        session,
        grant,
    }))
}

impl IdmServerProxyReadTransaction<'_> {
    /// Issue a client ID. This only reads the policy, and has no record of the registration.
    #[instrument(level = "debug", skip_all)]
    pub fn oauth2_register(
        &mut self,
        resource_server: &str,
        request: &RegistrationRequest,
        ct: Duration,
    ) -> Result<RegistrationResponse, RegistrationError> {
        self.oauth2_register_inner(resource_server, request, ct, false)
    }

    /// Explicit historical signer for compatibility controls, never normal issuance.
    #[cfg(any(test, feature = "test"))]
    pub(super) fn oauth2_register_legacy(
        &mut self,
        resource_server: &str,
        request: &RegistrationRequest,
        ct: Duration,
    ) -> Result<RegistrationResponse, RegistrationError> {
        self.oauth2_register_inner(resource_server, request, ct, true)
    }

    fn oauth2_register_inner(
        &mut self,
        resource_server: &str,
        request: &RegistrationRequest,
        ct: Duration,
        legacy: bool,
    ) -> Result<RegistrationResponse, RegistrationError> {
        let parent = self
            .oauth2rs
            .inner
            .rs_set_get(resource_server)
            .map(|o2rs| o2rs.uuid)
            .ok_or(RegistrationError::Unavailable)?;
        let policy =
            Policy::read(&mut self.qs_read, parent)?.ok_or(RegistrationError::Unavailable)?;
        // Unsupported registration remains unavailable, including production
        // constructors. The local veto applies before any supported issuance.
        ensure_serving(&mut self.qs_read).map_err(|_| RegistrationError::TemporarilyUnavailable)?;

        if request.redirect_uris.is_empty() || request.redirect_uris.len() > MAX_REDIRECT_URIS {
            return Err(RegistrationError::InvalidRedirectUri);
        }
        let redirect_uris = request
            .redirect_uris
            .iter()
            .map(|uri| parse_callback(uri))
            .collect::<Option<Vec<_>>>()
            .ok_or(RegistrationError::InvalidRedirectUri)?;

        // Without an explicit value the RFC implies a secret, which these clients never get. The
        // response shows what applies.
        if request
            .token_endpoint_auth_method
            .as_ref()
            .is_some_and(|method| method != "none")
        {
            return Err(RegistrationError::InvalidClientMetadata(
                "token_endpoint_auth_method must be none",
            ));
        }
        if request
            .application_type
            .as_ref()
            .is_some_and(|application_type| application_type != "native")
        {
            return Err(RegistrationError::InvalidClientMetadata(
                "application_type must be native",
            ));
        }
        if request.grant_types.as_ref().is_some_and(|types| {
            !types.iter().any(|t| t == "authorization_code")
                || types.iter().collect::<BTreeSet<_>>().len() != types.len()
                || !types
                    .iter()
                    .all(|t| t == "authorization_code" || t == "refresh_token")
        }) {
            return Err(RegistrationError::InvalidClientMetadata(
                "grant_types must be authorization_code, and optionally refresh_token",
            ));
        }
        if request
            .response_types
            .as_ref()
            .is_some_and(|types| types.is_empty() || types.iter().any(|t| t != "code"))
        {
            return Err(RegistrationError::InvalidClientMetadata(
                "response_types must be code",
            ));
        }

        let refresh_requested = request
            .grant_types
            .as_ref()
            .is_some_and(|types| types.iter().any(|grant| grant == "refresh_token"));
        let profile = if legacy {
            if policy.allowed_profiles.is_some() {
                return Err(RegistrationError::Unavailable);
            }
            None
        } else {
            let allowed = policy
                .allowed_profiles
                .as_ref()
                .ok_or(RegistrationError::Unavailable)?;
            if refresh_requested
                && request.dpop_bound_access_tokens == Some(true)
                && allowed.contains(&DynamicProfile::BackgroundDpop)
            {
                Some(DynamicProfile::BackgroundDpop)
            } else if allowed.contains(&DynamicProfile::Interactive) {
                Some(DynamicProfile::Interactive)
            } else {
                return Err(RegistrationError::InvalidClientMetadata(
                    "No compatible profile is allowed",
                ));
            }
        };
        let mut scopes: BTreeSet<String> = match &request.scope {
            Some(scope) => scope
                .split(' ')
                .filter(|scope| policy.scopes.contains(*scope))
                .map(str::to_string)
                .collect(),
            None => policy.scopes.clone(),
        };
        if profile == Some(DynamicProfile::Interactive) {
            scopes.remove("offline_access");
        }
        if scopes.is_empty() {
            return Err(RegistrationError::InvalidClientMetadata(
                "None of the scopes are available",
            ));
        }
        let label = request
            .client_name
            .as_deref()
            .map(parse_label)
            .transpose()?
            .flatten();

        let issued_at = ct.as_secs();
        let registration = Registration {
            format: if legacy { 1 } else { FORMAT },
            profile,
            dpop_bound_access_tokens: (!legacy)
                .then_some(request.dpop_bound_access_tokens.unwrap_or(false)),
            parent,
            generation: policy.generation,
            registration: Uuid::new_v4(),
            issued_at,
            start_before: issued_at + START_WINDOW,
            redirect_uris,
            scopes,
            label,
        };
        let jws = JwsBuilder::into_json(&registration)
            .map(|builder| builder.set_typ(Some(TOKEN_TYPE)).build())
            .map_err(|_| RegistrationError::Server(OperationError::SerdeJsonError))?;
        let token = self
            .qs_read
            .get_key_providers()
            .get_key_object_handle(policy.generation)
            .ok_or(RegistrationError::Unavailable)?
            .jws_es256_sign(&jws, ct)?;
        let client_id = format!("{PREFIX}{token}");
        if client_id.len() > MAX_CLIENT_ID_LEN {
            return Err(RegistrationError::InvalidClientMetadata(
                "The metadata is too long",
            ));
        }

        Ok(RegistrationResponse {
            dpop_bound_access_tokens: registration.dpop_bound_access_tokens.unwrap_or(false),
            client_id,
            client_id_issued_at: issued_at,
            redirect_uris: registration.redirect_uris,
            client_name: registration.label,
            scope: registration.scopes,
            grant_types: if profile == Some(DynamicProfile::Interactive) {
                vec!["authorization_code".to_string()]
            } else {
                vec![
                    "authorization_code".to_string(),
                    "refresh_token".to_string(),
                ]
            },
            response_types: vec!["code".to_string()],
            token_endpoint_auth_method: "none".to_string(),
            application_type: "native".to_string(),
        })
    }

    /// The equivalent of `check_oauth2_authorisation` for a client ID from registration.
    #[instrument(level = "debug", skip_all)]
    pub fn check_oauth2_dynamic_authorisation(
        &mut self,
        maybe_ident: Option<&Identity>,
        auth_req: &AuthorisationRequest,
        auth_req_ctx: &AuthorisationRequestContext,
        ct: Duration,
    ) -> Result<AuthoriseResponse, Oauth2Error> {
        self.check_oauth2_dynamic_authorisation_with_capture(
            maybe_ident,
            auth_req,
            auth_req_ctx,
            None,
            ct,
        )
    }

    pub fn check_oauth2_dynamic_authorisation_with_capture(
        &mut self,
        maybe_ident: Option<&Identity>,
        auth_req: &AuthorisationRequest,
        auth_req_ctx: &AuthorisationRequestContext,
        capture: Option<&DpopJktCapture>,
        ct: Duration,
    ) -> Result<AuthoriseResponse, Oauth2Error> {
        let client = DynamicClient::start(&mut self.qs_read, &auth_req.client_id, ct)
            .map_err(serving_oauth_error)?
            .ok_or(Oauth2Error::InvalidClientId)?
            .capture(capture)?;
        self.check_oauth2_authorisation_inner(
            maybe_ident,
            auth_req,
            auth_req_ctx,
            None,
            ct,
            Some(&client),
        )
    }

    /// A refusal writes nothing, so other grants are unaffected.
    #[instrument(level = "debug", skip_all)]
    pub fn check_oauth2_dynamic_reject(
        &mut self,
        ident: &Identity,
        consent_token: &str,
        ct: Duration,
    ) -> Result<AuthoriseReject, OperationError> {
        self.check_oauth2_dynamic_reject_inner(ident, consent_token, None, ct)
    }

    pub(super) fn check_oauth2_dynamic_reject_inner(
        &mut self,
        ident: &Identity,
        consent_token: &str,
        transaction: Option<&AuthoriseTransaction>,
        ct: Duration,
    ) -> Result<AuthoriseReject, OperationError> {
        let consent = Consent::decode(
            &self.oauth2rs.inner.consent_key,
            ident,
            consent_token,
            transaction,
            ct,
        )?;
        let client = Client::resolve(&mut self.qs_read, &consent.client_id, ct, false)?
            .ok_or(OperationError::InvalidRequestState)?;
        if !client.evidence_matches(consent.profile)
            || (client.registration.format == 1 && consent.code_proof.is_some())
            || (client.registration.dpop_bound_access_tokens == Some(true)
                && consent.code_proof == Some(CodeProof::None))
        {
            return Err(OperationError::InvalidRequestState);
        }
        let o2rs = self
            .oauth2rs
            .inner
            .rs_from_uuid(&client.policy.parent)
            .filter(|o2rs| o2rs.iss == consent.issuer)
            .ok_or(OperationError::InvalidRequestState)?;
        security_info!(
            person = %ident.get_uuid(),
            resource_server = %client.policy.parent,
            registration = %client.registration.registration,
            "Refused a dynamically registered client"
        );
        Ok(AuthoriseReject {
            issuer: o2rs.response_issuer(),
            redirect_uri: consent.redirect_uri,
            error: Oauth2Error::AccessDenied,
            state: consent.state,
            response_mode: consent.response_mode,
        })
    }

    fn live_access(
        &mut self,
        o2rs: &Oauth2RS,
        token: &DynamicAccess,
        ct: Duration,
    ) -> Result<Option<(LiveGrant, Option<ResourceSet>)>, Oauth2Error> {
        ensure_serving(&mut self.qs_read).map_err(serving_oauth_error)?;
        if token.exp <= ct.as_secs() as i64 {
            return Ok(None);
        }
        live_grant(
            self,
            o2rs,
            token.uuid,
            token.session_id,
            token.parent_session_id,
            &token.client_id,
            ct,
        )
        .map(|live| {
            let live = live.filter(|live| !live.grant.pending)?;
            let resource = within_grant(token.resource.as_ref(), live.grant.resource.as_ref())?;
            Some((live, resource))
        })
        .map_err(serving_oauth_error)
    }

    pub(super) fn introspect_dynamic(
        &mut self,
        o2rs: &Oauth2RS,
        token: DynamicAccess,
        ct: Duration,
    ) -> Result<AccessTokenIntrospectResponse, Oauth2Error> {
        let Some((live, resource)) = self.live_access(o2rs, &token, ct)? else {
            return Ok(AccessTokenIntrospectResponse::inactive(token.session_id));
        };
        let Ok(resource) = o2rs.current_resource(resource.as_ref()) else {
            return Ok(AccessTokenIntrospectResponse::inactive(token.session_id));
        };
        let username = if o2rs.prefer_short_username {
            live.entry
                .get_ava_single_iname(Attribute::Name)
                .map(str::to_string)
        } else {
            live.entry.get_ava_single_proto_string(Attribute::Spn)
        };
        Ok(AccessTokenIntrospectResponse {
            active: true,
            scope: token.scopes,
            client_id: Some(token.client_id),
            username,
            token_type: Some(AccessTokenType::Bearer),
            iat: Some(token.iat),
            exp: Some(token.exp),
            nbf: Some(token.nbf),
            sub: Some(token.uuid.to_string()),
            aud: Some(o2rs.audience(resource)),
            iss: Some(o2rs.iss.to_string()),
            jti: token.session_id,
        })
    }

    pub(super) fn userinfo_dynamic(
        &mut self,
        o2rs: &Oauth2RS,
        token: DynamicAccess,
        ct: Duration,
    ) -> Result<OidcToken, Oauth2Error> {
        let (live, resource) = self
            .live_access(o2rs, &token, ct)?
            .ok_or(Oauth2Error::InvalidToken)?;
        if !o2rs.accepts_userinfo_audience(resource.as_ref()) {
            return Err(Oauth2Error::InvalidToken);
        }
        if !token.scopes.contains(OAUTH2_SCOPE_OPENID) {
            return Err(Oauth2Error::InsufficientScope);
        }
        let account = Account::try_from_entry_ro(&live.entry, &mut self.qs_read)
            .map_err(Oauth2Error::ServerError)?;
        Ok(OidcToken {
            iss: o2rs.iss.clone(),
            sub: OidcSubject::U(token.uuid),
            aud: token.client_id.clone(),
            iat: token.iat,
            nbf: Some(token.nbf),
            exp: token.exp,
            auth_time: token.auth_time,
            nonce: token.nonce,
            at_hash: None,
            acr: None,
            amr: None,
            azp: Some(token.client_id),
            jti: Some(token.session_id.to_string()),
            s_claims: s_claims_for_account(o2rs, &account, &token.scopes),
            claims: extra_claims_for_account(&account, &BTreeMap::new(), &token.scopes),
        })
    }

    /// Discovery that includes what an administrator enabled for this resource server.
    pub fn oauth2_openid_discovery_effective(
        &mut self,
        client_id: &str,
    ) -> Result<OidcDiscoveryResponse, OperationError> {
        let mut metadata = self.oauth2_openid_discovery(client_id)?;
        let enabled = self.enabled_features(client_id)?;
        if let Some(endpoint) = enabled.registration_endpoint {
            metadata.registration_endpoint = Some(endpoint);
            metadata.authorization_response_iss_parameter_supported =
                valid_issuer(&metadata.issuer).then_some(true);
            permit_public_clients(
                &mut metadata.token_endpoint_auth_methods_supported,
                &mut metadata.code_challenge_methods_supported,
            );
        }
        if enabled.authenticated_introspection {
            metadata.introspection_endpoint_auth_methods_supported =
                vec![EndpointAuthMethod::ClientSecretBasic];
        }
        Ok(metadata)
    }

    /// The same for RFC 8414.
    pub fn oauth2_rfc8414_metadata_effective(
        &mut self,
        client_id: &str,
    ) -> Result<Oauth2Rfc8414MetadataResponse, OperationError> {
        let mut metadata = self.oauth2_rfc8414_metadata(client_id)?;
        let enabled = self.enabled_features(client_id)?;
        if let Some(endpoint) = enabled.registration_endpoint {
            metadata.registration_endpoint = Some(endpoint);
            metadata.authorization_response_iss_parameter_supported =
                valid_issuer(&metadata.issuer).then_some(true);
            permit_public_clients(
                &mut metadata.token_endpoint_auth_methods_supported,
                &mut metadata.code_challenge_methods_supported,
            );
        }
        if enabled.authenticated_introspection {
            metadata.introspection_endpoint_auth_methods_supported =
                vec![EndpointAuthMethod::ClientSecretBasic];
        }
        Ok(metadata)
    }

    fn enabled_features(&mut self, client_id: &str) -> Result<EnabledFeatures, OperationError> {
        let (parent, iss) = self
            .oauth2rs
            .inner
            .rs_set_get(client_id)
            .map(|o2rs| (o2rs.uuid, o2rs.iss.clone()))
            .ok_or(OperationError::NoMatchingEntries)?;
        // Only a single enabled generation can advertise DCR. Read errors,
        // including invalid storage, still propagate to the caller.
        let mut policies = Policy::read_all(&mut self.qs_read, parent)?;
        let policy = if policies.len() == 1 {
            policies.pop()
        } else {
            None
        };
        let registration_endpoint = policy.map(|_| {
            let mut endpoint = iss;
            let path = format!("{}/register", endpoint.path());
            endpoint.set_path(&path);
            endpoint
        });
        Ok(EnabledFeatures {
            registration_endpoint,
            authenticated_introspection: admin::introspection_policy(&mut self.qs_read, parent)?
                .is_some(),
        })
    }
}

/// RFC 9207 §2 requires the exact HTTPS issuer without a query or fragment.
fn valid_issuer(issuer: &Url) -> bool {
    issuer.scheme() == "https"
        && issuer.username().is_empty()
        && issuer.password().is_none()
        && issuer.query().is_none()
        && issuer.fragment().is_none()
}

impl Oauth2RS {
    pub(super) fn response_issuer(&self) -> Option<Url> {
        valid_issuer(&self.iss).then(|| self.iss.clone())
    }

    /// Support is advertised for the entire issuer, including its manual client. A missing
    /// or ambiguous policy must not make the manual client dependent on registration.
    pub(super) fn manual_response_issuer<'a>(
        &self,
        tx: &mut impl QueryServerTransaction<'a>,
    ) -> Option<Url> {
        if Policy::read(tx, self.uuid).is_ok_and(|policy| policy.is_some()) {
            self.response_issuer()
        } else {
            None
        }
    }
}

struct EnabledFeatures {
    registration_endpoint: Option<Url>,
    authenticated_introspection: bool,
}

fn permit_public_clients(methods: &mut Vec<EndpointAuthMethod>, pkce: &mut Vec<PkceAlg>) {
    if !methods.contains(&EndpointAuthMethod::None) {
        methods.push(EndpointAuthMethod::None);
    }
    if pkce.is_empty() {
        pkce.push(PkceAlg::S256);
    }
}

/// A verified client, for the checks that it shares with manual clients. Those can't create one.
pub(super) struct DynamicClient(Client);

impl DynamicClient {
    pub(super) fn start<'a>(
        tx: &mut impl QueryServerTransaction<'a>,
        client_id: &str,
        started_at: Duration,
    ) -> Result<Option<Self>, OperationError> {
        ensure_serving(tx)?;
        Client::resolve(tx, client_id, started_at, true).map(|client| client.map(Self))
    }

    pub(super) fn capture(mut self, capture: Option<&DpopJktCapture>) -> Result<Self, Oauth2Error> {
        if self.0.registration.format == 2 {
            let jkt = match capture {
                Some(DpopJktCapture::Absent) => None,
                Some(DpopJktCapture::Single(value)) => {
                    Some(dpop::parse_jkt(value).map_err(|_| Oauth2Error::InvalidRequest)?)
                }
                None | Some(DpopJktCapture::Invalid | DpopJktCapture::Duplicate) => {
                    return Err(Oauth2Error::InvalidRequest)
                }
            };
            self.0.code_proof = Some(match jkt {
                Some(jkt) => CodeProof::ExactKey(jkt),
                None if self.0.registration.dpop_bound_access_tokens == Some(true) => {
                    CodeProof::AnyKey
                }
                None => CodeProof::None,
            });
        }
        Ok(self)
    }

    pub(super) fn requires_capture(&self) -> bool {
        self.0.registration.format == 2
    }

    pub(super) fn resource_server(&self) -> Uuid {
        self.0.policy.parent
    }

    pub(super) fn permits_redirect(&self, requested: &Url) -> bool {
        self.0.permits_redirect(requested)
    }

    /// Always ask for consent. An earlier approval was for another registration, or is over.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn request_consent(
        &self,
        o2rs: &Oauth2RS,
        ident: &Identity,
        auth_req: &AuthorisationRequest,
        code_challenge: Option<Vec<u8>>,
        resource: Option<ResourceSet>,
        response_mode: SupportedResponseMode,
        consent_key: &JweA256KWEncipher,
        transaction: Option<Uuid>,
        ct: Duration,
    ) -> Result<AuthoriseResponse, Oauth2Error> {
        let client = &self.0;
        let person = ident.get_user_entry().ok_or(Oauth2Error::AccessDenied)?;
        if client.registration.format == 2 && client.code_proof.is_none() {
            return Err(Oauth2Error::InvalidRequest);
        }
        let scopes = client.effective_scopes(&auth_req.scope);
        client.check_scopes(o2rs, &person, &scopes)?;

        if auth_req.prompt.contains(&Prompt::None) {
            return Ok(AuthoriseResponse::Reject(AuthoriseReject {
                issuer: o2rs.response_issuer(),
                redirect_uri: auth_req.redirect_uri.clone(),
                error: Oauth2Error::InteractionRequired,
                state: auth_req.state.clone(),
                response_mode,
            }));
        }

        let code_challenge = code_challenge
            .filter(|challenge| challenge.len() == Sha256::output_size())
            .ok_or(Oauth2Error::InvalidRequest)?;
        let account = person
            .get_ava_single_proto_string(Attribute::Spn)
            .ok_or(Oauth2Error::ServerError(OperationError::InvalidEntryState))?;

        let mut pii_scopes = BTreeSet::default();
        if auth_req.scope.contains(OAUTH2_SCOPE_OPENID)
            && auth_req.scope.contains(OAUTH2_SCOPE_EMAIL)
        {
            pii_scopes.insert(OAUTH2_SCOPE_EMAIL.to_string());
            pii_scopes.insert("email_verified".to_string());
        }
        if auth_req.scope.contains(OAUTH2_SCOPE_SSH_PUBLICKEYS) {
            pii_scopes.insert(OAUTH2_SCOPE_SSH_PUBLICKEYS.to_string());
        }

        let consent = Consent {
            resource: resource.clone(),
            profile: client.profile(),
            code_proof: client.code_proof,
            issuer: o2rs.iss.clone(),
            #[cfg(any(test, feature = "test"))]
            proof: client.proof,
            transaction,
            client_id: client.id.clone(),
            session_id: ident.get_session_id(),
            ident_id: ident.get_event_origin_id(),
            expiry: ct.as_secs() + CONSENT_LIFETIME,
            state: auth_req.state.clone(),
            code_challenge,
            redirect_uri: auth_req.redirect_uri.clone(),
            scopes: scopes.clone(),
            nonce: auth_req.nonce.clone(),
            response_mode,
        };
        let consent_token = JweBuilder::into_json(&consent)
            .map_err(|_| OperationError::SerdeJsonError)
            .and_then(|builder| {
                consent_key
                    .encipher::<JweA256GCMEncipher>(&builder.build())
                    .map_err(|_| OperationError::CryptographyError)
            })
            .map(|token| format!("{PREFIX}{token}"))
            .map_err(Oauth2Error::ServerError)?;

        Ok(AuthoriseResponse::DynamicConsentRequested {
            background_access: client.registration.profile != Some(DynamicProfile::Interactive),
            service_name: o2rs.displayname.clone(),
            resources: resource.map(Into::into).unwrap_or_default(),
            unverified_label: client.registration.label.clone(),
            registration: client.registration.registration,
            account,
            scopes: scopes.clone(),
            pii_scopes,
            consent_token,
        })
    }
}

impl IdmServerProxyWriteTransaction<'_> {
    /// Record the approval, and issue the code that exchanges it for tokens. The grant exists from
    /// here on, so that a loss of eligibility also ends an authorisation that is still in flight.
    #[instrument(level = "debug", skip_all)]
    pub fn check_oauth2_dynamic_permit(
        &mut self,
        ident: &Identity,
        consent_token: &str,
        ct: Duration,
    ) -> Result<AuthorisePermitSuccess, OperationError> {
        self.check_oauth2_dynamic_permit_inner(ident, consent_token, None, ct)
    }

    pub(super) fn check_oauth2_dynamic_permit_inner(
        &mut self,
        ident: &Identity,
        consent_token: &str,
        transaction: Option<&AuthoriseTransaction>,
        ct: Duration,
    ) -> Result<AuthorisePermitSuccess, OperationError> {
        ensure_serving(&mut self.qs_write)?;
        let consent = Consent::decode(
            &self.oauth2rs.inner.consent_key,
            ident,
            consent_token,
            transaction,
            ct,
        )?;
        let client = Client::resolve(&mut self.qs_write, &consent.client_id, ct, false)?
            .ok_or(OperationError::InvalidRequestState)?;
        if !client.evidence_matches(consent.profile)
            || (client.registration.format == 1 && consent.code_proof.is_some())
            || (client.registration.dpop_bound_access_tokens == Some(true)
                && consent.code_proof == Some(CodeProof::None))
        {
            return Err(OperationError::InvalidRequestState);
        }
        let o2rs = self
            .oauth2rs
            .inner
            .rs_from_uuid(&client.policy.parent)
            .filter(|o2rs| o2rs.iss == consent.issuer)
            .cloned()
            .ok_or(OperationError::InvalidRequestState)?;
        if !o2rs.permits_resource(consent.resource.as_ref()) {
            // The next step of a browser transaction tells the application.
            return Err(if transaction.is_some() {
                OperationError::InvalidSessionState
            } else {
                OperationError::InvalidRequestState
            });
        }
        let person = ident.get_user_entry().ok_or(OperationError::AccessDenied)?;
        client
            .check_scopes(&o2rs, &person, &consent.scopes)
            .map_err(|_| OperationError::AccessDenied)?;

        let grant_id = Uuid::new_v4();
        let person = ident.get_uuid();
        let current_person = self.qs_write.internal_search_uuid(person)?;
        let eligibility = enforce::eligibility_at_approval(
            &current_person,
            client.policy.generation,
            self.qs_write.get_server_uuid(),
        )
        .ok_or(OperationError::InvalidRequestState)?;
        // A session is only replaced by one that expires later. The exchange therefore must not
        // be able to produce an earlier time than this.
        let expiry = ct.as_secs()
            + if client.registration.profile == Some(DynamicProfile::Interactive) {
                CODE_LIFETIME
            } else {
                CODE_LIFETIME.min(u64::from(o2rs.refresh_token_expiry).saturating_sub(1))
            };
        let now = OffsetDateTime::UNIX_EPOCH + ct;

        #[cfg(any(test, feature = "test"))]
        let binding = consent.proof.map(|proof| OAuth2ProofBinding {
            jkt: proof.jkt,
            deadline: ct.as_secs() + u64::from(o2rs.refresh_token_expiry),
        });
        #[cfg(not(any(test, feature = "test")))]
        let binding = None;
        let binding = if client.registration.format == 2 {
            match (client.registration.profile, consent.code_proof) {
                (Some(DynamicProfile::Interactive), Some(_)) => None,
                (
                    Some(DynamicProfile::BackgroundDpop),
                    Some(proof @ (CodeProof::AnyKey | CodeProof::ExactKey(_))),
                ) => Some(OAuth2ProofBinding {
                    jkt: proof.jkt(),
                    deadline: ct.as_secs() + u64::from(o2rs.refresh_token_expiry),
                }),
                _ => return Err(OperationError::InvalidRequestState),
            }
        } else {
            binding
        };
        if !code_proof_valid(consent.profile, consent.code_proof, binding, true) {
            return Err(OperationError::InvalidRequestState);
        }
        let code = JweBuilder::into_json(&Code {
            resource: consent.resource.clone(),
            profile: consent.profile,
            code_proof: consent.code_proof,
            approval_process: self.oauth2_approval_process,
            binding,
            person,
            grant: grant_id,
            parent_session: ident.get_session_id(),
            code_expiry: expiry,
            challenge: consent.code_challenge,
            redirect_uri: consent.redirect_uri.clone(),
            nonce: consent.nonce,
            auth_time: ident.last_verified_at(),
        })
        .map_err(|_| OperationError::SerdeJsonError)
        .and_then(|builder| {
            o2rs.key_object
                .jwe_a256gcm_encrypt(&builder.build(), ct)
                .map(|code| code.to_string())
        })?;

        let session = OAuth2Session {
            parent: Some(ident.get_session_id()),
            state: SessionState::ExpiresAt(
                OffsetDateTime::UNIX_EPOCH + Duration::from_secs(expiry),
            ),
            issued_at: now,
            rs_uuid: o2rs.uuid,
            dynamic: Some(Box::new(OAuth2DynamicGrant {
                resource: consent.resource,
                profile: client.profile(),
                eligibility: Some(eligibility),
                binding,
                writer: Some(self.qs_write.get_server_uuid()),
                client_digest: digest(&client.id),
                registration: client.registration.registration,
                generation: client.policy.generation,
                key_id: client.key_id,
                authorised_at: now,
                scopes: consent.scopes.clone(),
                label: client.registration.label,
                pending: true,
            })),
            rotated_from: None,
            current_refresh: None,
            authorised_at: None,
        };
        self.qs_write.internal_modify_uuid(
            person,
            &ModifyList::new_append(
                Attribute::OAuth2Session,
                Value::OAuth2Session(grant_id, session),
            ),
        )?;

        security_info!(
            %person,
            grant = %grant_id,
            resource_server = %o2rs.uuid,
            registration = %client.registration.registration,
            scopes = ?consent.scopes,
            "Approved a dynamically registered client"
        );
        Ok(AuthorisePermitSuccess {
            issuer: o2rs.response_issuer(),
            redirect_uri: consent.redirect_uri,
            state: consent.state,
            code,
            response_mode: consent.response_mode,
        })
    }
}

/// The grant names the replica to contact. This decision carries no right to
/// issue tokens and is never accepted as input by the token endpoint.
struct GrantRoute {
    writer: Uuid,
    grant: Uuid,
}

enum TokenProof<'a> {
    Code(Code),
    Refresh(DynamicRefresh, Option<&'a BTreeSet<String>>),
}

impl TokenProof<'_> {
    fn code(
        o2rs: &Oauth2RS,
        code: &str,
        redirect_uri: &Url,
        code_verifier: Option<&str>,
        ct: Duration,
    ) -> Result<Code, Oauth2Error> {
        let code: Code = JweCompact::from_str(code)
            .ok()
            .and_then(|jwe| o2rs.key_object.jwe_decrypt(&jwe).ok())
            .and_then(|jwe| jwe.from_json().ok())
            .ok_or(Oauth2Error::InvalidRequest)?;
        if code.code_expiry <= ct.as_secs() {
            return Err(Oauth2Error::InvalidRequest);
        }
        let verified = code_verifier
            .map(|verifier| PkceS256Secret::from(verifier.to_string()))
            .is_some_and(|verifier| verifier.verify(&code.challenge));
        if !verified {
            security_info!(grant = %code.grant, "PKCE code verification failed");
            return Err(Oauth2Error::InvalidRequest);
        }
        if *redirect_uri != code.redirect_uri {
            return Err(Oauth2Error::InvalidOrigin);
        }

        Ok(code)
    }

    fn refresh(
        o2rs: &Oauth2RS,
        refresh_token: &str,
        ct: Duration,
    ) -> Result<DynamicRefresh, Oauth2Error> {
        let token: Oauth2TokenType = JweCompact::from_str(refresh_token)
            .ok()
            .and_then(|jwe| o2rs.key_object.jwe_decrypt(&jwe).ok())
            .and_then(|jwe| jwe.from_json().ok())
            .ok_or(Oauth2Error::InvalidRequest)?;
        let Oauth2TokenType::DynamicRefresh(token) = token else {
            return Err(Oauth2Error::InvalidRequest);
        };
        if token.exp <= ct.as_secs() as i64 {
            return Err(Oauth2Error::InvalidGrant);
        }

        Ok(token)
    }
}

impl Client {
    fn for_token<'a>(
        tx: &mut impl QueryServerTransaction<'a>,
        servers: &Oauth2RSInner,
        client_auth_info: &ClientAuthInfo,
        client_auth: &ClientAuth,
        ct: Duration,
    ) -> Result<(Self, Oauth2RS), Oauth2Error> {
        ensure_serving(tx).map_err(serving_oauth_error)?;
        // These clients never have a secret, so one is a mistake or an attack.
        if client_auth_info.basic_authz.is_some() || client_auth.client_secret.is_some() {
            return Err(Oauth2Error::InvalidRequest);
        }
        let client = Self::resolve(tx, &client_auth.client_id, ct, false)
            .map_err(Oauth2Error::ServerError)?
            .ok_or(Oauth2Error::AuthenticationRequired)?;
        let o2rs = servers
            .rs_from_uuid(&client.policy.parent)
            .cloned()
            .ok_or(Oauth2Error::AuthenticationRequired)?;
        Ok((client, o2rs))
    }

    /// Both ingress and owner must verify the original request against their
    /// own view. Missing state never implies authority, even during replication.
    fn check_grant<'a, 'r>(
        &self,
        tx: &mut impl IdmServerTransaction<'a>,
        o2rs: &Oauth2RS,
        request: &'r GrantTypeReq,
        ct: Duration,
    ) -> Result<(GrantRoute, LiveGrant, TokenProof<'r>), Oauth2Error> {
        if self.registration.profile == Some(DynamicProfile::Interactive)
            && matches!(request, GrantTypeReq::RefreshToken { .. })
        {
            return Err(Oauth2Error::UnauthorizedClient);
        }
        let proof = match request {
            GrantTypeReq::AuthorizationCode {
                resource: _,
                code,
                redirect_uri,
                code_verifier,
            } => TokenProof::Code(TokenProof::code(
                o2rs,
                code,
                redirect_uri,
                code_verifier.as_deref(),
                ct,
            )?),
            GrantTypeReq::RefreshToken {
                resource: _,
                refresh_token,
                scope,
            } => TokenProof::Refresh(
                TokenProof::refresh(o2rs, refresh_token, ct)?,
                scope.as_ref(),
            ),
            GrantTypeReq::ClientCredentials { .. }
            | GrantTypeReq::TokenExchange { .. }
            | GrantTypeReq::DeviceCode { .. } => return Err(Oauth2Error::UnauthorizedClient),
        };
        let (person, grant, parent) = match &proof {
            TokenProof::Code(code) => (code.person, code.grant, code.parent_session),
            TokenProof::Refresh(token, _) => {
                (token.uuid, token.session_id, token.parent_session_id)
            }
        };
        let live = live_grant(tx, o2rs, person, grant, parent, &self.id, ct)
            .map_err(serving_oauth_error)?
            .ok_or(Oauth2Error::InvalidGrant)?;
        let evidence_valid = self.evidence_matches(live.grant.profile)
            && match &proof {
                TokenProof::Code(code) => {
                    self.evidence_matches(code.profile)
                        && code.binding == live.grant.binding
                        && is_from_grant(code.resource.as_ref(), live.grant.resource.as_ref())
                        && code_proof_valid(code.profile, code.code_proof, code.binding, true)
                        && (self.registration.dpop_bound_access_tokens != Some(true)
                            || code.code_proof != Some(CodeProof::None))
                }
                TokenProof::Refresh(token, _) => {
                    self.evidence_matches(token.profile)
                        && token.binding == live.grant.binding
                        && is_from_grant(token.resource.as_ref(), live.grant.resource.as_ref())
                }
            };
        if !evidence_valid
            || live.session.parent != Some(parent)
            || (matches!(proof, TokenProof::Refresh(..)) && live.grant.pending)
        {
            return Err(Oauth2Error::InvalidGrant);
        }
        o2rs.select_granted_resource(request.resource_indicators(), live.grant.resource.as_ref())?;
        let writer = live.grant.writer.ok_or(Oauth2Error::InvalidGrant)?;
        Ok((GrantRoute { writer, grant }, live, proof))
    }
}

impl TokenProof<'_> {
    fn binding(&self) -> Option<OAuth2ProofBinding> {
        match self {
            Self::Code(code) => code.binding,
            Self::Refresh(token, _) => token.binding,
        }
    }
}

impl IdmServerProxyWriteTransaction<'_> {
    /// The token endpoint for a client ID from registration.
    pub(super) fn check_oauth2_dynamic_token(
        &mut self,
        client_auth_info: &ClientAuthInfo,
        client_auth: &ClientAuth,
        token_req: &AccessTokenRequest,
        ct: Duration,
    ) -> Result<AccessTokenResponse, Oauth2Error> {
        let (client, o2rs) = Client::for_token(
            &mut self.qs_write,
            &self.oauth2rs.inner,
            client_auth_info,
            client_auth,
            ct,
        )?;
        let (route, live, proof) = client.check_grant(self, &o2rs, &token_req.grant_type, ct)?;
        if live.grant.binding.is_some()
            || proof.binding().is_some()
            || matches!(&proof, TokenProof::Code(code) if matches!(code.code_proof, Some(CodeProof::AnyKey | CodeProof::ExactKey(_))))
        {
            // No fallback to the original endpoint, even with an incomplete replica.
            return Err(Oauth2Error::InvalidGrant);
        }
        // Check before handling reuse, which can revoke a grant even when
        // the token endpoint returns InvalidGrant.
        if route.writer != self.qs_write.get_server_uuid() {
            security_info!(grant = %route.grant, "This replica cannot issue tokens for this dynamic grant");
            return Err(Oauth2Error::InvalidGrant);
        }
        let resources = token_req.grant_type.resource_indicators();
        match proof {
            TokenProof::Code(code) => {
                // Restart abandons pending approvals, while settled-code reuse
                // retains the existing revocation behavior on its owning writer.
                if live.grant.pending {
                    self.check_dynamic_code_owner(&route, &code)?;
                }
                self.exchange_dynamic_code(&o2rs, &client, live, code, resources, ct)
            }
            TokenProof::Refresh(token, requested) => {
                self.refresh_dynamic(&o2rs, &client, live, token, requested, resources, ct)
            }
        }
    }

    /// Called only by local code execution after resolving the stored matching grant.
    /// Ingress preflight must leave this to the approving process, so a foreign
    /// replica may still route a valid code. Restart abandons unfinished approvals.
    fn check_dynamic_code_owner(&self, route: &GrantRoute, code: &Code) -> Result<(), Oauth2Error> {
        if route.writer != self.qs_write.get_server_uuid()
            || code.approval_process != self.oauth2_approval_process
        {
            return Err(Oauth2Error::InvalidGrant);
        }
        Ok(())
    }

    fn exchange_dynamic_code(
        &mut self,
        o2rs: &Oauth2RS,
        client: &Client,
        live: LiveGrant,
        code: Code,
        resources: &[String],
        ct: Duration,
    ) -> Result<AccessTokenResponse, Oauth2Error> {
        if !live.grant.pending {
            // The client and the verifier are right, so someone has a copy of both.
            security_info!(grant = %code.grant, "An authorisation code was used again, revoking its grant");
            self.revoke_dynamic(code.person, code.grant)?;
            return Err(Oauth2Error::InvalidGrant);
        }

        let access_resource =
            o2rs.select_granted_resource(resources, live.grant.resource.as_ref())?;
        let mut grant = live.grant;
        grant.pending = false;
        let session_ctx = OAuth2SessionContext {
            auth_time: code.auth_time,
            nonce: code.nonce,
            account_uuid: code.person,
            resource: grant.resource.clone(),
            access_resource,
            dynamic: Some(DynamicContext {
                client_id: client.id.clone(),
                stable_refresh: None,
                grant: grant.clone(),
                expires: live.session.state.expires(),
            }),
            adfs_client_id: None,
            lasting: None,
            step: RefreshStep::First,
        };
        self.generate_access_token_response(
            o2rs,
            ct,
            grant.scopes,
            Some(code.parent_session),
            code.grant,
            session_ctx,
        )
    }

    fn refresh_dynamic(
        &mut self,
        o2rs: &Oauth2RS,
        client: &Client,
        live: LiveGrant,
        token: DynamicRefresh,
        requested: Option<&BTreeSet<String>>,
        resources: &[String],
        ct: Duration,
    ) -> Result<AccessTokenResponse, Oauth2Error> {
        // The same rule as for manual clients.
        if token.iat < live.session.issued_at.unix_timestamp() {
            security_info!(grant = %token.session_id, "A refresh token was used again, revoking its grant");
            self.revoke_dynamic(token.uuid, token.session_id)?;
            return Err(Oauth2Error::InvalidGrant);
        }

        let scopes = match requested {
            Some(requested) if requested.is_subset(&token.scopes) => requested.clone(),
            Some(_) => return Err(Oauth2Error::InvalidScope),
            None => token.scopes,
        };
        let access_resource =
            o2rs.select_granted_resource(resources, live.grant.resource.as_ref())?;
        let session_ctx = OAuth2SessionContext {
            auth_time: token.auth_time,
            nonce: token.nonce,
            account_uuid: token.uuid,
            resource: live.grant.resource.clone(),
            access_resource,
            dynamic: Some(DynamicContext {
                client_id: client.id.clone(),
                stable_refresh: None,
                grant: live.grant,
                expires: live.session.state.expires(),
            }),
            adfs_client_id: None,
            lasting: None,
            step: RefreshStep::First,
        };
        self.generate_access_token_response(
            o2rs,
            ct,
            scopes,
            Some(token.parent_session_id),
            token.session_id,
            session_ctx,
        )
    }

    fn revoke_dynamic(&mut self, person: Uuid, grant: Uuid) -> Result<(), Oauth2Error> {
        self.qs_write
            .internal_modify_uuid(
                person,
                &ModifyList::new_list(vec![Modify::Removed(
                    Attribute::OAuth2Session,
                    PartialValue::Refer(grant),
                )]),
            )
            .map_err(Oauth2Error::ServerError)
    }
}
