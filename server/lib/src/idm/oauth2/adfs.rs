//! Compatibility with applications that only work with AD FS.
//!
//! An administrator enables this for each public client. It relaxes some checks, so it only applies
//! to requests on the `/adfs` endpoints. The codes and refresh tokens from there are only valid
//! there, and the standard endpoints never use anything from this module, including for a client
//! that has it enabled.

use super::{
    dynamic::admin::introspection_policy, is_dynamic, process_requested_scopes_for_identity,
    AccessTokenRequest, AccessTokenResponse, AuthorisationRequest, ClaimType, CodeChallengeMethod,
    EndpointAuthMethod, GrantType, GrantTypeReq, IdTokenSignAlg, IdmServerProxyReadTransaction,
    IdmServerProxyWriteTransaction, Oauth2Error, Oauth2RS, Oauth2RSInner, OidcDiscoveryResponse,
    PkceAlg, PkceRequest, ResourceSet, ResponseMode, ResponseType, SignatureAlgo, SubjectType,
};
use crate::{prelude::*, server::keys::KeyObject};
use base64::{engine::general_purpose, Engine as _};
use compact_jwt::Jwk;
use crypto_glue::{
    der,
    s256::Sha256,
    sha1::Sha1,
    traits::{Digest, EncodeDer},
    x509::Certificate,
};
use hashbrown::HashMap;
use kanidm_proto::{
    constants::uri::{
        ADFS_AUTHORISE, ADFS_ISSUER, ADFS_KEYS, ADFS_TOKEN_ENDPOINT,
        OAUTH2_TOKEN_INTROSPECT_ENDPOINT, OAUTH2_TOKEN_REVOKE_ENDPOINT,
    },
    constants::{OAUTH2_SCOPE_EMAIL, OAUTH2_SCOPE_OPENID, OAUTH2_SCOPE_PROFILE},
    oauth2::{AuthorisationRequestOidc, Prompt},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};
use url::{Host, Url};

/// How long the refresh token before the current one stays valid. Applications can refresh from
/// several processes at once, which must not look like a stolen token.
pub(super) const REFRESH_GRACE: i64 = 30;

/// The claims that these clients need are only allowed by these scopes.
pub(super) const REQUIRED_SCOPES: [&str; 3] = [
    OAUTH2_SCOPE_OPENID,
    OAUTH2_SCOPE_PROFILE,
    OAUTH2_SCOPE_EMAIL,
];

/// A client that asks for this always gets a refresh token.
const OFFLINE_ACCESS: &str = "offline_access";

/// The parameters that this server uses. Any others are ignored, such as `x-client-SKU`.
const PARAMETERS: [&str; 13] = [
    "response_type",
    "response_mode",
    "client_id",
    "redirect_uri",
    "state",
    "nonce",
    "scope",
    "resource",
    "prompt",
    "max_age",
    "login_hint",
    "code_challenge",
    "code_challenge_method",
];

/// The configuration of a client that has this enabled.
#[derive(Clone)]
pub(super) struct AdfsCompat {
    /// Fixed IDs that applications have built in.
    pub client_ids: BTreeSet<Uuid>,
    /// Everything that a request can name, which includes the resources for standard requests.
    resources: BTreeSet<String>,
    /// The client that issues the access tokens. This can also be a client that no longer exists.
    token_client: Option<Uuid>,
    /// These are created here because it takes a signature for each.
    keys: Vec<AdfsKey>,
}

/// What a grant gets from the token client of its client.
#[derive(Debug)]
pub(super) struct TokenClientGrant<'a> {
    pub client: &'a Oauth2RS,
    /// The scopes that the person has from both clients.
    pub scopes: BTreeSet<String>,
}

impl AdfsCompat {
    pub(super) fn new(
        client_ids: BTreeSet<Uuid>,
        token_client: Option<Uuid>,
        allowed_resources: &BTreeSet<String>,
        landing_url: &Url,
        key_object: &KeyObject,
        server: &Url,
    ) -> Self {
        let mut compat = AdfsCompat {
            client_ids,
            resources: allowed_resources.clone(),
            token_client,
            keys: key_object
                .jws_rs256_jwks_x509(server.host_str().unwrap_or_default())
                .into_iter()
                .map(|(jwk, certificate)| AdfsKey {
                    jwk: without_padding(jwk),
                    certificate: certificate.and_then(|certificate| {
                        KeyCertificate::new(&certificate)
                            .inspect_err(|err| error!(?err, "Unable to encode a certificate"))
                            .ok()
                    }),
                })
                .collect(),
        };
        if landing_url.scheme() == "https" {
            let origin = landing_url.origin().ascii_serialization();
            if compat.resource(&origin).is_none() {
                compat.resources.insert(origin);
            }
        }
        compat
    }

    /// Find a resource. Clients differ in whether the address of a server ends with a slash, but
    /// tokens always have it as it is here, so that a service only has to accept one of them. If an
    /// administrator added both, this is the one without a slash.
    fn resource(&self, name: &str) -> Option<&String> {
        let without_slash = name.strip_suffix('/').unwrap_or(name);
        let is_server = without_slash
            .split_once("://")
            .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("https"))
            .is_some_and(|(_, host)| !host.is_empty() && !host.contains(['/', '\\', '?', '#']));
        if is_server {
            self.resources
                .get(without_slash)
                .or_else(|| self.resources.get(&format!("{without_slash}/")))
        } else {
            self.resources.get(name)
        }
    }
}

/// A public key. Some clients only accept one that has a certificate, as those of AD FS do.
#[derive(Clone, Debug, Serialize)]
pub struct AdfsKey {
    #[serde(flatten)]
    pub jwk: Jwk,
    #[serde(flatten)]
    pub certificate: Option<KeyCertificate>,
}

/// RFC 7518 §2 requires the shortest form of a number. The exponent otherwise has zeros at the start.
fn without_padding(mut jwk: Jwk) -> Jwk {
    if let Jwk::RSA { n, e, .. } = &mut jwk {
        for number in [n, e] {
            let zeros = number.iter().take_while(|byte| **byte == 0).count();
            number.drain(..zeros);
        }
    }
    jwk
}

/// RFC 7517 §4.7 to §4.9.
#[derive(Clone, Debug, Serialize)]
pub struct KeyCertificate {
    pub x5c: [String; 1],
    pub x5t: String,
    #[serde(rename = "x5t#S256")]
    pub x5t_s256: String,
}

impl KeyCertificate {
    fn new(certificate: &Certificate) -> Result<Self, der::Error> {
        let der = certificate.to_der()?;
        Ok(KeyCertificate {
            x5c: [general_purpose::STANDARD.encode(&der)],
            // This only identifies the certificate, so it doesn't matter that SHA-1 is weak.
            x5t: general_purpose::URL_SAFE_NO_PAD.encode(Sha1::digest(&der)),
            x5t_s256: general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(&der)),
        })
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct AdfsKeySet {
    pub keys: Vec<AdfsKey>,
}

/// What a code is limited to, in addition to its other values.
#[derive(Serialize, Deserialize, Debug)]
pub(super) struct AdfsCode {
    /// As the application sent it, which can be a fixed ID.
    pub client_id: String,
}

/// Does a presented client ID match the one that a code or refresh token was issued to? None is a
/// standard endpoint or grant, which must never be used with the other kind.
pub(super) fn same_client(granted: Option<&str>, presented: Option<&str>) -> bool {
    match (granted, presented) {
        (None, None) => true,
        (Some(granted), Some(presented)) => granted.eq_ignore_ascii_case(presented),
        _ => false,
    }
}

/// Compare the host without case, which the parser already does for the scheme.
pub(super) fn same_redirect(a: &Url, b: &Url) -> bool {
    let normalise = |url: &Url| {
        let mut url = url.clone();
        if let Some(host) = url.host_str().map(str::to_ascii_lowercase) {
            // Without this the comparison is only more strict.
            let _ = url.set_host(Some(&host));
        }
        url
    };
    a == b || normalise(a) == normalise(b)
}

/// Whether every program on the computer of the user could receive this redirect, however it is
/// written. `check_is_loopback` is more strict, because it decides what else to allow.
fn is_this_computer(redirect_uri: &Url) -> bool {
    match redirect_uri.host() {
        Some(Host::Ipv4(ip)) => ip.is_loopback() || ip.is_unspecified(),
        Some(Host::Ipv6(ip)) => {
            ip.is_loopback()
                || ip.is_unspecified()
                || ip
                    .to_ipv4_mapped()
                    .is_some_and(|ip| ip.is_loopback() || ip.is_unspecified())
        }
        Some(Host::Domain(domain)) => {
            let domain = domain.strip_suffix('.').unwrap_or(domain);
            domain
                .rsplit('.')
                .next()
                .is_some_and(|label| label.eq_ignore_ascii_case("localhost"))
        }
        None => false,
    }
}

/// These clients can send a challenge that isn't hashed. Hash it here, so that the usual check of
/// the verifier applies to every code.
fn code_challenge(
    challenge: Option<&str>,
    method: Option<&str>,
) -> Result<Option<PkceRequest>, Oauth2Error> {
    let code_challenge = match (challenge, method) {
        (None, None) => return Ok(None),
        (Some(challenge), Some("S256")) => general_purpose::URL_SAFE_NO_PAD
            .decode(challenge.trim_end_matches('='))
            .ok()
            .filter(|digest| digest.len() == 32),
        (Some(challenge), None | Some("plain")) => {
            Some(Sha256::digest(challenge.as_bytes()).to_vec())
        }
        // Never continue as if the client had not asked for this.
        (None, Some(_)) | (Some(_), Some(_)) => None,
    }
    .ok_or_else(|| {
        warn!("The PKCE code challenge or its method is not valid");
        Oauth2Error::InvalidRequest
    })?;
    Ok(Some(PkceRequest {
        code_challenge,
        code_challenge_method: CodeChallengeMethod::S256,
    }))
}

/// Microsoft clients can write the resource and one of its permissions as one scope, such as
/// `https://mail.example.com/EAS.AccessAsUser.All`.
fn resource_and_permission(scope: &str) -> Option<(&str, &str)> {
    scope.rsplit_once('/').filter(|(resource, _)| {
        Uuid::parse_str(resource).is_ok()
            || Url::parse(resource).is_ok_and(|url| url.scheme() == "https" && url.has_host())
    })
}

/// Returns the permissions, and adds the resources to `resources`.
fn split_scopes<'a>(
    scopes: impl IntoIterator<Item = &'a str>,
    resources: &mut BTreeSet<String>,
) -> BTreeSet<String> {
    scopes
        .into_iter()
        .filter_map(|scope| {
            let permission = match resource_and_permission(scope) {
                Some((resource, permission)) => {
                    resources.insert(resource.to_string());
                    permission
                }
                None => scope,
            };
            (!permission.is_empty()).then(|| permission.to_string())
        })
        .collect()
}

/// Read the parameters of an authorisation request. `parameters` is not decoded.
pub(super) fn authorisation_request(parameters: &str) -> Result<AuthorisationRequest, Oauth2Error> {
    let mut values: BTreeMap<&str, String> = BTreeMap::new();
    for (name, value) in url::form_urlencoded::parse(parameters.as_bytes()) {
        let Some(name) = PARAMETERS.into_iter().find(|known| *known == name) else {
            continue;
        };
        if value.is_empty() {
            continue;
        }
        if values.insert(name, value.into_owned()).is_some() {
            warn!(%name, "A parameter of the authorisation request is repeated");
            return Err(Oauth2Error::InvalidRequest);
        }
    }
    let mut take = |name: &str| values.remove(name);

    let client_id = take("client_id").ok_or(Oauth2Error::InvalidClientId)?;
    if is_dynamic(&client_id) {
        warn!("A client from dynamic registration can't use the ADFS endpoints");
        return Err(Oauth2Error::InvalidClientId);
    }
    let redirect_uri = take("redirect_uri")
        .and_then(|uri| Url::parse(&uri).ok())
        .ok_or(Oauth2Error::InvalidOrigin)?;
    let response_type = match take("response_type").as_deref() {
        Some("code") => ResponseType::Code,
        _ => return Err(Oauth2Error::UnsupportedResponseType),
    };
    let response_mode = match take("response_mode").as_deref() {
        None => None,
        Some("query") => Some(ResponseMode::Query),
        Some("fragment") => Some(ResponseMode::Fragment),
        Some("form_post") => Some(ResponseMode::FormPost),
        Some(_) => return Err(Oauth2Error::InvalidRequest),
    };
    let pkce_request = code_challenge(
        take("code_challenge").as_deref(),
        take("code_challenge_method").as_deref(),
    )?;
    let max_age = take("max_age")
        .map(|age| age.parse())
        .transpose()
        .map_err(|_| Oauth2Error::InvalidRequest)?;
    // Others have a meaning only for AD FS, such as `refresh_session`.
    let prompt = take("prompt")
        .unwrap_or_default()
        .split_ascii_whitespace()
        .filter_map(|prompt| match prompt {
            "none" => Some(Prompt::None),
            "login" => Some(Prompt::Login),
            "consent" => Some(Prompt::Consent),
            "select_account" => Some(Prompt::SelectAccount),
            _ => None,
        })
        .collect();
    let mut resources = BTreeSet::from_iter(take("resource"));
    let scope = split_scopes(
        take("scope").unwrap_or_default().split_ascii_whitespace(),
        &mut resources,
    );
    let unknown_keys = (!resources.is_empty())
        .then(|| ("resource".to_string(), Vec::from_iter(resources).into()))
        .into_iter()
        .collect();

    Ok(AuthorisationRequest {
        response_type,
        response_mode,
        client_id,
        state: take("state"),
        pkce_request,
        redirect_uri,
        scope,
        nonce: take("nonce"),
        oidc_ext: AuthorisationRequestOidc {
            login_hint: take("login_hint"),
            ..Default::default()
        },
        max_age,
        prompt,
        ui_locales: Vec::new(),
        unknown_keys,
    })
}

impl Oauth2RS {
    /// The counterpart of [`Oauth2RS::check_authorisation_request`]. Returns the code challenge.
    pub(super) fn check_adfs_authorisation_request(
        &self,
        auth_req: &AuthorisationRequest,
    ) -> Result<Option<Vec<u8>>, Oauth2Error> {
        if self.adfs_compat.is_none() {
            return Err(Oauth2Error::InvalidClientId);
        }
        let is_registered_app = self
            .opaque_origins
            .iter()
            .any(|uri| same_redirect(uri, &auth_req.redirect_uri));
        if !is_registered_app {
            self.check_manual_redirect(auth_req)?;
        }

        match &auth_req.pkce_request {
            Some(pkce_request) => Ok(Some(pkce_request.code_challenge.clone())),
            None if is_this_computer(&auth_req.redirect_uri) => {
                warn!("A redirect to localhost always needs a PKCE code challenge");
                Err(Oauth2Error::InvalidRequest)
            }
            None => Ok(None),
        }
    }

    /// Every token from these endpoints is for one resource.
    pub(super) fn select_adfs_resource(
        &self,
        values: &[String],
    ) -> Result<Option<ResourceSet>, Oauth2Error> {
        self.adfs_compat
            .as_ref()
            .and_then(|adfs| {
                values
                    .iter()
                    .map(|resource| adfs.resource(resource).cloned())
                    .collect::<Option<BTreeSet<_>>>()
            })
            .filter(|resources| resources.len() == 1)
            .map(ResourceSet::new)
            .ok_or_else(|| {
                warn!(
                    client = %self.name,
                    "The request must have one resource, which must be registered for the client"
                );
                Oauth2Error::InvalidTarget
            })
    }

    /// The counterpart of [`Oauth2RS::select_granted_resource`].
    pub(super) fn select_granted_adfs_resource(
        &self,
        values: &[String],
        granted: Option<&ResourceSet>,
    ) -> Result<Option<ResourceSet>, Oauth2Error> {
        let requested = if values.is_empty() {
            None
        } else {
            self.select_adfs_resource(values)?
        };
        Self::limit_to_grant(requested, self.current_adfs_resource(granted)?)
    }

    /// The counterpart of [`Oauth2RS::permits_resource`].
    pub(super) fn permits_adfs_resource(&self, resource: Option<&ResourceSet>) -> bool {
        match (&self.adfs_compat, resource) {
            (Some(adfs), Some(resource)) => resource
                .as_ref()
                .iter()
                .all(|resource| adfs.resource(resource).is_some()),
            _ => false,
        }
    }

    /// The counterpart of [`Oauth2RS::current_resource`]. These grants always have a resource.
    pub(super) fn current_adfs_resource(
        &self,
        granted: Option<&ResourceSet>,
    ) -> Result<Option<ResourceSet>, Oauth2Error> {
        match (&self.adfs_compat, granted) {
            (Some(adfs), Some(granted)) => ResourceSet::new(
                granted
                    .as_ref()
                    .iter()
                    .filter_map(|resource| adfs.resource(resource).cloned()),
            ),
            _ => None,
        }
        .ok_or_else(|| {
            security_info!(client = %self.name, ?granted, "The client can't use this resource any more");
            Oauth2Error::InvalidTarget
        })
        .map(Some)
    }

    /// The permissions that a request names, if this client has all of them. These clients can also
    /// ask for the permissions of Microsoft services, or for nothing in particular.
    fn named_permissions(&self, requested: &BTreeSet<String>) -> Option<BTreeSet<String>> {
        let named: BTreeSet<_> = requested
            .iter()
            .filter(|scope| *scope != OFFLINE_ACCESS && !REQUIRED_SCOPES.contains(&scope.as_str()))
            .cloned()
            .collect();
        (!named.is_empty() && named.iter().all(|scope| self.has_mapped_scope(scope)))
            .then_some(named)
    }

    /// Whether the person can use this client now. As in an authorisation, supplementary scopes don't
    /// count.
    fn gives_access(&self, person: &EntrySealedCommitted) -> bool {
        self.scope_maps.iter().any(|(group, scopes)| {
            !scopes.is_empty()
                && person.attribute_equality(Attribute::MemberOf, &PartialValue::Refer(*group))
        })
    }

    /// Whether the scope maps give the person this scope now.
    fn gives_scope(&self, person: &EntrySealedCommitted, scope: &str) -> bool {
        self.scope_maps
            .iter()
            .chain(&self.sup_scope_maps)
            .any(|(group, scopes)| {
                scopes.contains(scope)
                    && person.attribute_equality(Attribute::MemberOf, &PartialValue::Refer(*group))
            })
    }

    fn has_mapped_scope(&self, scope: &str) -> bool {
        self.scope_maps.values().any(|map| map.contains(scope))
    }

    /// The scopes to grant. Without permissions that this client has, these are all that this user
    /// can have from the scope maps, which the user is asked to consent to.
    pub(super) fn adfs_scopes(
        &self,
        ident: &Identity,
        requested: &BTreeSet<String>,
    ) -> Result<BTreeSet<String>, Oauth2Error> {
        let requested = self.named_permissions(requested).unwrap_or_else(|| {
            self.scope_maps
                .iter()
                .filter(|(group, _)| ident.is_memberof(**group))
                .flat_map(|(_, scopes)| scopes.iter().cloned())
                .collect()
        });
        if requested.is_empty() {
            warn!(%ident, client = %self.name, "No scope map of the client applies to the user");
            return Err(Oauth2Error::AccessDenied);
        }

        let (_, mut granted) =
            process_requested_scopes_for_identity(self, ident, Some(&requested))?;
        granted.extend(REQUIRED_SCOPES.map(str::to_string));
        Ok(granted)
    }

    /// The scopes of the next tokens of a grant, which never has more than before.
    pub(super) fn adfs_refresh_scopes(
        &self,
        person: &EntrySealedCommitted,
        requested: Option<&BTreeSet<String>>,
        granted: BTreeSet<String>,
    ) -> Result<BTreeSet<String>, Oauth2Error> {
        let Some(named) = requested.and_then(|requested| self.named_permissions(requested)) else {
            return Ok(granted);
        };
        if !named.is_subset(&granted) {
            warn!("OAuth2 scopes requested that were not granted");
            return Err(Oauth2Error::InvalidScope);
        }
        // Keep what the application didn't have to ask for, such as supplementary scopes, so that the
        // same request gets the same scopes as in `adfs_scopes`.
        Ok(granted
            .into_iter()
            .filter(|scope| {
                named.contains(scope)
                    || REQUIRED_SCOPES.contains(&scope.as_str())
                    || self.sup_scope_maps.iter().any(|(group, map)| {
                        map.contains(scope)
                            && person.attribute_equality(
                                Attribute::MemberOf,
                                &PartialValue::Refer(*group),
                            )
                    })
            })
            .collect())
    }
}

/// A Windows security identifier for an account, made like Entra ID makes one from an object ID. AD FS
/// sends the one from the Windows domain, which starts with `S-1-5-21`, so the two are never the same.
fn security_identifier(account: Uuid) -> String {
    let bytes = account.to_bytes_le();
    let mut sid = "S-1-12-1".to_string();
    for part in bytes.as_chunks().0 {
        sid.push_str(&format!("-{}", u32::from_le_bytes(*part)));
    }
    sid
}

impl Oauth2RSInner {
    /// Find the clients for fixed IDs. The database refuses a duplicate, but two replicas can each
    /// accept one, and then nobody can tell which client is meant.
    pub(super) fn index_adfs_client_ids(
        clients: &HashMap<String, Oauth2RS>,
    ) -> HashMap<Uuid, String> {
        let mut index: HashMap<Uuid, Option<String>> = HashMap::new();
        for (name, client) in clients {
            for id in client.adfs_compat.iter().flat_map(|adfs| &adfs.client_ids) {
                index
                    .entry(*id)
                    .and_modify(|existing| {
                        error!(%id, client = %name, "Ignoring an ADFS client ID that several OAuth2 clients have");
                        *existing = None;
                    })
                    .or_insert_with(|| Some(name.clone()));
            }
        }
        index
            .into_iter()
            .filter_map(|(id, name)| Some((id, name?)))
            .collect()
    }

    /// Find a client by its name, its UUID or a fixed ID.
    pub(super) fn adfs_client(&self, client_id: &str) -> Option<&Oauth2RS> {
        let is_enabled = |client: &&Oauth2RS| client.adfs_compat.is_some();
        self.rs_set_get(client_id).filter(is_enabled).or_else(|| {
            let id = Uuid::parse_str(client_id).ok()?;
            // A fixed ID can be the UUID of another client, which only matters if that is enabled.
            self.rs_from_uuid(&id).filter(is_enabled).or_else(|| {
                self.adfs_client_ids
                    .get(&id)
                    .and_then(|name| self.private_rs_set.get(name))
            })
        })
    }

    /// Decide if a grant can have an access token of the token client, and with which scopes. None
    /// means that the client has no token client. It has one if this is an error, so never continue
    /// with a token of the ADFS endpoints then.
    ///
    /// Everything that issues or accepts such a token uses this.
    pub(super) fn token_client_grant(
        &self,
        client: Uuid,
        person: &EntrySealedCommitted,
        resource: Option<&ResourceSet>,
        scopes: &BTreeSet<String>,
        ct: Duration,
    ) -> Result<Option<TokenClientGrant<'_>>, Oauth2Error> {
        let refuse = |error, reason| {
            security_info!(
                person = %person.get_uuid(), %client, ?resource,
                "Refusing access with the token client of an ADFS client: {reason}"
            );
            Err(error)
        };

        let Some((adfs_client, adfs)) = self
            .rs_from_uuid(&client)
            .and_then(|client| client.adfs_compat.as_ref().map(|adfs| (client, adfs)))
        else {
            return refuse(
                Oauth2Error::AccessDenied,
                "the client doesn't exist, or has no ADFS compatibility",
            );
        };
        let Some(token_client) = adfs.token_client else {
            return Ok(None);
        };

        let Some(token_client) =
            self.rs_from_uuid(&token_client)
                .filter(|token_client| match token_client.sign_alg {
                    SignatureAlgo::Es256 => token_client.key_object.jws_es256_can_sign(ct),
                    SignatureAlgo::Rs256 => token_client.key_object.jws_rs256_can_sign(ct),
                })
        else {
            return refuse(
                Oauth2Error::AccessDenied,
                "the token client doesn't exist, or has no key",
            );
        };

        if !adfs_client.permits_adfs_resource(resource) || !token_client.permits_resource(resource)
        {
            return refuse(
                Oauth2Error::InvalidTarget,
                "the resource isn't allowed for both clients",
            );
        }

        if !adfs_client.gives_access(person) || !token_client.gives_access(person) {
            return refuse(
                Oauth2Error::AccessDenied,
                "the person can't use both clients, not counting supplementary scopes",
            );
        }

        let scopes: BTreeSet<_> = scopes
            .iter()
            .filter(|scope| {
                adfs_client.gives_scope(person, scope) && token_client.gives_scope(person, scope)
            })
            .cloned()
            .collect();
        if scopes
            .iter()
            .all(|scope| REQUIRED_SCOPES.contains(&scope.as_str()))
        {
            return refuse(
                Oauth2Error::AccessDenied,
                "the person has no scope from both clients",
            );
        }
        Ok(Some(TokenClientGrant {
            client: token_client,
            scopes,
        }))
    }

    fn adfs_url(&self, path: &str) -> Url {
        let mut url = self.origin.clone();
        url.set_path(path);
        url
    }

    pub(super) fn adfs_issuer(&self) -> Url {
        self.adfs_url(ADFS_ISSUER)
    }

    /// The claims by which Microsoft clients recognise an account.
    pub(super) fn adfs_id_token_claims(
        &self,
        account: Uuid,
        upn: Option<&str>,
    ) -> impl Iterator<Item = (String, serde_json::Value)> {
        // This server has one tenant, which only has to have the same ID every time.
        let tenant = Uuid::new_v5(&Uuid::NAMESPACE_URL, self.adfs_issuer().as_str().as_bytes());
        [
            ("oid", Some(account.to_string())),
            // Outlook for Mac refuses the sign-in without `sid`, and then reports that `uid` is missing,
            // also if it's here.
            ("sid", Some(security_identifier(account))),
            ("uid", Some(account.to_string())),
            ("tid", Some(tenant.to_string())),
            ("upn", upn.map(str::to_string)),
            ("unique_name", upn.map(str::to_string)),
        ]
        .into_iter()
        .filter_map(|(name, value)| Some((name.to_string(), value?.into())))
    }

    fn adfs_clients(&self) -> impl Iterator<Item = &Oauth2RS> {
        self.private_rs_set
            .values()
            .filter(|client| client.adfs_compat.is_some())
    }

    fn has_adfs_client(&self) -> bool {
        self.adfs_clients().next().is_some()
    }
}

impl IdmServerProxyWriteTransaction<'_> {
    /// Services find the account by the claim `upn`, which is an SPN for people without a mail
    /// address. So nobody can have a mail address there that is the SPN of somebody else.
    pub(super) fn check_adfs_mail_address(
        &mut self,
        account: Uuid,
        email: &str,
    ) -> Result<(), Oauth2Error> {
        let Some(spn) = PartialValue::new_spn_s(&email.to_lowercase()) else {
            return Ok(());
        };
        let is_taken = self
            .qs_write
            .internal_exists(&filter!(f_and!([
                f_eq(Attribute::Class, EntryClass::Account.into()),
                f_eq(Attribute::Spn, spn),
                f_andnot(f_eq(Attribute::Uuid, PartialValue::Uuid(account)))
            ])))
            .map_err(Oauth2Error::ServerError)?;
        if is_taken {
            security_error!(%account, "The mail address of this account is the SPN of another one");
            return Err(Oauth2Error::AccessDenied);
        }
        Ok(())
    }

    /// Exchange a code or a refresh token from the ADFS endpoints. These clients are public, so
    /// they only name themselves. `scope` is separate, as Microsoft clients also send it with a code,
    /// where the standard has none.
    #[instrument(level = "debug", skip_all)]
    pub fn check_oauth2_adfs_token(
        &mut self,
        token_req: &AccessTokenRequest,
        scope: &str,
        ct: Duration,
    ) -> Result<AccessTokenResponse, Oauth2Error> {
        let client_id = token_req
            .client_post_auth
            .client_id
            .as_deref()
            .ok_or(Oauth2Error::AuthenticationRequired)?;
        let o2rs = self
            .oauth2rs
            .inner
            .adfs_client(client_id)
            .ok_or_else(|| {
                warn!(%client_id, "No OAuth2 client with this ID has ADFS compatibility enabled");
                Oauth2Error::AuthenticationRequired
            })?
            .clone();

        // A resource in a scope is requested like any other, so that it's refused if the user didn't
        // consent to it.
        let requested = |resource: &[String]| {
            let mut resources = resource.iter().cloned().collect();
            let permissions = split_scopes(scope.split_ascii_whitespace(), &mut resources);
            (permissions, Vec::from_iter(resources))
        };
        let mut response = match &token_req.grant_type {
            GrantTypeReq::AuthorizationCode {
                code,
                redirect_uri,
                code_verifier,
                resource,
            } => self.check_oauth2_token_exchange_authorization_code(
                &o2rs,
                code,
                redirect_uri,
                code_verifier.as_deref(),
                &requested(resource).1,
                Some(client_id),
                ct,
            ),
            GrantTypeReq::RefreshToken {
                refresh_token,
                resource,
                scope: _,
            } => {
                let (permissions, resources) = requested(resource);
                self.check_oauth2_token_refresh(
                    &o2rs,
                    refresh_token,
                    Some(&permissions),
                    &resources,
                    Some(client_id),
                    ct,
                )
            }
            GrantTypeReq::ClientCredentials { .. }
            | GrantTypeReq::TokenExchange { .. }
            | GrantTypeReq::DeviceCode { .. } => {
                warn!("This grant type is not available on the ADFS endpoints");
                Err(Oauth2Error::UnauthorizedClient)
            }
        }?;

        // Outlook for Mac compares these with its request as text, and refuses the tokens if one is
        // missing. The tokens themselves only have the permissions.
        let granted: Vec<_> = scope
            .split_ascii_whitespace()
            .filter(|scope| {
                resource_and_permission(scope)
                    .is_some_and(|(_, permission)| response.scope.contains(permission))
            })
            .map(str::to_string)
            .collect();
        response.scope.extend(granted);
        Ok(response)
    }
}

impl IdmServerProxyReadTransaction<'_> {
    /// Describe the ADFS endpoints. All of the clients share these.
    #[instrument(level = "debug", skip_all)]
    pub fn oauth2_adfs_discovery(&mut self) -> Result<OidcDiscoveryResponse, OperationError> {
        let inner = &self.oauth2rs.inner;
        if !inner.has_adfs_client() {
            return Err(OperationError::NoMatchingEntries);
        }

        // Each client can require a credential for this.
        let mut introspection_methods = Vec::new();
        for client in inner.adfs_clients() {
            let method = match introspection_policy(&mut self.qs_read, client.uuid)? {
                Some(_) => EndpointAuthMethod::ClientSecretBasic,
                None => EndpointAuthMethod::None,
            };
            if !introspection_methods.contains(&method) {
                introspection_methods.push(method);
            }
        }

        Ok(OidcDiscoveryResponse {
            issuer: inner.adfs_issuer(),
            authorization_endpoint: inner.adfs_url(ADFS_AUTHORISE),
            token_endpoint: inner.adfs_url(ADFS_TOKEN_ENDPOINT),
            userinfo_endpoint: None,
            jwks_uri: inner.adfs_url(ADFS_KEYS),
            registration_endpoint: None,
            authorization_response_iss_parameter_supported: None,
            scopes_supported: Some(REQUIRED_SCOPES.map(str::to_string).into()),
            protected_resources: None,
            response_types_supported: vec![ResponseType::Code],
            response_modes_supported: vec![
                ResponseMode::Query,
                ResponseMode::Fragment,
                ResponseMode::FormPost,
            ],
            grant_types_supported: vec![GrantType::AuthorisationCode, GrantType::RefreshToken],
            acr_values_supported: None,
            subject_types_supported: vec![SubjectType::Public],
            id_token_signing_alg_values_supported: vec![IdTokenSignAlg::RS256],
            id_token_encryption_alg_values_supported: None,
            id_token_encryption_enc_values_supported: None,
            userinfo_signing_alg_values_supported: None,
            userinfo_encryption_alg_values_supported: None,
            userinfo_encryption_enc_values_supported: None,
            request_object_signing_alg_values_supported: None,
            request_object_encryption_alg_values_supported: None,
            request_object_encryption_enc_values_supported: None,
            token_endpoint_auth_methods_supported: vec![EndpointAuthMethod::None],
            token_endpoint_auth_signing_alg_values_supported: None,
            display_values_supported: None,
            claim_types_supported: vec![ClaimType::Normal],
            claims_supported: None,
            service_documentation: Some(URL_SERVICE_DOCUMENTATION.clone()),
            claims_locales_supported: None,
            ui_locales_supported: None,
            claims_parameter_supported: false,
            request_parameter_supported: false,
            request_uri_parameter_supported: false,
            require_request_uri_registration: false,
            op_policy_uri: None,
            op_tos_uri: None,
            code_challenge_methods_supported: vec![PkceAlg::S256, PkceAlg::Plain],
            revocation_endpoint: Some(inner.adfs_url(OAUTH2_TOKEN_REVOKE_ENDPOINT)),
            revocation_endpoint_auth_methods_supported: vec![EndpointAuthMethod::None],
            introspection_endpoint: Some(inner.adfs_url(OAUTH2_TOKEN_INTROSPECT_ENDPOINT)),
            introspection_endpoint_auth_methods_supported: introspection_methods,
            introspection_endpoint_auth_signing_alg_values_supported: None,
            device_authorization_endpoint: None,
        })
    }

    /// The keys that can sign tokens from the ADFS endpoints.
    #[instrument(level = "debug", skip_all)]
    pub fn oauth2_adfs_publickey(&self) -> Result<AdfsKeySet, OperationError> {
        let inner = &self.oauth2rs.inner;
        if !inner.has_adfs_client() {
            return Err(OperationError::NoMatchingEntries);
        }
        let keys = inner
            .adfs_clients()
            .flat_map(|client| &client.adfs_compat)
            .flat_map(|adfs| adfs.keys.iter().cloned())
            .collect();
        Ok(AdfsKeySet { keys })
    }
}

#[cfg(test)]
pub(super) mod tests;
