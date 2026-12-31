//! Shared URIs
//!
//! ⚠️  ⚠️   WARNING  ⚠️  ⚠️
//!
//! IF YOU CHANGE THESE VALUES YOU MUST UPDATE OIDC DISCOVERY URLS EVERYWHERE
//!
//! SERIOUSLY... DO NOT CHANGE THEM!
//!
/// ⚠️  ⚠️   WARNING DO NOT CHANGE THIS ⚠️  ⚠️
pub const OAUTH2_AUTHORISE: &str = "/oauth2/authorise";
/// ⚠️  ⚠️   WARNING DO NOT CHANGE THIS  ⚠️  ⚠️
pub const OAUTH2_AUTHORISE_DEVICE: &str = "/oauth2/device";
/// ⚠️  ⚠️   WARNING DO NOT CHANGE THIS  ⚠️  ⚠️
pub const OAUTH2_TOKEN_ENDPOINT: &str = "/oauth2/token";
/// ⚠️  ⚠️   WARNING DO NOT CHANGE THIS  ⚠️  ⚠️
pub const OAUTH2_TOKEN_INTROSPECT_ENDPOINT: &str = "/oauth2/token/introspect";
/// ⚠️  ⚠️   WARNING DO NOT CHANGE THIS  ⚠️  ⚠️
pub const OAUTH2_TOKEN_REVOKE_ENDPOINT: &str = "/oauth2/token/revoke";

/// ⚠️  ⚠️   WARNING DO NOT CHANGE THIS  ⚠️  ⚠️
pub const OAUTH2_DEVICE_LOGIN: &str = "/oauth2/device"; // starts with /ui

/// The issuer of tokens from the ADFS compatibility endpoints, which all of its clients share.
pub const ADFS_ISSUER: &str = "/adfs";
pub const ADFS_OPENID_CONFIGURATION: &str = "/adfs/.well-known/openid-configuration";
/// The same document, for clients that look for it here.
pub const ADFS_OAUTH2_OPENID_CONFIGURATION: &str = "/adfs/oauth2/.well-known/openid-configuration";
pub const ADFS_V2_OPENID_CONFIGURATION: &str = "/adfs/v2.0/.well-known/openid-configuration";
/// Clients that expect Entra ID look here, on the host of the authorisation endpoint.
pub const ADFS_COMMON_OPENID_CONFIGURATION: &str = "/common/v2.0/.well-known/openid-configuration";
pub const ADFS_AUTHORISE: &str = "/adfs/oauth2/authorize";
/// Clients derive this from the address above.
pub const ADFS_V2_AUTHORISE: &str = "/adfs/oauth2/v2.0/authorize";
pub const ADFS_TOKEN_ENDPOINT: &str = "/adfs/oauth2/token";
pub const ADFS_V2_TOKEN_ENDPOINT: &str = "/adfs/oauth2/v2.0/token";
/// Posts the response to an authorisation request to the client.
pub const ADFS_FORM_RESPONSE: &str = "/adfs/oauth2/response";
pub const ADFS_KEYS: &str = "/adfs/discovery/keys";

pub const V1_AUTH_VALID: &str = "/v1/auth/valid";
