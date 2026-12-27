//! The server configuration as processed from the startup wrapper. This controls a number of
//! variables that determine how our backends, query server, and frontends are configured.
//!
//! These components should be "per server". Any "per domain" config should be in the system
//! or domain entries that are able to be replicated.

use cidr::IpCidr;
use kanidm_proto::{
    backup::BackupCompression, constants::DEFAULT_SERVER_ADDRESS, internal::FsType,
};
use serde::Deserialize;
use serde_with::{formats::PreferOne, serde_as, MapPreventDuplicates, OneOrMany};
use sketching::LogLevel;
use std::{
    collections::BTreeMap,
    fmt::{self, Display},
    fs::{self, File},
    io::{self, Read},
    net::IpAddr,
    path::{Path, PathBuf},
    str::FromStr,
};
use url::Url;
use uuid::Uuid;

use crate::repl::config::ReplicationConfiguration;
use crate::scim_outbound::ScimClient;

mod oauth2_relay;
pub use oauth2_relay::{
    canonical_relay_endpoint, Oauth2RelayConfig, Oauth2RelayPeer, ValidatedOauth2RelayConfig,
    MAX_OAUTH2_RELAY_PEERS,
};

#[derive(Debug, Deserialize)]
struct VersionDetection {
    #[serde(default)]
    version: Version,
}

#[derive(Debug, Deserialize, Default)]
// #[serde(tag = "version")]
pub enum Version {
    #[serde(rename = "2")]
    V2,

    #[default]
    Legacy,
}

// Allowed as the large enum is only short lived at startup to the true config
#[allow(clippy::large_enum_variant)]
pub enum ServerConfigUntagged {
    Version(ServerConfigVersion),
    Legacy(ServerConfig),
}

pub enum ServerConfigVersion {
    V2 { values: ServerConfigV2 },
}

#[derive(Deserialize, Debug, Clone)]
pub struct OnlineBackup {
    /// The destination folder for your backups, defaults to the db_path dir if not set
    pub path: Option<PathBuf>,
    /// The schedule to run online backups (see <https://crontab.guru/>), defaults to @daily
    ///
    /// Examples:
    ///
    /// - every day at 22:00 UTC (default): `"00 22 * * *"`
    /// - every 6th hours (four times a day) at 3 minutes past the hour, :
    ///   `"03 */6 * * *"`
    ///
    /// We also support non standard cron syntax, with the following format:
    ///
    /// `<sec>  <min>   <hour>   <day of month>   <month>   <day of week>   <year>`
    ///
    /// eg:
    /// - `1 2 3 5 12 * 2023` would only back up once on the 5th of December 2023 at 03:02:01am.
    /// - `3 2 1 * * Mon *` backs up every Monday at 03:02:01am.
    ///
    /// (it's very similar to the standard cron syntax, it just allows to specify the seconds at the beginning and the year at the end)
    pub schedule: String,
    #[serde(default = "default_online_backup_versions")]
    /// How many past backup versions to keep, defaults to 7
    pub versions: usize,
    /// Enabled by default
    #[serde(default = "default_online_backup_enabled")]
    pub enabled: bool,

    #[serde(default)]
    pub compression: BackupCompression,
}

impl Default for OnlineBackup {
    fn default() -> Self {
        OnlineBackup {
            path: None, // This makes it revert to the kanidm_db path
            schedule: default_online_backup_schedule(),
            versions: default_online_backup_versions(),
            enabled: default_online_backup_enabled(),
            compression: BackupCompression::default(),
        }
    }
}

fn default_online_backup_enabled() -> bool {
    true
}

fn default_online_backup_schedule() -> String {
    "@daily".to_string()
}

fn default_online_backup_versions() -> usize {
    7
}

#[derive(Deserialize, Debug, Clone)]
pub struct TlsConfiguration {
    pub chain: PathBuf,
    pub key: PathBuf,
    pub client_ca: Option<PathBuf>,
}

#[derive(Debug, Default)]
pub enum TcpAddressInfo {
    #[default]
    None,
    ProxyV2(Vec<IpCidr>),
    ProxyV1(Vec<IpCidr>),
}

#[derive(Deserialize, Debug, Clone, Default)]
pub enum LdapAddressInfo {
    #[default]
    None,
    #[serde(rename = "proxy-v2")]
    ProxyV2(Vec<IpCidr>),
    #[serde(rename = "proxy-v1")]
    ProxyV1(Vec<IpCidr>),
}

impl LdapAddressInfo {
    pub fn trusted_tcp_info(&self) -> TcpAddressInfo {
        match self {
            LdapAddressInfo::None => TcpAddressInfo::None,
            LdapAddressInfo::ProxyV2(trusted) => TcpAddressInfo::ProxyV2(trusted.clone()),
            LdapAddressInfo::ProxyV1(trusted) => TcpAddressInfo::ProxyV1(trusted.clone()),
        }
    }
}

impl Display for LdapAddressInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => f.write_str("none"),
            Self::ProxyV2(trusted) => {
                f.write_str("proxy-v2 [ ")?;
                for ip in trusted {
                    write!(f, "{ip} ")?;
                }
                f.write_str("]")
            }
            Self::ProxyV1(trusted) => {
                f.write_str("proxy-v1 [ ")?;
                for ip in trusted {
                    write!(f, "{ip} ")?;
                }
                f.write_str("]")
            }
        }
    }
}

pub(crate) enum AddressSet {
    NonContiguousIpSet(Vec<IpCidr>),
    All,
}

impl AddressSet {
    pub(crate) fn contains(&self, ip_addr: &IpAddr) -> bool {
        match self {
            Self::All => true,
            Self::NonContiguousIpSet(range) => {
                range.iter().any(|ip_cidr| ip_cidr.contains(ip_addr))
            }
        }
    }
}

#[derive(Deserialize, Debug, Clone, Default)]
pub enum HttpAddressInfo {
    #[default]
    None,
    #[serde(rename = "x-forward-for")]
    XForwardFor(Vec<IpCidr>),
    // IMPORTANT: This is undocumented, and only exists for backwards compat
    // with config v1 which has a boolean toggle for this option.
    #[serde(rename = "x-forward-for-all-source-trusted")]
    XForwardForAllSourcesTrusted,
    #[serde(rename = "proxy-v2")]
    ProxyV2(Vec<IpCidr>),
    #[serde(rename = "proxy-v1")]
    ProxyV1(Vec<IpCidr>),
}

impl HttpAddressInfo {
    pub(crate) fn trusted_x_forward_for(&self) -> Option<AddressSet> {
        match self {
            Self::XForwardForAllSourcesTrusted => Some(AddressSet::All),
            Self::XForwardFor(trusted) => Some(AddressSet::NonContiguousIpSet(trusted.clone())),
            _ => None,
        }
    }

    pub fn trusted_tcp_info(&self) -> TcpAddressInfo {
        match self {
            Self::ProxyV2(trusted) => TcpAddressInfo::ProxyV2(trusted.clone()),
            Self::ProxyV1(trusted) => TcpAddressInfo::ProxyV1(trusted.clone()),
            Self::None | Self::XForwardFor(_) | Self::XForwardForAllSourcesTrusted => {
                TcpAddressInfo::None
            }
        }
    }
}

impl Display for HttpAddressInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => f.write_str("none"),

            Self::XForwardFor(trusted) => {
                f.write_str("x-forward-for [ ")?;
                for ip in trusted {
                    write!(f, "{ip} ")?;
                }
                f.write_str("]")
            }
            Self::XForwardForAllSourcesTrusted => {
                f.write_str("x-forward-for [ ALL SOURCES TRUSTED ]")
            }
            Self::ProxyV2(trusted) => {
                f.write_str("proxy-v2 [ ")?;
                for ip in trusted {
                    write!(f, "{ip} ")?;
                }
                f.write_str("]")
            }
            Self::ProxyV1(trusted) => {
                f.write_str("proxy-v1 [ ")?;
                for ip in trusted {
                    write!(f, "{ip} ")?;
                }
                f.write_str("]")
            }
        }
    }
}

#[derive(Debug, Deserialize, Clone, Copy, Default, Eq, PartialEq)]
pub enum ServerRole {
    #[default]
    WriteReplica,
    WriteReplicaNoUI,
    ReadOnlyReplica,
}

impl Display for ServerRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ServerRole::WriteReplica => f.write_str("write replica"),
            ServerRole::WriteReplicaNoUI => f.write_str("write replica (no ui)"),
            ServerRole::ReadOnlyReplica => f.write_str("read only replica"),
        }
    }
}

impl FromStr for ServerRole {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "write_replica" => Ok(ServerRole::WriteReplica),
            "write_replica_no_ui" => Ok(ServerRole::WriteReplicaNoUI),
            "read_only_replica" => Ok(ServerRole::ReadOnlyReplica),
            _ => Err("Must be one of write_replica, write_replica_no_ui, read_only_replica"),
        }
    }
}

#[derive(Debug, Deserialize, Clone, Copy, Default, Eq, PartialEq)]
pub enum HttpVersions {
    #[serde(rename = "all")]
    #[default]
    All,
    #[serde(rename = "2")]
    V2_0,
    #[serde(rename = "1")]
    V1_1,
}

impl Display for HttpVersions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::All => f.write_str("http/2 + http/1"),
            Self::V2_0 => f.write_str("http/2"),
            Self::V1_1 => f.write_str("http/1"),
        }
    }
}

/// This is the Server Configuration as read from `server.toml` or environment variables.
///
/// Fields noted as "REQUIRED" are required for the server to start, even if they show as optional due to how file parsing works.
///
/// To use environment variables for individual settings, prefix them with `KANIDM_`. Replication,
/// OAuth relay peers, and outbound SCIM CA bundles are configured in the file.
///
/// NOTE: not all flags or values from the internal [Configuration] object are exposed via this structure
/// to prevent certain settings being set (e.g. integration test modes)
#[serde_as]
#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    /// *REQUIRED* - Kanidm Domain, eg `kanidm.example.com`.
    domain: Option<String>,
    /// *REQUIRED* - The user-facing HTTPS URL for this server, eg <https://idm.example.com>
    origin: Option<Url>,
    /// File path of the database file
    db_path: Option<PathBuf>,
    /// The filesystem type, either "zfs" or "generic". Defaults to "generic" if unset. I you change this, run a database vacuum.
    db_fs_type: Option<kanidm_proto::internal::FsType>,

    ///  *REQUIRED* - The file path to the TLS Certificate Chain
    tls_chain: Option<PathBuf>,
    ///  *REQUIRED* - The file path to the TLS Private Key
    tls_key: Option<PathBuf>,

    /// The directory path of the client ca and crl dir.
    tls_client_ca: Option<PathBuf>,

    /// The listener address for the HTTPS server.
    ///
    /// eg. `[::]:8443` or `127.0.0.1:8443`. Defaults to [kanidm_proto::constants::DEFAULT_SERVER_ADDRESS]
    bindaddress: Option<String>,
    /// The listener address for the LDAP server.
    ///
    /// eg. `[::]:3636` or `127.0.0.1:3636`.
    ///
    /// If unset, the LDAP server will be disabled.
    ldapbindaddress: Option<String>,
    /// The role of this server, one of write_replica, write_replica_no_ui, read_only_replica, defaults to [ServerRole::WriteReplica]
    role: Option<ServerRole>,
    /// The log level, one of info, debug, trace. Defaults to "info" if not set.
    log_level: Option<LogLevel>,

    /// Backup Configuration, see [OnlineBackup] for details on sub-keys.
    online_backup: Option<OnlineBackup>,

    /// Trust the X-Forwarded-For header for client IP address. Defaults to false if unset.
    trust_x_forward_for: Option<bool>,

    /// The path to the "admin" socket, used for local communication when performing certain server control tasks. Default is set on build, based on the system target.
    adminbindpath: Option<String>,

    /// The maximum amount of threads the server will use for the async worker pool. Defaults
    /// to std::threads::available_parallelism.
    thread_count: Option<usize>,

    /// Maximum Request Size in bytes
    maximum_request_size_bytes: Option<usize>,

    /// Don't touch this unless you know what you're doing!
    #[allow(dead_code)]
    db_arc_size: Option<usize>,
    #[serde(default)]
    #[serde(rename = "replication")]
    /// Replication configuration, this is a development feature and not yet ready for production use.
    repl_config: Option<ReplicationConfiguration>,
    /// Explicit narrow public OAuth relay peers, independent of replication roles.
    oauth2_relay: Option<Oauth2RelayConfig>,
    /// Absolute paths to local PEM CA bundles by outbound SCIM destination UUID.
    #[serde_as(as = "Option<MapPreventDuplicates<_, _>>")]
    scim_outbound_ca: Option<BTreeMap<Uuid, PathBuf>>,
    schema_manifest_publisher: Option<Url>,
    schema_manifest_local_origin: Option<Url>,
    /// An optional OpenTelemetry collector (GRPC) url to send trace and log data to, eg `localhost:4317`. If not set, disables the feature.
    otel_grpc_endpoint: Option<String>,
}

impl ServerConfigUntagged {
    /// loads the configuration file from the path specified, then overlays fields from environment variables starting with `KANIDM_``
    pub fn new<P: AsRef<Path>>(config_path: P) -> Result<Self, std::io::Error> {
        // see if we can load it from the config file you asked for
        let mut f: File = File::open(config_path.as_ref()).inspect_err(|e| {
            eprintln!("Unable to open config file [{e:?}] 🥺");
            let diag = kanidm_lib_file_permissions::diagnose_path(config_path.as_ref());
            eprintln!("{diag}");
        })?;

        let mut contents = String::new();

        f.read_to_string(&mut contents).inspect_err(|e| {
            eprintln!("unable to read contents {e:?}");
            let diag = kanidm_lib_file_permissions::diagnose_path(config_path.as_ref());
            eprintln!("{diag}");
        })?;

        // First, can we detect the config version?
        let config_version = toml::from_str::<VersionDetection>(contents.as_str())
            .map(|vd| vd.version)
            .map_err(|err| {
                eprintln!(
                    "Unable to parse config version from '{:?}': {:?}",
                    config_path.as_ref(),
                    err
                );
                std::io::Error::new(std::io::ErrorKind::InvalidData, err)
            })?;

        match config_version {
            Version::V2 => toml::from_str::<ServerConfigV2>(contents.as_str())
                .map(|values| ServerConfigUntagged::Version(ServerConfigVersion::V2 { values })),
            Version::Legacy => {
                toml::from_str::<ServerConfig>(contents.as_str()).map(ServerConfigUntagged::Legacy)
            }
        }
        .map_err(|err| {
            eprintln!(
                "Unable to parse config from '{:?}': {:?}",
                config_path.as_ref(),
                err
            );
            std::io::Error::new(std::io::ErrorKind::InvalidData, err)
        })
    }
}

#[serde_as]
#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct ServerConfigV2 {
    #[allow(dead_code)]
    version: String,
    domain: Option<String>,
    origin: Option<Url>,
    db_path: Option<PathBuf>,
    db_fs_type: Option<kanidm_proto::internal::FsType>,
    tls_chain: Option<PathBuf>,
    tls_key: Option<PathBuf>,
    tls_client_ca: Option<PathBuf>,

    migration_path: Option<PathBuf>,

    #[serde_as(as = "Option<OneOrMany<_, PreferOne>>")]
    bindaddress: Option<Vec<String>>,
    #[serde_as(as = "Option<OneOrMany<_, PreferOne>>")]
    ldapbindaddress: Option<Vec<String>>,

    role: Option<ServerRole>,
    log_level: Option<LogLevel>,
    online_backup: Option<OnlineBackup>,

    http_server_versions: Option<HttpVersions>,
    http_client_address_info: Option<HttpAddressInfo>,
    ldap_client_address_info: Option<LdapAddressInfo>,

    adminbindpath: Option<String>,
    thread_count: Option<usize>,
    maximum_request_size_bytes: Option<usize>,
    #[allow(dead_code)]
    db_arc_size: Option<usize>,
    #[serde(default)]
    #[serde(rename = "replication")]
    repl_config: Option<ReplicationConfiguration>,
    /// Explicit narrow public OAuth relay peers, independent of replication roles.
    oauth2_relay: Option<Oauth2RelayConfig>,
    #[serde_as(as = "Option<MapPreventDuplicates<_, _>>")]
    scim_outbound_ca: Option<BTreeMap<Uuid, PathBuf>>,
    schema_manifest_publisher: Option<Url>,
    schema_manifest_local_origin: Option<Url>,
    otel_grpc_endpoint: Option<String>,
}

#[derive(Debug, Clone)]
pub struct IntegrationTestConfig {
    pub admin_user: String,
    pub admin_password: String,
    pub idm_admin_user: String,
    pub idm_admin_password: String,
    /// Takes the place of the built web client, because `cargo test` does not run Node.js.
    pub web_client_path: PathBuf,
}

#[derive(Debug, Clone)]
pub struct IntegrationReplConfig {
    // We can bake in a private key for mTLS here.
    // pub private_key: PKey

    // We might need some condition variables / timers to force replication
    // events? Or a channel to submit with oneshot responses.
}

/// The internal configuration of the server. User-facing configuration is in [ServerConfig], as the configuration file is parsed by that object.
#[derive(Debug, Clone)]
pub struct Configuration {
    pub address: Vec<String>,
    pub ldapbindaddress: Option<Vec<String>>,
    pub adminbindpath: String,
    pub threads: usize,
    // db type later
    pub db_path: Option<PathBuf>,
    pub db_fs_type: Option<FsType>,
    pub db_arc_size: Option<usize>,
    pub maximum_request: usize,

    pub migration_path: Option<PathBuf>,

    pub http_server_versions: HttpVersions,
    pub http_client_address_info: HttpAddressInfo,
    pub ldap_client_address_info: LdapAddressInfo,

    pub tls_config: Option<TlsConfiguration>,
    pub integration_test_config: Option<Box<IntegrationTestConfig>>,
    pub online_backup: Option<OnlineBackup>,
    pub domain: String,
    pub origin: Url,
    pub role: ServerRole,
    pub log_level: LogLevel,
    /// Replication settings.
    pub repl_config: Option<ReplicationConfiguration>,
    /// Validated relay startup snapshot; omitted or empty configuration disables relay.
    pub oauth2_relay: Option<ValidatedOauth2RelayConfig>,
    /// Unvalidated file input, retained for final startup validation after merges.
    #[doc(hidden)]
    pub oauth2_relay_startup: Option<Oauth2RelayConfig>,
    #[doc(hidden)]
    pub scim_outbound_ca: BTreeMap<Uuid, PathBuf>,
    /// The unique replication origin allowed to publish directory schema revisions.
    pub schema_manifest_publisher: Option<Url>,
    /// Override the publisher's local identity when its network origin changes.
    pub schema_manifest_local_origin: Option<Url>,
    /// This allows internally setting some unsafe options for replication.
    pub integration_repl_config: Option<Box<IntegrationReplConfig>>,
    pub otel_grpc_endpoint: Option<String>,
}

impl Configuration {
    pub fn build() -> ConfigurationBuilder {
        ConfigurationBuilder {
            bindaddress: None,
            ldapbindaddress: None,
            // set by build profiles
            adminbindpath: env!("KANIDM_SERVER_ADMIN_BIND_PATH").to_string(),
            threads: std::thread::available_parallelism()
                .map(|t| t.get())
                .unwrap_or_else(|_e| {
                    eprintln!("WARNING: Unable to read number of available CPUs, defaulting to 4");
                    4
                }),
            db_path: None,
            db_fs_type: None,
            db_arc_size: None,
            migration_path: None,
            maximum_request: 256 * 1024, // 256k
            http_server_versions: HttpVersions::default(),
            http_client_address_info: HttpAddressInfo::default(),
            ldap_client_address_info: LdapAddressInfo::default(),
            tls_key: None,
            tls_chain: None,
            tls_client_ca: None,
            online_backup: None,
            domain: None,
            origin: None,
            log_level: None,
            role: None,
            repl_config: None,
            oauth2_relay: None,
            scim_outbound_ca: None,
            schema_manifest_publisher: None,
            schema_manifest_local_origin: None,
            otel_grpc_endpoint: None,
        }
    }

    /// Validate the final merged startup input before configtest or startup
    /// initializes services. Offline metadata commands deliberately skip this.
    pub fn validate_oauth2_relay(&mut self) -> Result<(), &'static str> {
        self.oauth2_relay = None;
        self.oauth2_relay = self
            .oauth2_relay_startup
            .clone()
            .unwrap_or_default()
            .validate(self.repl_config.as_ref())?;
        Ok(())
    }

    /// Read and validate the local CA bundles before starting services. Each writer uses this
    /// snapshot for its lifetime, so a missing or invalid file can never trigger fallback.
    pub(crate) fn load_scim_outbound_ca(&self) -> io::Result<BTreeMap<Uuid, Vec<u8>>> {
        self.scim_outbound_ca
            .iter()
            .map(|(destination, path)| {
                if !path.is_absolute() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!(
                            "destination {destination}, CA bundle path {path:?} must be absolute"
                        ),
                    ));
                }
                let pem = fs::read(path).map_err(|err| {
                    io::Error::new(
                        err.kind(),
                        format!("destination {destination}, cannot read {path:?}: {err}"),
                    )
                })?;
                ScimClient::validate_ca_bundle(&pem).map_err(|err| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("destination {destination}, invalid CA bundle {path:?}: {err:?}"),
                    )
                })?;
                Ok((*destination, pem))
            })
            .collect()
    }

    pub fn new_for_test() -> Self {
        #[allow(clippy::expect_used)]
        Configuration {
            address: vec![DEFAULT_SERVER_ADDRESS.to_string()],
            ldapbindaddress: None,
            adminbindpath: env!("KANIDM_SERVER_ADMIN_BIND_PATH").to_string(),
            threads: 1,
            db_path: None,
            db_fs_type: None,
            db_arc_size: None,
            migration_path: None,
            maximum_request: 256 * 1024, // 256k
            http_server_versions: HttpVersions::default(),
            http_client_address_info: HttpAddressInfo::default(),
            ldap_client_address_info: LdapAddressInfo::default(),
            tls_config: None,
            integration_test_config: None,
            online_backup: None,
            domain: "idm.example.com".to_string(),
            origin: Url::from_str("https://idm.example.com")
                .expect("Failed to parse built-in string as URL"),
            log_level: LogLevel::default(),
            role: ServerRole::WriteReplicaNoUI,
            repl_config: None,
            oauth2_relay: None,
            oauth2_relay_startup: None,
            scim_outbound_ca: BTreeMap::new(),
            schema_manifest_publisher: None,
            schema_manifest_local_origin: None,
            integration_repl_config: None,
            otel_grpc_endpoint: None,
        }
    }
}

impl fmt::Display for Configuration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for a in &self.address {
            write!(f, "address: {a}, ")?;
        }
        write!(f, "domain: {}, ", self.domain)?;
        match &self.ldapbindaddress {
            Some(las) => {
                for la in las {
                    write!(f, "ldap address: {la}, ")?;
                }
            }
            None => write!(f, "ldap address: disabled, ")?,
        };
        write!(f, "origin: {} ", self.origin)?;
        write!(f, "admin bind path: {}, ", self.adminbindpath)?;
        write!(f, "thread count: {}, ", self.threads)?;
        write!(
            f,
            "dbpath: {}, ",
            self.db_path
                .as_ref()
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or("MEMORY".to_string())
        )?;
        match self.db_arc_size {
            Some(v) => write!(f, "arcsize: {v}, "),
            None => write!(f, "arcsize: AUTO, "),
        }?;
        write!(f, "max request size: {}b, ", self.maximum_request)?;
        write!(f, "http server versions: {}, ", self.http_server_versions)?;
        write!(
            f,
            "http client address info: {}, ",
            self.http_client_address_info
        )?;
        write!(
            f,
            "ldap client address info: {}, ",
            self.ldap_client_address_info
        )?;

        write!(f, "with TLS: {}, ", self.tls_config.is_some())?;
        match &self.online_backup {
            Some(bck) => write!(
                f,
                "online_backup: enabled: {} - schedule: {} versions: {} path: {}, ",
                bck.enabled,
                bck.schedule,
                bck.versions,
                bck.path
                    .as_ref()
                    .map(|p| p.to_string_lossy().to_string())
                    .unwrap_or("<unset>".to_string())
            ),
            None => write!(f, "online_backup: disabled, "),
        }?;
        write!(
            f,
            "integration mode: {}, ",
            self.integration_test_config.is_some()
        )?;
        write!(f, "log_level: {}", self.log_level)?;
        write!(f, "role: {}, ", self.role)?;
        match &self.repl_config {
            Some(repl) => {
                write!(f, "replication: enabled")?;
                write!(f, "repl_origin: {} ", repl.origin)?;
                write!(f, "repl_address: {} ", repl.bindaddress)?;
                write!(
                    f,
                    "integration repl config mode: {}, ",
                    self.integration_repl_config.is_some()
                )?;
            }
            None => {
                write!(f, "replication: disabled, ")?;
            }
        }
        write!(f, "otel_grpc_endpoint: {:?}", self.otel_grpc_endpoint)?;
        Ok(())
    }
}

/// The internal configuration of the server. User-facing configuration is in [ServerConfig], as the configuration file is parsed by that object.
#[derive(Debug, Clone)]
pub struct ConfigurationBuilder {
    bindaddress: Option<Vec<String>>,
    ldapbindaddress: Option<Vec<String>>,
    adminbindpath: String,
    threads: usize,
    db_path: Option<PathBuf>,
    db_fs_type: Option<FsType>,
    db_arc_size: Option<usize>,
    migration_path: Option<PathBuf>,
    maximum_request: usize,
    http_server_versions: HttpVersions,
    http_client_address_info: HttpAddressInfo,
    ldap_client_address_info: LdapAddressInfo,
    tls_key: Option<PathBuf>,
    tls_chain: Option<PathBuf>,
    tls_client_ca: Option<PathBuf>,
    online_backup: Option<OnlineBackup>,
    domain: Option<String>,
    origin: Option<Url>,
    role: Option<ServerRole>,
    log_level: Option<LogLevel>,
    repl_config: Option<ReplicationConfiguration>,
    /// Explicit narrow public OAuth relay peers, independent of replication roles.
    oauth2_relay: Option<Oauth2RelayConfig>,
    scim_outbound_ca: Option<BTreeMap<Uuid, PathBuf>>,
    schema_manifest_publisher: Option<Url>,
    schema_manifest_local_origin: Option<Url>,
    otel_grpc_endpoint: Option<String>,
}

impl ConfigurationBuilder {
    #![allow(clippy::needless_pass_by_value)]
    pub fn add_cli_config(mut self, cli_config: &kanidm_proto::cli::KanidmdCli) -> Self {
        // logging
        if let Some(log_level) = &cli_config.log_level {
            self.log_level = Some(*log_level);
        }

        if let Some(otel_grpc_endpoint) = &cli_config.otel_grpc_endpoint {
            self.otel_grpc_endpoint = Some(otel_grpc_endpoint.clone());
        }

        // core domainy things
        if let Some(domain) = &cli_config.domain {
            self.domain = Some(domain.clone());
        }

        if let Some(origin) = &cli_config.origin {
            self.origin = Some(origin.clone());
        }

        // networking

        if cli_config.bindaddress.is_some() {
            self.bindaddress = cli_config
                .bindaddress
                .clone()
                .map(|s| s.split(',').map(|s| s.to_string()).collect())
        }

        if cli_config.ldapbindaddress.is_some() {
            self.ldapbindaddress = cli_config
                .ldapbindaddress
                .clone()
                .map(|s| s.split(',').map(|s| s.to_string()).collect())
        }

        // replication

        if let Some(repl_origin) = cli_config.replication_origin.clone() {
            if let Some(repl) = &mut self.repl_config {
                repl.origin = repl_origin
            } else {
                self.repl_config = Some(ReplicationConfiguration {
                    origin: repl_origin,
                    ..Default::default()
                });
            }
        }

        if let Some(replication_bindaddress) = &cli_config.replication_bindaddress {
            if let Some(repl_config) = &mut self.repl_config {
                repl_config.bindaddress = *replication_bindaddress;
            } else {
                self.repl_config = Some(ReplicationConfiguration {
                    bindaddress: *replication_bindaddress,
                    ..Default::default()
                });
            }
        }

        if let Some(task_poll_interval) = cli_config.replication_task_poll_interval {
            if let Some(repl) = &mut self.repl_config {
                repl.task_poll_interval = Some(task_poll_interval);
            } else {
                self.repl_config = Some(ReplicationConfiguration {
                    task_poll_interval: Some(task_poll_interval),
                    ..Default::default()
                });
            }
        }

        // tls

        if let Some(tls_key) = &cli_config.tls_key {
            self.tls_key = Some(tls_key.clone());
        }

        if let Some(tls_chain) = &cli_config.tls_chain {
            self.tls_chain = Some(tls_chain.clone());
        }

        if let Some(tls_client_ca) = &cli_config.tls_client_ca {
            self.tls_client_ca = Some(tls_client_ca.clone());
        }

        // filesystem things
        if let Some(adminbindpath) = &cli_config.admin_bind_path {
            self.adminbindpath = adminbindpath.clone();
        }

        if let Some(db_path) = &cli_config.db_path {
            self.db_path = Some(db_path.clone());
        }

        if let Some(db_fs_type) = &cli_config.db_fs_type {
            self.db_fs_type = Some(*db_fs_type);
        }

        if cli_config.db_arc_size.is_some() {
            self.db_arc_size = cli_config.db_arc_size;
        }

        // backup things
        if let Some(online_backup_path) = &cli_config.online_backup_path {
            if let Some(backup) = &mut self.online_backup {
                backup.path = Some(online_backup_path.clone());
            } else {
                self.online_backup = Some(OnlineBackup {
                    path: Some(online_backup_path.clone()),
                    ..Default::default()
                });
            }
        }

        if let Some(online_backup_schedule) = &cli_config.online_backup_schedule {
            if let Some(backup) = &mut self.online_backup {
                backup.schedule = online_backup_schedule.clone();
            } else {
                self.online_backup = Some(OnlineBackup {
                    schedule: online_backup_schedule.clone(),
                    ..Default::default()
                });
            }
        }

        if let Some(online_backup_versions) = &cli_config.online_backup_versions {
            if let Some(backup) = &mut self.online_backup {
                backup.versions = *online_backup_versions;
            } else {
                self.online_backup = Some(OnlineBackup {
                    versions: *online_backup_versions,
                    ..Default::default()
                });
            }
        }

        // XFF handling
        if let Some(true) = cli_config.trust_all_x_forwarded_for {
            self.http_client_address_info = HttpAddressInfo::XForwardForAllSourcesTrusted;
        }

        self
    }

    pub fn add_opt_toml_config(self, toml_config: Option<ServerConfigUntagged>) -> Self {
        // Can only proceed if the config is real
        let Some(toml_config) = toml_config else {
            return self;
        };

        match toml_config {
            ServerConfigUntagged::Version(ServerConfigVersion::V2 { values }) => {
                self.add_v2_config(values)
            }
            ServerConfigUntagged::Legacy(config) => self.add_legacy_config(config),
        }
    }

    fn add_legacy_config(mut self, config: ServerConfig) -> Self {
        if config.domain.is_some() {
            self.domain = config.domain;
        }

        if config.origin.is_some() {
            self.origin = config.origin;
        }

        if config.db_path.is_some() {
            self.db_path = config.db_path;
        }

        if config.db_fs_type.is_some() {
            self.db_fs_type = config.db_fs_type;
        }

        if config.tls_key.is_some() {
            self.tls_key = config.tls_key;
        }

        if config.tls_chain.is_some() {
            self.tls_chain = config.tls_chain;
        }

        if config.tls_client_ca.is_some() {
            self.tls_client_ca = config.tls_client_ca;
        }

        if config.bindaddress.is_some() {
            self.bindaddress = config.bindaddress.map(|a| vec![a]);
        }

        if config.ldapbindaddress.is_some() {
            self.ldapbindaddress = config.ldapbindaddress.map(|a| vec![a]);
        }

        if let Some(adminbindpath) = config.adminbindpath {
            self.adminbindpath = adminbindpath;
        }

        if config.role.is_some() {
            self.role = config.role;
        }

        if config.log_level.is_some() {
            self.log_level = config.log_level;
        }

        if let Some(threads) = config.thread_count {
            self.threads = threads;
        }

        if let Some(maximum) = config.maximum_request_size_bytes {
            self.maximum_request = maximum;
        }

        if config.db_arc_size.is_some() {
            self.db_arc_size = config.db_arc_size;
        }

        if config.trust_x_forward_for == Some(true) {
            self.http_client_address_info = HttpAddressInfo::XForwardForAllSourcesTrusted;
        }

        if config.online_backup.is_some() {
            self.online_backup = config.online_backup;
        }

        if config.repl_config.is_some() {
            self.repl_config = config.repl_config;
        }

        if config.oauth2_relay.is_some() {
            self.oauth2_relay = config.oauth2_relay;
        }

        if config.scim_outbound_ca.is_some() {
            self.scim_outbound_ca = config.scim_outbound_ca;
        }

        if config.schema_manifest_publisher.is_some() {
            self.schema_manifest_publisher = config.schema_manifest_publisher;
        }
        if config.schema_manifest_local_origin.is_some() {
            self.schema_manifest_local_origin = config.schema_manifest_local_origin;
        }

        if config.otel_grpc_endpoint.is_some() {
            self.otel_grpc_endpoint = config.otel_grpc_endpoint;
        }

        self
    }

    fn add_v2_config(mut self, config: ServerConfigV2) -> Self {
        if config.domain.is_some() {
            self.domain = config.domain;
        }

        if config.origin.is_some() {
            self.origin = config.origin;
        }

        if config.db_path.is_some() {
            self.db_path = config.db_path;
        }

        if config.migration_path.is_some() {
            self.migration_path = config.migration_path;
        }

        if config.db_fs_type.is_some() {
            self.db_fs_type = config.db_fs_type;
        }

        if config.tls_key.is_some() {
            self.tls_key = config.tls_key;
        }

        if config.tls_chain.is_some() {
            self.tls_chain = config.tls_chain;
        }

        if config.tls_client_ca.is_some() {
            self.tls_client_ca = config.tls_client_ca;
        }

        if config.bindaddress.is_some() {
            self.bindaddress = config.bindaddress;
        }

        if config.ldapbindaddress.is_some() {
            self.ldapbindaddress = config.ldapbindaddress;
        }

        if let Some(adminbindpath) = config.adminbindpath {
            self.adminbindpath = adminbindpath;
        }

        if config.role.is_some() {
            self.role = config.role;
        }

        if config.log_level.is_some() {
            self.log_level = config.log_level;
        }

        if let Some(threads) = config.thread_count {
            self.threads = threads;
        }

        if let Some(maximum) = config.maximum_request_size_bytes {
            self.maximum_request = maximum;
        }

        if config.db_arc_size.is_some() {
            self.db_arc_size = config.db_arc_size;
        }

        if let Some(http_server_versions) = config.http_server_versions {
            self.http_server_versions = http_server_versions
        }

        if let Some(http_client_address_info) = config.http_client_address_info {
            self.http_client_address_info = http_client_address_info
        }

        if let Some(ldap_client_address_info) = config.ldap_client_address_info {
            self.ldap_client_address_info = ldap_client_address_info
        }

        if config.online_backup.is_some() {
            self.online_backup = config.online_backup;
        }

        if config.repl_config.is_some() {
            self.repl_config = config.repl_config;
        }

        if config.oauth2_relay.is_some() {
            self.oauth2_relay = config.oauth2_relay;
        }

        if config.scim_outbound_ca.is_some() {
            self.scim_outbound_ca = config.scim_outbound_ca;
        }

        if config.schema_manifest_publisher.is_some() {
            self.schema_manifest_publisher = config.schema_manifest_publisher;
        }
        if config.schema_manifest_local_origin.is_some() {
            self.schema_manifest_local_origin = config.schema_manifest_local_origin;
        }

        if config.otel_grpc_endpoint.is_some() {
            self.otel_grpc_endpoint = config.otel_grpc_endpoint;
        }

        self
    }

    // We always set threads to 1 unless it's the main server.
    pub fn is_server_mode(mut self, is_server: bool) -> Self {
        if !is_server {
            self.threads = 1;
        }
        self
    }

    pub fn finish(self) -> Option<Configuration> {
        let ConfigurationBuilder {
            bindaddress,
            ldapbindaddress,
            adminbindpath,
            threads,
            db_path,
            db_fs_type,
            db_arc_size,
            migration_path,
            maximum_request,
            http_server_versions,
            http_client_address_info,
            ldap_client_address_info,
            tls_key,
            tls_chain,
            tls_client_ca,
            mut online_backup,
            domain,
            origin,
            role,
            log_level,
            repl_config,
            oauth2_relay,
            scim_outbound_ca,
            schema_manifest_publisher,
            schema_manifest_local_origin,
            otel_grpc_endpoint,
        } = self;

        let tls_config = match (tls_key, tls_chain, tls_client_ca) {
            (Some(key), Some(chain), client_ca) => Some(TlsConfiguration {
                chain,
                key,
                client_ca,
            }),
            _ => {
                eprintln!("ERROR: Tls Private Key and Certificate Chain are required.");
                return None;
            }
        };

        let domain = domain.or_else(|| {
            eprintln!("ERROR: domain was not set.");
            None
        })?;

        let origin = origin.or_else(|| {
            eprintln!("ERROR: origin was not set.");
            None
        })?;

        if let Some(online_backup_ref) = online_backup.as_mut() {
            if online_backup_ref.path.is_none() {
                if let Some(db_path) = db_path.as_ref() {
                    if let Some(db_parent_path) = db_path.parent() {
                        online_backup_ref.path = Some(db_parent_path.to_path_buf());
                    } else {
                        eprintln!("ERROR: when db_path has no parent, and can not be used for online backups.");
                        return None;
                    }
                } else {
                    eprintln!("ERROR: when db_path is unset (in memory) then online backup paths must be declared.");
                    return None;
                }
            }
        };

        // Apply any defaults if needed
        let address = bindaddress.unwrap_or(vec![DEFAULT_SERVER_ADDRESS.to_string()]);
        let role = role.unwrap_or(ServerRole::WriteReplica);
        let log_level = log_level.unwrap_or_default();

        Some(Configuration {
            address,
            ldapbindaddress,
            adminbindpath,
            threads,
            db_path,
            db_fs_type,
            db_arc_size,
            migration_path,
            maximum_request,
            http_server_versions,
            http_client_address_info,
            ldap_client_address_info,
            tls_config,
            online_backup,
            domain,
            origin,
            role,
            log_level,
            repl_config,
            oauth2_relay: None,
            oauth2_relay_startup: oauth2_relay,
            scim_outbound_ca: scim_outbound_ca.unwrap_or_default(),
            schema_manifest_publisher,
            schema_manifest_local_origin,
            otel_grpc_endpoint,
            integration_repl_config: None,
            integration_test_config: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use cidr::{IpCidr, Ipv4Cidr, Ipv6Cidr};
    use crypto_glue::{
        traits::{EncodePem, LineEndingPem},
        x509::{self, Certificate},
    };
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn relay_certificate(domain: &str, client_auth: bool, start: u64, end: u64) -> String {
        x509::x509b64::cert_to_string(&signed_certificate(domain, client_auth, start, end)).unwrap()
    }

    fn signed_certificate(domain: &str, client_auth: bool, start: u64, end: u64) -> Certificate {
        use crypto_glue::{
            ecdsa_p256::{EcdsaP256DerSignature, EcdsaP256SigningKey, EcdsaP256VerifyingKey},
            traits::Generate,
            x509::{
                profile::cabf::tls::{CertificateType, Subscriber},
                Builder, CertificateBuilder, GeneralName, GeneralizedTime, Ia5String, Name,
                SubjectAltName, SubjectPublicKeyInfoOwned, Validity,
            },
        };
        let subject: Name = "CN=synthetic-relay".parse().unwrap();
        let names = vec![GeneralName::DnsName(Ia5String::new(domain).unwrap())];
        let profile = Subscriber {
            certificate_type: CertificateType::domain_validated(subject.clone(), names.clone())
                .unwrap(),
            issuer: subject,
            client_auth,
            tls12_options: Default::default(),
            enable_data_encipherment: Default::default(),
        };
        let signing_key = EcdsaP256SigningKey::generate();
        let verifying_key = EcdsaP256VerifyingKey::from(&signing_key);
        let public_key = SubjectPublicKeyInfoOwned::from_key(&verifying_key).unwrap();
        let validity = Validity::new(
            GeneralizedTime::from_unix_duration(std::time::Duration::from_secs(start))
                .unwrap()
                .into(),
            GeneralizedTime::from_unix_duration(std::time::Duration::from_secs(end))
                .unwrap()
                .into(),
        );
        let mut builder = CertificateBuilder::new(
            profile,
            x509::uuid_to_serial(uuid::Uuid::new_v4()),
            validity,
            public_key,
        )
        .unwrap();
        builder.add_extension(&SubjectAltName(names)).unwrap();
        builder
            .build::<EcdsaP256SigningKey, EcdsaP256DerSignature>(&signing_key)
            .unwrap()
    }

    fn relay_config(peers: &[(&str, &str)], transport: bool) -> String {
        let mut text = String::from(
            r#"
            domain = "example.com"
            origin = "https://idm.example.com"
            tls_key = "/synthetic/key.pem"
            tls_chain = "/synthetic/chain.pem"
        "#,
        );
        if transport {
            text.push_str(
                r#"
                [replication]
                origin = "repl://local.example.com:8444"
                bindaddress = "127.0.0.1:8444"
            "#,
            );
        }
        for (endpoint, certificate) in peers {
            text.push_str(&format!(
                r#"
                [[oauth2_relay.peers]]
                endpoint = "{endpoint}"
                peer_cert = "{certificate}"
            "#
            ));
        }
        text
    }

    fn finish_relay_config(v2: bool, text: &str) -> Option<super::Configuration> {
        let mut config = super::Configuration::build()
            .add_opt_toml_config(Some(parse_config(v2, text).unwrap()))
            .finish()?;
        config.validate_oauth2_relay().ok()?;
        Some(config)
    }

    #[test]
    fn scim_outbound_ca_loads_by_uuid_and_rejects_bad_bundles() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("ca.pem");
        let destination = uuid::Uuid::new_v4();
        let base = relay_config(&[], false);
        let text = format!("{base}\n[scim_outbound_ca]\n\"{destination}\" = {path:?}\n");
        let relative = format!("{base}\n[scim_outbound_ca]\n\"{destination}\" = \"ca.pem\"\n");
        let first = signed_certificate("first.example.com", false, 1, 4_000_000_000)
            .to_pem(LineEndingPem::LF)
            .unwrap();
        let second = signed_certificate("second.example.com", false, 1, 4_000_000_000)
            .to_pem(LineEndingPem::LF)
            .unwrap();
        let bundle = format!("{first}\n{second}");
        let malformed = "-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----";

        for v2 in [false, true] {
            let finish = |text| {
                super::Configuration::build()
                    .add_opt_toml_config(Some(parse_config(v2, text).unwrap()))
                    .finish()
                    .unwrap()
            };
            assert!(finish(&base).load_scim_outbound_ca().unwrap().is_empty());
            assert_eq!(
                finish(&relative)
                    .load_scim_outbound_ca()
                    .unwrap_err()
                    .kind(),
                std::io::ErrorKind::InvalidInput
            );
            assert!(parse_config(v2, &format!("{text}\"bad-uuid\" = {path:?}")).is_err());
            let alias = destination.as_simple();
            assert!(parse_config(v2, &format!("{text}\"{alias}\" = {path:?}")).is_err());

            let config = finish(&text);
            for bad in [
                String::new(),
                "not a certificate".into(),
                malformed.into(),
                format!("{first}\n{malformed}"),
                format!("-----BEGIN CERTIFICATE-----\n{bundle}"),
                format!("{bundle}\n-----BEGIN CERTIFICATE-----\n"),
            ] {
                std::fs::write(&path, bad).unwrap();
                let error = config.load_scim_outbound_ca().unwrap_err();
                assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
                assert!(error.to_string().contains(&destination.to_string()));
            }

            std::fs::write(&path, &bundle).unwrap();
            let snapshot = config.load_scim_outbound_ca().unwrap();
            assert_eq!(snapshot.len(), 1);
            assert_eq!(
                snapshot.get(&destination).map(Vec::as_slice),
                Some(bundle.as_bytes())
            );
            std::fs::remove_file(&path).unwrap();
            assert_eq!(
                config.load_scim_outbound_ca().unwrap_err().kind(),
                std::io::ErrorKind::NotFound
            );
        }
    }

    #[test]
    fn oauth2_relay_both_versions_preserve_explicit_peers_and_disable_omission() {
        let certificate = relay_certificate("remote.example.com", true, 1, 4_000_000_000);
        for v2 in [false, true] {
            let mut text = relay_config(&[], true);
            text.push_str(&format!(
                r#"
                [replication."repl://remote.example.com:8444"]
                type = "mutual-pull"
                partner_cert = "{certificate}"
            "#
            ));
            assert!(finish_relay_config(v2, &text)
                .unwrap()
                .oauth2_relay
                .is_none());
            text.push_str("\n[oauth2_relay]\npeers = []\n");
            assert!(finish_relay_config(v2, &text)
                .unwrap()
                .oauth2_relay
                .is_none());
            let text = relay_config(&[("repl://REMOTE.example.com.:8444/", &certificate)], true);
            let config = finish_relay_config(v2, &text).unwrap();
            let peers = config.oauth2_relay.unwrap();
            assert_eq!(peers.peers().len(), 1);
            assert_eq!(
                peers.peers()[0].endpoint.as_str(),
                "repl://remote.example.com:8444"
            );
            assert!(config.repl_config.unwrap().manual.is_empty());
            assert!(finish_relay_config(v2, &relay_config(&[], false))
                .unwrap()
                .oauth2_relay
                .is_none());
        }
    }

    #[test]
    fn oauth2_relay_rejects_invalid_configuration_in_final_startup_validation() {
        let first = relay_certificate("remote.example.com", true, 1, 4_000_000_000);
        let second = relay_certificate("other.example.com", true, 1, 4_000_000_000);
        let server_only = relay_certificate("remote.example.com", false, 1, 4_000_000_000);
        for v2 in [false, true] {
            for (peers, transport) in [
                (
                    vec![("repl://remote.example.com:8444", first.as_str())],
                    false,
                ),
                (
                    vec![("repl://LOCAL.example.com.:8444/", first.as_str())],
                    true,
                ),
                (
                    vec![
                        ("repl://remote.example.com:8444", first.as_str()),
                        ("repl://REMOTE.example.com.:8444/", second.as_str()),
                    ],
                    true,
                ),
                (
                    vec![
                        ("repl://remote.example.com:8444", first.as_str()),
                        ("repl://other.example.com:8444", first.as_str()),
                    ],
                    true,
                ),
                (
                    vec![("repl://remote.example.com:8444", server_only.as_str())],
                    true,
                ),
                (vec![("repl://127.0.0.1:8444", first.as_str())], true),
            ] {
                assert!(finish_relay_config(v2, &relay_config(&peers, transport)).is_none());
            }
            let endpoints: Vec<_> = (0..33)
                .map(|n| format!("repl://peer{n}.example.com:8444"))
                .collect();
            let peers: Vec<_> = endpoints
                .iter()
                .map(|endpoint| (endpoint.as_str(), first.as_str()))
                .collect();
            let mut config = super::Configuration::build()
                .add_opt_toml_config(Some(parse_config(v2, &relay_config(&peers, true)).unwrap()))
                .finish()
                .unwrap();
            assert_eq!(
                config.validate_oauth2_relay(),
                Err("oauth2_relay exceeds 32 peers")
            );
        }
    }

    #[test]
    fn oauth2_relay_final_cli_origin_and_transport_override_are_validated() {
        let certificate = relay_certificate("remote.example.com", true, 1, 4_000_000_000);
        let mut cli = kanidm_proto::cli::KanidmdCli {
            log_level: None,
            otel_grpc_endpoint: None,
            domain: None,
            origin: None,
            db_path: None,
            db_fs_type: None,
            db_arc_size: None,
            admin_bind_path: None,
            tls_chain: None,
            tls_key: None,
            tls_client_ca: None,
            bindaddress: None,
            ldapbindaddress: None,
            trust_all_x_forwarded_for: None,
            replication_origin: None,
            replication_bindaddress: None,
            replication_task_poll_interval: None,
            online_backup_path: None,
            online_backup_versions: None,
            online_backup_schedule: None,
        };
        cli.replication_origin = Some("repl://local.example.com:8444".parse().unwrap());
        cli.replication_bindaddress = Some("127.0.0.1:8444".parse().unwrap());
        for v2 in [false, true] {
            let text = relay_config(&[("repl://remote.example.com:8444", &certificate)], false);
            assert!(finish_relay_config(v2, &text).is_none());
            let config = super::Configuration::build()
                .add_opt_toml_config(Some(parse_config(v2, &text).unwrap()))
                .add_cli_config(&cli)
                .finish();
            let mut config = config.unwrap();
            assert!(config.validate_oauth2_relay().is_ok());
            let mut self_cli = cli.clone();
            self_cli.replication_origin = Some("repl://REMOTE.example.com.:8444/".parse().unwrap());
            let config = super::Configuration::build()
                .add_opt_toml_config(Some(
                    parse_config(
                        v2,
                        &relay_config(&[("repl://remote.example.com:8444", &certificate)], true),
                    )
                    .unwrap(),
                ))
                .add_cli_config(&self_cli)
                .finish();
            let mut config = config.unwrap();
            assert!(config.validate_oauth2_relay().is_err());
        }
    }

    #[test]
    fn oauth2_relay_invalid_local_origin_diagnostic_identifies_replication_origin() {
        let certificate = relay_certificate("remote.example.com", true, 1, 4_000_000_000);
        for v2 in [false, true] {
            for origin in [
                "repl://127.0.0.1:8444",
                "repl://local.example.com",
                "repl://local.example.com:8444/path",
            ] {
                let text = relay_config(&[("repl://remote.example.com:8444", &certificate)], true)
                    .replace("repl://local.example.com:8444", origin);
                let mut config = super::Configuration::build()
                    .add_opt_toml_config(Some(parse_config(v2, &text).unwrap()))
                    .finish()
                    .unwrap();
                let error = config.validate_oauth2_relay().unwrap_err();
                assert!(error.starts_with("invalid replication.origin for oauth2_relay:"));
                assert!(config.oauth2_relay.is_none());
            }
        }
    }

    #[test]
    fn oauth2_relay_accepts_maximum_directory_and_withdraws_after_failed_validation() {
        let endpoints: Vec<_> = (0..32)
            .map(|n| format!("repl://peer{n}.example.com:8444"))
            .collect();
        let certificates: Vec<_> = (0..32)
            .map(|n| relay_certificate(&format!("peer{n}.example.com"), true, 1, 4_000_000_000))
            .collect();
        let peers: Vec<_> = endpoints
            .iter()
            .zip(&certificates)
            .map(|(endpoint, certificate)| (endpoint.as_str(), certificate.as_str()))
            .collect();
        for v2 in [false, true] {
            let mut config = finish_relay_config(v2, &relay_config(&peers, true)).unwrap();
            assert_eq!(config.oauth2_relay.as_ref().unwrap().peers().len(), 32);
            config.repl_config = None;
            assert!(config.validate_oauth2_relay().is_err());
            assert!(config.oauth2_relay.is_none());
        }
    }

    #[test]
    fn oauth2_relay_rejects_unknown_fields_and_malformed_certificates() {
        let certificate = relay_certificate("remote.example.com", true, 1, 4_000_000_000);
        for v2 in [false, true] {
            for text in [
                format!("{}\n[oauth2_relai]\npeers = []", relay_config(&[], false)),
                format!(
                    "{}\n[oauth2_relay]\npeers = []\ndirection = \"both\"",
                    relay_config(&[], false)
                ),
                format!(
                    "{}\nreceive = true",
                    relay_config(&[("repl://remote.example.com:8444", &certificate)], true)
                ),
                relay_config(
                    &[("repl://remote.example.com:8444", "not-a-certificate")],
                    true,
                ),
                relay_config(&[("repl://remote.example.com:8444", "AQID")], true),
                format!(
                    "{}\n[[oauth2_relay.peers]]\nendpoint = \"repl://remote.example.com:8444\"",
                    relay_config(&[], true)
                ),
            ] {
                assert!(parse_config(v2, &text).is_err());
            }
        }
    }

    #[test]
    fn oauth2_relay_offline_build_does_not_require_unrelated_transport() {
        let certificate = relay_certificate("remote.example.com", true, 1, 4_000_000_000);
        let text = relay_config(&[("repl://remote.example.com:8444", &certificate)], false);
        let mut config = super::Configuration::build()
            .add_opt_toml_config(Some(parse_config(false, &text).unwrap()))
            .finish()
            .unwrap();
        assert!(config.oauth2_relay.is_none());
        assert!(config.validate_oauth2_relay().is_err());
    }

    #[test]
    fn oauth2_relay_remote_certificate_dates_do_not_block_identity_server_startup() {
        for (start, end) in [(1, 2), (4_000_000_000, 4_000_000_001)] {
            let certificate = relay_certificate("remote.example.com", true, start, end);
            for v2 in [false, true] {
                assert!(finish_relay_config(
                    v2,
                    &relay_config(&[("repl://remote.example.com:8444", &certificate)], true)
                )
                .is_some());
            }
        }
    }

    fn parse_config(v2: bool, text: &str) -> Result<super::ServerConfigUntagged, std::io::Error> {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("server.toml");
        let contents = if v2 {
            format!("version = \"2\"\n{text}")
        } else {
            text.to_string()
        };
        std::fs::write(&path, contents).unwrap();
        super::ServerConfigUntagged::new(path)
    }

    #[test]
    fn assert_cidr_parsing_behaviour() {
        // Assert that we can parse individual hosts, and ranges
        let parsed_ip_cidr: IpCidr = serde_json::from_str("\"127.0.0.1\"").unwrap();
        let expect_ip_cidr = IpCidr::from(Ipv4Addr::new(127, 0, 0, 1));
        assert_eq!(parsed_ip_cidr, expect_ip_cidr);

        let parsed_ip_cidr: IpCidr = serde_json::from_str("\"127.0.0.0/8\"").unwrap();
        let expect_ip_cidr = IpCidr::from(Ipv4Cidr::new(Ipv4Addr::new(127, 0, 0, 0), 8).unwrap());
        assert_eq!(parsed_ip_cidr, expect_ip_cidr);

        // Same for ipv6
        let parsed_ip_cidr: IpCidr = serde_json::from_str("\"2001:0db8::1\"").unwrap();
        let expect_ip_cidr = IpCidr::from(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x0001));
        assert_eq!(parsed_ip_cidr, expect_ip_cidr);

        let parsed_ip_cidr: IpCidr = serde_json::from_str("\"2001:0db8::/64\"").unwrap();
        let expect_ip_cidr = IpCidr::from(
            Ipv6Cidr::new(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0), 64).unwrap(),
        );
        assert_eq!(parsed_ip_cidr, expect_ip_cidr);
    }
}
