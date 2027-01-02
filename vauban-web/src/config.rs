/// VAUBAN Web - Configuration management.
///
/// Loads configuration from TOML files with multi-environment support.
/// Configuration is loaded from the workspace root `config/` directory.
///
/// Loading order:
/// 1. config/default.toml - default values
/// 2. config/{environment}.toml - environment-specific values
/// 3. config/local.toml - local overrides (not versioned)
/// 4. Environment variables prefixed with VAUBAN_ (for secrets only)
///
/// Configuration directory lookup order (via [`shared::config_dir`]):
/// 1. `VAUBAN_CONFIG_DIR` (if set; must exist)
/// 2. `/usr/local/etc/vauban/` when present
/// 3. Workspace root `config/` -- **debug builds only**
use config::{Config as ConfigBuilder, ConfigError, File};
use secrecy::ExposeSecret;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use zeroize::Zeroize;

// ==================== Optional Secret Wrapper ====================

/// Wrapper for optional secret values that properly implements Serialize/Deserialize.
/// This is needed because SecretString (SecretBox<str>) doesn't implement Serialize for Option.
///
/// The inner `String` is zeroized on `Drop` to prevent secret leakage in memory.
#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(transparent)]
pub struct OptionalSecret(Option<String>);

impl OptionalSecret {
    /// Create a new OptionalSecret from a string value.
    pub fn new(value: Option<String>) -> Self {
        Self(value)
    }

    /// Get the exposed secret value if present.
    pub fn as_ref(&self) -> Option<&str> {
        self.0.as_deref()
    }

    /// Get the wrapped secret as a SecretString if present.
    pub fn as_secret(&self) -> Option<secrecy::SecretString> {
        self.0
            .as_ref()
            .map(|s| secrecy::SecretString::from(s.clone()))
    }

    /// Get the exposed secret value as an Option<String>.
    pub fn to_string(&self) -> Option<String> {
        self.0.clone()
    }

    /// Check if the secret is present.
    pub fn is_some(&self) -> bool {
        self.0.is_some()
    }

    /// Check if the secret is absent.
    pub fn is_none(&self) -> bool {
        self.0.is_none()
    }

    /// Convert to a SecretString if present.
    ///
    /// Uses `take()` to move the inner value while leaving `None` behind,
    /// which is compatible with the `Drop` implementation.
    pub fn into_secret(mut self) -> Option<secrecy::SecretString> {
        self.0.take().map(secrecy::SecretString::from)
    }
}

impl std::fmt::Debug for OptionalSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.is_some() {
            write!(f, "[REDACTED]")
        } else {
            write!(f, "None")
        }
    }
}

impl From<Option<String>> for OptionalSecret {
    fn from(value: Option<String>) -> Self {
        Self::new(value)
    }
}

impl Drop for OptionalSecret {
    fn drop(&mut self) {
        if let Some(ref mut s) = self.0 {
            s.zeroize();
        }
    }
}

// ==================== Debug Helper Macro ====================

/// Macro to generate a Debug implementation that redacts sensitive fields.
///
/// # Example
///
/// ```rust
/// use vauban_web::debug_redacted_struct;
/// use secrecy::{SecretString, ExposeSecret};
///
/// struct MyConfig {
///     password: SecretString,
///     api_key: SecretString,
///     url: SecretString,
/// }
///
/// // Only redact password and api_key, expose url (calls expose_secret())
/// debug_redacted_struct!(
///     MyConfig,
///     redact: [password, api_key],
///     expose: [url]
/// );
///
/// let config = MyConfig {
///     password: SecretString::from("super_secret"),
///     api_key: SecretString::from("api_key_123"),
///     url: SecretString::from("https://example.com"),
/// };
///
/// let debug_str = format!("{:?}", config);
/// // Redacted fields show [REDACTED] (appears twice for 2 redacted fields)
/// assert!(debug_str.contains("[REDACTED]"));
/// // Exposed secret shows the actual value
/// assert!(debug_str.contains("https://example.com"));
/// // Secrets are NOT exposed in the debug output
/// assert!(!debug_str.contains("super_secret"));
/// assert!(!debug_str.contains("api_key_123"));
/// ```
#[macro_export]
macro_rules! debug_redacted_struct {
    (
        $name:ident,
        redact: [$($redact:ident),*],
        expose: [$($expose:ident),*]
    ) => {
        impl std::fmt::Debug for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.debug_struct(stringify!($name))
                    $(.field(stringify!($redact), &"[REDACTED]"))*
                    $(.field(stringify!($expose), &self.$expose.expose_secret()))*
                    .finish()
            }
        }
    };
    (
        $name:ident,
        redact: [$($redact:ident),*]
    ) => {
        impl std::fmt::Debug for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.debug_struct(stringify!($name))
                    $(.field(stringify!($redact), &"[REDACTED]"))*
                    .finish()
            }
        }
    };
}

/// Macro to generate a Debug implementation that redacts Option<Secret<String>> fields.
#[macro_export]
macro_rules! debug_redacted_optional {
    ($name:ident, redact: [$($redact:ident),*]) => {
        impl std::fmt::Debug for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.debug_struct(stringify!($name))
                    .field("enabled", &self.enabled)
                    $(.field(stringify!($redact), &"[REDACTED]"))*
                    .finish()
            }
        }
    };
}

/// Application environment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Environment {
    Development,
    Testing,
    #[default]
    Production,
}

impl Environment {
    pub fn parse(s: &str) -> Self {
        match s.to_lowercase().as_str() {
            "development" | "dev" => Self::Development,
            "testing" | "test" => Self::Testing,
            "production" | "prod" => Self::Production,
            _ => Self::Production,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Development => "development",
            Self::Testing => "testing",
            Self::Production => "production",
        }
    }

    pub fn is_development(&self) -> bool {
        matches!(self, Self::Development)
    }

    pub fn is_production(&self) -> bool {
        matches!(self, Self::Production)
    }
}

/// Placeholder shipped in the example config. Production must replace it.
pub const PUBLIC_SECRET_KEY: &str = "CHANGE-ME-IN-PRODUCTION-32-CHARS!";

/// Refuse the published placeholder when the process is production.
/// Development and testing keep it so local boot and `just test` stay usable.
pub fn reject_public_secret_key(environment: Environment, secret: &str) -> Result<(), String> {
    if environment.is_production() && secret == PUBLIC_SECRET_KEY {
        return Err(
            "secret_key is the public placeholder. Set a unique value via VAUBAN_SECRET_KEY \
             or config/vauban.conf before starting in production."
                .to_string(),
        );
    }
    Ok(())
}

/// Application configuration.
/// All values must be defined in TOML files.
#[derive(Clone, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub environment: Environment,
    pub secret_key: secrecy::SecretString,
    pub database: DatabaseConfig,
    pub cache: CacheConfig,
    pub server: ServerConfig,
    pub jwt: JwtConfig,
    pub security: SecurityConfig,
    pub logging: LoggingConfig,
    /// API configuration for M2M endpoints.
    #[serde(default)]
    pub api: ApiConfig,
    /// WebSocket configuration.
    #[serde(default)]
    pub websocket: WebSocketConfig,
    /// Live session monitoring (`[live_observation]`): passive live
    /// view of active SSH and RDP sessions. Off by default.
    #[serde(default)]
    pub live_observation: LiveObservationConfig,
    /// Session recording configuration.
    #[serde(default)]
    pub recording: RecordingConfig,
    /// Asset / asset-group membership behavior.
    #[serde(default)]
    pub assets: AssetsConfig,
    /// Email notification (Issue #10) configuration.
    #[serde(default)]
    pub mailer: MailerConfig,
    /// RDP settings read by the web tier. `[rdp]` also carries keys owned
    /// by the supervisor (`video_bitrate_bps`), ignored here.
    #[serde(default)]
    pub rdp: RdpSettings,
    /// Industrial / IACS module (preliminary scaffolding for future
    /// IACS asset support). Carries the global kill-switch for the
    /// EWS onboarding flow.
    #[serde(default)]
    pub industrial: IndustrialConfig,
    /// MCP visit knobs. `enabled = false` hides connect and skips the leaf.
    #[serde(default)]
    pub mcp: McpSettings,
    /// SSH proxy settings read by the web tier: `[ssh.sftp]`, the SFTP
    /// listener for native clients.
    #[serde(default)]
    pub ssh: SshSettings,
    /// White-label / branding configuration. Currently only carries
    /// `[product.brand].name` -- the visible brand displayed in the
    /// top-left corner of every sidebar-bearing page. Defaults to
    /// `"VAUBAN"` (no white-label).
    #[serde(default)]
    pub product: ProductConfig,
    /// Authentication backend routing (LDAP/AD). The web layer only needs to
    /// know whether LDAP is enabled and its precedence order; the directory
    /// URL, trust anchor and DN template live in the supervisor config because
    /// vauban-auth (not the web process) performs the bind. See
    /// docs/technical/Vauban_LDAPS_Auth_Architecture.
    #[serde(default)]
    pub auth: AuthConfig,
}

debug_redacted_struct!(
    Config,
    redact: [secret_key]
);

/// Web-side authentication backend configuration (`[auth]`).
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct AuthConfig {
    #[serde(default)]
    pub ldaps: WebLdapConfig,
}

/// Web-side LDAP routing knobs (`[auth.ldaps]`).
///
/// The web process never opens an LDAP connection itself; it forwards bind
/// requests to vauban-auth over IPC. It therefore only needs to know
/// whether LDAP is enabled, where it sits in the authentication order, and
/// the login-form credential length floors applied before any bind.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct WebLdapConfig {
    /// Master switch. When `false`, no LDAP bind is ever attempted, even for
    /// users whose `auth_source` is `ldap` (they fail closed).
    #[serde(default)]
    pub enabled: bool,
    /// Ordered list of backends consulted for an UNKNOWN username. The presence
    /// of `"ldap"` enables just-in-time provisioning of directory users.
    /// Existing users are always routed by their own `auth_source`, never by
    /// this list.
    #[serde(default = "WebLdapConfig::default_order")]
    pub order: Vec<String>,
    /// Minimum username character count accepted on the login form before an
    /// LDAPS bind is attempted. Absolute floor is
    /// [`shared::validation::LDAP_LOGIN_USERNAME_MIN_FLOOR`] (boot fails if lower).
    #[serde(default = "WebLdapConfig::default_login_username_min_length")]
    pub login_username_min_length: usize,
    /// Minimum password character count accepted on the login form before an
    /// LDAPS bind is attempted. Absolute floor is
    /// [`shared::validation::LDAP_LOGIN_PASSWORD_MIN_FLOOR`] (boot fails if lower).
    /// Independent of [`SecurityConfig::password_min_length`] (local password
    /// create/change only).
    #[serde(default = "WebLdapConfig::default_login_password_min_length")]
    pub login_password_min_length: usize,
    /// Fail-closed purge threshold. Not the aggregation authority (that
    /// comes from `WebLdapMappingProvision`).
    #[serde(default = "WebLdapConfig::default_aggregation_fail_closed_threshold")]
    pub aggregation_fail_closed_threshold: u32,
}

impl Default for WebLdapConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            order: Self::default_order(),
            login_username_min_length: Self::default_login_username_min_length(),
            login_password_min_length: Self::default_login_password_min_length(),
            aggregation_fail_closed_threshold: Self::default_aggregation_fail_closed_threshold(),
        }
    }
}

impl WebLdapConfig {
    fn default_order() -> Vec<String> {
        vec!["local".to_string()]
    }

    fn default_login_username_min_length() -> usize {
        shared::validation::LDAP_LOGIN_USERNAME_MIN_FLOOR
    }

    fn default_login_password_min_length() -> usize {
        shared::validation::LDAP_LOGIN_PASSWORD_MIN_FLOOR
    }

    fn default_aggregation_fail_closed_threshold() -> u32 {
        3
    }

    /// Whether the LDAP backend participates in JIT provisioning of unknown
    /// usernames: enabled AND `"ldap"` present in the precedence order.
    #[must_use]
    pub fn jit_enabled(&self) -> bool {
        self.enabled
            && self
                .order
                .iter()
                .any(|backend| backend.eq_ignore_ascii_case("ldap"))
    }

    /// Fail-closed boot check for login credential length floors.
    /// Validated even when LDAP is disabled.
    pub fn validate(&self) -> Result<(), String> {
        shared::validation::validate_ldap_login_length_config(
            self.login_username_min_length,
            self.login_password_min_length,
        )
    }
}

/// Web-side `[ssh]` settings.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct SshSettings {
    /// The SFTP listener served by `vauban-proxy-ssh`.
    #[serde(default)]
    pub sftp: SftpSettings,
    /// The SQL listener served by `vauban-proxy-db`.
    #[serde(default)]
    pub database: DatabaseListenerSettings,
}

/// Web-side view of `[ssh.sftp]`.
///
/// The supervisor reads the same section, binds the socket and hands it
/// to the proxy. The web tier needs it to decide whether mandates can be
/// issued and to show the user where to connect.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SftpSettings {
    /// Master switch. `false`: no button, and the issuance routes answer
    /// as if they did not exist.
    #[serde(default)]
    pub enabled: bool,
    /// Address the listener binds, `ip:port`. The web tier shows its
    /// port.
    #[serde(default)]
    pub bind_addr: String,
    /// Host name or address users give to their SFTP client.
    #[serde(default)]
    pub advertised_host: String,
    /// Read by the supervisor; kept here so both validate the same set.
    #[serde(default = "SftpSettings::default_host_key_path")]
    pub host_key_path: String,
    /// Minutes during which a mandate can open a connection.
    #[serde(default = "SftpSettings::default_max_mandate_minutes")]
    pub max_mandate_minutes: u32,
    /// Connections one mandate may hold open at once.
    #[serde(default = "SftpSettings::default_max_connections_per_mandate")]
    pub max_connections_per_mandate: u32,
}

impl Default for SftpSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            bind_addr: String::new(),
            advertised_host: String::new(),
            host_key_path: Self::default_host_key_path(),
            max_mandate_minutes: Self::default_max_mandate_minutes(),
            max_connections_per_mandate: Self::default_max_connections_per_mandate(),
        }
    }
}

impl SftpSettings {
    fn default_host_key_path() -> String {
        "/var/lib/vauban/sftp_host_ed25519".to_string()
    }

    fn default_max_mandate_minutes() -> u32 {
        shared::sftp_mandate::DEFAULT_MAX_MANDATE_MINUTES
    }

    fn default_max_connections_per_mandate() -> u32 {
        shared::sftp_mandate::DEFAULT_MAX_CONNECTIONS_PER_MANDATE
    }

    /// Fail-closed validation, with the checker the supervisor uses. A
    /// disabled listener is not checked.
    pub fn validate(&self) -> Result<(), String> {
        if !self.enabled {
            return Ok(());
        }
        self.listen_port().map(|_| ())
    }

    /// Port users connect to, for an enabled listener.
    pub fn listen_port(&self) -> Result<u16, String> {
        shared::sftp_mandate::ListenerSettings {
            bind_addr: &self.bind_addr,
            advertised_host: &self.advertised_host,
            host_key_path: &self.host_key_path,
            max_mandate_minutes: self.max_mandate_minutes,
            max_connections_per_mandate: self.max_connections_per_mandate,
        }
        .validate()
        .map(|addr| addr.port())
    }
}

/// Web-side view of `[ssh.database]`, the SSH listener SQL clients
/// tunnel through. Not `[database]`, the internal database of Vauban.
///
/// The supervisor reads the same section, binds the socket and hands it
/// to the proxy. The web tier needs it to decide whether mandates can be
/// issued and to show the developer what to put in the SSH tab of the
/// SQL client.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct DatabaseListenerSettings {
    /// Master switch. `false`: no button, no protocol in the rule
    /// forms, and the issuance routes answer as if they did not exist.
    #[serde(default)]
    pub enabled: bool,
    /// Address the listener binds, `ip:port`. The web tier shows its
    /// port.
    #[serde(default)]
    pub bind_addr: String,
    /// Host name or address developers give to their SQL client.
    #[serde(default)]
    pub advertised_host: String,
    /// Read by the supervisor; kept here so both validate the same set.
    #[serde(default = "DatabaseListenerSettings::default_host_key_path")]
    pub host_key_path: String,
    /// Minutes during which a mandate can open a new SSH tunnel.
    #[serde(default = "DatabaseListenerSettings::default_max_mandate_minutes")]
    pub max_mandate_minutes: u32,
    /// SSH tunnels one mandate may hold open at once.
    #[serde(default = "DatabaseListenerSettings::default_max_transports_per_mandate")]
    pub max_transports_per_mandate: u32,
    /// SQL channels one tunnel may carry at once.
    #[serde(default = "DatabaseListenerSettings::default_max_channels_per_transport")]
    pub max_channels_per_transport: u32,
    /// Minutes after which a tunnel without a SQL connection is closed.
    #[serde(default = "DatabaseListenerSettings::default_transport_idle_minutes")]
    pub transport_idle_minutes: u32,
    /// Read by the supervisor; kept here so the section parses the
    /// same way on both sides.
    #[serde(default)]
    pub ca_cert_file: String,
    /// Read by the supervisor's broker. The asset form uses it to say
    /// whether a loopback target can be saved.
    #[serde(default)]
    pub allow_loopback_targets: bool,
}

impl Default for DatabaseListenerSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            bind_addr: String::new(),
            advertised_host: String::new(),
            host_key_path: Self::default_host_key_path(),
            max_mandate_minutes: Self::default_max_mandate_minutes(),
            max_transports_per_mandate: Self::default_max_transports_per_mandate(),
            max_channels_per_transport: Self::default_max_channels_per_transport(),
            transport_idle_minutes: Self::default_transport_idle_minutes(),
            ca_cert_file: String::new(),
            allow_loopback_targets: false,
        }
    }
}

impl DatabaseListenerSettings {
    fn default_host_key_path() -> String {
        "/var/lib/vauban/database_host_ed25519".to_string()
    }

    fn default_max_mandate_minutes() -> u32 {
        shared::db_mandate::DEFAULT_MAX_MANDATE_MINUTES
    }

    fn default_max_transports_per_mandate() -> u32 {
        shared::db_mandate::DEFAULT_MAX_TRANSPORTS_PER_MANDATE
    }

    fn default_max_channels_per_transport() -> u32 {
        shared::db_mandate::DEFAULT_MAX_CHANNELS_PER_TRANSPORT
    }

    fn default_transport_idle_minutes() -> u32 {
        shared::db_mandate::DEFAULT_TRANSPORT_IDLE_MINUTES
    }

    /// Fail-closed validation, with the checker the supervisor uses. A
    /// disabled listener is not checked.
    pub fn validate(&self) -> Result<(), String> {
        if !self.enabled {
            return Ok(());
        }
        self.listen_port().map(|_| ())
    }

    /// Port developers connect to, for an enabled listener.
    pub fn listen_port(&self) -> Result<u16, String> {
        shared::db_mandate::ListenerSettings {
            bind_addr: &self.bind_addr,
            advertised_host: &self.advertised_host,
            host_key_path: &self.host_key_path,
            max_mandate_minutes: self.max_mandate_minutes,
            max_transports_per_mandate: self.max_transports_per_mandate,
            max_channels_per_transport: self.max_channels_per_transport,
            transport_idle_minutes: self.transport_idle_minutes,
        }
        .validate()
        .map(|addr| addr.port())
    }
}

/// Web-side `[rdp]` settings.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct RdpSettings {
    /// NTLM policy for RDP sessions: `"allow"` (default) or `"deny"`.
    /// Any other value fails deserialization: the web tier refuses to
    /// start instead of running with NTLM allowed by accident. The
    /// supervisor reads the same key and hands it to the RDP proxy,
    /// which enforces it too.
    #[serde(default)]
    pub ntlm_policy: shared::messages::NtlmPolicy,
    /// Chroma resolution of the H.264 video: `"avc420"` (default) or
    /// `"avc444"`. The web tier offers the auxiliary chroma stream to a
    /// browser only under `"avc444"`; the RDP proxy checks the same key
    /// before it encodes that stream. Any other value fails
    /// deserialization, so the web tier refuses to start.
    #[serde(default)]
    pub video_encoding: shared::messages::RdpVideoEncoding,
    /// Outbound identity of Remote Credential Guard sessions: `"deny"`
    /// (default) or `"allow"`. The web tier only shows it: the supervisor
    /// hands the same key to the RDP proxy, which is the one that answers
    /// the target. Any other value fails deserialization, so the web
    /// tier and the supervisor refuse the same files.
    #[serde(default)]
    pub remote_guard_outbound_identity: shared::messages::RemoteGuardOutboundIdentity,
}

/// Asset and asset-group configuration.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct AssetsConfig {
    /// When `true`, an asset may belong to several asset groups. When `false`, at most one
    /// group per asset is enforced by the application (see also startup warning if data
    /// already contains multi-group rows).
    #[serde(default = "AssetsConfig::default_allow_multiple_groups_per_asset")]
    pub allow_multiple_groups_per_asset: bool,
}

impl Default for AssetsConfig {
    fn default() -> Self {
        Self {
            allow_multiple_groups_per_asset: true,
        }
    }
}

impl AssetsConfig {
    const fn default_allow_multiple_groups_per_asset() -> bool {
        true
    }
}

/// Database configuration.
#[derive(Clone, Deserialize)]
pub struct DatabaseConfig {
    pub url: secrecy::SecretString,
    pub max_connections: u32,
    pub min_connections: u32,
    pub connect_timeout_secs: u64,
}

debug_redacted_struct!(
    DatabaseConfig,
    redact: [url]
);

/// Cache configuration.
///
/// Vauban uses an in-process no-op cache; there is no external cache server
/// and therefore no connection URL. `enabled` / `default_ttl_secs` are kept
/// for a future in-memory backend and do not open any socket.
#[derive(Debug, Clone, Deserialize)]
pub struct CacheConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_cache_ttl_secs")]
    pub default_ttl_secs: u64,
}

fn default_cache_ttl_secs() -> u64 {
    3600
}

/// Server configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    pub host: String,
    pub port: u16,
    #[serde(default)]
    pub workers: Option<usize>,
    /// TLS configuration (required - HTTPS only).
    pub tls: TlsConfig,
    /// VAU-010: fixed CORS allowlist. Cross-origin browser requests are
    /// accepted only when their `Origin` header EXACTLY matches one of these
    /// origins. This list is the single source of truth for the CORS
    /// decision; it is NEVER derived from the client-controlled `Host`
    /// header. Format: `https://host[:port]` (no trailing slash, no path).
    #[serde(default)]
    pub public_origins: Vec<String>,
}

impl ServerConfig {
    /// Normalize the configured CORS origins: trim a trailing `/` (browsers
    /// never send one on the `Origin` header, but operators routinely add
    /// it) and drop empty entries. Returns owned `String`s so the config
    /// layer stays decoupled from the `http` crate.
    pub fn parsed_public_origins(&self) -> Vec<String> {
        self.public_origins
            .iter()
            .map(|o| o.trim().trim_end_matches('/').to_string())
            .filter(|o| !o.is_empty())
            .collect()
    }

    /// Validate the CORS allowlist (VAU-010, INV-4). Fail-closed in
    /// production: the list must be non-empty and every entry must be an
    /// `https://` origin. No-op outside production so dev/testing can run
    /// with the inherited `default.toml` value (or none).
    pub fn validate(&self, environment: Environment) -> Result<(), String> {
        if environment != Environment::Production {
            return Ok(());
        }
        let origins = self.parsed_public_origins();
        if origins.is_empty() {
            return Err(
                "server.public_origins must list at least one https:// origin in production \
                 (VAU-010: the CORS allowlist is never derived from the Host header)."
                    .to_string(),
            );
        }
        if let Some(bad) = origins.iter().find(|o| !o.starts_with("https://")) {
            return Err(format!(
                "server.public_origins entry {bad:?} must be an https:// origin (VAU-010)."
            ));
        }
        Ok(())
    }
}

/// TLS configuration for HTTPS.
/// VAUBAN Web runs exclusively over HTTPS with TLS 1.3.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsConfig {
    /// Path to certificate file (PEM format).
    pub cert_path: String,
    /// Path to private key file (PEM format).
    pub key_path: String,
    /// Optional: Path to CA chain file for intermediate certificates.
    #[serde(default)]
    pub ca_chain_path: Option<String>,
    /// Optional ACME configuration for automatic certificate management.
    #[serde(default)]
    pub acme: Option<AcmeConfig>,
}

/// ACME automatic certificate management configuration.
///
/// Uses TLS-ALPN-01 (RFC 8737) challenge on port 443.
/// No HTTP port 80 required. Works with any RFC 8555-compliant CA
/// (Let's Encrypt, ZeroSSL, etc.) -- the CA is selected via `directory_url`.
#[derive(Clone, Serialize, Deserialize)]
pub struct AcmeConfig {
    /// Whether ACME is enabled.
    pub enabled: bool,
    /// Contact email for the ACME account.
    #[serde(default)]
    pub email: String,
    /// Domain names to obtain certificates for.
    #[serde(default)]
    pub domains: Vec<String>,
    /// Renew the certificate this many hours before expiration.
    #[serde(default = "AcmeConfig::default_renew_before_hours")]
    pub renew_before_hours: u32,
    /// Path to persist the ACME account private key.
    #[serde(default)]
    pub account_key_path: String,
    /// Use the ACME staging environment (for testing).
    #[serde(default)]
    pub staging: bool,
    /// External Account Binding key ID (required by some CAs, e.g. ZeroSSL).
    #[serde(default)]
    pub eab_kid: OptionalSecret,
    /// External Account Binding HMAC key (required by some CAs, e.g. ZeroSSL).
    #[serde(default)]
    pub eab_hmac_key: OptionalSecret,
    /// ACME directory URL (determines which CA is used).
    #[serde(default)]
    pub directory_url: String,
    /// ACME staging directory URL (used when `staging = true`).
    /// If empty and `staging = true`, falls back to `directory_url`.
    #[serde(default)]
    pub staging_directory_url: String,
}

impl AcmeConfig {
    fn default_renew_before_hours() -> u32 {
        24
    }

    /// Resolve the ACME directory URL based on staging flag and config.
    pub fn resolve_directory_url(&self) -> Result<String, String> {
        if self.staging && !self.staging_directory_url.is_empty() {
            return Ok(self.staging_directory_url.clone());
        }
        if self.directory_url.is_empty() {
            return Err("ACME directory_url must be set in configuration".to_string());
        }
        Ok(self.directory_url.clone())
    }

    /// Validate the ACME configuration.
    pub fn validate(&self) -> Result<(), String> {
        if !self.enabled {
            return Ok(());
        }

        if self.email.is_empty() {
            return Err("ACME email is required when ACME is enabled".to_string());
        }
        if self.domains.is_empty() {
            return Err("ACME domains list cannot be empty when ACME is enabled".to_string());
        }
        if self.account_key_path.is_empty() {
            return Err("ACME account_key_path is required when ACME is enabled".to_string());
        }

        self.resolve_directory_url()?;

        if self.eab_kid.is_some() != self.eab_hmac_key.is_some() {
            return Err("eab_kid and eab_hmac_key must both be set or both be absent".to_string());
        }

        Ok(())
    }
}

impl std::fmt::Debug for AcmeConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AcmeConfig")
            .field("enabled", &self.enabled)
            .field("email", &self.email)
            .field("domains", &self.domains)
            .field("renew_before_hours", &self.renew_before_hours)
            .field("account_key_path", &self.account_key_path)
            .field("staging", &self.staging)
            .field("eab_kid", &self.eab_kid)
            .field("eab_hmac_key", &self.eab_hmac_key)
            .field("directory_url", &self.directory_url)
            .field("staging_directory_url", &self.staging_directory_url)
            .finish()
    }
}

/// JWT configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JwtConfig {
    pub access_token_lifetime_minutes: u64,
    pub refresh_token_lifetime_days: u64,
    pub algorithm: String,
}

/// Security configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityConfig {
    pub password_min_length: usize,
    pub max_failed_login_attempts: u32,
    pub session_max_duration_secs: u64,
    pub session_idle_timeout_secs: u64,
    pub rate_limit_per_minute: u32,
    pub argon2: Argon2Config,
    /// List of trusted reverse proxy IP addresses (e.g. `["127.0.0.1", "::1"]`).
    /// `X-Forwarded-For` and `X-Real-IP` headers are only trusted when the TCP
    /// connection originates from one of these addresses.  An empty list means
    /// proxy headers are **never** trusted and the TCP peer address is always used.
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
    /// Which header the trusted proxies write the client address to:
    /// `"x-forwarded-for"` (default) or `"x-real-ip"`. Only that header is
    /// read. A proxy that sets `X-Real-IP` and passes the client's own
    /// `X-Forwarded-For` through must be declared as `"x-real-ip"`, or
    /// the client's header would be believed.
    #[serde(default = "default_client_ip_header")]
    pub client_ip_header: String,
    /// Require users to provide a justification before connecting to an asset.
    #[serde(default = "default_require_justification")]
    pub require_justification: bool,
    /// VAU-012: per-user rate limit on session creation (all protocols),
    /// requests per minute. `0` disables the control.
    #[serde(default = "default_session_create_rate_per_minute")]
    pub session_create_rate_per_minute: u32,
    /// VAU-012: global (service-wide) defense rate limit on session creation,
    /// requests per minute. `0` disables the control.
    #[serde(default = "default_session_create_rate_global_per_minute")]
    pub session_create_rate_global_per_minute: u32,
    /// VAU-012: maximum number of concurrent live sessions a single user may
    /// hold across all assets. `0` disables the control.
    #[serde(default = "default_max_concurrent_sessions_per_user")]
    pub max_concurrent_sessions_per_user: i64,
    /// VAU-012: maximum number of concurrent live sessions targeting a single
    /// asset, across all users. `0` disables the control.
    #[serde(default = "default_max_concurrent_sessions_per_asset")]
    pub max_concurrent_sessions_per_asset: i64,
    /// Global client IP allowlist (CIDR list, e.g. `["10.0.0.0/8",
    /// "203.0.113.3/32"]`). Empty = disabled (allow all). When set, any
    /// client whose resolved IP is outside every range is treated as an
    /// anonymous visitor and can never authenticate (stealth deny).
    /// Loopback is always permitted (anti-lockout). ACME challenges are
    /// exempt by construction (TLS-ALPN-01 lives below the HTTP layer).
    #[serde(default)]
    pub allowed_client_networks: Vec<String>,
}

fn default_session_create_rate_per_minute() -> u32 {
    12
}

fn default_session_create_rate_global_per_minute() -> u32 {
    120
}

fn default_max_concurrent_sessions_per_user() -> i64 {
    10
}

fn default_max_concurrent_sessions_per_asset() -> i64 {
    20
}

impl SecurityConfig {
    /// Parse `trusted_proxies` into a `Vec<IpAddr>`, silently skipping
    /// entries that cannot be parsed.
    pub fn parsed_trusted_proxies(&self) -> Vec<std::net::IpAddr> {
        self.trusted_proxies
            .iter()
            .filter_map(|s| s.parse::<std::net::IpAddr>().ok())
            .collect()
    }

    /// Validate the security configuration (fail-closed at boot).
    ///
    /// `allowed_client_networks` is an ACL: a typo in a CIDR must stop
    /// the service instead of silently widening/narrowing the policy.
    pub fn validate(&self) -> Result<(), String> {
        shared::client_acl::ClientAcl::parse(&self.allowed_client_networks)?;
        self.parsed_client_ip_header()?;
        Ok(())
    }

    /// The header the client address is read from. An unknown value is an
    /// error: a typo must not silently select the other header.
    pub fn parsed_client_ip_header(&self) -> Result<crate::middleware::ClientIpHeader, String> {
        crate::middleware::ClientIpHeader::parse(&self.client_ip_header).ok_or_else(|| {
            format!(
                "[security] client_ip_header = {:?} is not one of \"x-forwarded-for\", \"x-real-ip\"",
                self.client_ip_header
            )
        })
    }

    /// Parse `allowed_client_networks` into the shared matcher.
    /// Panics never: `validate()` ran at boot, so this only fails if the
    /// config was mutated post-boot, which cannot happen.
    pub fn parsed_client_acl(&self) -> Result<shared::client_acl::ClientAcl, String> {
        shared::client_acl::ClientAcl::parse(&self.allowed_client_networks)
    }
}

/// Argon2 configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Argon2Config {
    pub memory_size_kb: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

/// Log format options.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    /// JSON format for SIEM integration.
    Json,
    /// Human-readable text format (default).
    #[default]
    Text,
}

impl LogFormat {
    pub fn parse(s: &str) -> Self {
        match s.to_lowercase().as_str() {
            "json" => Self::Json,
            _ => Self::Text,
        }
    }

    pub fn is_json(&self) -> bool {
        matches!(self, Self::Json)
    }
}

/// Logging configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoggingConfig {
    /// Log level: debug, info, warn, error.
    pub level: String,
    /// Log format: json or text.
    pub format: LogFormat,
}

/// API configuration.
/// Controls the M2M API endpoints (/api/v1/*).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiConfig {
    /// Enable or disable API endpoints.
    /// When false, only web routes are available.
    pub enabled: bool,
    /// API route prefix (e.g., "/api/v1").
    pub prefix: String,
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            prefix: "/api/v1".to_string(),
        }
    }
}

/// WebSocket configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebSocketConfig {
    /// Maximum number of concurrent WebSocket connections per user.
    /// Prevents a single user from exhausting server resources.
    /// Each browser tab can open multiple WebSocket connections (dashboard,
    /// notifications, terminal, session, active-sessions), so this should be
    /// set high enough to support legitimate use (e.g. 10 SSH tabs ~ 30 WS).
    pub max_connections_per_user: usize,
}

impl Default for WebSocketConfig {
    fn default() -> Self {
        Self {
            max_connections_per_user: 30,
        }
    }
}

/// `[live_observation]`: passive live view of active SSH and RDP
/// sessions by an operator holding `admin:view` and `sessions:observe`.
///
/// Read by vauban-web only. The supervisor parses the same file and
/// ignores the section. Nothing here is a path: the service writes no
/// screen content to disk.
///
/// The durable-audit deadline is deliberately absent: it is the one of
/// `AuditClient::emit_critical`, shared with every other critical
/// event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveObservationConfig {
    /// Master switch. `false`: no "View Session" button, the routes
    /// answer as if they did not exist, and no screen state is kept.
    #[serde(default)]
    pub enabled: bool,
    /// Operators that may watch one session at the same time.
    #[serde(default = "LiveObservationConfig::default_max_observers_per_session")]
    pub max_observers_per_session: u32,
    /// Sessions one operator may watch at the same time.
    #[serde(default = "LiveObservationConfig::default_max_observations_per_operator")]
    pub max_observations_per_operator: u32,
    /// Live views open on the whole bastion at the same time.
    #[serde(default = "LiveObservationConfig::default_max_total_observations")]
    pub max_total_observations: u32,
    /// Longest duration of one live view, in seconds.
    #[serde(default = "LiveObservationConfig::default_max_duration_seconds")]
    pub max_duration_seconds: u64,
    /// How long the owner's browser has to acknowledge the notice, in
    /// milliseconds. Past it the live view is refused.
    #[serde(default = "LiveObservationConfig::default_notice_ack_timeout_ms")]
    pub notice_ack_timeout_ms: u64,
    /// How long a live view stays paused after the owner's socket is
    /// lost, in seconds, before it ends.
    #[serde(default = "LiveObservationConfig::default_owner_detach_grace_seconds")]
    pub owner_detach_grace_seconds: u64,
    /// Ceiling of the memory held for live views (terminal screen
    /// states and frames queued for operators), in bytes.
    #[serde(default = "LiveObservationConfig::default_max_memory_bytes")]
    pub max_memory_bytes: u64,
    /// Shortest interval between two display synchronizations asked of
    /// one RDP session (a forced key frame, or a full picture in PNG
    /// mode), in milliseconds. Operators arriving within it share one.
    #[serde(default = "LiveObservationConfig::default_keyframe_cooldown_ms")]
    pub keyframe_cooldown_ms: u64,
}

impl Default for LiveObservationConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_observers_per_session: Self::default_max_observers_per_session(),
            max_observations_per_operator: Self::default_max_observations_per_operator(),
            max_total_observations: Self::default_max_total_observations(),
            max_duration_seconds: Self::default_max_duration_seconds(),
            notice_ack_timeout_ms: Self::default_notice_ack_timeout_ms(),
            owner_detach_grace_seconds: Self::default_owner_detach_grace_seconds(),
            max_memory_bytes: Self::default_max_memory_bytes(),
            keyframe_cooldown_ms: Self::default_keyframe_cooldown_ms(),
        }
    }
}

impl LiveObservationConfig {
    /// Inclusive bounds of every numeric key, in the order of the
    /// struct. One table for the validation, the tests and the
    /// documentation drift check.
    pub const BOUNDS: [(&'static str, u64, u64); 8] = [
        ("max_observers_per_session", 1, 16),
        ("max_observations_per_operator", 1, 16),
        ("max_total_observations", 1, 256),
        ("max_duration_seconds", 60, 86_400),
        ("notice_ack_timeout_ms", 250, 30_000),
        ("owner_detach_grace_seconds", 1, 3_600),
        ("max_memory_bytes", 1_048_576, 1_073_741_824),
        ("keyframe_cooldown_ms", 1_000, 60_000),
    ];

    fn default_max_observers_per_session() -> u32 {
        3
    }

    fn default_max_observations_per_operator() -> u32 {
        3
    }

    fn default_max_total_observations() -> u32 {
        20
    }

    fn default_max_duration_seconds() -> u64 {
        3_600
    }

    fn default_notice_ack_timeout_ms() -> u64 {
        2_000
    }

    fn default_owner_detach_grace_seconds() -> u64 {
        60
    }

    fn default_max_memory_bytes() -> u64 {
        64 * 1024 * 1024
    }

    fn default_keyframe_cooldown_ms() -> u64 {
        1_500
    }

    /// Value of a numeric key, by its name in the file.
    fn value_of(&self, key: &str) -> u64 {
        match key {
            "max_observers_per_session" => u64::from(self.max_observers_per_session),
            "max_observations_per_operator" => u64::from(self.max_observations_per_operator),
            "max_total_observations" => u64::from(self.max_total_observations),
            "max_duration_seconds" => self.max_duration_seconds,
            "notice_ack_timeout_ms" => self.notice_ack_timeout_ms,
            "owner_detach_grace_seconds" => self.owner_detach_grace_seconds,
            "max_memory_bytes" => self.max_memory_bytes,
            "keyframe_cooldown_ms" => self.keyframe_cooldown_ms,
            _ => 0,
        }
    }

    /// Fail-closed validation of the bounds. Checked even while the
    /// function is off, so that turning it on later cannot start from
    /// an illegal value.
    pub fn validate(&self) -> Result<(), String> {
        for (key, min, max) in Self::BOUNDS {
            let value = self.value_of(key);
            if value < min || value > max {
                return Err(format!(
                    "[live_observation] {key} = {value} is out of range ({min} to {max})"
                ));
            }
        }
        if self.max_observers_per_session > self.max_total_observations {
            return Err(format!(
                "[live_observation] max_observers_per_session ({}) exceeds \
                 max_total_observations ({})",
                self.max_observers_per_session, self.max_total_observations
            ));
        }
        if self.max_observations_per_operator > self.max_total_observations {
            return Err(format!(
                "[live_observation] max_observations_per_operator ({}) exceeds \
                 max_total_observations ({})",
                self.max_observations_per_operator, self.max_total_observations
            ));
        }
        Ok(())
    }
}

/// Session recording configuration. MCP visits have no switch: they are
/// always recorded, whatever these say.
#[derive(Clone, Deserialize)]
pub struct RecordingConfig {
    /// Master switch for session recording (all protocols).
    #[serde(default = "default_recording_enabled")]
    pub enabled: bool,
    #[serde(default = "default_recording_storage_path")]
    pub storage_path: String,
    #[serde(default = "default_recording_enabled")]
    pub rdp: bool,
    #[serde(default = "default_recording_enabled")]
    pub ssh: bool,
    /// Enable recording of IACS tunnel sessions (PCAP bundle).
    #[serde(default = "default_recording_enabled")]
    pub iacs: bool,
    /// Enable the journal of SQL sessions (`[ssh.database]`).
    #[serde(default = "default_recording_enabled")]
    pub database: bool,
    /// Enable the recording integrity hydrator (bootstrap at boot +
    /// per-call-site enqueue + daily reconciliation cron). Default
    /// true. When false, the Recording Details page falls back to
    /// "Integrity metadata pending finalization" indefinitely.
    #[serde(default = "default_recording_enabled")]
    pub hydration_enabled: bool,
    /// Maximum sessions processed per bootstrap/cron batch. Default 50.
    /// The bootstrap loops until the candidate index is empty, so this
    /// only bounds the per-pass memory + transaction footprint, not
    /// the total amount of work.
    #[serde(default = "default_hydration_batch_size")]
    pub hydration_batch_size: i64,
    /// Grace period (seconds) after `disconnected_at` before a session
    /// with a missing `meta.json` is considered lost and marked
    /// finalized with NULL integrity columns. Below the grace period,
    /// missing meta is treated as a normal race with `vauban-audit`
    /// and silently retried by the next bootstrap or daily cron run.
    /// Default 300 (5 minutes). Sessions with a flat `.mp4` legacy
    /// `recording_path` (no directory, no `meta.json` ever produced)
    /// are finalized immediately regardless of this knob.
    #[serde(default = "default_hydration_missing_meta_grace_secs")]
    pub hydration_missing_meta_grace_secs: u64,
    /// Delay (seconds) between a session being marked `disconnected_at`
    /// by a call-site and the actual hydration call. Gives
    /// `vauban-audit` enough time to flush `meta.json` to disk after
    /// the WebSocket / proxy session ends. Default 5 s. This is the
    /// PRIMARY finalization latency in nominal operation: shorter
    /// values risk racing audit; longer values delay UI feedback.
    #[serde(default = "default_hydration_enqueue_delay_secs")]
    pub hydration_enqueue_delay_secs: u64,
    /// IANA timezone for the hydrator and retention reaper SAFETY crons
    /// (e.g. `"Europe/Brussels"`). Independent of the server OS TZ and
    /// of the browser `vbn_tz` cookie. DB / logs / API stay UTC.
    #[serde(default = "default_recording_daily_cron_timezone")]
    pub recording_daily_cron_timezone: String,
    /// Local hour (0..=23 in [`recording_daily_cron_timezone`]) when the
    /// daily hydrator reconciliation cron runs. Default 4. SAFETY NET only.
    #[serde(default = "default_hydration_daily_cron_hour")]
    pub hydration_daily_cron_hour: u8,
    /// Enable the daily recording retention reaper. Default true.
    #[serde(default = "default_recording_enabled")]
    pub retention_enabled: bool,
    /// Delete recordings whose `disconnected_at` is older than this many
    /// days. Default 365.
    #[serde(default = "default_retention_days")]
    pub retention_days: u32,
    /// Maximum total size (GiB) of finalized recordings on disk. `0` means
    /// unlimited. When exceeded, oldest recordings are deleted first (FIFO
    /// by `disconnected_at`), even if younger than `retention_days`.
    #[serde(default = "default_retention_max_size_gib")]
    pub retention_max_size_gib: u64,
    /// Maximum sessions processed per retention tick (bootstrap loops until
    /// the backlog is empty). Default 50.
    #[serde(default = "default_retention_batch_size")]
    pub retention_batch_size: i64,
    /// Local hour (0..=23 in [`recording_daily_cron_timezone`]) when the
    /// daily retention cron runs. Default 5 (one hour after hydrator).
    #[serde(default = "default_retention_daily_cron_hour")]
    pub retention_daily_cron_hour: u8,
}

fn default_client_ip_header() -> String {
    "x-forwarded-for".to_string()
}

fn default_require_justification() -> bool {
    true
}

fn default_recording_enabled() -> bool {
    true
}

fn default_recording_storage_path() -> String {
    "recordings".to_string()
}

fn default_hydration_batch_size() -> i64 {
    50
}

fn default_hydration_missing_meta_grace_secs() -> u64 {
    300
}

fn default_hydration_enqueue_delay_secs() -> u64 {
    5
}

fn default_recording_daily_cron_timezone() -> String {
    "Europe/Brussels".to_string()
}

fn default_hydration_daily_cron_hour() -> u8 {
    4
}

fn default_retention_days() -> u32 {
    365
}

fn default_retention_max_size_gib() -> u64 {
    0
}

fn default_retention_batch_size() -> i64 {
    50
}

fn default_retention_daily_cron_hour() -> u8 {
    5
}

impl RecordingConfig {
    pub fn rdp_recording_enabled(&self) -> bool {
        self.enabled && self.rdp
    }

    pub fn ssh_recording_enabled(&self) -> bool {
        self.enabled && self.ssh
    }

    pub fn iacs_recording_enabled(&self) -> bool {
        self.enabled && self.iacs
    }

    /// True when the journal of SQL sessions is on. The SQL listener
    /// refuses to start without it.
    pub fn database_recording_enabled(&self) -> bool {
        self.enabled && self.database
    }

    /// Resolve [`recording_daily_cron_timezone`] into a typed IANA zone.
    pub fn daily_cron_timezone(&self) -> Result<chrono_tz::Tz, String> {
        crate::middleware::browser_tz::parse_browser_tz(&self.recording_daily_cron_timezone)
            .ok_or_else(|| {
                format!(
                    "recording.recording_daily_cron_timezone must be a valid IANA identifier, got {:?}",
                    self.recording_daily_cron_timezone
                )
            })
    }

    /// Validate semantic invariants the serde defaults cannot enforce.
    /// Called from [`Config::load_with_environment`] so an out-of-range
    /// value fails the boot rather than silently misbehaving.
    pub fn validate(&self) -> Result<(), String> {
        let needs_cron = self.hydration_enabled || self.retention_enabled;
        if needs_cron {
            self.daily_cron_timezone()?;
        }
        if self.hydration_enabled && self.hydration_daily_cron_hour > 23 {
            return Err(format!(
                "recording.hydration_daily_cron_hour must be in 0..=23, got {}",
                self.hydration_daily_cron_hour
            ));
        }
        if self.retention_enabled {
            if self.retention_days < 1 {
                return Err(format!(
                    "recording.retention_days must be >= 1 when retention_enabled, got {}",
                    self.retention_days
                ));
            }
            if self.retention_batch_size < 1 {
                return Err(format!(
                    "recording.retention_batch_size must be >= 1, got {}",
                    self.retention_batch_size
                ));
            }
            if self.retention_daily_cron_hour > 23 {
                return Err(format!(
                    "recording.retention_daily_cron_hour must be in 0..=23, got {}",
                    self.retention_daily_cron_hour
                ));
            }
            if self.hydration_enabled
                && self.retention_daily_cron_hour <= self.hydration_daily_cron_hour
            {
                return Err(format!(
                    "recording.retention_daily_cron_hour ({}) must be > hydration_daily_cron_hour ({}) when both are enabled",
                    self.retention_daily_cron_hour, self.hydration_daily_cron_hour
                ));
            }
        }
        Ok(())
    }
}

impl Default for RecordingConfig {
    fn default() -> Self {
        Self {
            enabled: default_recording_enabled(),
            storage_path: default_recording_storage_path(),
            rdp: default_recording_enabled(),
            ssh: default_recording_enabled(),
            iacs: default_recording_enabled(),
            database: default_recording_enabled(),
            hydration_enabled: default_recording_enabled(),
            hydration_batch_size: default_hydration_batch_size(),
            hydration_missing_meta_grace_secs: default_hydration_missing_meta_grace_secs(),
            hydration_enqueue_delay_secs: default_hydration_enqueue_delay_secs(),
            recording_daily_cron_timezone: default_recording_daily_cron_timezone(),
            hydration_daily_cron_hour: default_hydration_daily_cron_hour(),
            retention_enabled: default_recording_enabled(),
            retention_days: default_retention_days(),
            retention_max_size_gib: default_retention_max_size_gib(),
            retention_batch_size: default_retention_batch_size(),
            retention_daily_cron_hour: default_retention_daily_cron_hour(),
        }
    }
}

/// Email notification configuration (Issue #10).
///
/// The mailer is embedded in `vauban-web`. The TCP socket to the MTA is
/// established by `vauban-supervisor` (which is not Capsicum-confined)
/// and passed back to `vauban-web` via SCM_RIGHTS. The supervisor also
/// owns its own copy of `[mailer]` (see
/// [`vauban-supervisor/src/config.rs`]) used as an SSRF-proof whitelist:
/// it accepts a `TcpConnectRequest { target_service: Web }` only if
/// `(host, port)` exactly matches its `smtp_host` / `smtp_port`.
///
/// Secrets (SMTP password) are loaded from the environment variable
/// `VAUBAN_SMTP_PASSWORD` and cleared from `/proc/PID/environ`
/// immediately after reading. Username can be loaded similarly via
/// `VAUBAN_SMTP_USERNAME` to avoid storing it in TOML.
#[derive(Clone, Deserialize)]
pub struct MailerConfig {
    /// Master switch. When false, `Mailer::queue` is a no-op and the
    /// dispatcher task does not start. Default false; enable explicitly
    /// in production with the SMTP credentials.
    #[serde(default)]
    pub enabled: bool,
    /// Sender address (RFC 5321 reverse-path / `MAIL FROM`).
    /// Mandatory when `enabled` is true.
    #[serde(default)]
    pub from_address: String,
    /// Display name rendered in the `From:` header (`"Name <addr>"`).
    /// Optional.
    #[serde(default)]
    pub from_name: String,
    /// Optional `Reply-To:` header. Empty string disables the header.
    #[serde(default)]
    pub reply_to: String,
    /// Public base URL injected into email templates (e.g.
    /// `https://vauban.example.com`). Used to build absolute links to
    /// the approval page, the reset-password page, etc. The dispatcher
    /// rejects values that are not `https://` in production.
    #[serde(default)]
    pub base_url: String,
    /// SMTP server host (DNS name). Resolved by the supervisor at each
    /// connect; the supervisor also enforces an exact `(host, port)`
    /// match against its own config (SSRF guard).
    #[serde(default)]
    pub smtp_host: String,
    /// SMTP server port (typically 587 with STARTTLS, or 465 with
    /// implicit TLS).
    #[serde(default = "MailerConfig::default_smtp_port")]
    pub smtp_port: u16,
    /// Transport encryption.
    #[serde(default = "MailerConfig::default_smtp_encryption")]
    pub smtp_encryption: SmtpEncryption,
    /// Optional SMTP username. Empty string == no AUTH.
    /// Override via `VAUBAN_SMTP_USERNAME`.
    #[serde(default)]
    pub smtp_username: String,
    /// SMTP password (`SecretString`). Override via
    /// `VAUBAN_SMTP_PASSWORD` (preferred). The env var is cleared from
    /// the process environment immediately after read.
    #[serde(default = "MailerConfig::default_secret_string")]
    pub smtp_password: secrecy::SecretString,
    /// Hostname advertised in the SMTP EHLO/HELO command. Defaults to
    /// "vauban" when empty. Many MTAs reject EHLOs containing a
    /// publicly-routable bare hostname mismatch, so override with the
    /// HELO-acceptable value for your relay (often the public DNS name
    /// of the deployment).
    #[serde(default)]
    pub helo_name: String,
    /// Dispatcher polling interval, in seconds. Notifications also wake
    /// the task instantly via `tokio::sync::Notify`, so this only
    /// matters for catching up after a restart or a missed notify.
    #[serde(default = "MailerConfig::default_poll_interval_secs")]
    pub poll_interval_secs: u64,
    /// Per-cycle batch size pulled from `email_outbox`. Bounds the
    /// memory and locking footprint of one cycle. Default 16.
    #[serde(default = "MailerConfig::default_batch_size")]
    pub batch_size: i64,
    /// Maximum delivery attempts per row. The dispatcher gives up and
    /// marks the row `failed` after this count. Default 5.
    #[serde(default = "MailerConfig::default_max_attempts")]
    pub max_attempts: i32,
    /// Per-attempt SMTP timeout, in seconds. Wraps the entire
    /// EHLO/STARTTLS/AUTH/MAIL/RCPT/DATA/QUIT exchange.
    #[serde(default = "MailerConfig::default_smtp_timeout_secs")]
    pub smtp_timeout_secs: u64,
    /// TCP-broker timeout, in seconds. The dispatcher waits at most
    /// this long for the supervisor to come back with the connected
    /// FD. The supervisor itself uses 30 s; we mirror that.
    #[serde(default = "MailerConfig::default_broker_timeout_secs")]
    pub broker_timeout_secs: u64,
    /// When true, SMTP STARTTLS accepts self-signed / private-CA certs.
    /// Allowed in every environment (including production). Default false.
    #[serde(default)]
    pub smtp_accept_invalid_certs: bool,
}

/// SMTP transport encryption mode (wire + config; canonical definition in `shared`).
pub use shared::messages::SmtpEncryption;

impl MailerConfig {
    fn default_smtp_port() -> u16 {
        587
    }

    fn default_smtp_encryption() -> SmtpEncryption {
        SmtpEncryption::Starttls
    }

    fn default_secret_string() -> secrecy::SecretString {
        secrecy::SecretString::new(String::new().into())
    }

    fn default_poll_interval_secs() -> u64 {
        10
    }

    fn default_batch_size() -> i64 {
        16
    }

    fn default_max_attempts() -> i32 {
        5
    }

    fn default_smtp_timeout_secs() -> u64 {
        30
    }

    fn default_broker_timeout_secs() -> u64 {
        30
    }

    /// Effective HELO/EHLO domain. Falls back to `"vauban"` if not set.
    pub fn effective_helo(&self) -> &str {
        if self.helo_name.is_empty() {
            "vauban"
        } else {
            self.helo_name.as_str()
        }
    }

    /// Validate the mailer block. Called from `Config::load_with_environment`.
    /// All checks are no-ops when `enabled` is false (parking-lot mode).
    pub fn validate(&self, environment: Environment) -> Result<(), String> {
        if !self.enabled {
            return Ok(());
        }
        if self.from_address.is_empty() {
            return Err("mailer.from_address is required when mailer is enabled".into());
        }
        if !self.from_address.contains('@') {
            return Err(format!(
                "mailer.from_address {:?} is not a valid email address",
                self.from_address
            ));
        }
        if self.smtp_host.is_empty() {
            return Err("mailer.smtp_host is required when mailer is enabled".into());
        }
        if self.smtp_port == 0 {
            return Err("mailer.smtp_port must be > 0".into());
        }
        if self.base_url.is_empty() {
            return Err("mailer.base_url is required when mailer is enabled".into());
        }
        if environment == Environment::Production && !self.base_url.starts_with("https://") {
            return Err(format!(
                "mailer.base_url must be https:// in production, got {:?}",
                self.base_url
            ));
        }
        if environment == Environment::Production
            && self.smtp_encryption == SmtpEncryption::Plaintext
        {
            return Err("mailer.smtp_encryption = \"plaintext\" is forbidden in production".into());
        }
        if self.batch_size <= 0 {
            return Err("mailer.batch_size must be > 0".into());
        }
        if self.max_attempts <= 0 {
            return Err("mailer.max_attempts must be > 0".into());
        }
        if self.poll_interval_secs == 0 {
            return Err("mailer.poll_interval_secs must be > 0".into());
        }
        if self.smtp_timeout_secs == 0 {
            return Err("mailer.smtp_timeout_secs must be > 0".into());
        }
        if self.broker_timeout_secs == 0 {
            return Err("mailer.broker_timeout_secs must be > 0".into());
        }
        Ok(())
    }
}

impl Default for MailerConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            from_address: String::new(),
            from_name: String::new(),
            reply_to: String::new(),
            base_url: String::new(),
            smtp_host: String::new(),
            smtp_port: Self::default_smtp_port(),
            smtp_encryption: Self::default_smtp_encryption(),
            smtp_username: String::new(),
            smtp_password: Self::default_secret_string(),
            helo_name: String::new(),
            poll_interval_secs: Self::default_poll_interval_secs(),
            batch_size: Self::default_batch_size(),
            max_attempts: Self::default_max_attempts(),
            smtp_timeout_secs: Self::default_smtp_timeout_secs(),
            broker_timeout_secs: Self::default_broker_timeout_secs(),
            smtp_accept_invalid_certs: false,
        }
    }
}

impl std::fmt::Debug for MailerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MailerConfig")
            .field("enabled", &self.enabled)
            .field("from_address", &self.from_address)
            .field("from_name", &self.from_name)
            .field("reply_to", &self.reply_to)
            .field("base_url", &self.base_url)
            .field("smtp_host", &self.smtp_host)
            .field("smtp_port", &self.smtp_port)
            .field("smtp_encryption", &self.smtp_encryption)
            .field("smtp_username", &self.smtp_username)
            .field("smtp_password", &"[REDACTED]")
            .field("helo_name", &self.helo_name)
            .field("poll_interval_secs", &self.poll_interval_secs)
            .field("batch_size", &self.batch_size)
            .field("max_attempts", &self.max_attempts)
            .field("smtp_timeout_secs", &self.smtp_timeout_secs)
            .field("broker_timeout_secs", &self.broker_timeout_secs)
            .field("smtp_accept_invalid_certs", &self.smtp_accept_invalid_certs)
            .finish()
    }
}

/// IACS / industrial module configuration.
///
/// Carries the global kill-switch for the EWS onboarding flow introduced
/// as a preliminary scaffolding for future IACS asset support.
///
/// When `enabled` is false:
///   - the IACS sidebar entry is hidden,
///   - the "Onboard EWS" button on `/assets` is hidden,
///   - every `/iacs/*` route returns 404 (anti-enumeration),
///   - `PermissionContext::iacs_*` flags are forced to `false` regardless
///     of the Casbin policy (kill-switch precedence).
///
/// Existing rows in `ews_*` tables are preserved on disk (the kill-switch
/// only affects the UI / API surface). Re-enabling exposes them again.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct IndustrialConfig {
    /// Master switch. Default `false` -- IACS is opt-in; set
    /// `enabled = true` in TOML to expose the industrial surface.
    #[serde(default = "IndustrialConfig::default_enabled")]
    pub enabled: bool,

    /// Maximum number of EWS (active + pending) per user. `0` means
    /// no limit. Default `0`. The cap is enforced inside the
    /// `vauban-access` `SubmitEwsOnboarding` transaction.
    #[serde(default = "IndustrialConfig::default_max_ews_per_user")]
    pub max_ews_per_user: u32,

    /// IACS tunnel operational parameters for the web-side
    /// watchdog / status page. The sshd itself lives in
    /// `vauban-proxy-iacs`. Optional `[industrial.iacs_tunnel]` TOML
    /// section; when omitted, defaults are used and the surface
    /// is enabled iff `industrial.enabled` is also true.
    #[serde(default)]
    pub iacs_tunnel: IacsTunnelConfig,
}

impl IndustrialConfig {
    fn default_enabled() -> bool {
        false
    }

    fn default_max_ews_per_user() -> u32 {
        0
    }
}

impl Default for IndustrialConfig {
    fn default() -> Self {
        Self {
            enabled: Self::default_enabled(),
            max_ews_per_user: Self::default_max_ews_per_user(),
            iacs_tunnel: IacsTunnelConfig::default(),
        }
    }
}

/// Web-side `[mcp]` knobs. Extra keys owned by the supervisor are ignored.
///
/// Hop 2 is `https://<public origin>/mcp` on this process. There is no
/// dedicated listener address.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct McpSettings {
    #[serde(default)]
    pub enabled: bool,
    /// Obsolete since 0.9.45. Presence is reported by `reject_obsolete`.
    #[serde(default)]
    pub bind_addr: Option<String>,
    #[serde(default = "McpSettings::default_require_seal")]
    pub require_seal: bool,
    #[serde(default = "McpSettings::default_relay_rate_limit_per_minute")]
    pub relay_rate_limit_per_minute: u32,
    #[serde(default = "McpSettings::default_relay_max_inflight")]
    pub relay_max_inflight: u32,
    #[serde(default = "McpSettings::default_relay_timeout_seconds")]
    pub relay_timeout_seconds: u64,
    #[serde(default = "McpSettings::default_max_tunnels")]
    pub max_tunnels: u32,
    #[serde(default = "McpSettings::default_max_tunnels_per_ip")]
    pub max_tunnels_per_ip: u32,
    #[serde(default = "McpSettings::default_session_ttl_seconds")]
    pub session_ttl_seconds: i64,
    #[serde(default = "McpSettings::default_hitl_pending_ttl_seconds")]
    pub hitl_pending_ttl_seconds: i64,
    /// A quiet server's first changed tool is mailed this long after it
    /// is seen, so one comparison's changes share one mail.
    #[serde(default = "McpSettings::default_drift_mail_grouping_seconds")]
    pub drift_mail_grouping_seconds: u64,
}

impl Default for McpSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            bind_addr: None,
            require_seal: Self::default_require_seal(),
            relay_rate_limit_per_minute: Self::default_relay_rate_limit_per_minute(),
            relay_max_inflight: Self::default_relay_max_inflight(),
            relay_timeout_seconds: Self::default_relay_timeout_seconds(),
            max_tunnels: Self::default_max_tunnels(),
            max_tunnels_per_ip: Self::default_max_tunnels_per_ip(),
            session_ttl_seconds: Self::default_session_ttl_seconds(),
            hitl_pending_ttl_seconds: Self::default_hitl_pending_ttl_seconds(),
            drift_mail_grouping_seconds: Self::default_drift_mail_grouping_seconds(),
        }
    }
}

impl McpSettings {
    pub const fn default_require_seal() -> bool {
        true
    }

    pub const fn default_relay_rate_limit_per_minute() -> u32 {
        600
    }

    pub const fn default_relay_max_inflight() -> u32 {
        64
    }

    /// Longer than the leaf's upstream call, so the web timeout is not
    /// the one that cuts a live tool call.
    pub const fn default_relay_timeout_seconds() -> u64 {
        120
    }

    pub const fn default_max_tunnels() -> u32 {
        256
    }

    pub const fn default_max_tunnels_per_ip() -> u32 {
        16
    }

    pub const fn default_session_ttl_seconds() -> i64 {
        3600
    }

    /// The leaf gets `relay_timeout_seconds - 30` (floor 10), so the web
    /// timeout must leave that margin.
    pub const MIN_RELAY_TIMEOUT_SECONDS: u64 = 40;

    pub fn reject_obsolete(&self) -> Result<(), String> {
        if self.bind_addr.is_some() {
            return Err(
                "[mcp].bind_addr is obsolete since 0.9.45; hop 2 is served on this HTTPS listener"
                    .into(),
            );
        }
        if self.relay_timeout_seconds < Self::MIN_RELAY_TIMEOUT_SECONDS {
            return Err(format!(
                "[mcp].relay_timeout_seconds must be >= {}",
                Self::MIN_RELAY_TIMEOUT_SECONDS
            ));
        }
        if self.max_tunnels_per_ip == 0 || self.max_tunnels_per_ip > self.max_tunnels {
            return Err("[mcp].max_tunnels_per_ip must be in 1..=max_tunnels".into());
        }
        Ok(())
    }

    pub const fn default_hitl_pending_ttl_seconds() -> i64 {
        900
    }

    pub const fn default_drift_mail_grouping_seconds() -> u64 {
        crate::services::mcp_drift_mail::GROUPING_DELAY.as_secs()
    }

    /// [`Self::drift_mail_grouping_seconds`] as a duration.
    pub fn drift_mail_grouping(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.drift_mail_grouping_seconds)
    }

    pub fn session_ttl_clamped(&self) -> i64 {
        self.session_ttl_seconds.clamp(30, 28_800)
    }
}

impl Config {
    /// Hop-2 URL advertised at hop 1. The public origin when one is
    /// configured, otherwise the bind host and port.
    pub fn public_mcp_url(&self) -> String {
        let origins = self.server.parsed_public_origins();
        if let Some(origin) = origins.first() {
            format!("{}/mcp", origin.trim_end_matches('/'))
        } else {
            format!("https://{}:{}/mcp", self.server.host, self.server.port)
        }
    }
}

/// Configuration for the IACS tunnel surface, exposed under
/// `[industrial.iacs_tunnel]` in TOML. Consumed by vauban-web
/// (watchdog, status page, connect handler) and by the supervisor
/// when spawning `vauban-proxy-iacs` (`bind_addr`, `host_key_path`).
///
/// Single gate: `industrial.enabled` (parent). When `false`, every
/// `/iacs/*` route returns 404. The previous per-feature
/// `industrial.iacs_tunnel.enabled` switch has been retired
/// (May 2026): if industrial mode is on, the IACS tunnel is on.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct IacsTunnelConfig {
    /// `host:port` the proxy-iacs sshd listens on.
    /// Default `0.0.0.0:22322`. The canonical `22` is reserved for
    /// the regular VAUBAN proxy on the same host.
    #[serde(default = "IacsTunnelConfig::default_bind_addr")]
    pub bind_addr: String,

    /// Public hostname advertised to operators on the status page
    /// (`ssh -L ... user@<advertise_hostname> -p ...`). Defaults to
    /// `localhost`; production deployments should set this to the
    /// bastion FQDN reachable from EWS hosts.
    #[serde(default = "IacsTunnelConfig::default_advertise_hostname")]
    pub advertise_hostname: String,

    /// Filesystem path of the ed25519 host key. Generated on first
    /// boot if absent; created with mode 0600. Owned by the
    /// supervisor / proxy-iacs path (not by vauban-web).
    #[serde(default = "IacsTunnelConfig::default_host_key_path")]
    pub host_key_path: String,

    /// Maximum number of concurrent IACS tunnels per user. `0`
    /// disables the cap. Default `4`.
    #[serde(default = "IacsTunnelConfig::default_max_concurrent_per_user")]
    pub max_concurrent_per_user: u32,

    /// Maximum number of concurrent IACS tunnels per EWS. `0`
    /// disables the cap. Default `2`.
    #[serde(default = "IacsTunnelConfig::default_max_concurrent_per_ews")]
    pub max_concurrent_per_ews: u32,

    /// Maximum number of concurrent SSH `direct-tcpip` channels per
    /// authenticated EWS connection (i.e. per `ssh -L` login).
    ///
    /// Each TCP `accept()` on the EWS-side `127.0.0.1:LP` listener
    /// makes the local SSH client open a NEW `direct-tcpip` channel
    /// over the existing tunnel -- this is normal OpenSSH behaviour
    /// and the only way `ssh -L` can serve more than one client at a
    /// time. Capping the count protects against fan-out exfil while
    /// preserving legitimate multi-client industrial traffic
    /// (e.g. a SCADA HMI keeps a polling channel open while an
    /// engineer attaches a Modbus diagnostic tool).
    ///
    /// Every channel still validates the per-session
    /// `(asset_host, asset_port)` and flows through the supervisor's
    /// SCM_RIGHTS broker, so multi-channel does NOT widen the
    /// reachable set of targets -- it only widens the in-flight TCP
    /// connections to the SAME pinned upstream.
    ///
    /// `0` disables the cap. Default `16` (matches the OpenSSH
    /// `MaxSessions` default order of magnitude while leaving headroom
    /// for short-lived diagnostic bursts).
    #[serde(default = "IacsTunnelConfig::default_max_concurrent_channels_per_session")]
    pub max_concurrent_channels_per_session: u32,

    /// Time-to-live in seconds of a `waiting_client` row before the
    /// watchdog flips it to `expired`. Default `300` (5 min).
    #[serde(default = "IacsTunnelConfig::default_waiting_client_ttl_seconds")]
    pub waiting_client_ttl_seconds: u32,

    /// Polling interval in seconds for the revocation watchdog.
    /// Default `2`. The watchdog SELECTs IACS rows with disabled /
    /// offboarded EWS or deactivated users and force-closes them.
    #[serde(default = "IacsTunnelConfig::default_revocation_poll_interval_seconds")]
    pub revocation_poll_interval_seconds: u32,
}

impl IacsTunnelConfig {
    fn default_bind_addr() -> String {
        "0.0.0.0:22322".to_string()
    }
    fn default_advertise_hostname() -> String {
        "localhost".to_string()
    }
    fn default_host_key_path() -> String {
        "/var/lib/vauban/iacs_tunnel_host_ed25519".to_string()
    }
    fn default_max_concurrent_per_user() -> u32 {
        4
    }
    fn default_max_concurrent_per_ews() -> u32 {
        2
    }
    fn default_max_concurrent_channels_per_session() -> u32 {
        16
    }
    fn default_waiting_client_ttl_seconds() -> u32 {
        300
    }
    fn default_revocation_poll_interval_seconds() -> u32 {
        2
    }

    /// Parse `bind_addr` into `(host, port)`, defaulting on parse
    /// errors so a malformed config still surfaces a *displayed*
    /// port on the status page (the boot-time validation happens
    /// in L3).
    pub fn bind_port(&self) -> u16 {
        self.bind_addr
            .rsplit_once(':')
            .and_then(|(_, p)| p.parse().ok())
            .unwrap_or(22322)
    }
}

impl Default for IacsTunnelConfig {
    fn default() -> Self {
        Self {
            bind_addr: Self::default_bind_addr(),
            advertise_hostname: Self::default_advertise_hostname(),
            host_key_path: Self::default_host_key_path(),
            max_concurrent_per_user: Self::default_max_concurrent_per_user(),
            max_concurrent_per_ews: Self::default_max_concurrent_per_ews(),
            max_concurrent_channels_per_session: Self::default_max_concurrent_channels_per_session(
            ),
            waiting_client_ttl_seconds: Self::default_waiting_client_ttl_seconds(),
            revocation_poll_interval_seconds: Self::default_revocation_poll_interval_seconds(),
        }
    }
}

// =============================================================================
// PRODUCT / BRANDING (white-label)
// =============================================================================

/// White-label container. Currently only nests the brand block; future
/// product-level options (legal notice text, support email, ...) will
/// land here without breaking the existing `[product.brand]` namespace.
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct ProductConfig {
    #[serde(default)]
    pub brand: BrandConfig,
}

/// Brand block. The single moving piece is `name`, which is rendered
/// in the top-left of every sidebar-bearing page via the Askama
/// template `partials/sidebar_content.html`.
///
/// # Special-cased values
///
/// - `"VAUBAN"` (default): the canonical wordmark is rendered.
/// - any other value: the wordmark is replaced by the visual
///   representation associated with that brand (currently only one
///   such mapping exists -- `"BAŞKESEN"` swaps in the Turkish flag
///   as an embedded SVG). A value that is neither `"VAUBAN"` nor a
///   known white-label key falls back to the default wordmark, so
///   the sidebar never breaks visually if an operator introduces a
///   typo or sets an unrecognised name.
///
/// The contract is intentionally string-based (rather than an enum)
/// so future white-label brands can be added by extending the
/// template's match arms without a config schema change.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct BrandConfig {
    #[serde(default = "BrandConfig::default_name")]
    pub name: String,
}

impl BrandConfig {
    /// Canonical default brand name. Kept as a const so unit tests
    /// and the [`crate::templates::base::VaubanConfig`] fallback can
    /// reference the exact same literal.
    pub const DEFAULT_NAME: &'static str = "VAUBAN";

    fn default_name() -> String {
        Self::DEFAULT_NAME.to_string()
    }
}

impl Default for BrandConfig {
    fn default() -> Self {
        Self {
            name: Self::default_name(),
        }
    }
}

impl Config {
    /// Load configuration from TOML files.
    ///
    /// Resolves the configuration directory via [`shared::config_dir`]
    /// (`VAUBAN_CONFIG_DIR`, then `/usr/local/etc/vauban`, then workspace
    /// `config/` in debug builds only).
    ///
    /// Then loads configuration:
    /// - Production (default): vauban.conf only
    /// - Development: default.toml + development.toml + local.toml
    /// - Testing: default.toml + testing.toml
    pub fn load() -> Result<Self, crate::error::AppError> {
        let config_path = Self::find_config_dir()?;
        Self::load_from_path(config_path)
    }

    /// Find the configuration directory via [`shared::config_dir::find_config_dir`].
    fn find_config_dir() -> Result<PathBuf, crate::error::AppError> {
        let workspace_config = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .map(|p| p.join("config"));
        shared::config_dir::find_config_dir(workspace_config)
            .map_err(|e| crate::error::AppError::Config(e.to_string()))
    }

    /// Get the workspace root directory.
    ///
    /// Uses CARGO_MANIFEST_DIR (set at compile time) to find the vauban-web crate,
    /// then goes up one level to get the workspace root.
    fn workspace_root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf()
    }

    /// Resolve relative paths in configuration to absolute paths.
    ///
    /// This ensures paths work correctly regardless of the current working directory.
    /// Paths starting with "/" are considered absolute and left unchanged.
    /// Relative paths are resolved relative to the workspace root.
    fn resolve_paths(&mut self) {
        let workspace_root = Self::workspace_root();

        // Resolve TLS certificate paths
        self.server.tls.cert_path = Self::resolve_path(&workspace_root, &self.server.tls.cert_path);
        self.server.tls.key_path = Self::resolve_path(&workspace_root, &self.server.tls.key_path);
        if let Some(ref ca_path) = self.server.tls.ca_chain_path {
            self.server.tls.ca_chain_path = Some(Self::resolve_path(&workspace_root, ca_path));
        }

        // Resolve ACME account key path
        if let Some(ref mut acme) = self.server.tls.acme
            && !acme.account_key_path.is_empty()
        {
            acme.account_key_path = Self::resolve_path(&workspace_root, &acme.account_key_path);
        }
    }

    /// Resolve a single path relative to the workspace root.
    ///
    /// - Absolute paths (starting with "/") are returned unchanged.
    /// - Relative paths are joined with the workspace root.
    fn resolve_path(workspace_root: &Path, path: &str) -> String {
        if path.starts_with('/') {
            // Absolute path, leave unchanged
            path.to_string()
        } else {
            // Relative path, resolve from workspace root
            workspace_root.join(path).to_string_lossy().to_string()
        }
    }

    /// Load configuration from a specific directory path.
    pub fn load_from_path<P: AsRef<Path>>(config_path: P) -> Result<Self, crate::error::AppError> {
        let config_path = config_path.as_ref();

        let environment = std::env::var("VAUBAN_ENVIRONMENT")
            .map(|e| Environment::parse(&e))
            .unwrap_or(Environment::Production);

        Self::load_with_environment(config_path, environment)
    }

    /// Load configuration with a specific environment.
    pub fn load_with_environment<P: AsRef<Path>>(
        config_path: P,
        environment: Environment,
    ) -> Result<Self, crate::error::AppError> {
        let config_path = config_path.as_ref();

        let mut builder = ConfigBuilder::builder();

        if environment.is_production() {
            // Production: single self-contained config file
            let conf_path = config_path.join("vauban.conf");
            let contents = std::fs::read_to_string(&conf_path).map_err(|e| {
                crate::error::AppError::Config(format!(
                    "Failed to read config file {}: {}",
                    conf_path.display(),
                    e
                ))
            })?;
            builder =
                builder.add_source(config::File::from_str(&contents, config::FileFormat::Toml));
        } else {
            // Development / Testing: layered config files
            let default_path = config_path.join("default.toml");
            if default_path.exists() {
                builder = builder.add_source(File::from(default_path));
            }

            let env_path = config_path.join(format!("{}.toml", environment.as_str()));
            if env_path.exists() {
                builder = builder.add_source(File::from(env_path));
            }

            if environment != Environment::Testing {
                let local_path = config_path.join("local.toml");
                if local_path.exists() {
                    builder = builder.add_source(File::from(local_path));
                }
            }
        }

        // 4. Override secret_key from VAUBAN_SECRET_KEY if set
        if let Ok(secret) = std::env::var("VAUBAN_SECRET_KEY") {
            // Clear the environment variable immediately after reading.
            // The secret is moved into the config builder; keeping it in the
            // environment would expose it to child processes and to readers
            // of /proc/PID/environ.
            //
            // SAFETY: This is called during single-threaded configuration loading
            // in main(), before the Tokio runtime is started.  No other thread
            // is reading the environment concurrently.
            unsafe {
                std::env::remove_var("VAUBAN_SECRET_KEY");
            }
            builder = builder.set_override("secret_key", secret).map_err(|e| {
                crate::error::AppError::Config(format!("Failed to set secret_key: {}", e))
            })?;
        }

        // 5. Override SMTP credentials (Issue #10) -- VAUBAN_SMTP_USERNAME
        //    and VAUBAN_SMTP_PASSWORD. Same env-var-erase pattern as
        //    VAUBAN_SECRET_KEY: read once, scrub from /proc/PID/environ.
        if let Ok(username) = std::env::var("VAUBAN_SMTP_USERNAME") {
            // SAFETY: same as VAUBAN_SECRET_KEY; called single-threaded
            // before the Tokio runtime is started.
            unsafe {
                std::env::remove_var("VAUBAN_SMTP_USERNAME");
            }
            builder = builder
                .set_override("mailer.smtp_username", username)
                .map_err(|e| {
                    crate::error::AppError::Config(format!(
                        "Failed to set mailer.smtp_username: {}",
                        e
                    ))
                })?;
        }
        if let Ok(password) = std::env::var("VAUBAN_SMTP_PASSWORD") {
            // SAFETY: same as VAUBAN_SECRET_KEY.
            unsafe {
                std::env::remove_var("VAUBAN_SMTP_PASSWORD");
            }
            builder = builder
                .set_override("mailer.smtp_password", password)
                .map_err(|e| {
                    crate::error::AppError::Config(format!(
                        "Failed to set mailer.smtp_password: {}",
                        e
                    ))
                })?;
        }

        // Build configuration
        let settings = builder.build().map_err(Self::config_error)?;

        // Deserialize into Config
        let mut config: Config = settings.try_deserialize().map_err(Self::config_error)?;
        config
            .mcp
            .reject_obsolete()
            .map_err(crate::error::AppError::Config)?;

        // Force environment in case it's not in the file
        config.environment = environment;

        // Resolve relative paths to absolute paths based on workspace root
        config.resolve_paths();

        // Validate that secret_key is set
        if config.secret_key.expose_secret().is_empty() {
            return Err(crate::error::AppError::Config(
                "secret_key is required. Set it in config/{environment}.toml, config/local.toml, \
                 or via VAUBAN_SECRET_KEY environment variable."
                    .to_string(),
            ));
        }
        if let Err(reason) =
            reject_public_secret_key(config.environment, config.secret_key.expose_secret())
        {
            return Err(crate::error::AppError::Config(reason));
        }

        // Validate recording hydrator knobs (e.g. cron hour must be 0..=23).
        config
            .recording
            .validate()
            .map_err(crate::error::AppError::Config)?;

        // Validate mailer block (Issue #10). No-op when disabled; in
        // production it requires from_address, smtp_host, https base_url,
        // and rejects plaintext SMTP.
        config
            .mailer
            .validate(config.environment)
            .map_err(crate::error::AppError::Config)?;

        // VAU-010: fail-closed on the CORS allowlist in production (must be a
        // non-empty list of https:// origins; never derived from Host).
        config
            .server
            .validate(config.environment)
            .map_err(crate::error::AppError::Config)?;

        // Global client IP ACL: any invalid CIDR in allowed_client_networks
        // must stop the boot (fail-closed), never silently alter the policy.
        config
            .security
            .validate()
            .map_err(crate::error::AppError::Config)?;

        // `[ssh.sftp]`: an enabled listener with a value out of range
        // stops the web tier, as it stops the supervisor.
        config
            .ssh
            .sftp
            .validate()
            .map_err(crate::error::AppError::Config)?;

        // `[ssh.database]`: same rule, same checker as the supervisor.
        config
            .ssh
            .database
            .validate()
            .map_err(crate::error::AppError::Config)?;

        // `[live_observation]`: a value out of range stops the boot,
        // whether or not the function is on.
        config
            .live_observation
            .validate()
            .map_err(crate::error::AppError::Config)?;

        // LDAPS login-form length floors (absolute mins 3 / 12); fail-closed
        // even when LDAP is disabled so enabling later cannot start illegal.
        config
            .auth
            .ldaps
            .validate()
            .map_err(crate::error::AppError::Config)?;

        Ok(config)
    }

    /// Load configuration directly from a TOML string.
    /// Useful for testing.
    pub fn from_toml(toml_content: &str) -> Result<Self, crate::error::AppError> {
        let settings = ConfigBuilder::builder()
            .add_source(config::File::from_str(
                toml_content,
                config::FileFormat::Toml,
            ))
            .build()
            .map_err(Self::config_error)?;

        settings.try_deserialize().map_err(Self::config_error)
    }

    /// Load configuration from multiple TOML strings (base + overlay).
    /// Useful for testing with base configuration + test-specific overrides.
    pub fn from_toml_with_overlay(
        base_toml: &str,
        overlay_toml: &str,
    ) -> Result<Self, crate::error::AppError> {
        let settings = ConfigBuilder::builder()
            .add_source(config::File::from_str(base_toml, config::FileFormat::Toml))
            .add_source(config::File::from_str(
                overlay_toml,
                config::FileFormat::Toml,
            ))
            .build()
            .map_err(Self::config_error)?;

        settings.try_deserialize().map_err(Self::config_error)
    }

    fn config_error(e: ConfigError) -> crate::error::AppError {
        crate::error::AppError::Config(format!("Configuration error: {}", e))
    }
}

/// Test configuration module.
/// Provides test fixtures loaded from config files.
#[cfg(test)]
pub mod test_fixtures {
    use std::path::PathBuf;

    /// Get the path to the workspace root config/ directory.
    /// Uses CARGO_MANIFEST_DIR to locate the workspace root.
    pub fn config_dir() -> PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("Failed to get workspace root")
            .join("config")
    }

    /// Base configuration TOML for tests (mirrors config/default.toml).
    /// This is loaded from the actual config file at test time.
    /// Path is relative to workspace root (../../config/ from vauban-web/src/).
    pub fn base_config() -> &'static str {
        include_str!("../../config/default.toml")
    }

    /// Testing environment configuration.
    pub fn testing_config() -> &'static str {
        include_str!("../../config/testing.toml")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A configuration written when MCP had a recording switch still loads,
    /// and the switch no longer does anything: there is nothing to turn off.
    #[test]
    fn an_old_mcp_recording_switch_is_read_and_ignored() {
        let ssh_of = |text: &str| {
            config::Config::builder()
                .add_source(config::File::from_str(text, config::FileFormat::Toml))
                .build()
                .expect("recording snippet")
                .try_deserialize::<RecordingConfig>()
                .expect("an old recording section loads")
                .ssh
        };
        assert!(ssh_of("mcp = false"));
        assert!(!ssh_of("mcp = false\nssh = false"));
    }

    #[test]
    fn mcp_require_seal_defaults_on_and_bind_addr_is_obsolete() {
        let fresh = McpSettings::default();
        assert!(fresh.require_seal);
        assert!(fresh.bind_addr.is_none());
        assert_eq!(fresh.relay_timeout_seconds, 120);
        assert!(fresh.relay_timeout_seconds > 30);
        let stale: McpSettings = config::Config::builder()
            .add_source(config::File::from_str(
                "[mcp]\nbind_addr = \"10.1.2.3:19443\"\n",
                config::FileFormat::Toml,
            ))
            .build()
            .expect("mcp snippet")
            .get("mcp")
            .expect("mcp table");
        assert!(stale.reject_obsolete().is_err());
    }

    fn database_listener_on() -> DatabaseListenerSettings {
        DatabaseListenerSettings {
            enabled: true,
            bind_addr: "192.0.2.10:2223".to_string(),
            advertised_host: "bastion.contoso.com".to_string(),
            ..DatabaseListenerSettings::default()
        }
    }

    #[test]
    fn database_listener_is_off_by_default_and_then_unchecked() {
        let db = DatabaseListenerSettings::default();
        assert!(!db.enabled);
        assert_eq!(db.max_mandate_minutes, 15);
        assert_eq!(db.max_transports_per_mandate, 4);
        assert_eq!(db.max_channels_per_transport, 16);
        assert_eq!(db.transport_idle_minutes, 30);
        assert!(!db.allow_loopback_targets);
        assert_eq!(db.ca_cert_file, "");
        // Empty keys are fine while the listener is off.
        assert!(db.validate().is_ok());
        assert!(!SshSettings::default().database.enabled);
        assert_eq!(database_listener_on().listen_port(), Ok(2223));
    }

    /// The web tier refuses what the supervisor refuses: both call the
    /// checker of `shared::db_mandate`.
    #[test]
    fn database_listener_on_with_a_bad_value_is_refused() {
        assert!(database_listener_on().validate().is_ok());
        let cases: Vec<(DatabaseListenerSettings, &str)> = vec![
            (
                DatabaseListenerSettings {
                    bind_addr: "bastion.contoso.com:2223".to_string(),
                    ..database_listener_on()
                },
                "bind_addr",
            ),
            (
                DatabaseListenerSettings {
                    advertised_host: "bastion.contoso.com:2223".to_string(),
                    ..database_listener_on()
                },
                "advertised_host",
            ),
            (
                DatabaseListenerSettings {
                    host_key_path: String::new(),
                    ..database_listener_on()
                },
                "host_key_path",
            ),
            (
                DatabaseListenerSettings {
                    max_mandate_minutes: 0,
                    ..database_listener_on()
                },
                "max_mandate_minutes",
            ),
            (
                DatabaseListenerSettings {
                    max_transports_per_mandate: 17,
                    ..database_listener_on()
                },
                "max_transports_per_mandate",
            ),
            (
                DatabaseListenerSettings {
                    max_channels_per_transport: 0,
                    ..database_listener_on()
                },
                "max_channels_per_transport",
            ),
            (
                DatabaseListenerSettings {
                    transport_idle_minutes: 1441,
                    ..database_listener_on()
                },
                "transport_idle_minutes",
            ),
        ];
        for (settings, key) in cases {
            let err = settings.validate().expect_err(key);
            assert!(err.contains("[ssh.database]") && err.contains(key), "{err}");
        }
    }

    #[test]
    fn database_listener_section_is_read_next_to_sftp() {
        let ssh: SshSettings = config::Config::builder()
            .add_source(config::File::from_str(
                "[ssh.sftp]\nenabled = false\n\n[ssh.database]\nenabled = true\n\
                 bind_addr = \"192.0.2.10:2223\"\nadvertised_host = \"bastion.contoso.com\"\n\
                 max_transports_per_mandate = 2\nallow_loopback_targets = true\n",
                config::FileFormat::Toml,
            ))
            .build()
            .expect("ssh snippet")
            .get("ssh")
            .expect("ssh table");
        assert!(!ssh.sftp.enabled);
        assert!(ssh.database.enabled);
        assert_eq!(ssh.database.max_transports_per_mandate, 2);
        assert_eq!(ssh.database.max_channels_per_transport, 16, "default kept");
        assert!(ssh.database.allow_loopback_targets);
        assert_eq!(ssh.database.listen_port(), Ok(2223));
    }

    /// The profile of the test suite, with no personal override: the
    /// listener is off, and the SQL journal is on.
    #[test]
    fn database_listener_is_off_in_the_test_profile() {
        let config = unwrap_ok!(Config::load_with_environment(
            test_fixtures::config_dir(),
            Environment::Testing
        ));
        assert!(!config.ssh.database.enabled);
        assert!(!config.ssh.database.allow_loopback_targets);
        assert_eq!(config.ssh.database.bind_addr, "0.0.0.0:2223");
        assert!(config.recording.database_recording_enabled());
        // Turning it on is one line: the shipped keys pass the check.
        let mut on = config.ssh.database.clone();
        on.enabled = true;
        assert!(on.validate().is_ok());
    }

    // ---------- [live_observation] ----------

    #[test]
    fn live_observation_without_a_section_is_off_with_valid_defaults() {
        // The shipped files turn the feature on. A configuration that
        // does not carry the section does not get it by omission.
        let cfg = LiveObservationConfig::default();
        assert!(
            !cfg.enabled,
            "a missing section must not enable the feature"
        );
        assert_eq!(cfg.max_observers_per_session, 3);
        assert_eq!(cfg.max_observations_per_operator, 3);
        assert_eq!(cfg.max_total_observations, 20);
        assert_eq!(cfg.max_duration_seconds, 3_600);
        assert_eq!(cfg.notice_ack_timeout_ms, 2_000);
        assert_eq!(cfg.owner_detach_grace_seconds, 60);
        assert_eq!(cfg.max_memory_bytes, 64 * 1024 * 1024);
        assert_eq!(cfg.keyframe_cooldown_ms, 1_500);
        assert!(cfg.validate().is_ok());
    }

    fn live_observation_with(key: &str, value: u64) -> LiveObservationConfig {
        let mut cfg = LiveObservationConfig {
            // Wide enough that only the key under test is out of range.
            max_total_observations: 256,
            ..LiveObservationConfig::default()
        };
        match key {
            "max_observers_per_session" => cfg.max_observers_per_session = value as u32,
            "max_observations_per_operator" => cfg.max_observations_per_operator = value as u32,
            "max_total_observations" => cfg.max_total_observations = value as u32,
            "max_duration_seconds" => cfg.max_duration_seconds = value,
            "notice_ack_timeout_ms" => cfg.notice_ack_timeout_ms = value,
            "owner_detach_grace_seconds" => cfg.owner_detach_grace_seconds = value,
            "max_memory_bytes" => cfg.max_memory_bytes = value,
            "keyframe_cooldown_ms" => cfg.keyframe_cooldown_ms = value,
            other => panic!("unknown key {other}"),
        }
        cfg
    }

    #[test]
    fn limit_live_observation_bounds_are_inclusive_and_enforced() {
        for (key, min, max) in LiveObservationConfig::BOUNDS {
            // The cross-checks need the per-session and per-operator
            // caps at or under the total: test the total on its own.
            if key == "max_total_observations" {
                assert!(live_observation_with(key, max).validate().is_ok());
                let low = LiveObservationConfig {
                    max_total_observations: 0,
                    ..LiveObservationConfig::default()
                };
                assert!(low.validate().is_err());
                assert!(live_observation_with(key, max + 1).validate().is_err());
                continue;
            }
            assert!(
                live_observation_with(key, min).validate().is_ok(),
                "{key} = {min}"
            );
            assert!(
                live_observation_with(key, max).validate().is_ok(),
                "{key} = {max}"
            );
            let below = live_observation_with(key, min - 1)
                .validate()
                .expect_err(key);
            assert!(below.contains(key), "{below}");
            let above = live_observation_with(key, max + 1)
                .validate()
                .expect_err(key);
            assert!(above.contains(key), "{above}");
        }
    }

    #[test]
    fn limit_live_observation_validated_even_when_disabled() {
        let cfg = LiveObservationConfig {
            enabled: false,
            keyframe_cooldown_ms: 0,
            ..LiveObservationConfig::default()
        };
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn limit_live_observation_per_scope_caps_cannot_exceed_the_total() {
        let cfg = LiveObservationConfig {
            max_observers_per_session: 5,
            max_total_observations: 4,
            ..LiveObservationConfig::default()
        };
        assert!(cfg.validate().expect_err("session").contains("per_session"));
        let cfg = LiveObservationConfig {
            max_observations_per_operator: 5,
            max_observers_per_session: 1,
            max_total_observations: 4,
            ..LiveObservationConfig::default()
        };
        assert!(
            cfg.validate()
                .expect_err("operator")
                .contains("per_operator")
        );
    }

    #[test]
    fn live_observation_validation_is_wired_at_load() {
        let source = include_str!("config.rs");
        let prod = source
            .split("#[cfg(test)]")
            .next()
            .expect("production half");
        assert!(
            prod.contains(".live_observation\n            .validate()"),
            "[live_observation] must be validated when the configuration loads"
        );
    }

    /// Every configuration file carries the section, on, with the
    /// defaults of the code: an operator reading one sees what applies.
    #[test]
    fn shipped_configuration_files_carry_live_observation_on() {
        let expected = LiveObservationConfig {
            enabled: true,
            ..LiveObservationConfig::default()
        };
        for file in [
            "default.toml",
            "development.toml",
            "testing.toml",
            "vauban.conf",
        ] {
            let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../config")
                .join(file);
            let text = std::fs::read_to_string(&path).expect("shipped configuration file");
            let section = text
                .split("\n[live_observation]\n")
                .nth(1)
                .unwrap_or_else(|| panic!("{file}: [live_observation] section missing"));
            let section = section.split("\n[").next().unwrap_or(section);
            let parsed: LiveObservationConfig =
                toml_from_section(section).unwrap_or_else(|e| panic!("{file}: {e}"));
            assert_eq!(parsed, expected, "{file}");
            for (key, _, _) in LiveObservationConfig::BOUNDS {
                assert!(
                    section.contains(&format!("\n{key} = ")),
                    "{file}: {key} missing"
                );
            }
        }
    }

    fn toml_from_section(section: &str) -> Result<LiveObservationConfig, String> {
        ConfigBuilder::builder()
            .add_source(File::from_str(section, config::FileFormat::Toml))
            .build()
            .and_then(|settings| settings.try_deserialize())
            .map_err(|e| e.to_string())
    }

    #[test]
    fn database_listener_validation_is_wired_at_load() {
        let source = include_str!("config.rs");
        let prod = source
            .split("#[cfg(test)]")
            .next()
            .expect("production half");
        let sftp = prod
            .find(".sftp\n            .validate()")
            .expect("sftp check");
        let db = prod
            .find(".database\n            .validate()")
            .expect("database check");
        assert!(sftp < db, "checked at load, after [ssh.sftp]");
    }

    #[test]
    fn mcp_tunnel_and_timeout_bounds_are_validated() {
        let fresh = McpSettings::default();
        assert_eq!(fresh.max_tunnels_per_ip, 16);
        assert!(fresh.reject_obsolete().is_ok());
        let short = McpSettings {
            relay_timeout_seconds: McpSettings::MIN_RELAY_TIMEOUT_SECONDS - 1,
            ..McpSettings::default()
        };
        assert!(short.reject_obsolete().is_err());
        let wide = McpSettings {
            max_tunnels_per_ip: fresh.max_tunnels + 1,
            ..McpSettings::default()
        };
        assert!(wide.reject_obsolete().is_err());
        let zero = McpSettings {
            max_tunnels_per_ip: 0,
            ..McpSettings::default()
        };
        assert!(zero.reject_obsolete().is_err());
    }

    // ==================== ProductConfig / BrandConfig (white-label) ====================

    /// Default contract: a TOML file that omits the `[product]` section
    /// MUST behave as if the operator had explicitly written
    /// `[product.brand] name = "VAUBAN"`. Without this, the sidebar
    /// would silently render an empty wordmark on every existing
    /// deployment that has not yet migrated its `vauban.conf`.
    #[test]
    fn brand_config_default_is_vauban() {
        let cfg = BrandConfig::default();
        assert_eq!(cfg.name, "VAUBAN");
        assert_eq!(cfg.name, BrandConfig::DEFAULT_NAME);
    }

    #[test]
    fn product_config_default_brand_is_vauban() {
        let cfg = ProductConfig::default();
        assert_eq!(cfg.brand.name, "VAUBAN");
    }

    #[test]
    fn industrial_config_defaults_to_disabled() {
        assert!(!IndustrialConfig::default().enabled);
    }

    #[test]
    fn industrial_enabled_omitted_from_toml_defaults_to_false() {
        #[derive(Deserialize)]
        struct Wrapper {
            #[serde(default)]
            industrial: IndustrialConfig,
        }
        let settings = config::Config::builder()
            .add_source(config::File::from_str(
                "[industrial]\nmax_ews_per_user = 0\n",
                config::FileFormat::Toml,
            ))
            .build()
            .expect("toml builds");
        let wrapped: Wrapper = settings.try_deserialize().expect("deserialize");
        assert!(!wrapped.industrial.enabled);
    }

    #[test]
    fn default_toml_sets_industrial_disabled() {
        #[derive(Deserialize)]
        struct Wrapper {
            #[serde(default)]
            industrial: IndustrialConfig,
        }
        let settings = config::Config::builder()
            .add_source(config::File::from_str(
                test_fixtures::base_config(),
                config::FileFormat::Toml,
            ))
            .build()
            .expect("default.toml builds");
        let wrapped: Wrapper = settings.try_deserialize().expect("deserialize");
        assert!(
            !wrapped.industrial.enabled,
            "config/default.toml must set [industrial] enabled = false (opt-in)"
        );
    }

    // ==================== VAU-010: CORS allowlist (server.public_origins) ====================

    fn server_config_with_origins(origins: &[&str]) -> ServerConfig {
        ServerConfig {
            host: "0.0.0.0".to_string(),
            port: 8443,
            workers: None,
            tls: TlsConfig {
                cert_path: String::new(),
                key_path: String::new(),
                ca_chain_path: None,
                acme: None,
            },
            public_origins: origins.iter().map(|s| s.to_string()).collect(),
        }
    }

    #[test]
    fn parsed_public_origins_trims_trailing_slash_and_skips_empty() {
        let cfg = server_config_with_origins(&[
            "https://bastion.example.com/",
            "  https://b.example.com  ",
            "",
            "   ",
        ]);
        assert_eq!(
            cfg.parsed_public_origins(),
            vec![
                "https://bastion.example.com".to_string(),
                "https://b.example.com".to_string(),
            ]
        );
    }

    #[test]
    fn server_validate_is_noop_outside_production() {
        // Empty list is tolerated in dev/testing (default.toml supplies one).
        let cfg = server_config_with_origins(&[]);
        assert!(cfg.validate(Environment::Development).is_ok());
        assert!(cfg.validate(Environment::Testing).is_ok());
    }

    #[test]
    fn server_validate_production_rejects_empty_allowlist() {
        let cfg = server_config_with_origins(&[]);
        assert!(cfg.validate(Environment::Production).is_err());
    }

    #[test]
    fn server_validate_production_rejects_non_https_origin() {
        let cfg = server_config_with_origins(&["http://bastion.example.com"]);
        assert!(cfg.validate(Environment::Production).is_err());
    }

    #[test]
    fn server_validate_production_accepts_https_allowlist() {
        let cfg = server_config_with_origins(&["https://bastion.example.com"]);
        assert!(cfg.validate(Environment::Production).is_ok());
    }

    /// Helper: parse `<toml_str>` through the SAME parser the
    /// production loader uses (`config::File::from_str` +
    /// `try_deserialize`). Goes through `config::Value` first so an
    /// unknown top-level field doesn't fail; the goal is to pin the
    /// `[product.brand]` deserialisation, not the full Config schema.
    fn parse_product_section(toml_str: &str) -> ProductConfig {
        #[derive(Deserialize)]
        struct Wrapper {
            #[serde(default)]
            product: ProductConfig,
        }
        let settings = config::Config::builder()
            .add_source(config::File::from_str(toml_str, config::FileFormat::Toml))
            .build()
            .expect("toml builds");
        let wrapped: Wrapper = settings.try_deserialize().expect("deserialize");
        wrapped.product
    }

    /// Round-trip: the canonical TOML shape `[product.brand]` with
    /// `name = "VAUBAN"` parses into the matching struct via the
    /// production parser.
    #[test]
    fn product_config_parses_canonical_toml() {
        let toml_str = r#"
            [product.brand]
            name = "VAUBAN"
        "#;
        let cfg = parse_product_section(toml_str);
        assert_eq!(cfg.brand.name, "VAUBAN");
    }

    /// White-label round-trip: an operator that writes the special
    /// value `"BAŞKESEN"` (the string the sidebar template uses to
    /// pivot to the Turkish-flag SVG) parses byte-for-byte without
    /// any normalisation. The dotted Turkish "Ş" (U+015E) MUST
    /// round-trip cleanly through TOML's UTF-8 layer.
    #[test]
    fn product_config_parses_baskesen_with_turkish_s() {
        let toml_str = r#"
            [product.brand]
            name = "BAŞKESEN"
        "#;
        let cfg = parse_product_section(toml_str);
        assert_eq!(cfg.brand.name, "BAŞKESEN");
        // Defensive byte-level pin: the Turkish "Ş" (U+015E) is
        // encoded as 0xC5 0x9E in UTF-8. A normalisation regression
        // (e.g. NFKC fold to "S") would break the template match.
        assert!(
            cfg.brand.name.contains('Ş'),
            "Turkish capital S with cedilla MUST round-trip; got {:?}",
            cfg.brand.name
        );
    }

    /// Missing `[product]` section -> default brand. This pins the
    /// "no white-label by default" contract.
    #[test]
    fn config_without_product_section_defaults_to_vauban() {
        let parsed = parse_product_section("# no [product] section\n");
        assert_eq!(parsed.brand.name, "VAUBAN");
    }

    /// Empty `[product]` section but missing `[product.brand]` ->
    /// `brand` falls back to its own default (`name = "VAUBAN"`).
    /// Pins that the inner `#[serde(default)]` works independently
    /// of the outer one.
    #[test]
    fn product_section_without_brand_block_defaults_to_vauban() {
        let cfg = parse_product_section("[product]\n");
        assert_eq!(cfg.brand.name, "VAUBAN");
    }

    // ==================== RecordingConfig::validate (issue #29 v1.4) ====================

    #[test]
    fn test_recording_config_validate_accepts_default() {
        let cfg = RecordingConfig::default();
        assert!(
            cfg.validate().is_ok(),
            "default RecordingConfig must validate"
        );
    }

    #[test]
    fn test_recording_config_validate_accepts_lower_bound() {
        let cfg = RecordingConfig {
            hydration_daily_cron_hour: 0,
            ..RecordingConfig::default()
        };
        assert!(cfg.validate().is_ok(), "hour 0 (midnight local) is valid");
    }

    #[test]
    fn test_recording_config_validate_accepts_upper_bound() {
        let cfg = RecordingConfig {
            hydration_daily_cron_hour: 22,
            retention_daily_cron_hour: 23,
            ..RecordingConfig::default()
        };
        assert!(
            cfg.validate().is_ok(),
            "hour 23 retention with hour 22 hydration is valid"
        );
    }

    #[test]
    fn test_recording_config_validate_rejects_24() {
        let cfg = RecordingConfig {
            hydration_daily_cron_hour: 24,
            ..RecordingConfig::default()
        };
        let err = cfg.validate().expect_err("hour 24 must be rejected");
        assert!(
            err.contains("0..=23"),
            "error message must mention the valid range, got: {}",
            err
        );
    }

    #[test]
    fn test_recording_config_validate_rejects_invalid_timezone() {
        let cfg = RecordingConfig {
            recording_daily_cron_timezone: "Not/A/Timezone".to_string(),
            ..RecordingConfig::default()
        };
        let err = cfg
            .validate()
            .expect_err("invalid IANA timezone must be rejected");
        assert!(
            err.contains("recording_daily_cron_timezone"),
            "error must name the knob, got: {err}"
        );
    }

    #[test]
    fn test_recording_config_validate_rejects_retention_not_after_hydration() {
        let cfg = RecordingConfig {
            hydration_daily_cron_hour: 5,
            retention_daily_cron_hour: 5,
            ..RecordingConfig::default()
        };
        let err = cfg
            .validate()
            .expect_err("retention hour must be strictly after hydration hour");
        assert!(
            err.contains("must be >"),
            "error must explain ordering, got: {err}"
        );
    }

    #[test]
    fn test_recording_config_validate_skipped_when_disabled() {
        // When the hydrator is disabled, an out-of-range cron hour is
        // not checked (the cron will not run anyway). This avoids
        // breaking deployments that don't use the hydrator.
        let cfg = RecordingConfig {
            hydration_enabled: false,
            hydration_daily_cron_hour: 99,
            ..RecordingConfig::default()
        };
        assert!(
            cfg.validate().is_ok(),
            "hydration hour validation skipped when hydration_enabled=false"
        );
    }

    #[test]
    fn test_recording_config_defaults_match_documentation() {
        // Pin the defaults documented in
        // docs/technical/Vauban_Recording_Architecture_EN(1.3).md.
        // Changing them is a deliberate operational decision -- the
        // doc + runbook MUST be updated in lock-step.
        let cfg = RecordingConfig::default();
        assert_eq!(
            cfg.hydration_enqueue_delay_secs, 5,
            "PRIMARY enqueue grace period documented as 5s"
        );
        assert_eq!(
            cfg.hydration_missing_meta_grace_secs, 300,
            "SAFETY-net missing-meta grace documented as 300s (5min)"
        );
        assert_eq!(
            cfg.recording_daily_cron_timezone, "Europe/Brussels",
            "daily cron timezone documented as Europe/Brussels"
        );
        assert_eq!(
            cfg.hydration_daily_cron_hour, 4,
            "daily reconciliation documented at 04:00 local cron timezone"
        );
        assert_eq!(
            cfg.retention_daily_cron_hour, 5,
            "daily retention documented at 05:00 local cron timezone"
        );
        assert_eq!(
            cfg.hydration_batch_size, 50,
            "bootstrap batch size documented as 50"
        );
    }

    // ==================== Environment Tests ====================

    #[test]
    fn test_environment_parse_development() {
        assert_eq!(Environment::parse("development"), Environment::Development);
        assert_eq!(Environment::parse("dev"), Environment::Development);
    }

    #[test]
    fn test_environment_parse_testing() {
        assert_eq!(Environment::parse("testing"), Environment::Testing);
        assert_eq!(Environment::parse("test"), Environment::Testing);
    }

    #[test]
    fn test_environment_parse_production() {
        assert_eq!(Environment::parse("production"), Environment::Production);
        assert_eq!(Environment::parse("prod"), Environment::Production);
    }

    #[test]
    fn test_environment_parse_unknown() {
        assert_eq!(Environment::parse("unknown"), Environment::Production);
        assert_eq!(Environment::parse(""), Environment::Production);
    }

    #[test]
    fn test_environment_parse_case_insensitive() {
        assert_eq!(Environment::parse("DEVELOPMENT"), Environment::Development);
        assert_eq!(Environment::parse("PRODUCTION"), Environment::Production);
        assert_eq!(Environment::parse("Testing"), Environment::Testing);
    }

    #[test]
    fn test_environment_as_str() {
        assert_eq!(Environment::Development.as_str(), "development");
        assert_eq!(Environment::Testing.as_str(), "testing");
        assert_eq!(Environment::Production.as_str(), "production");
    }

    #[test]
    fn test_environment_is_development() {
        assert!(Environment::Development.is_development());
        assert!(!Environment::Testing.is_development());
        assert!(!Environment::Production.is_development());
    }

    #[test]
    fn test_environment_is_production() {
        assert!(!Environment::Development.is_production());
        assert!(!Environment::Testing.is_production());
        assert!(Environment::Production.is_production());
    }

    #[test]
    fn test_environment_roundtrip() {
        for env in [
            Environment::Development,
            Environment::Testing,
            Environment::Production,
        ] {
            let str_val = env.as_str();
            let parsed = Environment::parse(str_val);
            assert_eq!(env, parsed);
        }
    }

    // ==================== LogFormat Tests ====================

    #[test]
    fn test_log_format_default() {
        let format = LogFormat::default();
        assert_eq!(format, LogFormat::Text);
    }

    #[test]
    fn test_log_format_parse_json() {
        assert_eq!(LogFormat::parse("json"), LogFormat::Json);
        assert_eq!(LogFormat::parse("JSON"), LogFormat::Json);
    }

    #[test]
    fn test_log_format_parse_text() {
        assert_eq!(LogFormat::parse("text"), LogFormat::Text);
        assert_eq!(LogFormat::parse("TEXT"), LogFormat::Text);
    }

    #[test]
    fn test_log_format_parse_unknown() {
        // Unknown values default to Text
        assert_eq!(LogFormat::parse("unknown"), LogFormat::Text);
        assert_eq!(LogFormat::parse(""), LogFormat::Text);
    }

    #[test]
    fn test_log_format_is_json() {
        assert!(LogFormat::Json.is_json());
        assert!(!LogFormat::Text.is_json());
    }

    // ==================== Config Loading Tests ====================

    #[test]
    fn test_config_load_from_config_dir() {
        // Load configuration from config/ directory
        let config = unwrap_ok!(Config::load_with_environment(
            test_fixtures::config_dir(),
            Environment::Testing
        ));

        assert_eq!(config.environment, Environment::Testing);
        assert!(!config.secret_key.expose_secret().is_empty());
    }

    #[test]
    fn test_config_from_toml_with_overlay() {
        let base = test_fixtures::base_config();
        let overlay = test_fixtures::testing_config();

        let config = unwrap_ok!(Config::from_toml_with_overlay(base, overlay));

        assert_eq!(config.environment, Environment::Testing);
    }

    #[test]
    fn test_client_ip_header_defaults_to_x_forwarded_for_and_rejects_a_typo() {
        let base = test_fixtures::base_config();
        let overlay = test_fixtures::testing_config();
        let mut config = unwrap_ok!(Config::from_toml_with_overlay(base, overlay));

        assert_eq!(config.security.client_ip_header, "x-forwarded-for");
        assert_eq!(
            config.security.parsed_client_ip_header(),
            Ok(crate::middleware::ClientIpHeader::XForwardedFor)
        );

        config.security.client_ip_header = "x-real-ip".to_string();
        assert_eq!(
            config.security.parsed_client_ip_header(),
            Ok(crate::middleware::ClientIpHeader::XRealIp)
        );
        assert!(config.security.validate().is_ok());

        // A typo must stop the service, not select a header silently.
        for bad in ["X-Real-IP", "x-forwarded-for,x-real-ip", "", "real-ip"] {
            config.security.client_ip_header = bad.to_string();
            let err = config
                .security
                .validate()
                .expect_err("an unknown header name must be rejected");
            assert!(err.contains("client_ip_header"), "{err}");
        }
    }

    #[test]
    fn test_config_from_toml_missing_required_fields() {
        let incomplete_toml = r#"
            environment = "testing"
            # Missing secret_key and other required fields
        "#;

        let result = Config::from_toml(incomplete_toml);
        assert!(result.is_err());
    }

    #[test]
    fn test_config_values_from_testing_toml() {
        let config = unwrap_ok!(Config::load_with_environment(
            test_fixtures::config_dir(),
            Environment::Testing
        ));

        // Values should come from config/testing.toml
        assert_eq!(config.logging.level, "warn");
        assert!(!config.cache.enabled);
    }

    #[test]
    fn test_config_values_from_default_toml() {
        let config = unwrap_ok!(Config::load_with_environment(
            test_fixtures::config_dir(),
            Environment::Development
        ));

        // Server values should come from config/default.toml (or development.toml)
        assert!(config.server.port > 0);
        assert!(!config.server.host.is_empty());
    }

    #[test]
    fn test_config_database_values() {
        let config = unwrap_ok!(Config::load_with_environment(
            test_fixtures::config_dir(),
            Environment::Testing
        ));

        // Database URL should be set
        assert!(!config.database.url.expose_secret().is_empty());
        assert!(config.database.max_connections > 0);
    }

    #[test]
    fn test_config_security_values() {
        let config = unwrap_ok!(Config::load_with_environment(
            test_fixtures::config_dir(),
            Environment::Testing
        ));

        // Security values should be reasonable
        assert!(config.security.password_min_length >= 8);
        assert!(config.security.max_failed_login_attempts > 0);
    }

    #[test]
    fn test_config_jwt_values() {
        let config = unwrap_ok!(Config::load_with_environment(
            test_fixtures::config_dir(),
            Environment::Testing
        ));

        // JWT values should be set
        assert!(config.jwt.access_token_lifetime_minutes > 0);
        assert!(!config.jwt.algorithm.is_empty());
    }

    // ==================== Environment Additional Tests ====================

    #[test]
    fn test_environment_debug() {
        let env = Environment::Development;
        let debug_str = format!("{:?}", env);
        assert!(debug_str.contains("Development"));
    }

    #[test]
    fn test_environment_clone() {
        let env = Environment::Production;
        let cloned = env;
        assert_eq!(env, cloned);
    }

    #[test]
    fn test_environment_default() {
        let env = Environment::default();
        assert_eq!(env, Environment::Production);
    }

    #[test]
    fn test_environment_serialize() {
        let env = Environment::Testing;
        let json = unwrap_ok!(serde_json::to_string(&env));
        assert!(json.contains("testing"));
    }

    #[test]
    fn test_environment_deserialize() {
        let json = r#""production""#;
        let env: Environment = unwrap_ok!(serde_json::from_str(json));
        assert_eq!(env, Environment::Production);
    }

    // ==================== LogFormat Additional Tests ====================

    #[test]
    fn test_log_format_debug() {
        let format = LogFormat::Json;
        let debug_str = format!("{:?}", format);
        assert!(debug_str.contains("Json"));
    }

    #[test]
    fn test_log_format_clone() {
        let format = LogFormat::Text;
        let cloned = format;
        assert_eq!(format, cloned);
    }

    #[test]
    fn test_log_format_is_json_text() {
        assert!(!LogFormat::Text.is_json());
    }

    #[test]
    fn test_log_format_is_json_json() {
        assert!(LogFormat::Json.is_json());
    }

    // ==================== Config Struct Tests ====================

    #[test]
    fn test_config_clone() {
        let config = unwrap_ok!(Config::load_with_environment(
            test_fixtures::config_dir(),
            Environment::Testing
        ));
        let cloned = config.clone();
        assert_eq!(config.environment, cloned.environment);
    }

    #[test]
    fn test_config_debug() {
        let config = unwrap_ok!(Config::load_with_environment(
            test_fixtures::config_dir(),
            Environment::Testing
        ));
        let debug_str = format!("{:?}", config);
        assert!(debug_str.contains("Config"));
    }

    // ==================== Sub-Config Tests ====================

    #[test]
    fn test_database_config_debug() {
        let config = unwrap_ok!(Config::load_with_environment(
            test_fixtures::config_dir(),
            Environment::Testing
        ));
        let debug_str = format!("{:?}", config.database);
        assert!(debug_str.contains("DatabaseConfig"));
    }

    #[test]
    fn test_server_config_debug() {
        let config = unwrap_ok!(Config::load_with_environment(
            test_fixtures::config_dir(),
            Environment::Testing
        ));
        let debug_str = format!("{:?}", config.server);
        assert!(debug_str.contains("ServerConfig"));
    }

    #[test]
    fn test_cache_config_debug() {
        let config = unwrap_ok!(Config::load_with_environment(
            test_fixtures::config_dir(),
            Environment::Testing
        ));
        let debug_str = format!("{:?}", config.cache);
        assert!(debug_str.contains("CacheConfig"));
    }

    #[test]
    fn test_jwt_config_debug() {
        let config = unwrap_ok!(Config::load_with_environment(
            test_fixtures::config_dir(),
            Environment::Testing
        ));
        let debug_str = format!("{:?}", config.jwt);
        assert!(debug_str.contains("JwtConfig"));
    }

    #[test]
    fn test_security_config_debug() {
        let config = unwrap_ok!(Config::load_with_environment(
            test_fixtures::config_dir(),
            Environment::Testing
        ));
        let debug_str = format!("{:?}", config.security);
        assert!(debug_str.contains("SecurityConfig"));
    }

    #[test]
    fn test_logging_config_debug() {
        let config = unwrap_ok!(Config::load_with_environment(
            test_fixtures::config_dir(),
            Environment::Testing
        ));
        let debug_str = format!("{:?}", config.logging);
        assert!(debug_str.contains("LoggingConfig"));
    }

    #[test]
    fn test_tls_config_debug() {
        let config = unwrap_ok!(Config::load_with_environment(
            test_fixtures::config_dir(),
            Environment::Testing
        ));
        let debug_str = format!("{:?}", config.server.tls);
        assert!(debug_str.contains("TlsConfig"));
    }

    #[test]
    fn test_argon2_config_debug() {
        let config = unwrap_ok!(Config::load_with_environment(
            test_fixtures::config_dir(),
            Environment::Testing
        ));
        let debug_str = format!("{:?}", config.security.argon2);
        assert!(debug_str.contains("Argon2Config"));
    }

    // ==================== TLS Certificate Path Tests ====================
    // These tests prevent regressions where certificate paths become invalid
    // after configuration changes (e.g., moving config files).

    /// Get the workspace root directory.
    fn workspace_root() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("Failed to get workspace root")
            .to_path_buf()
    }

    #[test]
    fn test_tls_cert_paths_exist_in_development() {
        let config = unwrap_ok!(Config::load_with_environment(
            test_fixtures::config_dir(),
            Environment::Development
        ));

        let workspace = workspace_root();
        let cert_path = workspace.join(&config.server.tls.cert_path);
        let key_path = workspace.join(&config.server.tls.key_path);

        assert!(
            cert_path.exists(),
            "Development TLS certificate not found at: {}. \
             Run ./vauban-web/scripts/generate-dev-certs.sh to generate.",
            cert_path.display()
        );
        assert!(
            key_path.exists(),
            "Development TLS private key not found at: {}. \
             Run ./vauban-web/scripts/generate-dev-certs.sh to generate.",
            key_path.display()
        );
    }

    #[test]
    fn test_tls_cert_paths_exist_in_testing() {
        let config = unwrap_ok!(Config::load_with_environment(
            test_fixtures::config_dir(),
            Environment::Testing
        ));

        let workspace = workspace_root();
        let cert_path = workspace.join(&config.server.tls.cert_path);
        let key_path = workspace.join(&config.server.tls.key_path);

        assert!(
            cert_path.exists(),
            "Testing TLS certificate not found at: {}. \
             Run ./vauban-web/scripts/generate-dev-certs.sh to generate.",
            cert_path.display()
        );
        assert!(
            key_path.exists(),
            "Testing TLS private key not found at: {}. \
             Run ./vauban-web/scripts/generate-dev-certs.sh to generate.",
            key_path.display()
        );
    }

    #[test]
    fn test_tls_cert_paths_are_resolved_to_absolute() {
        // Verify that development/testing cert paths are resolved to absolute paths
        // This ensures they work regardless of the current working directory
        let dev_config = unwrap_ok!(Config::load_with_environment(
            test_fixtures::config_dir(),
            Environment::Development
        ));

        // Paths should be absolute (start with /)
        assert!(
            dev_config.server.tls.cert_path.starts_with('/'),
            "Development cert_path should be resolved to absolute path, got: {}",
            dev_config.server.tls.cert_path
        );
        assert!(
            dev_config.server.tls.key_path.starts_with('/'),
            "Development key_path should be resolved to absolute path, got: {}",
            dev_config.server.tls.key_path
        );

        // Paths should contain the workspace structure
        assert!(
            dev_config
                .server
                .tls
                .cert_path
                .contains("vauban-web/certs/"),
            "Development cert_path should be in vauban-web/certs/, got: {}",
            dev_config.server.tls.cert_path
        );
    }

    #[test]
    fn test_production_tls_paths_are_absolute() {
        let production_toml = include_str!("../../config/vauban.conf");

        // Verify production config uses absolute FreeBSD paths
        assert!(
            production_toml.contains("cert_path = \"/usr/local/"),
            "Production cert_path should use FreeBSD /usr/local/ path"
        );
        assert!(
            production_toml.contains("key_path = \"/usr/local/"),
            "Production key_path should use FreeBSD /usr/local/ path"
        );
    }

    #[test]
    fn test_auth_ldaps_login_mins_documented_in_shipped_tomls() {
        let production = include_str!("../../config/vauban.conf");
        let default = include_str!("../../config/default.toml");
        for (label, body) in [("vauban.conf", production), ("default.toml", default)] {
            assert!(
                body.contains("login_username_min_length"),
                "{label} must document login_username_min_length"
            );
            assert!(
                body.contains("login_password_min_length"),
                "{label} must document login_password_min_length"
            );
        }
    }

    // ==================== OptionalSecret Zeroize Tests ====================

    #[test]
    fn test_optional_secret_zeroize_on_drop() {
        // Verify that the Zeroize trait correctly zeros a String's buffer.
        // We test this directly on a String (which is what OptionalSecret::drop calls)
        // because inspecting freed memory after Drop is UB and unreliable.
        use zeroize::Zeroize;

        let mut secret = String::from("super_secret_value_12345");
        let ptr = secret.as_ptr();
        let len = secret.len();

        // Verify the String has non-zero content before zeroize
        let bytes_before = unsafe { std::slice::from_raw_parts(ptr, len) };
        assert!(
            bytes_before.iter().any(|&b| b != 0),
            "String should have non-zero content before zeroize"
        );

        // Call zeroize (this is what our Drop impl calls)
        secret.zeroize();

        // The String's heap buffer should now be all zeros
        // (String::zeroize overwrites the buffer, then truncates to len 0,
        //  but the capacity remains allocated so we can still read via the pointer)
        let bytes_after = unsafe { std::slice::from_raw_parts(ptr, len) };
        assert!(
            bytes_after.iter().all(|&b| b == 0),
            "String buffer should be zeroized after Zeroize::zeroize()"
        );
    }

    #[test]
    fn test_optional_secret_none_drop_is_safe() {
        // Dropping a None OptionalSecret should not panic
        let secret = OptionalSecret::new(None);
        drop(secret);
    }

    #[test]
    fn test_optional_secret_functional_after_zeroize_impl() {
        // Verify that adding Drop didn't break normal functionality
        let secret = OptionalSecret::new(Some("test_value".to_string()));
        assert!(secret.is_some());
        assert!(!secret.is_none());
        assert_eq!(secret.as_ref(), Some("test_value"));
        assert_eq!(secret.to_string(), Some("test_value".to_string()));

        let cloned = secret.clone();
        assert_eq!(cloned.as_ref(), Some("test_value"));

        let secret_string = secret.as_secret();
        assert!(secret_string.is_some());

        let into = cloned.into_secret();
        assert!(into.is_some());
    }

    #[test]
    fn test_optional_secret_debug_still_redacts() {
        let secret = OptionalSecret::new(Some("should_not_appear".to_string()));
        let debug = format!("{:?}", secret);
        assert_eq!(debug, "[REDACTED]");
        assert!(!debug.contains("should_not_appear"));

        let none_secret = OptionalSecret::new(None);
        let debug_none = format!("{:?}", none_secret);
        assert_eq!(debug_none, "None");
    }

    #[test]
    fn test_optional_secret_source_has_zeroize_drop() {
        // Structural regression test: verify that the source code contains
        // a Drop impl for OptionalSecret that calls zeroize()
        let source = include_str!("config.rs");
        assert!(
            source.contains("impl Drop for OptionalSecret"),
            "OptionalSecret must have a Drop implementation"
        );
        assert!(
            source.contains("s.zeroize()"),
            "OptionalSecret Drop must call zeroize()"
        );
        assert!(
            source.contains("use zeroize::Zeroize"),
            "config.rs must import zeroize::Zeroize"
        );
    }

    #[test]
    fn attack_default_secret_key_is_rejected() {
        assert!(reject_public_secret_key(Environment::Production, PUBLIC_SECRET_KEY).is_err());
        assert!(reject_public_secret_key(Environment::Development, PUBLIC_SECRET_KEY).is_ok());
        assert!(reject_public_secret_key(Environment::Testing, PUBLIC_SECRET_KEY).is_ok());
        assert!(
            reject_public_secret_key(Environment::Production, "unique-production-secret-value!!")
                .is_ok()
        );
    }

    use proptest::prelude::*;

    proptest::proptest! {
        #[test]
        fn proptest_public_secret_refused_only_in_production(secret in ".*") {
            let production = reject_public_secret_key(Environment::Production, &secret);
            let development = reject_public_secret_key(Environment::Development, &secret);
            if secret == PUBLIC_SECRET_KEY {
                prop_assert!(production.is_err());
            } else {
                prop_assert!(production.is_ok());
            }
            prop_assert!(development.is_ok());
        }
    }

    /// Run one test alone, in a process of its own, with this secret in its
    /// environment: the environment is shared by every test of a process, and
    /// each of them that loads the configuration takes the secret away. `true`
    /// in that process.
    fn alone_with_secret(test: &str, secret: Option<&str>) -> bool {
        const ALONE: &str = "VAUBAN_TEST_ALONE";
        if std::env::var_os(ALONE).is_some() {
            return true;
        }
        let mut child = std::process::Command::new(std::env::current_exe().unwrap());
        child
            .args(["--exact", &format!("config::tests::{test}"), "--nocapture"])
            .env(ALONE, "1")
            .env_remove("VAUBAN_SECRET_KEY");
        if let Some(secret) = secret {
            child.env("VAUBAN_SECRET_KEY", secret);
        }
        let out = child.output().unwrap();
        let said = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success(),
            "{said}{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(said.contains("1 passed"), "the test ran: {said}");
        false
    }

    // ==================== VAUBAN_SECRET_KEY env-var clearing Tests ====================

    #[test]
    #[serial_test::serial]
    fn test_env_var_cleared_after_config_load() {
        // When VAUBAN_SECRET_KEY is set, loading configuration must
        // (a) use its value as secret_key, then (b) remove it from the environment.
        let env_secret = "env-secret-for-m4-clearing-test!";

        if !alone_with_secret("test_env_var_cleared_after_config_load", Some(env_secret)) {
            return;
        }
        assert!(
            std::env::var("VAUBAN_SECRET_KEY").is_ok(),
            "pre-condition: VAUBAN_SECRET_KEY should be set"
        );

        let config =
            Config::load_with_environment(test_fixtures::config_dir(), Environment::Testing)
                .expect("Config loading should succeed with VAUBAN_SECRET_KEY set");

        // (a) The env var value must have been picked up
        assert_eq!(
            config.secret_key.expose_secret(),
            env_secret,
            "secret_key should come from VAUBAN_SECRET_KEY when set"
        );

        // (b) The env var must no longer be present
        assert!(
            std::env::var("VAUBAN_SECRET_KEY").is_err(),
            "VAUBAN_SECRET_KEY must be cleared from the environment after loading"
        );
    }

    #[test]
    #[serial_test::serial]
    fn test_toml_secret_key_still_works_without_env_var() {
        // Regression guard: when VAUBAN_SECRET_KEY is NOT set, the secret_key
        // must still be loaded from TOML files (current production path).
        //
        // This is the most important test: we must not break the
        // TOML-based secret_key loading that is the primary usage today.
        if !alone_with_secret("test_toml_secret_key_still_works_without_env_var", None) {
            return;
        }
        assert!(
            std::env::var("VAUBAN_SECRET_KEY").is_err(),
            "pre-condition: VAUBAN_SECRET_KEY should not be set"
        );

        let config =
            Config::load_with_environment(test_fixtures::config_dir(), Environment::Testing)
                .expect("Config loading should succeed from TOML alone (no env var)");

        // The secret_key from testing.toml must be present
        assert_eq!(
            config.secret_key.expose_secret(),
            "test-secret-key-for-integration-tests!",
            "secret_key must come from testing.toml when VAUBAN_SECRET_KEY is absent"
        );
    }

    #[test]
    #[serial_test::serial]
    fn test_env_var_overrides_toml_secret_key() {
        // When both TOML and env var provide secret_key, the env var wins.
        let env_secret = "env-override-takes-priority-ok!!";

        if !alone_with_secret("test_env_var_overrides_toml_secret_key", Some(env_secret)) {
            return;
        }

        let config =
            Config::load_with_environment(test_fixtures::config_dir(), Environment::Testing)
                .expect("Config loading should succeed with env var override");

        assert_eq!(
            config.secret_key.expose_secret(),
            env_secret,
            "env var should override TOML secret_key"
        );

        // Clean-up: env var should already be cleared by the fix,
        // but verify it as a double-check.
        assert!(
            std::env::var("VAUBAN_SECRET_KEY").is_err(),
            "VAUBAN_SECRET_KEY must be cleared even when overriding TOML"
        );
    }

    #[test]
    fn test_source_has_remove_var() {
        // Structural regression test: the source code must contain
        // remove_var("VAUBAN_SECRET_KEY") to ensure the env var is cleared.
        let source = include_str!("config.rs");
        assert!(
            source.contains(r#"remove_var("VAUBAN_SECRET_KEY")"#),
            "config.rs must call remove_var(\"VAUBAN_SECRET_KEY\") after reading the env var"
        );
    }

    // ==================== SecurityConfig Tests (SEC-03) ====================

    #[test]
    fn test_sec03_require_justification_defaults_to_true() {
        assert!(
            default_require_justification(),
            "require_justification must default to true"
        );
    }

    #[test]
    fn test_sec03_require_justification_loaded_from_config() {
        let config =
            Config::load_with_environment(test_fixtures::config_dir(), Environment::Testing)
                .expect("Config loading should succeed");
        // testing.toml overrides to false so existing connect tests are not broken
        assert!(
            !config.security.require_justification,
            "require_justification should be false from testing.toml"
        );
    }

    // ==================== WebLdapConfig login length floors ====================

    #[test]
    fn test_web_ldap_default_login_mins_match_shared_floors() {
        let ldap = WebLdapConfig::default();
        assert_eq!(
            ldap.login_username_min_length,
            shared::validation::LDAP_LOGIN_USERNAME_MIN_FLOOR
        );
        assert_eq!(
            ldap.login_password_min_length,
            shared::validation::LDAP_LOGIN_PASSWORD_MIN_FLOOR
        );
        assert!(ldap.validate().is_ok());
    }

    #[test]
    fn test_web_ldap_validate_rejects_mins_below_floors() {
        let short_user = WebLdapConfig {
            login_username_min_length: 2,
            ..WebLdapConfig::default()
        };
        let err = short_user.validate().expect_err("username min 2 must fail");
        assert!(err.contains("login_username_min_length"), "got: {err}");

        let short_pass = WebLdapConfig {
            login_password_min_length: 11,
            ..WebLdapConfig::default()
        };
        let err = short_pass
            .validate()
            .expect_err("password min 11 must fail");
        assert!(err.contains("login_password_min_length"), "got: {err}");
    }

    #[test]
    fn test_web_ldap_login_mins_loaded_from_default_toml() {
        let config = unwrap_ok!(Config::load_with_environment(
            test_fixtures::config_dir(),
            Environment::Testing
        ));
        assert_eq!(
            config.auth.ldaps.login_username_min_length,
            shared::validation::LDAP_LOGIN_USERNAME_MIN_FLOOR
        );
        assert_eq!(
            config.auth.ldaps.login_password_min_length,
            shared::validation::LDAP_LOGIN_PASSWORD_MIN_FLOOR
        );
    }

    #[test]
    fn test_load_rejects_ldap_login_mins_below_floors() {
        // Overlay onto real testing config so secret_key / TLS / CORS stay valid.
        let dir = test_fixtures::config_dir();
        let base = std::fs::read_to_string(dir.join("default.toml")).expect("default.toml");
        let testing = std::fs::read_to_string(dir.join("testing.toml")).expect("testing.toml");
        let overlay = r#"
[auth.ldaps]
enabled = false
order = ["local"]
login_username_min_length = 3
login_password_min_length = 11
"#;
        let settings = config::Config::builder()
            .add_source(config::File::from_str(&base, config::FileFormat::Toml))
            .add_source(config::File::from_str(&testing, config::FileFormat::Toml))
            .add_source(config::File::from_str(overlay, config::FileFormat::Toml))
            .build()
            .expect("build layered config");
        let mut cfg: Config = settings.try_deserialize().expect("deserialize");
        cfg.environment = Environment::Testing;
        let err = cfg
            .auth
            .ldaps
            .validate()
            .expect_err("password min 11 must fail validate");
        assert!(err.contains("login_password_min_length"), "got: {err}");
    }

    fn enabled_mailer() -> MailerConfig {
        MailerConfig {
            enabled: true,
            from_address: "vauban@example.com".into(),
            base_url: "https://bastion.example.com".into(),
            smtp_host: "smtp.example.com".into(),
            smtp_accept_invalid_certs: true,
            ..MailerConfig::default()
        }
    }

    #[test]
    fn mailer_accept_invalid_certs_is_allowed_in_every_environment() {
        let cfg = enabled_mailer();
        assert!(cfg.validate(Environment::Development).is_ok());
        assert!(cfg.validate(Environment::Testing).is_ok());
        assert!(
            cfg.validate(Environment::Production).is_ok(),
            "self-signed SMTP must be opt-in in production, not forbidden"
        );
    }

    #[test]
    fn mailer_plaintext_stays_forbidden_in_production() {
        let mut cfg = enabled_mailer();
        cfg.smtp_encryption = SmtpEncryption::Plaintext;
        cfg.smtp_accept_invalid_certs = true;
        let err = cfg
            .validate(Environment::Production)
            .expect_err("plaintext");
        assert!(err.contains("plaintext"));
    }
}
