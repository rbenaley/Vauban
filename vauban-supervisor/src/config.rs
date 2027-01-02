//! Configuration module for vauban-supervisor.
//!
//! Uses the centralized configuration from the workspace root `config/` directory.
//! Configuration is shared with vauban-web and other components.
//!
//! Supports two modes:
//! - Development: All services run as current user
//! - Production: Each service runs with dedicated UID/GID
//!
//! Configuration directory lookup order (via [`shared::config_dir`]):
//! 1. `VAUBAN_CONFIG_DIR` environment variable (if set; must exist)
//! 2. `/usr/local/etc/vauban/` (FreeBSD package path) when present
//! 3. Workspace root `config/` -- **debug builds only**
//!
//! Release / packaged binaries never fall back to a compile-time workspace
//! path (issue #38).

use anyhow::{Context, Result};
use serde::Deserialize;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// Main configuration structure.
#[derive(Debug, Deserialize)]
pub struct SupervisorConfig {
    /// Environment: "development" or "production" (defaults to production)
    #[serde(default)]
    pub environment: Environment,
    /// Path to service binaries
    pub bin_path: String,
    pub supervisor: SupervisorSettings,
    #[allow(dead_code)]
    pub logging: LoggingConfig,
    /// Server bind address (used by supervisor to bind the listening socket).
    #[serde(default)]
    pub server: ServerBindConfig,
    pub services: HashMap<String, ServiceConfig>,
    /// RBAC configuration (Casbin model and policy paths).
    #[serde(default)]
    pub access: AccessConfig,
    /// Auth service configuration (Argon2id parameters).
    #[serde(default)]
    pub auth: AuthConfig,
    /// RDP proxy configuration (injected as env vars at spawn).
    #[serde(default)]
    pub rdp: RdpProxyConfig,
    /// SSH proxy configuration (`[ssh.sftp]`: the SFTP listener).
    #[serde(default)]
    pub ssh: SshConfig,
    /// Session recording configuration.
    #[serde(default)]
    pub recording: RecordingConfig,
    /// Tamper-evident audit log (WORM) configuration.
    ///
    /// Deliberately a SEPARATE tree from `[recording]`: the WORM log is an
    /// append-only, never-deleted security artefact, whereas session recordings
    /// are large media subject to a retention reaper. Keeping them apart lets
    /// operators apply distinct ownership, backup, and immutability policies
    /// (e.g. mount `log_path` on an append-only / WORM filesystem).
    #[serde(default)]
    pub audit: AuditConfig,
    /// Database configuration (shared URL for services that need DB access).
    #[serde(default)]
    pub database: DatabaseConfig,
    /// Email notification configuration (Issue #10).
    ///
    /// The supervisor reads this block to enforce a strict (host, port)
    /// whitelist on `TcpConnectRequest { target_service: Web }` messages.
    /// Even though the mailer code lives in vauban-web, the SUPERVISOR
    /// is the authoritative gatekeeper for outbound TCP and refuses to
    /// connect anywhere else when the requester is the Web service.
    #[serde(default)]
    pub mailer: MailerConfig,
    /// Industrial / IACS tunnel configuration.
    ///
    /// Two responsibilities for the supervisor:
    ///   1. Pre-bind the russh sshd listener (privileged port allowed,
    ///      socket FD passed to vauban-proxy-iacs via `VAUBAN_IACS_LISTENER_FD`),
    ///      so proxy-iacs only needs `accept()` after `cap_enter()`.
    ///   2. Apply the same SSRF defence-in-depth as for the mailer: a
    ///      `TcpConnectRequest { target_service: ProxyIacs }` whose
    ///      destination resolves to a loopback IP is rejected unless
    ///      `industrial.iacs_tunnel.allow_loopback_targets = true`
    ///      (test/dev only).
    #[serde(default)]
    pub industrial: IndustrialConfig,
    /// What the broker may open of the bastion's own network
    /// ([`TargetsConfig`]).
    #[serde(default)]
    pub targets: TargetsConfig,
    /// MCP leaf. Spawned only when `enabled` is true. Production keeps
    /// `allow_loopback_targets` false so the broker refuses 127.0.0.0/8.
    #[serde(default)]
    pub mcp: McpConfig,
    /// Security configuration shared with vauban-web ([security] block).
    ///
    /// The supervisor only consumes `allowed_client_networks`: it validates
    /// the CIDR list fail-closed at boot and transports it to the sandboxed
    /// IACS proxy via `VAUBAN_CLIENT_ACL_NETWORKS` so the sshd accept loop
    /// can gate peers before any SSH byte is exchanged.
    #[serde(default)]
    pub security: SecurityConfig,
}

/// `[security]` block (subset relevant to the supervisor).
///
/// The full block is owned by vauban-web; unknown keys are ignored here.
#[derive(Debug, Default, Deserialize)]
pub struct SecurityConfig {
    /// Global client IP allowlist (CIDR list). Empty = disabled.
    /// Loopback is always permitted by the matcher (anti-lockout).
    #[serde(default)]
    pub allowed_client_networks: Vec<String>,
}

impl SecurityConfig {
    /// Fail-closed CIDR validation (same matcher as vauban-web and
    /// proxy-iacs, so the accepted grammar can never drift).
    pub fn validate(&self) -> Result<()> {
        shared::client_acl::ClientAcl::parse(&self.allowed_client_networks)
            .map_err(|e| anyhow::anyhow!("[security] {e}"))?;
        Ok(())
    }

    /// Canonical comma-separated env-var form for `VAUBAN_CLIENT_ACL_NETWORKS`.
    pub fn client_acl_env_value(&self) -> String {
        self.allowed_client_networks
            .iter()
            .map(|s| s.trim())
            .collect::<Vec<_>>()
            .join(",")
    }
}

/// Database configuration for services that require direct DB access.
#[derive(Debug, Deserialize)]
pub struct DatabaseConfig {
    #[serde(default = "default_database_url")]
    pub url: String,
}

fn default_database_url() -> String {
    "postgresql://vauban:vauban@localhost/vauban".to_string()
}

impl Default for DatabaseConfig {
    fn default() -> Self {
        Self {
            url: default_database_url(),
        }
    }
}

/// RBAC (Casbin) configuration.
///
/// These paths are injected as environment variables into `vauban-access`
/// at spawn time. The access service loads the model and policies before
/// entering the Capsicum sandbox.
#[derive(Debug, Deserialize)]
pub struct AccessConfig {
    #[serde(default = "default_rbac_model_path")]
    pub model_path: String,
    #[serde(default = "default_rbac_policy_path")]
    pub policy_path: String,
}

fn default_rbac_model_path() -> String {
    "config/access/model.conf".to_string()
}

fn default_rbac_policy_path() -> String {
    "config/access/default_policy.csv".to_string()
}

impl Default for AccessConfig {
    fn default() -> Self {
        Self {
            model_path: default_rbac_model_path(),
            policy_path: default_rbac_policy_path(),
        }
    }
}

/// Auth service configuration (Argon2id parameters).
///
/// Injected as environment variables into `vauban-auth` at spawn time.
#[derive(Debug, Deserialize)]
pub struct AuthConfig {
    #[serde(default = "default_argon2_memory_kb")]
    pub argon2_memory_kb: u32,
    #[serde(default = "default_argon2_iterations")]
    pub argon2_iterations: u32,
    #[serde(default = "default_argon2_parallelism")]
    pub argon2_parallelism: u32,
    /// LDAPS/AD directory authentication. When enabled, the
    /// supervisor brokers a TCP socket to the directory on behalf of the
    /// sandboxed `vauban-auth` (which terminates TLS + binds). Disabled by
    /// default (`[auth.ldaps].enabled = false`).
    #[serde(default)]
    pub ldaps: LdapConfig,
    /// Kerberos KDC brokering for RDP assets in a Kerberos auth mode
    /// (`kerberos`, `kerberos_restricted_admin`, `kerberos_remote_guard`).
    /// When enabled, the supervisor relays the sandboxed RDP
    /// proxy's KDC exchanges (AS-REQ / TGS-REQ) to the configured KDC over
    /// TCP 88 (the proxy cannot `connect()` itself). Disabled by default
    /// (`[auth.kerberos].enabled = false`).
    #[serde(default)]
    pub kerberos: KerberosConfig,
}

fn default_argon2_memory_kb() -> u32 {
    19456
}
fn default_argon2_iterations() -> u32 {
    2
}
fn default_argon2_parallelism() -> u32 {
    1
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            argon2_memory_kb: default_argon2_memory_kb(),
            argon2_iterations: default_argon2_iterations(),
            argon2_parallelism: default_argon2_parallelism(),
            ldaps: LdapConfig::default(),
            kerberos: KerberosConfig::default(),
        }
    }
}

/// LDAPS/AD directory authentication configuration (supervisor view).
///
/// The supervisor needs the directory endpoint (to enforce the `(host, port)`
/// broker whitelist, exactly like [`MailerConfig::allows`] for the mailer) and
/// the trust material (`ca_cert_file`, read as root and shipped pre-seal to
/// `vauban-auth` via [`shared::messages::Message::AuthLdapProvision`]). The
/// plaintext password never transits the supervisor: the bind happens inside
/// the sandboxed auth service.
///
/// SECURITY: only `ldaps://` is accepted; a `url` starting with `ldap://`
/// (plaintext) is rejected at config load (see [`LdapConfig::validate`]).
#[derive(Debug, Clone, Deserialize)]
pub struct LdapConfig {
    /// Master switch. When false, the supervisor refuses to broker any TCP
    /// connection on behalf of `vauban-auth` and ships no provisioning.
    #[serde(default)]
    pub enabled: bool,
    /// `ldaps://host[:port]` of the directory (default LDAPS port is 636).
    #[serde(default)]
    pub url: String,
    /// DN/UPN template; `{username}` is substituted by auth at bind time
    /// (e.g. `{username}@example.com` or `uid={username},ou=users,dc=ex,dc=com`).
    #[serde(default)]
    pub dn_template: String,
    /// Path to the PEM CA bundle validating the directory's TLS certificate.
    /// Read by the supervisor (root) and forwarded pre-seal to auth.
    #[serde(default = "default_ldap_ca_cert_file")]
    pub ca_cert_file: String,
    /// Per-attempt timeout budget in seconds (broker + TLS + bind).
    #[serde(default = "default_ldap_timeout_secs")]
    pub timeout_secs: u64,
    /// Authentication source order for unknown usernames, e.g.
    /// `["ldap", "local"]`. Consumed by vauban-web (the supervisor does not
    /// route logins); accepted here so the `[auth.ldaps]` block has a single
    /// schema across services.
    #[allow(dead_code)]
    #[serde(default = "default_ldap_order")]
    pub order: Vec<String>,
    /// Minimum username character count accepted on the login form before an
    /// LDAPS bind is attempted. Consumed by vauban-web; accepted here for a
    /// single `[auth.ldaps]` schema. Absolute floor is
    /// [`shared::validation::LDAP_LOGIN_USERNAME_MIN_FLOOR`] (boot fails if lower).
    #[allow(dead_code)]
    #[serde(default = "default_ldap_login_username_min_length")]
    pub login_username_min_length: usize,
    /// Minimum password character count accepted on the login form before an
    /// LDAPS bind is attempted. Consumed by vauban-web; accepted here for a
    /// single `[auth.ldaps]` schema. Absolute floor is
    /// [`shared::validation::LDAP_LOGIN_PASSWORD_MIN_FLOOR`] (boot fails if lower).
    #[allow(dead_code)]
    #[serde(default = "default_ldap_login_password_min_length")]
    pub login_password_min_length: usize,
    /// Path to `ldaps_mapping.conf` (resolve + static/match). Default matches
    /// the Casbin sibling install path.
    #[serde(default = "default_ldap_mapping_path")]
    pub mapping_path: String,
    /// When true, login performs bind-and-search and maps keys to User Groups.
    /// Requires a readable mapping file with at least one `resolve` line.
    #[serde(default)]
    pub aggregation_enabled: bool,
    /// Consecutive incomplete resolutions before web purges `user_groups`
    /// (0 = never purge). Consumed by vauban-web; accepted here for a
    /// single `[auth.ldaps]` schema.
    #[allow(dead_code)]
    #[serde(default = "default_ldap_aggregation_fail_closed_threshold")]
    pub aggregation_fail_closed_threshold: u32,
}

fn default_ldap_ca_cert_file() -> String {
    "/usr/local/etc/vauban/certs/ldap_ca.pem".to_string()
}

fn default_ldap_timeout_secs() -> u64 {
    5
}

fn default_ldap_order() -> Vec<String> {
    vec!["ldap".to_string(), "local".to_string()]
}

fn default_ldap_login_username_min_length() -> usize {
    shared::validation::LDAP_LOGIN_USERNAME_MIN_FLOOR
}

fn default_ldap_login_password_min_length() -> usize {
    shared::validation::LDAP_LOGIN_PASSWORD_MIN_FLOOR
}

fn default_ldap_mapping_path() -> String {
    "/usr/local/etc/vauban/access/ldaps_mapping.conf".to_string()
}

fn default_ldap_aggregation_fail_closed_threshold() -> u32 {
    3
}

impl Default for LdapConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            url: String::new(),
            dn_template: String::new(),
            ca_cert_file: default_ldap_ca_cert_file(),
            timeout_secs: default_ldap_timeout_secs(),
            order: default_ldap_order(),
            login_username_min_length: default_ldap_login_username_min_length(),
            login_password_min_length: default_ldap_login_password_min_length(),
            mapping_path: default_ldap_mapping_path(),
            aggregation_enabled: false,
            aggregation_fail_closed_threshold: default_ldap_aggregation_fail_closed_threshold(),
        }
    }
}

impl LdapConfig {
    /// Parse the configured `ldaps://host[:port]` URL into a `(host, port)`
    /// couple. Returns `None` if the scheme is not `ldaps://` or the host is
    /// empty (fail-closed). The default LDAPS port is 636.
    ///
    /// Bracketed IPv6 literals (`ldaps://[::1]:636`) are supported; the rare
    /// bracketed form without an explicit port is treated as default-port.
    pub fn endpoint(&self) -> Option<(String, u16)> {
        let rest = self.url.strip_prefix("ldaps://")?;
        // Drop any path/query component after the authority.
        let authority = rest.split(['/', '?']).next().unwrap_or(rest);
        if authority.is_empty() {
            return None;
        }
        // Bracketed IPv6 literal: [host] or [host]:port.
        if let Some(after) = authority.strip_prefix('[') {
            let (host, tail) = after.split_once(']')?;
            if host.is_empty() {
                return None;
            }
            return match tail.strip_prefix(':') {
                Some(p) => Some((host.to_string(), p.parse().ok()?)),
                None if tail.is_empty() => Some((host.to_string(), 636)),
                None => None,
            };
        }
        match authority.rsplit_once(':') {
            Some((h, p)) => {
                if h.is_empty() {
                    return None;
                }
                Some((h.to_string(), p.parse().ok()?))
            }
            None => Some((authority.to_string(), 636)),
        }
    }

    /// SSRF guard for the LDAPS broker: returns `true` iff LDAP is enabled and
    /// `(host, port)` exactly matches the configured directory endpoint
    /// (case-insensitive host, per RFC 1035 §2.3.3). This is the supervisor's
    // allow-untested-claim: whitelist unit tests live in this module (allows()).
    /// authoritative gate: `vauban-auth` cannot forge a `TcpConnectRequest` to
    /// any other destination.
    pub fn allows(&self, host: &str, port: u16) -> bool {
        if !self.enabled {
            return false;
        }
        match self.endpoint() {
            Some((h, p)) => port == p && !h.is_empty() && host.eq_ignore_ascii_case(&h),
            None => false,
        }
    }

    /// Reject transport-downgrading or malformed configurations at load time.
    ///
    /// Login length floors are validated even when LDAP is disabled (so flipping
    /// `enabled` later cannot start with an illegal config). When enabled, the
    /// `url` MUST use the `ldaps://` scheme (plaintext `ldap://` is forbidden),
    /// resolve to a valid `(host, port)`, and a non-empty `dn_template` MUST be
    /// set.
    pub fn validate(&self) -> Result<()> {
        shared::validation::validate_ldap_login_length_config(
            self.login_username_min_length,
            self.login_password_min_length,
        )
        .map_err(|e| anyhow::anyhow!(e))?;

        if !self.enabled {
            return Ok(());
        }
        if self.url.starts_with("ldap://") {
            anyhow::bail!(
                "[auth.ldaps] url must use ldaps:// (plaintext ldap:// is forbidden): {}",
                self.url
            );
        }
        if self.endpoint().is_none() {
            anyhow::bail!(
                "[auth.ldaps] url must be a valid ldaps://host[:port] URL when enabled: {:?}",
                self.url
            );
        }
        if self.dn_template.is_empty() {
            anyhow::bail!("[auth.ldaps] dn_template must be set when ldaps is enabled");
        }
        if self.aggregation_enabled {
            self.validate_mapping_file()?;
        }
        Ok(())
    }

    /// Fail-closed mapping-file checks used when aggregation is on.
    pub fn validate_mapping_file(&self) -> Result<shared::ldap_mapping::MappingFile> {
        let meta = std::fs::metadata(&self.mapping_path).with_context(|| {
            format!(
                "[auth.ldaps] mapping_path is unreadable: {}",
                self.mapping_path
            )
        })?;
        let len = usize::try_from(meta.len()).unwrap_or(usize::MAX);
        if len > shared::ldap_mapping::MAX_MAPPING_FILE_BYTES {
            anyhow::bail!(
                "[auth.ldaps] mapping file exceeds 128 KiB ({} bytes): {}",
                meta.len(),
                self.mapping_path
            );
        }
        let bytes = std::fs::read(&self.mapping_path).with_context(|| {
            format!(
                "[auth.ldaps] failed to read mapping_path: {}",
                self.mapping_path
            )
        })?;
        let ast = shared::ldap_mapping::parse(&bytes).map_err(|e| {
            anyhow::anyhow!(
                "[auth.ldaps] mapping file refused parse ({}): {e}",
                self.mapping_path
            )
        })?;
        if !ast.has_resolve() {
            anyhow::bail!(
                "[auth.ldaps] aggregation_enabled requires at least one resolve line in {}",
                self.mapping_path
            );
        }
        Ok(ast)
    }

    /// Raw mapping bytes shipped to web (empty when aggregation is off).
    pub fn mapping_file_bytes(&self) -> Result<Vec<u8>> {
        if !self.aggregation_enabled {
            return Ok(Vec::new());
        }
        std::fs::read(&self.mapping_path).with_context(|| {
            format!(
                "[auth.ldaps] failed to read mapping_path: {}",
                self.mapping_path
            )
        })
    }
}

/// Kerberos KDC brokering configuration (supervisor view).
///
/// The sandboxed RDP proxy cannot open a socket to the KDC (TCP 88); during
/// the CredSSP Kerberos leg it relays each sspi `NetworkRequest` to the
/// supervisor via [`shared::messages::Message::KerberosKdcRequest`]. The
/// supervisor owns the authoritative `(host, port)` endpoint here and connects
/// ONLY to it, ignoring any host embedded in the relayed request (mirrors the
/// LDAPS `allows` SSRF gate). No secret transits this struct: the AS-REQ /
/// TGS-REQ bytes are produced in-memory by sspi inside the proxy.
#[derive(Debug, Clone, Deserialize)]
pub struct KerberosConfig {
    /// Master switch. When false, the supervisor refuses to broker any KDC
    /// exchange (fail-closed).
    #[serde(default)]
    pub enabled: bool,
    /// Kerberos realm (uppercase), e.g. `EXAMPLE.COM`. Consumed by the RDP
    /// proxy for SPN construction; accepted here so the `[auth.kerberos]`
    /// block has a single schema.
    #[serde(default)]
    pub realm: String,
    /// KDC hostname or IP address (the domain controller).
    #[serde(default)]
    pub kdc_host: String,
    /// KDC TCP port (Kerberos default 88).
    #[serde(default = "default_kdc_port")]
    pub kdc_port: u16,
    /// Per-exchange timeout budget in seconds (broker TCP connect + I/O).
    /// With several KDC hosts for a realm it bounds the WHOLE failover.
    #[serde(default = "default_kerberos_timeout_secs")]
    pub timeout_secs: u64,
    /// Additional realms, each with its ordered list of KDC hosts
    /// (`[[auth.kerberos.realms]]`). The single-realm keys above stay
    /// valid and are read as one more realm with one KDC.
    #[serde(default)]
    pub realms: Vec<KerberosRealmConfig>,
}

/// One Kerberos realm and its KDC hosts, tried in order.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct KerberosRealmConfig {
    /// Realm, DNS form (`CORP.EXAMPLE.COM`). Case-insensitive.
    pub realm: String,
    /// KDC host names or IP addresses, in failover order.
    pub kdc_hosts: Vec<String>,
    /// KDC TCP port shared by the hosts of this realm.
    #[serde(default = "default_kdc_port")]
    pub kdc_port: u16,
}

fn default_kdc_port() -> u16 {
    88
}

fn default_kerberos_timeout_secs() -> u64 {
    5
}

impl Default for KerberosConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            realm: String::new(),
            kdc_host: String::new(),
            kdc_port: default_kdc_port(),
            timeout_secs: default_kerberos_timeout_secs(),
            realms: Vec::new(),
        }
    }
}

/// KDC endpoints of one realm, in failover order.
pub type KdcEndpoints = Vec<(String, u16)>;

impl KerberosConfig {
    /// Every configured realm with its KDC endpoints, in declaration
    /// order: the single-realm keys first, then `[[auth.kerberos.realms]]`.
    /// An entry whose realm is not a DNS-form realm, or that has no host,
    /// is left out (and refused by [`Self::validate`]).
    pub fn realm_table(&self) -> Vec<(shared::kerberos::Realm, KdcEndpoints)> {
        let mut table: Vec<(shared::kerberos::Realm, KdcEndpoints)> = Vec::new();
        if let Some(endpoint) = self.endpoint()
            && let Ok(realm) = shared::kerberos::normalize_realm(&self.realm)
        {
            table.push((realm, vec![endpoint]));
        }
        for entry in &self.realms {
            let Ok(realm) = shared::kerberos::normalize_realm(&entry.realm) else {
                continue;
            };
            let endpoints: KdcEndpoints = entry
                .kdc_hosts
                .iter()
                .map(|h| h.trim())
                .filter(|h| !h.is_empty())
                .map(|h| (h.to_string(), entry.kdc_port))
                .collect();
            if endpoints.is_empty() || table.iter().any(|(r, _)| *r == realm) {
                continue;
            }
            table.push((realm, endpoints));
        }
        table
    }

    /// KDC endpoints configured for `realm`, or `None` (fail-closed) when
    /// the realm is not in the table. The realm is a lookup key: nothing
    /// in a request can name a host.
    pub fn endpoints_for(&self, realm: &shared::kerberos::Realm) -> Option<KdcEndpoints> {
        self.realm_table()
            .into_iter()
            .find(|(r, _)| r == realm)
            .map(|(_, endpoints)| endpoints)
    }

    /// Endpoints for a lease that names no realm (legacy
    /// `KerberosKdcRequest`): only when exactly ONE realm is configured.
    /// With several realms the choice would be a guess, so it is refused.
    pub fn sole_realm_endpoints(&self) -> Option<(shared::kerberos::Realm, KdcEndpoints)> {
        let mut table = self.realm_table();
        if table.len() == 1 { table.pop() } else { None }
    }

    /// Configured KDC endpoint as a `(host, port)` couple. Returns `None`
    /// (fail-closed) when the host is empty.
    pub fn endpoint(&self) -> Option<(String, u16)> {
        if self.kdc_host.is_empty() {
            return None;
        }
        Some((self.kdc_host.clone(), self.kdc_port))
    }

    /// SSRF guard for the KDC broker: returns `true` iff Kerberos is enabled
    /// and a KDC endpoint is configured. Unlike the LDAPS broker, the relayed
    /// Kerberos request carries no caller-chosen destination (the supervisor
    /// always connects to its own configured KDC), so this is a pure
    /// enabled + configured check rather than a per-request host match.
    pub fn allows(&self) -> bool {
        self.enabled && !self.realm_table().is_empty()
    }

    /// Reject malformed configurations at load time. A disabled block is
    /// always valid. When enabled, at least one realm MUST be configured,
    /// either through the single-realm keys (`realm` + `kdc_host`) or
    /// through `[[auth.kerberos.realms]]`; every realm must be a DNS-form
    /// realm, have at least one KDC host and a non-zero port, and appear
    /// once.
    pub fn validate(&self) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }
        let single_realm_used = !self.realm.is_empty() || !self.kdc_host.is_empty();
        if single_realm_used || self.realms.is_empty() {
            if self.realm.is_empty() {
                anyhow::bail!("[auth.kerberos] realm must be set when kerberos is enabled");
            }
            if self.kdc_host.is_empty() {
                anyhow::bail!("[auth.kerberos] kdc_host must be set when kerberos is enabled");
            }
            if self.kdc_port == 0 {
                anyhow::bail!("[auth.kerberos] kdc_port must be non-zero when kerberos is enabled");
            }
        }

        let mut seen: Vec<shared::kerberos::Realm> = Vec::new();
        if single_realm_used {
            let realm = shared::kerberos::normalize_realm(&self.realm).map_err(|e| {
                anyhow::anyhow!("[auth.kerberos] realm is not a valid Kerberos realm: {e}")
            })?;
            seen.push(realm);
        }
        for (index, entry) in self.realms.iter().enumerate() {
            let realm = shared::kerberos::normalize_realm(&entry.realm).map_err(|e| {
                anyhow::anyhow!("[[auth.kerberos.realms]] #{index}: realm is not valid: {e}")
            })?;
            if seen.contains(&realm) {
                anyhow::bail!("[[auth.kerberos.realms]] #{index}: realm {realm} is declared twice");
            }
            if !entry.kdc_hosts.iter().any(|h| !h.trim().is_empty()) {
                anyhow::bail!("[[auth.kerberos.realms]] #{index}: kdc_hosts must not be empty");
            }
            if entry.kdc_hosts.iter().any(|h| h.trim().is_empty()) {
                anyhow::bail!(
                    "[[auth.kerberos.realms]] #{index}: kdc_hosts contains a blank entry"
                );
            }
            if entry.kdc_port == 0 {
                anyhow::bail!("[[auth.kerberos.realms]] #{index}: kdc_port must be non-zero");
            }
            seen.push(realm);
        }
        Ok(())
    }
}

/// RDP proxy configuration.
///
/// These values are injected as environment variables into `vauban-proxy-rdp`
/// at spawn time, so the proxy never needs to read the TOML file itself.
#[derive(Debug, Deserialize)]
pub struct RdpProxyConfig {
    /// H.264 encoder bitrate in bits per second (default: 5 Mbps).
    #[serde(default = "default_video_bitrate_bps")]
    pub video_bitrate_bps: u32,
    /// Chroma resolution of the H.264 video: `"avc420"` (default) or
    /// `"avc444"`. Any other value fails deserialization, so the
    /// supervisor refuses to start. vauban-web reads the same key from
    /// the same file.
    #[serde(default)]
    pub video_encoding: shared::messages::RdpVideoEncoding,
    /// Whether the target may degrade the pictures it sends: `"lossy"`
    /// (default) or `"lossless"`. Any other value fails deserialization,
    /// so the supervisor refuses to start.
    #[serde(default)]
    pub target_compression: shared::messages::RdpTargetCompression,
    /// NTLM policy for RDP sessions: `"allow"` (default) or `"deny"`.
    /// Any other value fails deserialization, so the supervisor refuses
    /// to start instead of running with NTLM allowed by accident.
    /// vauban-web reads the same key from the same file.
    #[serde(default)]
    pub ntlm_policy: shared::messages::NtlmPolicy,
    /// Outbound identity of Remote Credential Guard sessions: `"deny"`
    /// (default) or `"allow"`. Any other value fails deserialization, so
    /// the supervisor refuses to start instead of letting targets act as
    /// users by accident. vauban-web reads the same key from the same
    /// file, to show it.
    #[serde(default)]
    pub remote_guard_outbound_identity: shared::messages::RemoteGuardOutboundIdentity,
}

fn default_video_bitrate_bps() -> u32 {
    5_000_000
}

impl Default for RdpProxyConfig {
    fn default() -> Self {
        Self {
            video_bitrate_bps: default_video_bitrate_bps(),
            video_encoding: shared::messages::RdpVideoEncoding::default(),
            target_compression: shared::messages::RdpTargetCompression::default(),
            ntlm_policy: shared::messages::NtlmPolicy::default(),
            remote_guard_outbound_identity: shared::messages::RemoteGuardOutboundIdentity::default(
            ),
        }
    }
}

/// SSH listeners for native clients.
///
/// The terminal needs no key here. The section exists for `[ssh.sftp]`
/// and `[ssh.database]`.
#[derive(Debug, Default, Deserialize)]
pub struct SshConfig {
    /// The SFTP listener served by `vauban-proxy-ssh`.
    #[serde(default)]
    pub sftp: SftpConfig,
    /// The SQL listener served by `vauban-proxy-db`.
    #[serde(default)]
    pub database: DatabaseListenerConfig,
}

/// `[ssh.sftp]`: the SFTP listener for native clients.
///
/// The supervisor binds the socket and prepares the host key before it
/// forks; `vauban-proxy-ssh` inherits both descriptors. `vauban-web`
/// reads the same section from the same file to show the host and the
/// port; `vauban-access` receives `max_mandate_minutes`.
#[derive(Debug, Deserialize)]
pub struct SftpConfig {
    /// Master switch. `false`: nothing is bound, no key is created, no
    /// mandate can be issued.
    #[serde(default)]
    pub enabled: bool,
    /// Address the listener binds, `ip:port`. Bound before privileges
    /// are dropped, so a port under 1024 is possible.
    #[serde(default)]
    pub bind_addr: String,
    /// Host name or address shown to users, the one they give to their
    /// SFTP client.
    #[serde(default)]
    pub advertised_host: String,
    /// Persistent path of the listener's Ed25519 host key.
    #[serde(default = "default_sftp_host_key_path")]
    pub host_key_path: String,
    /// Length of the opening window of a mandate, in minutes.
    #[serde(default = "default_sftp_max_mandate_minutes")]
    pub max_mandate_minutes: u32,
    /// Connections one mandate may hold open at once.
    #[serde(default = "default_sftp_max_connections_per_mandate")]
    pub max_connections_per_mandate: u32,
}

fn default_sftp_host_key_path() -> String {
    "/var/lib/vauban/sftp_host_ed25519".to_string()
}

fn default_sftp_max_mandate_minutes() -> u32 {
    shared::sftp_mandate::DEFAULT_MAX_MANDATE_MINUTES
}

fn default_sftp_max_connections_per_mandate() -> u32 {
    shared::sftp_mandate::DEFAULT_MAX_CONNECTIONS_PER_MANDATE
}

impl Default for SftpConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            bind_addr: String::new(),
            advertised_host: String::new(),
            host_key_path: default_sftp_host_key_path(),
            max_mandate_minutes: default_sftp_max_mandate_minutes(),
            max_connections_per_mandate: default_sftp_max_connections_per_mandate(),
        }
    }
}

impl SftpConfig {
    /// Fail-closed validation. A disabled listener is not checked: its
    /// keys may be left empty. An enabled one with a value out of range
    /// stops the supervisor at boot.
    pub fn validate(&self) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }
        self.bind_socket_addr().map(|_| ())
    }

    /// The address to bind, for an enabled listener.
    pub fn bind_socket_addr(&self) -> Result<std::net::SocketAddr> {
        shared::sftp_mandate::ListenerSettings {
            bind_addr: &self.bind_addr,
            advertised_host: &self.advertised_host,
            host_key_path: &self.host_key_path,
            max_mandate_minutes: self.max_mandate_minutes,
            max_connections_per_mandate: self.max_connections_per_mandate,
        }
        .validate()
        .map_err(|e| anyhow::anyhow!(e))
    }
}

/// `[ssh.database]`: the SSH listener SQL clients tunnel through.
///
/// Not to be confused with `[database]`, the internal database of
/// Vauban. The supervisor binds the socket and prepares the host key
/// before it forks; `vauban-proxy-db` inherits both descriptors.
/// `vauban-web` reads the same section from the same file to show the
/// host and the port; `vauban-access` receives `max_mandate_minutes`.
#[derive(Debug, Deserialize)]
pub struct DatabaseListenerConfig {
    /// Master switch. `false`: nothing is bound, no key is created, no
    /// child is started, no mandate can be issued.
    #[serde(default)]
    pub enabled: bool,
    /// Address the listener binds, `ip:port`. Bound before privileges
    /// are dropped.
    #[serde(default)]
    pub bind_addr: String,
    /// Host name or address shown to users, the one they give to the
    /// SSH tab of their SQL client.
    #[serde(default)]
    pub advertised_host: String,
    /// Persistent path of the listener's Ed25519 host key. Distinct
    /// from the keys of the other listeners.
    #[serde(default = "default_database_host_key_path")]
    pub host_key_path: String,
    /// Minutes during which a mandate can open a new SSH transport.
    #[serde(default = "default_database_max_mandate_minutes")]
    pub max_mandate_minutes: u32,
    /// SSH transports one mandate may hold open at once.
    #[serde(default = "default_database_max_transports_per_mandate")]
    pub max_transports_per_mandate: u32,
    /// SQL channels one transport may carry at once.
    #[serde(default = "default_database_max_channels_per_transport")]
    pub max_channels_per_transport: u32,
    /// Minutes after which a transport that carries no SQL connection
    /// is closed.
    #[serde(default = "default_database_transport_idle_minutes")]
    pub transport_idle_minutes: u32,
    /// Optional PEM bundle of extra CAs for the TLS of the SQL
    /// engines. Empty: public roots only.
    #[serde(default)]
    pub ca_cert_file: String,
    /// Development and local tests only: lets a `direct_tls` asset
    /// target the loopback of the bastion. Read by the TCP broker,
    /// which refuses every address of the bastion otherwise.
    #[serde(default)]
    pub allow_loopback_targets: bool,
}

fn default_database_host_key_path() -> String {
    "/var/lib/vauban/database_host_ed25519".to_string()
}

fn default_database_max_mandate_minutes() -> u32 {
    shared::db_mandate::DEFAULT_MAX_MANDATE_MINUTES
}

fn default_database_max_transports_per_mandate() -> u32 {
    shared::db_mandate::DEFAULT_MAX_TRANSPORTS_PER_MANDATE
}

fn default_database_max_channels_per_transport() -> u32 {
    shared::db_mandate::DEFAULT_MAX_CHANNELS_PER_TRANSPORT
}

fn default_database_transport_idle_minutes() -> u32 {
    shared::db_mandate::DEFAULT_TRANSPORT_IDLE_MINUTES
}

impl Default for DatabaseListenerConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            bind_addr: String::new(),
            advertised_host: String::new(),
            host_key_path: default_database_host_key_path(),
            max_mandate_minutes: default_database_max_mandate_minutes(),
            max_transports_per_mandate: default_database_max_transports_per_mandate(),
            max_channels_per_transport: default_database_max_channels_per_transport(),
            transport_idle_minutes: default_database_transport_idle_minutes(),
            ca_cert_file: String::new(),
            allow_loopback_targets: false,
        }
    }
}

impl DatabaseListenerConfig {
    /// Fail-closed validation of the section alone. A disabled
    /// listener is not checked: its keys may be left empty. An enabled
    /// one with a value out of range stops the supervisor at boot.
    /// What depends on the other sections is
    /// [`SupervisorConfig::validate_database_listener`].
    pub fn validate(&self) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }
        self.bind_socket_addr().map(|_| ())
    }

    /// The address to bind, for an enabled listener.
    pub fn bind_socket_addr(&self) -> Result<std::net::SocketAddr> {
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
        .map_err(|e| anyhow::anyhow!(e))
    }
}

/// True when two listening addresses cannot both be bound: the same
/// port, and the same address or a wildcard on either side. A wildcard
/// of one family is taken to cover the other, as a dual-stack socket
/// does. The real `bind` has the last word; this check gives a clear
/// message before it.
pub fn listeners_overlap(a: std::net::SocketAddr, b: std::net::SocketAddr) -> bool {
    if a.port() != b.port() {
        return false;
    }
    let (ip_a, ip_b) = (a.ip().to_canonical(), b.ip().to_canonical());
    ip_a.is_unspecified() || ip_b.is_unspecified() || ip_a == ip_b
}

/// Session recording configuration.
#[derive(Debug, Deserialize)]
pub struct RecordingConfig {
    /// Master switch for session recording (all protocols).
    #[serde(default = "default_recording_enabled")]
    pub enabled: bool,
    #[serde(default = "default_recording_storage_path")]
    pub storage_path: String,
    /// Enable recording of RDP sessions.
    #[serde(default = "default_recording_enabled")]
    pub rdp: bool,
    /// Enable recording of SSH sessions.
    #[serde(default = "default_recording_enabled")]
    pub ssh: bool,
    /// Enable recording of IACS tunnel sessions (PCAP bundle).
    #[serde(default = "default_recording_enabled")]
    pub iacs: bool,
    /// Enable the journal of SQL sessions (`[ssh.database]`).
    #[serde(default = "default_recording_enabled")]
    pub database: bool,
    /// Interval (ms) between periodic `fdatasync` sweeps of the active SSH/RDP
    /// recordings in vauban-audit. 0 disables the sweep (legacy behaviour /
    /// instant rollback knob). Default 1000 ms => RPO ~1 s of media on crash.
    #[serde(default = "default_recording_fsync_interval_ms")]
    pub fsync_interval_ms: u64,
}

fn default_recording_enabled() -> bool {
    true
}

fn default_recording_storage_path() -> String {
    "recordings".to_string()
}

fn default_recording_fsync_interval_ms() -> u64 {
    1000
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

    pub fn database_recording_enabled(&self) -> bool {
        self.enabled && self.database
    }

    /// True when vauban-audit should accept recording IPC.
    pub fn audit_enabled(&self) -> bool {
        self.enabled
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
            fsync_interval_ms: default_recording_fsync_interval_ms(),
        }
    }
}

/// Tamper-evident audit log (WORM) configuration.
///
/// Kept separate from `[recording]` on purpose -- see the field doc on
/// [`SupervisorConfig::audit`].
#[derive(Debug, Deserialize)]
pub struct AuditConfig {
    /// Root directory of the append-only WORM segments
    /// (`<log_path>/YYYY/MM/audit-<n>.jsonl`). Defaults to the workspace-local
    /// `audit` in dev; set to an absolute path such as `/var/vauban/audit` in
    /// production. The supervisor is the only writer (FD broker, append-only).
    #[serde(default = "default_audit_log_path")]
    pub log_path: String,
    /// Optional explicit path to the sealed audit WORM signing key. When unset,
    /// the supervisor derives `<log_path>/signing_key.sealed`. Set it to store
    /// the sealed key in a dedicated secrets directory.
    #[serde(default)]
    pub signing_key_path: Option<String>,
}

fn default_audit_log_path() -> String {
    "audit".to_string()
}

impl AuditConfig {
    /// Filesystem root of the WORM segments. The supervisor joins the
    /// audit-child-supplied `YYYY/MM/audit-<n>.jsonl` segment name under this
    /// directory (after structural validation -- VAU-006 confinement).
    pub fn log_path(&self) -> &str {
        &self.log_path
    }

    /// Filesystem path of the sealed audit WORM signing key.
    ///
    /// Honours the optional `signing_key_path` override, otherwise derives
    /// `<log_path>/signing_key.sealed`. This is the exact path the supervisor
    /// reads to forward the sealed ciphertext to the audit child, and the same
    /// location the vault `seal-audit-key` provisioning command targets by
    /// default (via `VAUBAN_AUDIT_SIGNING_KEY_PATH` / `VAUBAN_AUDIT_LOG_PATH`).
    pub fn signing_key_path(&self) -> std::path::PathBuf {
        match &self.signing_key_path {
            Some(p) if !p.trim().is_empty() => std::path::PathBuf::from(p),
            _ => std::path::Path::new(&self.log_path).join("signing_key.sealed"),
        }
    }
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            log_path: default_audit_log_path(),
            signing_key_path: None,
        }
    }
}

/// Email notification configuration (Issue #10), supervisor view.
///
/// The supervisor uses `[mailer]` for:
///   1. SSRF whitelist gate on `TcpConnectRequest { target_service: Mailer }`.
///   2. Pre-seal `MailerSmtpProvision` IPC to the sealed vauban-mailer leaf.
#[derive(Debug, Clone, Deserialize)]
pub struct MailerConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub from_address: String,
    #[serde(default)]
    pub from_name: String,
    #[serde(default)]
    pub reply_to: String,
    #[serde(default)]
    pub smtp_host: String,
    #[serde(default = "default_smtp_port")]
    pub smtp_port: u16,
    #[serde(default = "default_smtp_encryption")]
    pub smtp_encryption: shared::messages::SmtpEncryption,
    #[serde(default)]
    pub smtp_username: String,
    #[serde(default = "default_sensitive_string")]
    pub smtp_password: shared::messages::SensitiveString,
    #[serde(default)]
    pub helo_name: String,
    #[serde(default = "default_poll_interval_secs")]
    pub poll_interval_secs: u64,
    #[serde(default = "default_batch_size")]
    pub batch_size: i64,
    #[serde(default = "default_max_attempts")]
    pub max_attempts: i32,
    #[serde(default = "default_smtp_timeout_secs")]
    pub smtp_timeout_secs: u64,
    #[serde(default = "default_broker_timeout_secs")]
    pub broker_timeout_secs: u64,
    /// When true, SMTP STARTTLS accepts self-signed / private-CA certs.
    /// Allowed in every environment (including production). Default false.
    #[serde(default)]
    pub smtp_accept_invalid_certs: bool,
}

fn default_smtp_port() -> u16 {
    587
}

fn default_smtp_encryption() -> shared::messages::SmtpEncryption {
    shared::messages::SmtpEncryption::Starttls
}

fn default_sensitive_string() -> shared::messages::SensitiveString {
    shared::messages::SensitiveString::new(String::new())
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

impl Default for MailerConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            from_address: String::new(),
            from_name: String::new(),
            reply_to: String::new(),
            smtp_host: String::new(),
            smtp_port: default_smtp_port(),
            smtp_encryption: default_smtp_encryption(),
            smtp_username: String::new(),
            smtp_password: default_sensitive_string(),
            helo_name: String::new(),
            poll_interval_secs: default_poll_interval_secs(),
            batch_size: default_batch_size(),
            max_attempts: default_max_attempts(),
            smtp_timeout_secs: default_smtp_timeout_secs(),
            broker_timeout_secs: default_broker_timeout_secs(),
            smtp_accept_invalid_certs: false,
        }
    }
}

impl MailerConfig {
    /// Returns `true` iff the mailer is enabled and `(host, port)`
    /// matches the configured whitelist (case-insensitive on host).
    pub fn allows(&self, host: &str, port: u16) -> bool {
        self.enabled
            && port == self.smtp_port
            && !self.smtp_host.is_empty()
            && host.eq_ignore_ascii_case(&self.smtp_host)
    }
}

/// Industrial control systems configuration (supervisor view).
///
/// The single source of truth for the master industrial-surface
/// switch is `industrial.enabled`. When `false`, the supervisor:
///
///   * does NOT spawn `vauban-proxy-iacs` (skipped in the startup
///     loop and the watchdog respawn paths),
///   * does NOT pre-bind the IACS sshd listener,
///   * does NOT pre-load the host key.
///
/// The previous per-feature switch `industrial.iacs_tunnel.enabled`
/// has been retired (May 2026): if industrial mode is on, the IACS
/// tunnel is on; the supervisor warns at boot if the deprecated key
/// is still present in the deployed TOML and ignores it.
#[derive(Debug, Clone, Deserialize)]
pub struct IndustrialConfig {
    /// Master switch. Default `false` -- IACS is opt-in; set
    /// `enabled = true` in TOML to expose the industrial surface.
    /// Read by every Vauban service that runs industrial-only logic.
    #[serde(default = "default_industrial_enabled")]
    pub enabled: bool,
    #[serde(default)]
    pub iacs_tunnel: IacsTunnelSupervisorConfig,
}

fn default_industrial_enabled() -> bool {
    false
}

/// `[mcp]` block consumed by the supervisor (spawn gate + broker guards).
///
/// Hop 2 is served on `vauban-web`'s HTTPS listener. `bind_addr` is
/// obsolete since 0.9.45: if a deployed file still has the key, boot
/// fails closed instead of silently ignoring it.
#[derive(Debug, Clone, Deserialize)]
pub struct McpConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Obsolete. `Some` means the operator file was not updated.
    #[serde(default)]
    pub bind_addr: Option<String>,
    #[serde(default)]
    pub allow_loopback_targets: bool,
    /// Appliance default / max MCP visit length (seconds).
    #[serde(default = "default_mcp_session_ttl_seconds")]
    pub session_ttl_seconds: u64,
    /// HITL pending Approve/Deny window (seconds). Not Mission Seal.
    #[serde(default = "default_mcp_hitl_pending_ttl_seconds")]
    pub hitl_pending_ttl_seconds: u64,
    /// Production visits refuse a `tools/call` outside a sealed mandate.
    #[serde(default = "default_require_seal")]
    pub require_seal: bool,
    #[serde(default = "default_max_tunnels")]
    pub max_tunnels: u32,
    #[serde(default = "default_relay_max_inflight")]
    pub relay_max_inflight: u32,
    /// Web-side relay timeout. The leaf gets [`leaf_relay_timeout_secs`].
    #[serde(default = "default_relay_timeout_seconds")]
    pub relay_timeout_seconds: u64,
    #[serde(default = "default_tunnel_idle_seconds")]
    pub tunnel_idle_seconds: u64,
    #[serde(default = "default_max_tunnels_per_ip")]
    pub max_tunnels_per_ip: u32,
    /// A tunnel is closed after this many seconds, in use or not. `0`: as
    /// long as a visit may last, which it never passes.
    #[serde(default)]
    pub tunnel_max_seconds: u64,
    /// The recording of one visit holds at most this many bytes; a call that
    /// does not fit is refused.
    #[serde(default = "default_max_recording_bytes")]
    pub max_recording_bytes: u64,
}

/// Smallest and largest `[mcp].max_recording_bytes`: one call and its answer
/// fit below, the journal page still reads a file above.
pub const MCP_RECORDING_BYTES: std::ops::RangeInclusive<u64> =
    16 * 1024 * 1024..=2 * 1024 * 1024 * 1024;

fn default_max_recording_bytes() -> u64 {
    256 * 1024 * 1024
}

/// `[targets]`: addresses an asset may point at that are refused otherwise.
///
/// The bastion never connects to the metadata services of a cloud nor to a
/// port it listens on, whatever is written here.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct TargetsConfig {
    /// SSH and RDP assets may be on the bastion itself: its loopback or one
    /// of its own addresses. Development and tests. SQL, IACS and MCP have a
    /// setting of their own.
    #[serde(default)]
    pub allow_loopback_targets: bool,
    /// SSH, RDP, SQL and IACS assets may have a link-local address
    /// (RFC 3927, `fe80::/10`), for a plant that uses them.
    #[serde(default)]
    pub allow_link_local_targets: bool,
}

/// The web timeout must leave the leaf 30 s to give up first.
pub const MIN_RELAY_TIMEOUT_SECONDS: u64 = 40;

/// Leaf upstream budget: 30 s under the web timeout, never below 10 s.
pub fn leaf_relay_timeout_secs(web_relay_timeout_secs: u64) -> u64 {
    web_relay_timeout_secs.saturating_sub(30).max(10)
}

fn default_relay_timeout_seconds() -> u64 {
    120
}

fn default_tunnel_idle_seconds() -> u64 {
    300
}

fn default_max_tunnels_per_ip() -> u32 {
    16
}

fn default_require_seal() -> bool {
    true
}

fn default_max_tunnels() -> u32 {
    256
}

fn default_relay_max_inflight() -> u32 {
    64
}

fn default_mcp_session_ttl_seconds() -> u64 {
    3600
}

fn default_mcp_hitl_pending_ttl_seconds() -> u64 {
    900
}

fn clamp_mcp_ttl_secs(raw: u64) -> u64 {
    raw.clamp(30, 28_800)
}

impl Default for McpConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            bind_addr: None,
            allow_loopback_targets: false,
            session_ttl_seconds: default_mcp_session_ttl_seconds(),
            hitl_pending_ttl_seconds: default_mcp_hitl_pending_ttl_seconds(),
            require_seal: default_require_seal(),
            max_tunnels: default_max_tunnels(),
            relay_max_inflight: default_relay_max_inflight(),
            relay_timeout_seconds: default_relay_timeout_seconds(),
            tunnel_idle_seconds: default_tunnel_idle_seconds(),
            max_tunnels_per_ip: default_max_tunnels_per_ip(),
            tunnel_max_seconds: 0,
            max_recording_bytes: default_max_recording_bytes(),
        }
    }
}

impl McpConfig {
    /// `Err` when `[mcp].bind_addr` is still present or a limit is out
    /// of range.
    pub fn reject_obsolete(&self) -> Result<(), String> {
        if self.bind_addr.is_some() {
            return Err(
                "[mcp].bind_addr is obsolete since 0.9.45; hop 2 is served on the web HTTPS listener"
                    .into(),
            );
        }
        if self.relay_timeout_seconds < MIN_RELAY_TIMEOUT_SECONDS {
            return Err(format!(
                "[mcp].relay_timeout_seconds must be >= {MIN_RELAY_TIMEOUT_SECONDS}"
            ));
        }
        if self.tunnel_idle_seconds == 0 {
            return Err("[mcp].tunnel_idle_seconds must be > 0".into());
        }
        if self.tunnel_max_seconds != 0 && self.tunnel_max_seconds < self.tunnel_idle_seconds {
            return Err("[mcp].tunnel_max_seconds must be 0 or >= tunnel_idle_seconds".into());
        }
        if !MCP_RECORDING_BYTES.contains(&self.max_recording_bytes) {
            return Err(format!(
                "[mcp].max_recording_bytes must be in {}..={}",
                MCP_RECORDING_BYTES.start(),
                MCP_RECORDING_BYTES.end()
            ));
        }
        if self.max_tunnels_per_ip == 0 || self.max_tunnels_per_ip > self.max_tunnels {
            return Err("[mcp].max_tunnels_per_ip must be in 1..=max_tunnels".into());
        }
        Ok(())
    }
}

impl Default for IndustrialConfig {
    fn default() -> Self {
        Self {
            enabled: default_industrial_enabled(),
            iacs_tunnel: IacsTunnelSupervisorConfig::default(),
        }
    }
}

/// Supervisor's view of `[industrial.iacs_tunnel]`. Only the fields
/// the supervisor needs are deserialised here; vauban-web and
/// vauban-proxy-iacs each parse the broader block separately.
///
/// There is NO active `enabled` switch here: the IACS surface is
/// gated exclusively by `industrial.enabled`. The
/// `_deprecated_enabled` field below exists only so the supervisor
/// can emit a one-shot deprecation warning at boot when the legacy
/// key is still present in a deployed TOML.
#[derive(Debug, Clone, Deserialize)]
pub struct IacsTunnelSupervisorConfig {
    /// DEPRECATED (May 2026). Captured here only to allow the
    /// supervisor to log a deprecation warning at boot. Always
    /// ignored at runtime. Use `industrial.enabled` instead.
    #[serde(default, rename = "enabled")]
    pub _deprecated_enabled: Option<bool>,
    /// Listener bind address ("host:port") for the sshd that EWS
    /// hosts connect to with `ssh -L`. Defaults to `127.0.0.1:4321`
    /// for backwards compatibility with development setups; production
    /// deployments should pin a routable address.
    ///
    /// SECURITY / privileged-port: the supervisor binds this socket
    /// BEFORE dropping privileges (same pattern as the HTTPS listener),
    /// so port < 1024 is safe. The raw FD is then inherited by
    /// `vauban-proxy-iacs` across `fork+execv` (env
    /// `VAUBAN_IACS_LISTENER_FD`), and the proxy only needs `accept()`
    /// after `cap_enter`.
    #[serde(default = "default_iacs_tunnel_bind_addr")]
    pub bind_addr: String,
    /// Allow brokered TCP connect to a loopback address. False in
    /// production (anti-SSRF defence-in-depth: the asset.hostname
    /// MUST resolve to a non-loopback IP), true only for E2E tests
    /// where the fake industrial server runs on `127.0.0.1`.
    #[serde(default)]
    pub allow_loopback_targets: bool,
    /// Persistent path for the russh sshd ed25519 host key consumed
    /// by `vauban-proxy-iacs`. The SUPERVISOR loads-or-generates the
    /// key BEFORE fork (`shared::iacs_host_key::prepare_host_key_fd`)
    /// and hands the file descriptor to the proxy via
    /// `VAUBAN_IACS_HOST_KEY_FD`. The proxy never opens this path
    /// itself: under FreeBSD Capsicum, post-`cap_enter` `open()` on
    /// an absolute path returns `errno 94` ("Not permitted in
    /// capability mode"). Defaults to the production path under
    /// `/var/lib/vauban/`; dev / CI override to a repo-local path
    /// that the unprivileged dev user can write.
    #[serde(default = "default_iacs_tunnel_host_key_path")]
    pub host_key_path: String,
    /// Maximum number of concurrent SSH `direct-tcpip` channels per
    /// authenticated EWS connection. Forwarded to `vauban-proxy-iacs`
    /// via `VAUBAN_IACS_MAX_CHANNELS_PER_SESSION`. `0` disables the
    /// cap. Default `16`. See `IacsTunnelConfig` in `vauban-web` for
    /// the full rationale (the supervisor only forwards this value;
    /// it does not consume it directly).
    #[serde(default = "default_iacs_tunnel_max_concurrent_channels_per_session")]
    pub max_concurrent_channels_per_session: u32,
}

fn default_iacs_tunnel_bind_addr() -> String {
    "127.0.0.1:4321".to_string()
}

fn default_iacs_tunnel_host_key_path() -> String {
    "/var/lib/vauban/iacs_tunnel_host_ed25519".to_string()
}

fn default_iacs_tunnel_max_concurrent_channels_per_session() -> u32 {
    16
}

impl Default for IacsTunnelSupervisorConfig {
    fn default() -> Self {
        Self {
            _deprecated_enabled: None,
            bind_addr: default_iacs_tunnel_bind_addr(),
            allow_loopback_targets: false,
            host_key_path: default_iacs_tunnel_host_key_path(),
            max_concurrent_channels_per_session:
                default_iacs_tunnel_max_concurrent_channels_per_session(),
        }
    }
}

impl IacsTunnelSupervisorConfig {
    /// Return `Some(value)` if the deployed TOML still carries the
    /// retired `industrial.iacs_tunnel.enabled` key, `None` otherwise.
    /// The supervisor calls this at boot to log a deprecation warning.
    pub fn deprecated_enabled(&self) -> Option<bool> {
        self._deprecated_enabled
    }
}

/// Logging configuration.
#[allow(dead_code)]
#[derive(Debug, Deserialize)]
pub struct LoggingConfig {
    pub level: String,
}

/// Server bind configuration (host/port for the HTTPS listener).
/// The supervisor binds the socket as root and passes it to vauban-web via SCM_RIGHTS.
#[derive(Debug, Deserialize)]
pub struct ServerBindConfig {
    #[serde(default = "default_host")]
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default)]
    pub tls: TlsCertPaths,
}

/// TLS certificate file paths. The supervisor reads (or generates) these
/// as root and sends the PEM data to vauban-web via IPC.
#[derive(Debug, Deserialize)]
pub struct TlsCertPaths {
    #[serde(default = "default_cert_path")]
    pub cert_path: String,
    #[serde(default = "default_key_path")]
    pub key_path: String,
    /// `[server.tls.acme]`, read by the supervisor itself. It is the only
    /// source of what an ACME renewal writes and where: the paths, the
    /// directory, the domains. A renewal request from `vauban-web` only
    /// triggers the workflow (see `acme::authorize_renewal`).
    #[serde(default)]
    pub acme: AcmeSettings,
}

/// The supervisor's view of `[server.tls.acme]`.
///
/// `vauban-web` reads the same table to decide when to renew. Keys that
/// only matter there (`renew_before_hours`) are ignored here.
#[derive(Debug, Default, Deserialize)]
pub struct AcmeSettings {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub domains: Vec<String>,
    /// Where the ACME account credentials are persisted.
    #[serde(default)]
    pub account_key_path: String,
    #[serde(default)]
    pub staging: bool,
    #[serde(default)]
    pub directory_url: String,
    /// Used when `staging` is set and this is not empty.
    #[serde(default)]
    pub staging_directory_url: String,
    /// External Account Binding key id (ZeroSSL and others).
    #[serde(default)]
    pub eab_kid: Option<String>,
    #[serde(default)]
    pub eab_hmac_key: Option<shared::messages::SensitiveString>,
}

impl AcmeSettings {
    /// The directory a renewal talks to: the staging one when `staging` is
    /// set and configured, the production one otherwise. `None` when no
    /// directory is configured. Same rule as `vauban-web`'s
    /// `AcmeConfig::resolve_directory_url`.
    pub fn resolved_directory_url(&self) -> Option<&str> {
        if self.staging && !self.staging_directory_url.is_empty() {
            return Some(&self.staging_directory_url);
        }
        (!self.directory_url.is_empty()).then_some(self.directory_url.as_str())
    }
}

fn default_host() -> String {
    "0.0.0.0".to_string()
}

fn default_port() -> u16 {
    8443
}

fn default_cert_path() -> String {
    "/usr/local/etc/vauban/certs/server.crt".to_string()
}

fn default_key_path() -> String {
    "/usr/local/etc/vauban/certs/server.key".to_string()
}

impl Default for ServerBindConfig {
    fn default() -> Self {
        Self {
            host: default_host(),
            port: default_port(),
            tls: TlsCertPaths::default(),
        }
    }
}

impl Default for TlsCertPaths {
    fn default() -> Self {
        Self {
            cert_path: default_cert_path(),
            key_path: default_key_path(),
            acme: AcmeSettings::default(),
        }
    }
}

/// Supervisor settings (privilege separation + watchdog).
#[derive(Debug, Deserialize)]
pub struct SupervisorSettings {
    /// Enable privilege separation (default: true).
    /// When true, the supervisor setuid/setgid for each spawned child.
    /// When false (dev/testing), all processes run as the current user.
    /// The supervisor itself stays root to allow respawning children.
    #[serde(default = "default_privsep")]
    pub privsep: bool,
    pub heartbeat_interval_secs: u64,
    #[allow(dead_code)]
    pub heartbeat_timeout_secs: u64,
    pub max_missed_heartbeats: u32,
    pub max_respawns_per_hour: u32,
    #[serde(default = "default_drain_timeout")]
    pub drain_timeout_secs: u64,
}

fn default_privsep() -> bool {
    true
}

/// Environment type.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Environment {
    Development,
    #[default]
    Production,
}

impl std::fmt::Display for Environment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Environment::Development => write!(f, "development"),
            Environment::Production => write!(f, "production"),
        }
    }
}

impl Environment {
    #[allow(dead_code)]
    pub fn is_development(&self) -> bool {
        matches!(self, Environment::Development)
    }

    #[allow(dead_code)] // Will be used for production-specific logic
    pub fn is_production(&self) -> bool {
        matches!(self, Environment::Production)
    }
}

fn default_drain_timeout() -> u64 {
    30
}

/// Service configuration.
#[derive(Debug, Clone, Deserialize)]
pub struct ServiceConfig {
    /// Service display name
    pub name: String,
    /// Binary name (without path)
    pub binary: String,
    /// User ID (optional, uses default if not specified)
    pub uid: Option<u32>,
    /// Group ID (optional, uses default if not specified)
    pub gid: Option<u32>,
    /// Working directory (optional)
    #[allow(dead_code)] // Will be used when chdir is implemented
    pub workdir: Option<String>,
}

impl SupervisorConfig {
    /// An SFTP connection is never relayed without its journal, and the
    /// journal is sealed by vauban-audit over the SSH recording channel.
    /// The listener therefore needs SSH recording on; asking for one
    /// without the other stops the boot.
    pub fn validate_sftp_recording(&self) -> Result<()> {
        if self.ssh.sftp.enabled && !self.recording.ssh_recording_enabled() {
            anyhow::bail!(
                "[ssh.sftp] enabled = true requires [recording] enabled = true and ssh = true: \
                 an SFTP connection is never relayed without its journal"
            );
        }
        Ok(())
    }

    /// A SQL connection is never relayed without its journal. The
    /// listener therefore needs the SQL journal on; asking for one
    /// without the other stops the boot.
    pub fn validate_database_recording(&self) -> Result<()> {
        if self.ssh.database.enabled && !self.recording.database_recording_enabled() {
            anyhow::bail!(
                "[ssh.database] enabled = true requires [recording] enabled = true and \
                 database = true: a SQL connection is never relayed without its journal"
            );
        }
        Ok(())
    }

    /// What an enabled `[ssh.database]` needs from the rest of the
    /// configuration. A disabled listener is not checked.
    ///
    /// - its service section, with the account the child runs under;
    /// - a host key of its own: a key shared with another listener
    ///   would let one be taken for the other;
    /// - an address that does not overlap an active listener.
    pub fn validate_database_listener(&self) -> Result<()> {
        let db = &self.ssh.database;
        if !db.enabled {
            return Ok(());
        }
        let addr = db.bind_socket_addr()?;
        if !self.services.contains_key("proxy_db") {
            anyhow::bail!("[ssh.database] enabled = true requires a [services.proxy_db] section");
        }
        let key = db.host_key_path.trim();
        for (section, other) in [
            ("[ssh.sftp]", self.ssh.sftp.host_key_path.as_str()),
            (
                "[industrial.iacs_tunnel]",
                self.industrial.iacs_tunnel.host_key_path.as_str(),
            ),
        ] {
            if key == other.trim() {
                anyhow::bail!(
                    "[ssh.database] host_key_path must not be the host key of {section}: \
                     each listener has a key of its own"
                );
            }
        }
        let mut active: Vec<(&str, std::net::SocketAddr)> = Vec::new();
        if self.ssh.sftp.enabled {
            active.push(("[ssh.sftp]", self.ssh.sftp.bind_socket_addr()?));
        }
        if self.industrial.enabled
            && let Ok(iacs) = self
                .industrial
                .iacs_tunnel
                .bind_addr
                .parse::<std::net::SocketAddr>()
        {
            active.push(("[industrial.iacs_tunnel]", iacs));
        }
        let bundle = db.ca_cert_file.trim();
        if !bundle.is_empty() && !Path::new(bundle).is_file() {
            anyhow::bail!(
                "[ssh.database] ca_cert_file = {bundle:?} is not a readable file: \
                 leave it empty to trust the public roots only"
            );
        }
        for (section, other) in active {
            if listeners_overlap(addr, other) {
                anyhow::bail!(
                    "[ssh.database] bind_addr = {addr} overlaps the listener of {section} \
                     ({other}): two listeners cannot share an address and a port"
                );
            }
        }
        Ok(())
    }

    /// Load configuration from a TOML file.
    /// Used by tests and for loading from specific paths.
    #[allow(dead_code)]
    pub fn load<P: AsRef<Path>>(path: P) -> Result<Self> {
        let path = path.as_ref();
        let contents = std::fs::read_to_string(path)
            .with_context(|| format!("Failed to read config file: {}", path.display()))?;

        let config: SupervisorConfig = toml::from_str(&contents)
            .with_context(|| format!("Failed to parse config file: {}", path.display()))?;

        config.auth.ldaps.validate()?;
        config.auth.kerberos.validate()?;
        config.security.validate()?;
        config.ssh.sftp.validate()?;
        config.validate_sftp_recording()?;
        config.ssh.database.validate()?;
        config.validate_database_recording()?;
        config.validate_database_listener()?;

        Ok(config)
    }

    /// Load configuration from the centralized config directory.
    ///
    /// Uses [`shared::config_dir`] (same resolution as vauban-web).
    ///
    /// Loads configuration:
    /// - Production (default): vauban.conf only
    /// - Development: default.toml + development.toml
    pub fn load_auto() -> Result<Self> {
        let config_dir = Self::find_config_dir()?;
        Self::load_from_dir(&config_dir)
    }

    /// Find the configuration directory via [`shared::config_dir::find_config_dir`].
    pub(crate) fn find_config_dir() -> Result<PathBuf> {
        // Compile-time workspace `config/` is only consulted under
        // `ConfigDirProfile::Debug` (release packages never use it).
        let workspace_config = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .map(|p| p.join("config"));
        shared::config_dir::find_config_dir(workspace_config)
            .with_context(|| "Failed to resolve VAUBAN configuration directory")
    }

    /// Load configuration from a directory containing TOML files.
    ///
    /// - Production (default): loads only `vauban.conf`
    /// - Development: loads `default.toml` + `development.toml` +
    ///   `local.toml` (personal overrides, not versioned), the same
    ///   layers vauban-web reads. Without the last one a key set in
    ///   `local.toml` would be seen by vauban-web and not by the
    ///   supervisor: a listener shown as enabled and never bound.
    pub fn load_from_dir(config_dir: &Path) -> Result<Self> {
        let environment = std::env::var("VAUBAN_ENVIRONMENT")
            .map(|e| match e.to_lowercase().as_str() {
                "development" | "dev" => Environment::Development,
                _ => Environment::Production,
            })
            .unwrap_or(Environment::Production);

        Self::load_layers(config_dir, environment, true)
    }

    /// Load configuration from a directory with an explicit environment.
    ///
    /// Reads the versioned files only: `local.toml` is left out, so
    /// that what this returns does not depend on the machine. Tests
    /// only: the supervisor itself goes through [`Self::load_from_dir`].
    #[allow(dead_code)]
    pub fn load_from_dir_with_env(config_dir: &Path, environment: Environment) -> Result<Self> {
        Self::load_layers(config_dir, environment, false)
    }

    /// The layers of `environment`, with or without `local.toml`.
    /// Production reads `vauban.conf` alone, whatever `with_local` says.
    fn load_layers(config_dir: &Path, environment: Environment, with_local: bool) -> Result<Self> {
        let mut builder = config::Config::builder();

        if environment.is_production() {
            let conf_path = config_dir.join("vauban.conf");
            let contents = std::fs::read_to_string(&conf_path)
                .with_context(|| format!("Failed to read config file: {}", conf_path.display()))?;
            builder =
                builder.add_source(config::File::from_str(&contents, config::FileFormat::Toml));
        } else {
            let default_path = config_dir.join("default.toml");
            if default_path.exists() {
                let contents = std::fs::read_to_string(&default_path).with_context(|| {
                    format!("Failed to read config file: {}", default_path.display())
                })?;
                builder =
                    builder.add_source(config::File::from_str(&contents, config::FileFormat::Toml));
            }

            let env_name = match environment {
                Environment::Development => "development",
                Environment::Production => "production",
            };
            let env_path = config_dir.join(format!("{}.toml", env_name));
            if env_path.exists() {
                let contents = std::fs::read_to_string(&env_path).with_context(|| {
                    format!("Failed to read config file: {}", env_path.display())
                })?;
                builder =
                    builder.add_source(config::File::from_str(&contents, config::FileFormat::Toml));
            }

            let local_path = config_dir.join("local.toml");
            if with_local && local_path.exists() {
                let contents = std::fs::read_to_string(&local_path).with_context(|| {
                    format!("Failed to read config file: {}", local_path.display())
                })?;
                builder =
                    builder.add_source(config::File::from_str(&contents, config::FileFormat::Toml));
            }
        }

        let settings = builder
            .build()
            .with_context(|| "Failed to build configuration")?;

        let config: SupervisorConfig = settings
            .try_deserialize()
            .with_context(|| "Failed to deserialize supervisor configuration")?;

        config.auth.ldaps.validate()?;
        config.auth.kerberos.validate()?;
        config.security.validate()?;
        config.ssh.sftp.validate()?;
        config.validate_sftp_recording()?;
        config.ssh.database.validate()?;
        config.validate_database_recording()?;
        config.validate_database_listener()?;

        Ok(config)
    }

    /// Get effective UID for a service.
    ///
    /// When privsep is disabled, returns None (don't change user).
    /// When privsep is enabled, returns the service's configured UID.
    pub fn effective_uid(&self, service_key: &str) -> Option<u32> {
        if !self.supervisor.privsep {
            return None;
        }
        let service = self.services.get(service_key)?;
        service.uid
    }

    /// Get effective GID for a service.
    pub fn effective_gid(&self, service_key: &str) -> Option<u32> {
        if !self.supervisor.privsep {
            return None;
        }
        let service = self.services.get(service_key)?;
        service.gid
    }

    /// Get full path to a service binary.
    ///
    /// Returns an absolute path to ensure it works after chdir.
    pub fn binary_path(&self, service_key: &str) -> Option<String> {
        let service = self.services.get(service_key)?;
        let path = format!("{}/{}", self.bin_path, service.binary);

        // Convert relative paths to absolute
        if path.starts_with("./") || !path.starts_with('/') {
            std::env::current_dir()
                .ok()
                .map(|cwd| cwd.join(&path).to_string_lossy().to_string())
        } else {
            Some(path)
        }
    }

    /// Get effective working directory for a service.
    ///
    /// In development mode, returns None (services run from workspace root).
    /// This ensures all relative paths in configuration work correctly.
    /// In production mode, uses the configured workdir if set.
    pub fn effective_workdir(&self, service_key: &str) -> Option<String> {
        let service = self.services.get(service_key)?;

        // Use explicit workdir if configured (production)
        if let Some(ref workdir) = service.workdir {
            return Some(workdir.clone());
        }

        // In development mode, don't change working directory
        // All services run from workspace root where config paths are relative to
        None
    }

    /// Build service-specific environment variables to inject at spawn time.
    ///
    /// Returns key-value pairs that `spawn_child` will set in the child process.
    /// The child is responsible for reading and immediately removing them.
    pub fn service_env_vars(&self, service_key: &str) -> Vec<(String, String)> {
        let mut vars = Vec::new();
        match service_key {
            "access" => {
                vars.push((
                    "VAUBAN_ACCESS_MODEL_PATH".to_string(),
                    self.access.model_path.clone(),
                ));
                vars.push((
                    "VAUBAN_ACCESS_POLICY_PATH".to_string(),
                    self.access.policy_path.clone(),
                ));
                vars.push((
                    "VAUBAN_DATABASE_URL".to_string(),
                    self.database.url.to_string(),
                ));
                vars.push((
                    "MCP_SESSION_TTL_SECONDS".to_string(),
                    clamp_mcp_ttl_secs(self.mcp.session_ttl_seconds).to_string(),
                )); // Opening window of an SFTP mandate. Always set, so
                // vauban-access never guesses from an absent variable.
                vars.push((
                    shared::sftp_mandate::env::MAX_MANDATE_MINUTES.to_string(),
                    self.ssh.sftp.max_mandate_minutes.to_string(),
                ));
                // Opening window of a SQL mandate, set the same way, and
                // the two quotas: transports a mandate may hold open,
                // and SQL connections a transport may carry.
                // vauban-access writes the transport rows and the
                // session rows, so it is the one that counts them.
                vars.push((
                    shared::db_mandate::env::MAX_MANDATE_MINUTES.to_string(),
                    self.ssh.database.max_mandate_minutes.to_string(),
                ));
                vars.push((
                    shared::db_mandate::env::MAX_TRANSPORTS_PER_MANDATE.to_string(),
                    self.ssh.database.max_transports_per_mandate.to_string(),
                ));
                vars.push((
                    shared::db_mandate::env::MAX_CHANNELS_PER_TRANSPORT.to_string(),
                    self.ssh.database.max_channels_per_transport.to_string(),
                ));
            }
            "proxy_db" => {
                // The descriptors (listener, host key, CA bundle) are
                // added by the spawn sites, which hold them.
                vars.push((
                    "VAUBAN_RECORDING_ENABLED".to_string(),
                    self.recording.database_recording_enabled().to_string(),
                ));
                vars.push((
                    shared::db_mandate::env::MAX_TRANSPORTS_PER_MANDATE.to_string(),
                    self.ssh.database.max_transports_per_mandate.to_string(),
                ));
                vars.push((
                    shared::db_mandate::env::MAX_CHANNELS_PER_TRANSPORT.to_string(),
                    self.ssh.database.max_channels_per_transport.to_string(),
                ));
                vars.push((
                    shared::db_mandate::env::TRANSPORT_IDLE_MINUTES.to_string(),
                    self.ssh.database.transport_idle_minutes.to_string(),
                ));
                // Whether an operator CA bundle is configured. The
                // descriptor comes apart; this says it must be there.
                vars.push((
                    shared::db_mandate::env::CA_BUNDLE_EXPECTED.to_string(),
                    (!self.ssh.database.ca_cert_file.is_empty()).to_string(),
                ));
            }
            "proxy_rdp" => {
                vars.push((
                    "VAUBAN_RDP_VIDEO_BITRATE_BPS".to_string(),
                    self.rdp.video_bitrate_bps.to_string(),
                ));
                // Kerberos ambient-configuration isolation: `sspi` (inside
                // the RDP proxy) reads `KRB5_CONFIG`, else /etc/krb5.conf,
                // and applies its `[domain_realm]` / `[realms]` sections.
                // Pin it to an always-empty file so the realm and the KDC
                // only ever come from the asset and from `[auth.kerberos]`.
                vars.push((
                    shared::kerberos::KRB5_CONFIG_ENV.to_string(),
                    shared::kerberos::KRB5_CONFIG_ISOLATED.to_string(),
                ));
                // NTLM policy, enforced by the proxy at session open even
                // if vauban-web is compromised. Always set, so the proxy
                // never has to guess a default from an absent variable.
                vars.push((
                    shared::messages::NtlmPolicy::ENV.to_string(),
                    self.rdp.ntlm_policy.as_str().to_string(),
                ));
                // Outbound identity of Remote Credential Guard sessions.
                // The proxy is the one that answers the target, so it is
                // the one that holds the policy. Always set, for the same
                // reason as the NTLM policy.
                vars.push((
                    shared::messages::RemoteGuardOutboundIdentity::ENV.to_string(),
                    self.rdp.remote_guard_outbound_identity.as_str().to_string(),
                ));
                let rdp_recording = self.recording.rdp_recording_enabled();
                vars.push((
                    "VAUBAN_RECORDING_ENABLED".to_string(),
                    rdp_recording.to_string(),
                ));
                // Video encoding (`[rdp] video_encoding`). Always set, so
                // the proxy never has to guess a default from an absent
                // variable.
                vars.push((
                    shared::messages::RdpVideoEncoding::ENV.to_string(),
                    self.rdp.video_encoding.as_str().to_string(),
                ));
                // Target-side compression (`[rdp] target_compression`).
                // Always set, for the same reason.
                vars.push((
                    shared::messages::RdpTargetCompression::ENV.to_string(),
                    self.rdp.target_compression.as_str().to_string(),
                ));
            }
            "proxy_ssh" => {
                let ssh_recording = self.recording.ssh_recording_enabled();
                vars.push((
                    "VAUBAN_RECORDING_ENABLED".to_string(),
                    ssh_recording.to_string(),
                )); // SFTP listener: only when enabled. The two descriptors
                // are added by the spawn sites, which hold them.
                if self.ssh.sftp.enabled {
                    vars.push((
                        shared::sftp_mandate::env::MAX_CONNECTIONS_PER_MANDATE.to_string(),
                        self.ssh.sftp.max_connections_per_mandate.to_string(),
                    ));
                }
            }
            "auth" => {
                vars.push((
                    "VAUBAN_ARGON2_MEMORY_KB".to_string(),
                    self.auth.argon2_memory_kb.to_string(),
                ));
                vars.push((
                    "VAUBAN_ARGON2_ITERATIONS".to_string(),
                    self.auth.argon2_iterations.to_string(),
                ));
                vars.push((
                    "VAUBAN_ARGON2_PARALLELISM".to_string(),
                    self.auth.argon2_parallelism.to_string(),
                ));
                // Tells vauban-auth whether to wait for an AuthLdapProvision
                // message (and trust anchor) before sealing its sandbox. When
                // false, auth skips the pre-seal wait entirely (no startup
                // delay). The actual url/CA/dn_template are delivered via IPC,
                // never as env vars (the CA could be large; the password is
                // never shipped).
                vars.push((
                    "VAUBAN_LDAP_ENABLED".to_string(),
                    self.auth.ldaps.enabled.to_string(),
                ));
            }
            "audit" => {
                vars.push((
                    "VAUBAN_RECORDING_ENABLED".to_string(),
                    self.recording.audit_enabled().to_string(),
                ));
                vars.push((
                    "VAUBAN_RECORDING_STORAGE_PATH".to_string(),
                    self.recording.storage_path.clone(),
                ));
                vars.push((
                    "VAUBAN_RECORDING_FSYNC_INTERVAL_MS".to_string(),
                    self.recording.fsync_interval_ms.to_string(),
                ));
                // WORM signing: if the operator has provisioned a sealed audit
                // signing key (`vauban-vault seal-audit-key`), hand its
                // ciphertext to audit so it can unseal via VaultDecrypt{audit}
                // and Ed25519-seal the WORM log. Absent ciphertext means
                // audit will refuse to start (fail-closed PAM posture).
                // The path honours the optional `[audit] signing_key_path`
                // override and otherwise derives from `[audit] log_path` --
                // never a hard-coded absolute.
                let sealed_path = self.audit.signing_key_path();
                if let Ok(ciphertext) = std::fs::read_to_string(&sealed_path) {
                    let ciphertext = ciphertext.trim().to_string();
                    if !ciphertext.is_empty() {
                        vars.push(("VAUBAN_AUDIT_SIGNING_KEY_SEALED".to_string(), ciphertext));
                    }
                }
            }
            "proxy_iacs" => {
                let iacs_recording = self.recording.iacs_recording_enabled();
                vars.push((
                    "VAUBAN_RECORDING_ENABLED".to_string(),
                    iacs_recording.to_string(),
                ));
                vars.push((
                    "VAUBAN_IACS_MAX_CHANNELS_PER_SESSION".to_string(),
                    self.industrial
                        .iacs_tunnel
                        .max_concurrent_channels_per_session
                        .to_string(),
                ));
                // Global client IP ACL: the IACS sshd accept loop gates
                // peers with the same shared matcher as vauban-web. The
                // ranges were validated fail-closed at supervisor boot.
                vars.push((
                    "VAUBAN_CLIENT_ACL_NETWORKS".to_string(),
                    self.security.client_acl_env_value(),
                ));
            }
            "mailer" => {
                vars.push((
                    "VAUBAN_DATABASE_URL".to_string(),
                    self.database.url.to_string(),
                ));
            }
            "proxy_mcp" => {
                // The root the recording leases resolve under, the same
                // value audit receives. The leaf opens nothing there: it
                // only names this root in its logs, instead of the
                // relative default "recordings".
                vars.push((
                    "VAUBAN_RECORDING_STORAGE_PATH".to_string(),
                    self.recording.storage_path.clone(),
                ));
                vars.push((
                    "VAUBAN_MCP_REQUIRE_SEAL".to_string(),
                    self.mcp.require_seal.to_string(),
                ));
                vars.push((
                    "VAUBAN_MCP_RELAY_MAX_INFLIGHT".to_string(),
                    self.mcp.relay_max_inflight.to_string(),
                ));
                vars.push((
                    "VAUBAN_MCP_MAX_TUNNELS".to_string(),
                    self.mcp.max_tunnels.to_string(),
                ));
                vars.push((
                    "VAUBAN_MCP_MAX_TUNNELS_PER_IP".to_string(),
                    self.mcp.max_tunnels_per_ip.to_string(),
                ));
                vars.push((
                    "VAUBAN_MCP_RELAY_TIMEOUT_SECS".to_string(),
                    leaf_relay_timeout_secs(self.mcp.relay_timeout_seconds).to_string(),
                ));
                vars.push((
                    "VAUBAN_MCP_TUNNEL_IDLE_SECS".to_string(),
                    self.mcp.tunnel_idle_seconds.to_string(),
                ));
                vars.push((
                    "VAUBAN_MCP_TUNNEL_MAX_SECS".to_string(),
                    self.mcp.tunnel_max_seconds.to_string(),
                ));
                vars.push((
                    "VAUBAN_MCP_MAX_RECORDING_BYTES".to_string(),
                    self.mcp.max_recording_bytes.to_string(),
                ));
                vars.push((
                    "SESSION_TTL_SECONDS".to_string(),
                    clamp_mcp_ttl_secs(self.mcp.session_ttl_seconds).to_string(),
                ));
                vars.push((
                    "HITL_PENDING_TTL_SECONDS".to_string(),
                    clamp_mcp_ttl_secs(self.mcp.hitl_pending_ttl_seconds).to_string(),
                ));
            }
            _ => {}
        }
        vars
    }

    /// Get ordered list of services for startup.
    ///
    /// Returns service keys in dependency order.
    pub fn startup_order(&self) -> Vec<&str> {
        // Fixed startup order based on dependencies
        vec![
            "audit",      // No dependencies
            "vault",      // No dependencies
            "access",     // No dependencies
            "auth",       // Depends on access, vault
            "proxy_ssh",  // Depends on access, vault, audit
            "proxy_rdp",  // Depends on access, vault, audit
            "proxy_iacs", // Depends on access, audit (no vault: no target credentials)
            "proxy_mcp",  // Depends on access, vault, audit
            "proxy_db",   // Depends on access, vault, audit
            "web",        // Depends on auth, access, audit
            "mailer",     // Sealed leaf: outbox drain + SMTP (no TOPOLOGY peers)
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_bind_addr_is_obsolete_and_require_seal_defaults_on() {
        let stale: McpConfig =
            toml::from_str("bind_addr = \"10.9.8.7:19443\"\nenabled = true\n").expect("mcp table");
        assert!(stale.reject_obsolete().is_err());
        let fresh: McpConfig = toml::from_str("enabled = true\n").expect("mcp table");
        assert!(fresh.reject_obsolete().is_ok());
        assert!(fresh.require_seal);
        assert!(McpConfig::default().bind_addr.is_none());
        assert!(McpConfig::default().require_seal);
    }

    #[test]
    fn mcp_limits_are_validated() {
        let ok = McpConfig::default();
        assert!(ok.reject_obsolete().is_ok());
        for bad in [
            McpConfig {
                relay_timeout_seconds: MIN_RELAY_TIMEOUT_SECONDS - 1,
                ..McpConfig::default()
            },
            McpConfig {
                tunnel_idle_seconds: 0,
                ..McpConfig::default()
            },
            McpConfig {
                tunnel_max_seconds: ok.tunnel_idle_seconds - 1,
                ..McpConfig::default()
            },
            McpConfig {
                max_recording_bytes: 1024,
                ..McpConfig::default()
            },
            McpConfig {
                max_recording_bytes: u64::MAX,
                ..McpConfig::default()
            },
            McpConfig {
                max_tunnels_per_ip: 0,
                ..McpConfig::default()
            },
            McpConfig {
                max_tunnels_per_ip: ok.max_tunnels + 1,
                ..McpConfig::default()
            },
        ] {
            assert!(bad.reject_obsolete().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn leaf_relay_timeout_is_below_the_web_timeout() {
        assert_eq!(leaf_relay_timeout_secs(120), 90);
        assert_eq!(leaf_relay_timeout_secs(40), 10);
        assert_eq!(leaf_relay_timeout_secs(5), 10);
        for web in MIN_RELAY_TIMEOUT_SECONDS..=600 {
            let leaf = leaf_relay_timeout_secs(web);
            assert!(leaf < web && leaf >= 10, "web {web} leaf {leaf}");
        }
    }

    proptest::proptest! {
        #[test]
        fn leaf_timeout_always_gives_up_first(web in MIN_RELAY_TIMEOUT_SECONDS..u64::MAX / 2) {
            let leaf = leaf_relay_timeout_secs(web);
            proptest::prop_assert!(leaf < web);
            proptest::prop_assert!(leaf >= 10);
            proptest::prop_assert!(web - leaf >= 30 || leaf == 10);
        }
    }

    fn proxy_mcp_keys(cfg: &SupervisorConfig) -> Vec<(String, String)> {
        cfg.service_env_vars("proxy_mcp")
            .into_iter()
            .filter(|(k, _)| k.starts_with("VAUBAN_MCP_"))
            .collect()
    }

    /// Every `VAUBAN_MCP_*` the supervisor emits for the leaf is read by
    /// the leaf, and every `VAUBAN_MCP_*` the leaf reads is emitted.
    #[test]
    fn proxy_mcp_env_has_no_drift_with_the_leaf() {
        let cfg = test_config();
        let emitted: std::collections::BTreeSet<String> =
            proxy_mcp_keys(&cfg).into_iter().map(|(k, _)| k).collect();
        let leaf_dir =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../vauban-proxy-mcp/src");
        let mut leaf_src = String::new();
        for entry in std::fs::read_dir(&leaf_dir).expect("leaf src") {
            let path = entry.expect("entry").path();
            if path.extension().is_some_and(|e| e == "rs") {
                leaf_src.push_str(&std::fs::read_to_string(&path).expect("read"));
            }
        }
        let mut read = std::collections::BTreeSet::new();
        let mut rest = leaf_src.as_str();
        while let Some(i) = rest.find("\"VAUBAN_MCP_") {
            let tail = &rest[i + 1..];
            let end = tail.find('"').unwrap_or(tail.len());
            let key = &tail[..end];
            if key.len() > "VAUBAN_MCP_".len()
                && key
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
            {
                read.insert(key.to_string());
            }
            rest = &tail[end..];
        }
        for key in &emitted {
            assert!(
                read.contains(key),
                "{key} is emitted but never read by the leaf"
            );
        }
        for key in &read {
            assert!(
                emitted.contains(key) || LEAF_ONLY_MCP_ENV.contains(&key.as_str()),
                "{key} is read by the leaf but never emitted by the supervisor"
            );
        }
    }

    /// Leaf keys an operator sets by hand in a lab, never emitted.
    const LEAF_ONLY_MCP_ENV: &[&str] = &[];

    #[test]
    fn battle_proxy_mcp_env_is_deterministic_across_threads() {
        let cfg = std::sync::Arc::new(test_config());
        let expected = proxy_mcp_keys(&cfg);
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
        let joins: Vec<_> = (0..8)
            .map(|_| {
                let cfg = std::sync::Arc::clone(&cfg);
                let barrier = std::sync::Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    proxy_mcp_keys(&cfg)
                })
            })
            .collect();
        for join in joins {
            assert_eq!(join.join().expect("thread"), expected);
        }
        let timeout = expected
            .iter()
            .find(|(k, _)| k == "VAUBAN_MCP_RELAY_TIMEOUT_SECS")
            .map(|(_, v)| v.clone());
        assert_eq!(
            timeout,
            Some(leaf_relay_timeout_secs(cfg.mcp.relay_timeout_seconds).to_string())
        );
    }

    // ==================== Test Helpers ====================

    /// Get the path to the workspace root config/ directory for tests.
    fn test_config_dir() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("Failed to get workspace root")
            .join("config")
    }

    /// Load development configuration from the real config files for tests.
    fn test_config() -> SupervisorConfig {
        let config_dir = test_config_dir();
        SupervisorConfig::load_from_dir_with_env(&config_dir, Environment::Development).expect(
            "Failed to load config from config/ directory. Ensure config/default.toml exists.",
        )
    }

    /// `default.toml` only -- no `development.toml` overlay.
    fn load_default_toml_only() -> SupervisorConfig {
        let path = test_config_dir().join("default.toml");
        let contents = std::fs::read_to_string(&path).expect("config/default.toml must exist");
        config::Config::builder()
            .add_source(config::File::from_str(&contents, config::FileFormat::Toml))
            .build()
            .expect("build default.toml")
            .try_deserialize()
            .expect("deserialize default.toml")
    }

    // ==================== Development Config Tests ====================

    #[test]
    fn test_development_config() {
        let config = test_config();

        assert!(config.environment.is_development());
        assert!(!config.supervisor.privsep);
        // Ten services that start, and `proxy_db`, declared for the
        // SQL listener and started by nothing yet.
        assert_eq!(config.services.len(), 11);
    }

    #[test]
    fn test_development_bin_path() {
        let config = test_config();
        assert_eq!(config.bin_path, "./target/debug");
    }

    #[test]
    fn test_development_log_level() {
        let config = test_config();
        assert_eq!(config.logging.level, "debug");
    }

    #[test]
    fn test_development_watchdog_config() {
        let config = test_config();
        assert_eq!(config.supervisor.heartbeat_interval_secs, 5);
        assert_eq!(config.supervisor.heartbeat_timeout_secs, 2);
        assert_eq!(config.supervisor.max_missed_heartbeats, 3);
        assert_eq!(config.supervisor.max_respawns_per_hour, 10);
        assert_eq!(config.supervisor.drain_timeout_secs, 30);
    }

    #[test]
    fn test_development_all_services_present() {
        let config = test_config();

        assert!(config.services.contains_key("audit"));
        assert!(config.services.contains_key("vault"));
        assert!(config.services.contains_key("access"));
        assert!(config.services.contains_key("auth"));
        assert!(config.services.contains_key("proxy_ssh"));
        assert!(config.services.contains_key("proxy_rdp"));
        assert!(config.services.contains_key("proxy_iacs"));
        assert!(config.services.contains_key("web"));
        assert!(config.services.contains_key("mailer"));
    }

    // ==================== Effective UID/GID Tests ====================

    #[test]
    fn test_effective_uid_development() {
        let config = test_config();

        // In development, effective_uid should return None (don't change)
        assert_eq!(config.effective_uid("audit"), None);
        assert_eq!(config.effective_uid("web"), None);
    }

    #[test]
    fn test_effective_gid_development() {
        let config = test_config();

        // In development, effective_gid should return None (don't change)
        assert_eq!(config.effective_gid("audit"), None);
        assert_eq!(config.effective_gid("web"), None);
    }

    #[test]
    fn test_effective_uid_unknown_service() {
        let config = test_config();

        // Unknown service should return None
        assert_eq!(config.effective_uid("unknown"), None);
    }

    #[test]
    fn test_effective_gid_unknown_service() {
        let config = test_config();

        // Unknown service should return None
        assert_eq!(config.effective_gid("unknown"), None);
    }

    // ==================== Binary Path Tests ====================

    #[test]
    fn test_binary_path() {
        let config = test_config();

        // binary_path returns an absolute path
        let path = config.binary_path("audit");
        assert!(path.is_some());
        let path = path.unwrap();
        assert!(
            path.ends_with("target/debug/vauban-audit"),
            "path was: {}",
            path
        );
    }

    #[test]
    fn test_binary_path_all_services() {
        let config = test_config();

        let services = [
            "audit",
            "vault",
            "access",
            "auth",
            "proxy_ssh",
            "proxy_rdp",
            "proxy_iacs",
            "web",
        ];
        for service in services {
            let path = config.binary_path(service);
            assert!(path.is_some(), "binary_path for {} should be Some", service);
            let path = path.unwrap();
            assert!(
                path.contains("target/debug/vauban-"),
                "path {} should contain 'target/debug/vauban-'",
                path
            );
        }
    }

    #[test]
    fn test_binary_path_unknown_service() {
        let config = test_config();

        let path = config.binary_path("nonexistent");
        assert!(path.is_none());
    }

    // ==================== Effective Workdir Tests ====================

    #[test]
    fn test_effective_workdir_development() {
        let config = test_config();

        // In development, workdir should be None (run from workspace root)
        // This ensures all relative paths in configuration work correctly
        let workdir = config.effective_workdir("audit");
        assert!(workdir.is_none(), "Development workdir should be None");
    }

    #[test]
    fn test_effective_workdir_all_services_development() {
        let config = test_config();

        let services = [
            "audit",
            "vault",
            "access",
            "auth",
            "proxy_ssh",
            "proxy_rdp",
            "proxy_iacs",
            "web",
        ];

        for key in services {
            let workdir = config.effective_workdir(key);
            assert!(
                workdir.is_none(),
                "Development workdir for {} should be None to run from workspace root",
                key
            );
        }
    }

    #[test]
    fn test_effective_workdir_unknown_service() {
        let config = test_config();

        let workdir = config.effective_workdir("nonexistent");
        assert!(workdir.is_none());
    }

    /// Regression test: ensure development workdir is None so relative paths work.
    ///
    /// When services run from workspace root, relative paths like "vauban-web/certs/..."
    /// resolve correctly. If workdir were set to "vauban-web", the path would become
    /// "vauban-web/vauban-web/certs/..." which is incorrect.
    #[test]
    fn test_development_workdir_none_prevents_path_doubling() {
        let config = test_config();

        // Critical: web service must NOT have a workdir in development
        // Otherwise paths like "vauban-web/certs/..." would fail
        let web_workdir = config.effective_workdir("web");
        assert!(
            web_workdir.is_none(),
            "Web service workdir must be None in development to prevent path doubling. \
             If workdir is 'vauban-web', then paths like 'vauban-web/certs/...' in config \
             would resolve to 'vauban-web/vauban-web/certs/...' which doesn't exist."
        );
    }

    // ==================== Startup Order Tests ====================

    #[test]
    fn test_startup_order() {
        let config = test_config();
        let order = config.startup_order();

        assert_eq!(order.len(), 11);
        assert_eq!(order[0], "audit");
        assert_eq!(order[8], "proxy_db");
        assert_eq!(order[9], "web");
        assert_eq!(order[10], "mailer");
    }

    #[test]
    fn test_startup_order_dependencies() {
        let config = test_config();
        let order = config.startup_order();

        // Verify dependency order
        let audit_pos = order.iter().position(|&s| s == "audit").unwrap();
        let vault_pos = order.iter().position(|&s| s == "vault").unwrap();
        let access_pos = order.iter().position(|&s| s == "access").unwrap();
        let auth_pos = order.iter().position(|&s| s == "auth").unwrap();
        let web_pos = order.iter().position(|&s| s == "web").unwrap();

        // Auth depends on access and vault, so should start after them
        assert!(auth_pos > access_pos);
        assert!(auth_pos > vault_pos);

        // Web depends on auth, access, audit
        assert!(web_pos > auth_pos);
        assert!(web_pos > access_pos);
        assert!(web_pos > audit_pos);

        // Mailer is a sealed leaf: start after web (outbox writers ready)
        let mailer_pos = order.iter().position(|&s| s == "mailer").unwrap();
        assert!(mailer_pos > web_pos);
    }

    // ==================== Environment Tests ====================

    #[test]
    fn test_environment_is_development() {
        assert!(Environment::Development.is_development());
        assert!(!Environment::Development.is_production());
    }

    #[test]
    fn test_environment_is_production() {
        assert!(Environment::Production.is_production());
        assert!(!Environment::Production.is_development());
    }

    // ==================== ServiceConfig Tests ====================

    #[test]
    fn test_service_config_name() {
        let config = test_config();

        let audit = config.services.get("audit").unwrap();
        assert_eq!(audit.name, "vauban-audit");
        assert_eq!(audit.binary, "vauban-audit");
    }

    #[test]
    fn test_service_config_no_uid_gid_in_development() {
        let config = test_config();

        for service in config.services.values() {
            assert!(service.uid.is_none());
            assert!(service.gid.is_none());
        }
    }

    // ==================== Load Config Tests ====================

    #[test]
    fn test_load_from_config_dir() {
        let config_dir = test_config_dir();
        let config =
            SupervisorConfig::load_from_dir_with_env(&config_dir, Environment::Development);
        assert!(config.is_ok(), "Failed to load config: {:?}", config.err());
        let config = config.unwrap();
        assert!(config.environment.is_development());
    }

    #[test]
    fn test_load_nonexistent_file() {
        let result = SupervisorConfig::load("/nonexistent/path/config.toml");
        assert!(result.is_err());
    }

    // ==================== RDP Config Tests ====================

    #[test]
    fn test_access_config_default() {
        let access = AccessConfig::default();
        assert_eq!(access.model_path, "config/access/model.conf");
        assert_eq!(access.policy_path, "config/access/default_policy.csv");
    }

    #[test]
    fn test_access_config_loaded_from_toml() {
        let config = test_config();
        assert_eq!(config.access.model_path, "config/access/model.conf");
        assert_eq!(
            config.access.policy_path,
            "config/access/default_policy.csv"
        );
    }

    #[test]
    fn test_rdp_config_default() {
        let rdp = RdpProxyConfig::default();
        assert_eq!(rdp.video_bitrate_bps, 5_000_000);
    }

    #[test]
    fn test_rdp_video_encoding_default_and_values() {
        use shared::messages::RdpVideoEncoding as Enc;
        assert_eq!(RdpProxyConfig::default().video_encoding, Enc::Avc420);
        let parsed: RdpProxyConfig = toml::from_str("").expect("empty");
        assert_eq!(parsed.video_encoding, Enc::Avc420);
        let parsed: RdpProxyConfig = toml::from_str("video_encoding = \"avc420\"").expect("avc420");
        assert_eq!(parsed.video_encoding, Enc::Avc420);
        let parsed: RdpProxyConfig = toml::from_str("video_encoding = \"avc444\"").expect("avc444");
        assert_eq!(parsed.video_encoding, Enc::Avc444);
    }

    #[test]
    fn test_rdp_target_compression_values() {
        use shared::messages::RdpTargetCompression as Tc;
        assert_eq!(RdpProxyConfig::default().target_compression, Tc::Lossy);
        let parsed: RdpProxyConfig = toml::from_str("").expect("empty");
        assert_eq!(parsed.target_compression, Tc::Lossy);
        let parsed: RdpProxyConfig =
            toml::from_str("target_compression = \"lossless\"").expect("lossless");
        assert_eq!(parsed.target_compression, Tc::Lossless);
        for bad in [
            "target_compression = \"Lossless\"",
            "target_compression = \"none\"",
            "target_compression = \"\"",
            "target_compression = false",
        ] {
            assert!(
                toml::from_str::<RdpProxyConfig>(bad).is_err(),
                "must be rejected: {bad}"
            );
        }
        for tc in Tc::ALL {
            let mut config = test_config();
            config.rdp.target_compression = tc;
            let vars = config.service_env_vars("proxy_rdp");
            let found: Vec<_> = vars.iter().filter(|(k, _)| k == Tc::ENV).collect();
            assert_eq!(found.len(), 1);
            assert_eq!(Tc::from_env_value(Some(&found[0].1)), Ok(tc));
        }
        assert!(Tc::from_env_value(None).is_err());
    }

    #[test]
    fn test_rdp_video_encoding_rejects_anything_else() {
        for bad in [
            "video_encoding = \"AVC444\"",
            "video_encoding = \"avc444 \"",
            "video_encoding = \"444\"",
            "video_encoding = \"\"",
            "video_encoding = true",
            "video_encoding = 444",
        ] {
            assert!(
                toml::from_str::<RdpProxyConfig>(bad).is_err(),
                "must be rejected: {bad}"
            );
        }
    }

    #[test]
    fn test_rdp_video_encoding_handed_to_the_proxy() {
        use shared::messages::RdpVideoEncoding as Enc;
        for enc in Enc::ALL {
            let mut config = test_config();
            config.rdp.video_encoding = enc;
            let vars = config.service_env_vars("proxy_rdp");
            let found: Vec<_> = vars.iter().filter(|(k, _)| k == Enc::ENV).collect();
            assert_eq!(found.len(), 1, "exactly one {}", Enc::ENV);
            assert_eq!(found[0].1, enc.as_str());
            assert_eq!(Enc::from_env_value(Some(&found[0].1)), Ok(enc));
        }
        assert!(Enc::from_env_value(None).is_err());
        assert!(Enc::from_env_value(Some("Avc444")).is_err());
    }

    #[test]
    fn test_rdp_config_loaded_from_toml() {
        let config = test_config();
        assert_eq!(config.rdp.video_bitrate_bps, 5_000_000);
    }

    // ==================== Service Env Vars Tests ====================

    #[test]
    fn test_service_env_vars_proxy_rdp() {
        let config = test_config();
        let vars = config.service_env_vars("proxy_rdp");
        assert_eq!(vars.len(), 7);
        assert_eq!(vars[0].0, "VAUBAN_RDP_VIDEO_BITRATE_BPS");
        assert_eq!(vars[0].1, "5000000");
        assert_eq!(vars[1].0, "KRB5_CONFIG");
        assert_eq!(vars[1].1, "/dev/null");
        assert_eq!(vars[2].0, "VAUBAN_RDP_NTLM_POLICY");
        assert_eq!(vars[2].1, "allow");
        assert_eq!(vars[3].0, "VAUBAN_RDP_REMOTE_GUARD_OUTBOUND_IDENTITY");
        assert_eq!(vars[3].1, "deny");
        assert_eq!(vars[4].0, "VAUBAN_RECORDING_ENABLED");
        assert_eq!(vars[4].1, "true");
        assert_eq!(vars[5].0, "VAUBAN_RDP_VIDEO_ENCODING");
        assert_eq!(vars[5].1, "avc420");
        assert_eq!(vars[6].0, "VAUBAN_RDP_TARGET_COMPRESSION");
        assert_eq!(vars[6].1, "lossy");
    }

    /// The policy reaches the RDP proxy as its canonical string, which
    /// the proxy's reader accepts; no other service receives it.
    #[test]
    fn test_ntlm_policy_is_handed_to_proxy_rdp_only() {
        use shared::messages::NtlmPolicy;
        for policy in NtlmPolicy::ALL {
            let mut config = test_config();
            config.rdp.ntlm_policy = policy;
            let vars = config.service_env_vars("proxy_rdp");
            let value = vars
                .iter()
                .find(|(name, _)| name == NtlmPolicy::ENV)
                .map(|(_, value)| value.as_str());
            assert_eq!(NtlmPolicy::from_env_value(value), Ok(policy));
            assert!(value.is_some(), "the variable is always set");
            for service in ["web", "access", "auth", "audit", "proxy_ssh", "vault"] {
                assert!(
                    config
                        .service_env_vars(service)
                        .iter()
                        .all(|(name, _)| name != NtlmPolicy::ENV),
                    "{service} must not receive the NTLM policy"
                );
            }
        }
    }

    #[test]
    fn test_ntlm_policy_defaults_to_allow() {
        use shared::messages::NtlmPolicy;
        assert_eq!(RdpProxyConfig::default().ntlm_policy, NtlmPolicy::Allow);
        let parsed: RdpProxyConfig = toml::from_str("").expect("empty [rdp]");
        assert_eq!(parsed.ntlm_policy, NtlmPolicy::Allow);
        let parsed: RdpProxyConfig = toml::from_str("ntlm_policy = \"deny\"").expect("deny");
        assert_eq!(parsed.ntlm_policy, NtlmPolicy::Deny);
        // The shipped default file does not turn NTLM off.
        assert_eq!(load_default_toml_only().rdp.ntlm_policy, NtlmPolicy::Allow);
    }

    /// The Remote Credential Guard policy reaches the RDP proxy as its
    /// canonical string, which the proxy's reader accepts; no other
    /// service receives it.
    #[test]
    fn test_remote_guard_policy_is_handed_to_proxy_rdp_only() {
        use shared::messages::RemoteGuardOutboundIdentity as Policy;
        for policy in Policy::ALL {
            let mut config = test_config();
            config.rdp.remote_guard_outbound_identity = policy;
            let vars = config.service_env_vars("proxy_rdp");
            let values: Vec<&str> = vars
                .iter()
                .filter(|(name, _)| name == Policy::ENV)
                .map(|(_, value)| value.as_str())
                .collect();
            assert_eq!(values.len(), 1, "the variable is set, and set once");
            assert_eq!(Policy::from_env_value(values.first().copied()), Ok(policy));
            for service in [
                "web",
                "access",
                "auth",
                "audit",
                "proxy_ssh",
                "vault",
                "proxy_iacs",
                "proxy_mcp",
                "mailer",
            ] {
                assert!(
                    config
                        .service_env_vars(service)
                        .iter()
                        .all(|(name, _)| name != Policy::ENV),
                    "{service} must not receive the Remote Credential Guard policy"
                );
            }
        }
    }

    #[test]
    fn test_remote_guard_policy_defaults_to_deny() {
        use shared::messages::RemoteGuardOutboundIdentity as Policy;
        assert_eq!(
            RdpProxyConfig::default().remote_guard_outbound_identity,
            Policy::Deny
        );
        let parsed: RdpProxyConfig = toml::from_str("").expect("empty [rdp]");
        assert_eq!(parsed.remote_guard_outbound_identity, Policy::Deny);
        let parsed: RdpProxyConfig =
            toml::from_str("remote_guard_outbound_identity = \"allow\"").expect("allow");
        assert_eq!(parsed.remote_guard_outbound_identity, Policy::Allow);
        let parsed: RdpProxyConfig =
            toml::from_str("remote_guard_outbound_identity = \"deny\"").expect("deny");
        assert_eq!(parsed.remote_guard_outbound_identity, Policy::Deny);
        // The shipped default file grants nothing.
        assert_eq!(
            load_default_toml_only().rdp.remote_guard_outbound_identity,
            Policy::Deny
        );
        // The two policies of [rdp] are independent keys.
        let parsed: RdpProxyConfig =
            toml::from_str("ntlm_policy = \"deny\"\nremote_guard_outbound_identity = \"allow\"")
                .expect("both keys");
        assert_eq!(parsed.ntlm_policy, shared::messages::NtlmPolicy::Deny);
        assert_eq!(parsed.remote_guard_outbound_identity, Policy::Allow);
    }

    /// A mistyped policy stops the supervisor at load: it is read neither
    /// as `allow` nor as the `deny` default. `"services"` is planned and
    /// is refused with a message that says so.
    #[test]
    fn attack_mistyped_remote_guard_policy_in_supervisor_config_is_rejected() {
        for bad in [
            "remote_guard_outbound_identity = \"Allow\"",
            "remote_guard_outbound_identity = \"ALLOW\"",
            "remote_guard_outbound_identity = \"allowed\"",
            "remote_guard_outbound_identity = \"allow \"",
            "remote_guard_outbound_identity = \"\"",
            "remote_guard_outbound_identity = \"services\"",
            "remote_guard_outbound_identity = true",
            "remote_guard_outbound_identity = 1",
            "remote_guard_outbound_identity = [\"allow\"]",
        ] {
            assert!(
                toml::from_str::<RdpProxyConfig>(bad).is_err(),
                "{bad} must be refused"
            );
        }
        let error =
            toml::from_str::<RdpProxyConfig>("remote_guard_outbound_identity = \"services\"")
                .expect_err("services is refused")
                .to_string();
        assert!(error.contains("planned and not implemented"), "{error}");
    }

    /// The list of reachable services is a planned key. Setting it today
    /// does not grant anything: the policy stays what its own key says.
    #[test]
    fn attack_allowed_services_key_alone_grants_nothing() {
        use shared::messages::RemoteGuardOutboundIdentity as Policy;
        let parsed = toml::from_str::<RdpProxyConfig>(
            "remote_guard_allowed_services = [\"cifs\", \"ldap\"]",
        );
        if let Ok(parsed) = parsed {
            assert_eq!(parsed.remote_guard_outbound_identity, Policy::Deny);
        }
    }

    /// A mistyped policy stops the supervisor at load: it is never read
    /// as `allow`.
    #[test]
    fn attack_mistyped_ntlm_policy_in_supervisor_config_is_rejected() {
        for bad in [
            "ntlm_policy = \"Deny\"",
            "ntlm_policy = \"denny\"",
            "ntlm_policy = \"\"",
            "ntlm_policy = \"deny \"",
            "ntlm_policy = true",
            "ntlm_policy = 1",
        ] {
            assert!(
                toml::from_str::<RdpProxyConfig>(bad).is_err(),
                "{bad} must be refused"
            );
        }
    }

    /// The environment handed to the RDP proxy, taken alone, satisfies
    /// the isolation predicate the proxy checks before a Kerberos session.
    #[test]
    fn test_proxy_rdp_env_is_isolated_from_ambient_kerberos_config() {
        let config = test_config();
        let vars = config.service_env_vars("proxy_rdp");
        assert!(shared::kerberos::ambient_config_is_isolated(vars));
    }

    /// Only the RDP proxy runs `sspi`: no other service gets the pin.
    #[test]
    fn test_krb5_config_pin_is_scoped_to_proxy_rdp() {
        let config = test_config();
        for service in ["web", "access", "auth", "audit", "proxy_ssh", "vault"] {
            assert!(
                config
                    .service_env_vars(service)
                    .iter()
                    .all(|(name, _)| name != shared::kerberos::KRB5_CONFIG_ENV),
                "{service} must not receive KRB5_CONFIG"
            );
        }
    }

    #[test]
    fn test_service_env_vars_audit() {
        let config = test_config();
        let vars = config.service_env_vars("audit");
        assert_eq!(vars.len(), 3);
        assert_eq!(vars[0].0, "VAUBAN_RECORDING_ENABLED");
        assert_eq!(vars[0].1, "true");
        assert_eq!(vars[1].0, "VAUBAN_RECORDING_STORAGE_PATH");
        assert_eq!(vars[1].1, "recordings");
        assert_eq!(vars[2].0, "VAUBAN_RECORDING_FSYNC_INTERVAL_MS");
        assert_eq!(vars[2].1, "1000");
    }

    #[test]
    fn test_service_env_vars_other_services_empty() {
        let config = test_config();
        for key in ["vault", "web"] {
            let vars = config.service_env_vars(key);
            assert!(
                vars.is_empty(),
                "service_env_vars for {} should be empty, got {:?}",
                key,
                vars
            );
        }
    }

    #[test]
    fn test_service_env_vars_proxy_ssh() {
        // With the SFTP listener off, the proxy receives one variable.
        let config = load_default_toml_only();
        let vars = config.service_env_vars("proxy_ssh");
        assert_eq!(vars.len(), 1);
        assert_eq!(vars[0].0, "VAUBAN_RECORDING_ENABLED");
        assert_eq!(vars[0].1, "true");
        // development.toml turns the listener on: the proxy also learns
        // how many connections one mandate may hold.
        let dev = test_config();
        assert!(dev.ssh.sftp.enabled);
        let vars = dev.service_env_vars("proxy_ssh");
        assert_eq!(vars[0].0, "VAUBAN_RECORDING_ENABLED");
        assert!(
            vars.iter()
                .any(|(k, _)| k == "VAUBAN_SFTP_MAX_CONNECTIONS_PER_MANDATE")
        );
    }

    #[test]
    fn test_service_env_vars_auth() {
        let config = test_config();
        let vars = config.service_env_vars("auth");
        assert_eq!(vars.len(), 4);
        assert_eq!(vars[0].0, "VAUBAN_ARGON2_MEMORY_KB");
        assert_eq!(vars[1].0, "VAUBAN_ARGON2_ITERATIONS");
        assert_eq!(vars[2].0, "VAUBAN_ARGON2_PARALLELISM");
        assert_eq!(vars[3].0, "VAUBAN_LDAP_ENABLED");
        // Disabled by default in dev config.
        assert_eq!(vars[3].1, "false");
    }

    #[test]
    fn test_service_env_vars_proxy_mcp_carries_require_seal() {
        let mut config = test_config();
        config.mcp.require_seal = true;
        let vars = config.service_env_vars("proxy_mcp");
        assert!(
            vars.iter().all(|(k, _)| k != "VAUBAN_MCP_BIND_ADDR"),
            "proxy_mcp must not be told an address to bind"
        );
        let seal = vars
            .iter()
            .find(|(k, _)| k == "VAUBAN_MCP_REQUIRE_SEAL")
            .expect("proxy_mcp must receive VAUBAN_MCP_REQUIRE_SEAL");
        assert_eq!(seal.1, "true");
    }

    #[test]
    fn test_service_env_vars_proxy_iacs_carries_client_acl() {
        let mut config = test_config();
        config.security.allowed_client_networks =
            vec!["10.0.0.0/8".to_string(), "203.0.113.3/32".to_string()];
        let vars = config.service_env_vars("proxy_iacs");
        let acl = vars
            .iter()
            .find(|(k, _)| k == "VAUBAN_CLIENT_ACL_NETWORKS")
            .expect("proxy_iacs env vars must carry VAUBAN_CLIENT_ACL_NETWORKS");
        assert_eq!(acl.1, "10.0.0.0/8,203.0.113.3/32");
    }

    #[test]
    fn test_service_env_vars_proxy_iacs_client_acl_empty_when_disabled() {
        let config = test_config();
        let vars = config.service_env_vars("proxy_iacs");
        let acl = vars
            .iter()
            .find(|(k, _)| k == "VAUBAN_CLIENT_ACL_NETWORKS")
            .expect("the env var must be present even when the ACL is disabled");
        assert_eq!(acl.1, "", "empty ACL must serialise to an empty string");
    }

    #[test]
    fn test_security_config_validate_accepts_valid_cidrs() {
        let sec = SecurityConfig {
            allowed_client_networks: vec![
                "10.0.0.0/8".to_string(),
                "10.20.0.0/28".to_string(),
                "203.0.113.3/32".to_string(),
                "2001:db8::/32".to_string(),
            ],
        };
        assert!(sec.validate().is_ok());
    }

    #[test]
    fn test_security_config_validate_rejects_invalid_cidr_fail_closed() {
        let sec = SecurityConfig {
            allowed_client_networks: vec!["10.0.0.0/8".to_string(), "garbage".to_string()],
        };
        let err = sec.validate().expect_err("invalid CIDR must fail the boot");
        assert!(
            err.to_string().contains("garbage"),
            "error must name the offending entry: {err}"
        );
    }

    #[test]
    fn test_security_config_default_is_disabled() {
        let sec = SecurityConfig::default();
        assert!(sec.allowed_client_networks.is_empty());
        assert!(sec.validate().is_ok());
        assert_eq!(sec.client_acl_env_value(), "");
    }

    // ==================== [ssh.sftp] ====================

    fn sftp_enabled() -> SftpConfig {
        SftpConfig {
            enabled: true,
            bind_addr: "192.0.2.10:2222".to_string(),
            advertised_host: "bastion.contoso.com".to_string(),
            host_key_path: "/var/lib/vauban/sftp_host_ed25519".to_string(),
            max_mandate_minutes: 15,
            max_connections_per_mandate: 2,
        }
    }

    #[test]
    fn sftp_is_disabled_by_default_and_then_unchecked() {
        let sftp = SftpConfig::default();
        assert!(!sftp.enabled);
        assert_eq!(sftp.bind_addr, "");
        assert_eq!(sftp.max_mandate_minutes, 15);
        assert_eq!(sftp.max_connections_per_mandate, 2);
        assert_eq!(sftp.host_key_path, "/var/lib/vauban/sftp_host_ed25519");
        // Empty keys are fine while the listener is off.
        assert!(sftp.validate().is_ok());
        assert!(!SshConfig::default().sftp.enabled);
    }

    #[test]
    fn sftp_section_is_read_from_toml() {
        let ssh: SshConfig = toml::from_str(
            r#"
            [sftp]
            enabled = true
            bind_addr = "192.0.2.10:2222"
            advertised_host = "bastion.contoso.com"
            host_key_path = "/var/lib/vauban/sftp_host_ed25519"
            max_mandate_minutes = 30
            max_connections_per_mandate = 4
            "#,
        )
        .unwrap();
        assert!(ssh.sftp.enabled);
        assert_eq!(ssh.sftp.max_mandate_minutes, 30);
        assert_eq!(ssh.sftp.max_connections_per_mandate, 4);
        assert_eq!(
            ssh.sftp.bind_socket_addr().unwrap().to_string(),
            "192.0.2.10:2222"
        );
    }

    #[test]
    fn sftp_enabled_with_a_bad_value_is_refused() {
        assert!(sftp_enabled().validate().is_ok());
        let cases: Vec<(&str, SftpConfig)> = vec![
            (
                "bind_addr",
                SftpConfig {
                    bind_addr: String::new(),
                    ..sftp_enabled()
                },
            ),
            (
                "bind_addr",
                SftpConfig {
                    bind_addr: "bastion:22".into(),
                    ..sftp_enabled()
                },
            ),
            (
                "bind_addr",
                SftpConfig {
                    bind_addr: "192.0.2.10:0".into(),
                    ..sftp_enabled()
                },
            ),
            (
                "advertised_host",
                SftpConfig {
                    advertised_host: String::new(),
                    ..sftp_enabled()
                },
            ),
            (
                "advertised_host",
                SftpConfig {
                    advertised_host: "a b".into(),
                    ..sftp_enabled()
                },
            ),
            (
                "host_key_path",
                SftpConfig {
                    host_key_path: String::new(),
                    ..sftp_enabled()
                },
            ),
            (
                "max_mandate_minutes",
                SftpConfig {
                    max_mandate_minutes: 0,
                    ..sftp_enabled()
                },
            ),
            (
                "max_mandate_minutes",
                SftpConfig {
                    max_mandate_minutes: 1441,
                    ..sftp_enabled()
                },
            ),
            (
                "max_connections_per_mandate",
                SftpConfig {
                    max_connections_per_mandate: 0,
                    ..sftp_enabled()
                },
            ),
            (
                "max_connections_per_mandate",
                SftpConfig {
                    max_connections_per_mandate: 17,
                    ..sftp_enabled()
                },
            ),
        ];
        for (key, cfg) in cases {
            let err = cfg.validate().expect_err(key).to_string();
            assert!(err.contains(key), "{err}");
        }
    }

    #[test]
    fn sftp_validation_runs_at_both_load_sites() {
        let source = include_str!("config.rs");
        let prod = source.split("#[cfg(test)]").next().unwrap();
        assert_eq!(prod.matches("config.ssh.sftp.validate()?;").count(), 2);
        assert_eq!(
            prod.matches("config.validate_sftp_recording()?;").count(),
            2
        );
    }

    #[test]
    fn sftp_requires_ssh_recording() {
        let mut config = test_config();
        assert!(config.validate_sftp_recording().is_ok(), "listener off");
        config.ssh.sftp = sftp_enabled();
        assert!(config.recording.ssh_recording_enabled());
        assert!(config.validate_sftp_recording().is_ok());
        config.recording.ssh = false;
        let err = config.validate_sftp_recording().unwrap_err().to_string();
        assert!(
            err.contains("[ssh.sftp]") && err.contains("journal"),
            "{err}"
        );
        config.recording.ssh = true;
        config.recording.enabled = false;
        assert!(config.validate_sftp_recording().is_err());
    }

    /// A directory holding copies of the versioned development layers,
    /// plus `local.toml` when `local` is given.
    fn layered_dir(name: &str, local: Option<&str>) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "vauban-supervisor-config-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp config dir");
        for file in ["default.toml", "development.toml", "vauban.conf"] {
            std::fs::copy(test_config_dir().join(file), dir.join(file)).expect("copy layer");
        }
        if let Some(local) = local {
            std::fs::write(dir.join("local.toml"), local).expect("local.toml");
        }
        dir
    }

    const LOCAL_SFTP_ON: &str = "[ssh.sftp]\nenabled = true\nbind_addr = \"127.0.0.1:2222\"\n\
        advertised_host = \"override.example.com\"\nhost_key_path = \"certs/sftp_host_ed25519\"\n";

    /// `local.toml` is the third development layer, as for vauban-web:
    /// a personal override must reach the supervisor too.
    #[test]
    fn local_toml_is_layered_in_development() {
        let dir = layered_dir("local-dev", Some(LOCAL_SFTP_ON));
        let layered =
            SupervisorConfig::load_layers(&dir, Environment::Development, true).expect("load");
        assert_eq!(layered.ssh.sftp.advertised_host, "override.example.com");
        assert_eq!(layered.ssh.sftp.bind_addr, "127.0.0.1:2222");
        // The explicit loader reads the versioned files only.
        let versioned =
            SupervisorConfig::load_from_dir_with_env(&dir, Environment::Development).expect("load");
        assert_eq!(versioned.ssh.sftp.advertised_host, "localhost");
        // Absent, nothing changes.
        let bare = layered_dir("local-absent", None);
        let config =
            SupervisorConfig::load_layers(&bare, Environment::Development, true).expect("load");
        assert_eq!(config.ssh.sftp.advertised_host, "localhost");
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&bare);
    }

    /// Production reads `vauban.conf` alone: a `local.toml` left in the
    /// directory changes nothing.
    #[test]
    fn attack_local_toml_in_production_is_ignored() {
        let dir = layered_dir("local-prod", Some(LOCAL_SFTP_ON));
        let config =
            SupervisorConfig::load_layers(&dir, Environment::Production, true).expect("load");
        assert!(!config.ssh.sftp.enabled);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sftp_env_reaches_the_ssh_proxy_only_when_enabled() {
        // default.toml and vauban.conf ship with the listener off;
        // development.toml turns it on for local trials.
        let mut config = load_default_toml_only();
        assert!(
            !config.ssh.sftp.enabled,
            "shipped configuration keeps SFTP off"
        );
        let vars = config.service_env_vars("proxy_ssh");
        assert!(!vars.iter().any(|(k, _)| k.starts_with("VAUBAN_SFTP_")));

        config.ssh.sftp = SftpConfig {
            max_connections_per_mandate: 3,
            ..sftp_enabled()
        };
        let vars = config.service_env_vars("proxy_ssh");
        assert!(vars.contains(&(
            "VAUBAN_SFTP_MAX_CONNECTIONS_PER_MANDATE".to_string(),
            "3".to_string()
        )));
        // No other service receives an SFTP variable but vauban-access.
        for service in [
            "web",
            "auth",
            "vault",
            "audit",
            "proxy_rdp",
            "proxy_iacs",
            "proxy_mcp",
            "mailer",
        ] {
            let vars = config.service_env_vars(service);
            assert!(
                !vars.iter().any(|(k, _)| k.starts_with("VAUBAN_SFTP_")),
                "{service}"
            );
        }
        config.ssh.sftp.max_mandate_minutes = 45;
        assert!(config.service_env_vars("access").contains(&(
            "VAUBAN_SFTP_MAX_MANDATE_MINUTES".to_string(),
            "45".to_string()
        )));
    }

    // ==================== [ssh.database] ====================

    fn database_enabled() -> DatabaseListenerConfig {
        DatabaseListenerConfig {
            enabled: true,
            bind_addr: "192.0.2.10:2223".to_string(),
            advertised_host: "bastion.contoso.com".to_string(),
            ..DatabaseListenerConfig::default()
        }
    }

    /// `test_config()` with the SQL listener on and nothing else in
    /// its way.
    fn config_with_database() -> SupervisorConfig {
        let mut config = load_default_toml_only();
        config.ssh.sftp.enabled = false;
        config.industrial.enabled = false;
        config.ssh.database = database_enabled();
        config
    }

    #[test]
    fn database_is_disabled_by_default_and_then_unchecked() {
        let db = DatabaseListenerConfig::default();
        assert!(!db.enabled);
        assert_eq!(db.bind_addr, "");
        assert_eq!(db.max_mandate_minutes, 15);
        assert_eq!(db.max_transports_per_mandate, 4);
        assert_eq!(db.max_channels_per_transport, 16);
        assert_eq!(db.transport_idle_minutes, 30);
        assert_eq!(db.ca_cert_file, "");
        assert!(!db.allow_loopback_targets);
        assert_eq!(db.host_key_path, "/var/lib/vauban/database_host_ed25519");
        // Empty keys are fine while the listener is off.
        assert!(db.validate().is_ok());
        assert!(!SshConfig::default().database.enabled);
        // An absent section is a disabled one.
        let ssh: SshConfig = toml::from_str("").expect("empty ssh table");
        assert!(!ssh.database.enabled);
    }

    #[test]
    fn database_section_is_read_from_toml() {
        let ssh: SshConfig = toml::from_str(
            r#"
            [database]
            enabled = true
            bind_addr = "192.0.2.10:2223"
            advertised_host = "bastion.contoso.com"
            host_key_path = "/var/lib/vauban/database_host_ed25519"
            max_mandate_minutes = 30
            max_transports_per_mandate = 2
            max_channels_per_transport = 8
            transport_idle_minutes = 10
            ca_cert_file = "/usr/local/etc/vauban/certs/sql-ca.pem"
            allow_loopback_targets = true
            "#,
        )
        .expect("ssh table");
        let db = &ssh.database;
        assert!(db.enabled);
        assert_eq!(db.max_mandate_minutes, 30);
        assert_eq!(db.max_transports_per_mandate, 2);
        assert_eq!(db.max_channels_per_transport, 8);
        assert_eq!(db.transport_idle_minutes, 10);
        assert_eq!(db.ca_cert_file, "/usr/local/etc/vauban/certs/sql-ca.pem");
        assert!(db.allow_loopback_targets);
        assert_eq!(
            db.bind_socket_addr().unwrap().to_string(),
            "192.0.2.10:2223"
        );
        // The SFTP section next to it is untouched.
        assert!(!ssh.sftp.enabled);
    }

    #[test]
    fn database_enabled_with_a_bad_value_is_refused() {
        assert!(database_enabled().validate().is_ok());
        let cases: Vec<(DatabaseListenerConfig, &str)> = vec![
            (
                DatabaseListenerConfig {
                    bind_addr: String::new(),
                    ..database_enabled()
                },
                "bind_addr",
            ),
            (
                DatabaseListenerConfig {
                    bind_addr: "192.0.2.10:0".to_string(),
                    ..database_enabled()
                },
                "bind_addr",
            ),
            (
                DatabaseListenerConfig {
                    advertised_host: "mysql://bastion".to_string(),
                    ..database_enabled()
                },
                "advertised_host",
            ),
            (
                DatabaseListenerConfig {
                    host_key_path: " ".to_string(),
                    ..database_enabled()
                },
                "host_key_path",
            ),
            (
                DatabaseListenerConfig {
                    max_mandate_minutes: 0,
                    ..database_enabled()
                },
                "max_mandate_minutes",
            ),
            (
                DatabaseListenerConfig {
                    max_mandate_minutes: 1441,
                    ..database_enabled()
                },
                "max_mandate_minutes",
            ),
            (
                DatabaseListenerConfig {
                    max_transports_per_mandate: 17,
                    ..database_enabled()
                },
                "max_transports_per_mandate",
            ),
            (
                DatabaseListenerConfig {
                    max_channels_per_transport: 65,
                    ..database_enabled()
                },
                "max_channels_per_transport",
            ),
            (
                DatabaseListenerConfig {
                    transport_idle_minutes: 0,
                    ..database_enabled()
                },
                "transport_idle_minutes",
            ),
        ];
        for (cfg, key) in cases {
            let err = cfg.validate().expect_err(key).to_string();
            assert!(err.contains("[ssh.database]") && err.contains(key), "{err}");
        }
    }

    #[test]
    fn database_validation_runs_at_both_load_sites() {
        let source = include_str!("config.rs");
        let prod = source.split("#[cfg(test)]").next().unwrap();
        for call in [
            "config.ssh.database.validate()?;",
            "config.validate_database_recording()?;",
            "config.validate_database_listener()?;",
        ] {
            assert_eq!(prod.matches(call).count(), 2, "{call}");
        }
    }

    #[test]
    fn database_requires_its_journal() {
        let mut config = config_with_database();
        assert!(config.recording.database_recording_enabled());
        assert!(config.validate_database_recording().is_ok());
        config.recording.database = false;
        let err = config
            .validate_database_recording()
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("[ssh.database]") && err.contains("journal"),
            "{err}"
        );
        config.recording.database = true;
        config.recording.enabled = false;
        assert!(config.validate_database_recording().is_err());
        // Off, the listener asks for nothing.
        config.ssh.database.enabled = false;
        assert!(config.validate_database_recording().is_ok());
        // The SSH switch is another journal: turning it off does not
        // stop the SQL listener, and the reverse.
        let mut config = config_with_database();
        config.recording.ssh = false;
        assert!(config.validate_database_recording().is_ok());
    }

    #[test]
    fn database_requires_its_service_section() {
        let mut config = config_with_database();
        assert!(config.validate_database_listener().is_ok());
        config.services.remove("proxy_db");
        let err = config.validate_database_listener().unwrap_err().to_string();
        assert!(err.contains("[services.proxy_db]"), "{err}");
        // Off, nothing is required.
        config.ssh.database.enabled = false;
        assert!(config.validate_database_listener().is_ok());
    }

    /// A key shared with another listener would let one be taken for
    /// the other: refused even when that other listener is off.
    #[test]
    fn attack_database_listener_sharing_a_host_key_is_refused() {
        let mut config = config_with_database();
        config.ssh.database.host_key_path = config.ssh.sftp.host_key_path.clone();
        let err = config.validate_database_listener().unwrap_err().to_string();
        assert!(
            err.contains("host_key_path") && err.contains("[ssh.sftp]"),
            "{err}"
        );

        let mut config = config_with_database();
        config.ssh.database.host_key_path =
            format!(" {} ", config.industrial.iacs_tunnel.host_key_path);
        let err = config.validate_database_listener().unwrap_err().to_string();
        assert!(err.contains("[industrial.iacs_tunnel]"), "{err}");
    }

    #[test]
    fn listeners_overlap_on_the_same_port_and_address() {
        let a = |s: &str| s.parse::<std::net::SocketAddr>().unwrap();
        // Different ports never overlap.
        assert!(!listeners_overlap(a("0.0.0.0:2222"), a("0.0.0.0:2223")));
        // Same port, distinct addresses: both can be bound.
        assert!(!listeners_overlap(
            a("192.0.2.10:2223"),
            a("192.0.2.11:2223")
        ));
        assert!(!listeners_overlap(
            a("192.0.2.10:2223"),
            a("[2001:db8::10]:2223")
        ));
        // Same address.
        assert!(listeners_overlap(
            a("192.0.2.10:2223"),
            a("192.0.2.10:2223")
        ));
        // A wildcard on either side, of either family.
        assert!(listeners_overlap(a("0.0.0.0:2223"), a("192.0.2.10:2223")));
        assert!(listeners_overlap(a("192.0.2.10:2223"), a("0.0.0.0:2223")));
        assert!(listeners_overlap(a("[::]:2223"), a("192.0.2.10:2223")));
        assert!(listeners_overlap(a("[::]:2223"), a("0.0.0.0:2223")));
        // An IPv4-mapped address is the IPv4 address.
        assert!(listeners_overlap(
            a("[::ffff:192.0.2.10]:2223"),
            a("192.0.2.10:2223")
        ));
    }

    #[test]
    fn attack_database_listener_on_the_port_of_another_is_refused() {
        // The SFTP listener, when it is on.
        let mut config = config_with_database();
        config.ssh.sftp = sftp_enabled();
        assert!(config.validate_database_listener().is_ok(), "2222 and 2223");
        config.ssh.database.bind_addr = "0.0.0.0:2222".to_string();
        let err = config.validate_database_listener().unwrap_err().to_string();
        assert!(
            err.contains("overlaps") && err.contains("[ssh.sftp]"),
            "{err}"
        );
        // Off, the SFTP section holds nothing.
        config.ssh.sftp.enabled = false;
        assert!(config.validate_database_listener().is_ok());

        // The IACS tunnel listener, when the industrial surface is on.
        let mut config = config_with_database();
        let iacs: std::net::SocketAddr = config
            .industrial
            .iacs_tunnel
            .bind_addr
            .parse()
            .expect("iacs bind_addr");
        config.ssh.database.bind_addr = format!("192.0.2.10:{}", iacs.port());
        assert!(
            config.validate_database_listener().is_ok(),
            "industrial off"
        );
        config.industrial.enabled = true;
        let overlaps = listeners_overlap(config.ssh.database.bind_socket_addr().unwrap(), iacs);
        assert_eq!(config.validate_database_listener().is_err(), overlaps);
        config.ssh.database.bind_addr = format!("0.0.0.0:{}", iacs.port());
        let err = config.validate_database_listener().unwrap_err().to_string();
        assert!(err.contains("[industrial.iacs_tunnel]"), "{err}");
    }

    #[test]
    fn database_ca_bundle_must_be_a_file_when_set() {
        let mut config = config_with_database();
        assert!(
            config.validate_database_listener().is_ok(),
            "empty: public roots"
        );
        let dir = std::env::temp_dir().join(format!("vauban-db-ca-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        // A directory is not a bundle, nor is a missing path.
        for bad in [dir.clone(), dir.join("missing.pem")] {
            config.ssh.database.ca_cert_file = bad.to_string_lossy().into_owned();
            let err = config.validate_database_listener().unwrap_err().to_string();
            assert!(err.contains("ca_cert_file"), "{err}");
        }
        let bundle = dir.join("ca.pem");
        std::fs::write(&bundle, "-----BEGIN CERTIFICATE-----\n").expect("bundle");
        config.ssh.database.ca_cert_file = bundle.to_string_lossy().into_owned();
        assert!(config.validate_database_listener().is_ok());
        // Off, the path is not looked at.
        config.ssh.database.ca_cert_file = dir.join("missing.pem").to_string_lossy().into_owned();
        config.ssh.database.enabled = false;
        assert!(config.validate_database_listener().is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// What ships: the listener is off, its keys are filled in, and
    /// the loopback flag is false. Development alone turns both on, to
    /// try the listener against a local engine.
    #[test]
    fn database_listener_ships_off_with_its_keys_filled_in() {
        for file in [
            "default.toml",
            "vauban.conf",
            "development.toml",
            "testing.toml",
        ] {
            let contents = std::fs::read_to_string(test_config_dir().join(file)).expect(file);
            let section = contents
                .split("\n[ssh.database]\n")
                .nth(1)
                .unwrap_or_else(|| panic!("{file}: [ssh.database] missing"))
                .split("\n[")
                .next()
                .expect("section body");
            let development = file == "development.toml";
            for line in [
                if development {
                    "enabled = true"
                } else {
                    "enabled = false"
                },
                "bind_addr = \"0.0.0.0:2223\"",
                "max_mandate_minutes = 15",
                "max_transports_per_mandate = 4",
                "max_channels_per_transport = 16",
                "transport_idle_minutes = 30",
                "ca_cert_file = \"\"",
                if development {
                    "allow_loopback_targets = true"
                } else {
                    "allow_loopback_targets = false"
                },
            ] {
                assert!(
                    section.lines().any(|l| l == line),
                    "{file}: [ssh.database] must hold `{line}`"
                );
            }
            assert!(section.contains("\nadvertised_host = \""), "{file}");
            assert!(section.contains("\nhost_key_path = \""), "{file}");
            // The block sits right after [ssh.sftp].
            let before = contents.split("\n[ssh.database]\n").next().expect("head");
            let last_section = before
                .lines()
                .rev()
                .find(|l| l.starts_with('['))
                .expect("a section before");
            assert_eq!(last_section, "[ssh.sftp]", "{file}");
        }
        let default = load_default_toml_only();
        assert!(!default.ssh.database.enabled);
        assert!(!default.ssh.database.allow_loopback_targets);
        assert!(default.services.contains_key("proxy_db"));
        assert!(default.recording.database);
        // With its shipped values, turning it on is one line.
        let mut on = load_default_toml_only();
        on.ssh.database.enabled = true;
        assert!(on.ssh.database.validate().is_ok());
        assert!(on.validate_database_recording().is_ok());
        assert!(on.validate_database_listener().is_ok());
    }

    /// Production: uid and gid 911. The service has its place in the
    /// startup order, after what it depends on and before vauban-web,
    /// which talks to it; the listener switch decides whether it is
    /// started.
    #[test]
    fn proxy_db_is_declared_and_starts_before_web() {
        let conf = std::fs::read_to_string(test_config_dir().join("vauban.conf")).expect("conf");
        let section = conf
            .split("\n[services.proxy_db]\n")
            .nth(1)
            .expect("[services.proxy_db]")
            .split("\n[")
            .next()
            .expect("body");
        for line in [
            "name = \"vauban-proxy-db\"",
            "binary = \"vauban-proxy-db\"",
            "uid = 911",
            "gid = 911",
        ] {
            assert!(section.lines().any(|l| l == line), "{line}");
        }
        let config = load_default_toml_only();
        let order = config.startup_order();
        let at = |name: &str| order.iter().position(|s| *s == name).expect(name);
        for dependency in ["audit", "vault", "access"] {
            assert!(at(dependency) < at("proxy_db"), "{dependency}");
        }
        assert!(at("proxy_db") < at("web"));
        // Shipped off: the supervisor skips the spawn on this switch.
        assert!(!config.ssh.database.enabled);
        // Development turns it on, with a configuration that passes
        // the checks of an enabled listener.
        let dev = test_config();
        assert!(dev.ssh.database.enabled);
        assert!(dev.ssh.database.allow_loopback_targets);
        assert!(dev.ssh.database.validate().is_ok());
        assert!(dev.validate_database_listener().is_ok());
    }

    #[test]
    fn database_env_reaches_access_and_its_own_proxy_only() {
        let mut config = config_with_database();
        config.ssh.database.max_mandate_minutes = 45;
        config.ssh.database.max_transports_per_mandate = 3;
        config.ssh.database.max_channels_per_transport = 9;
        config.ssh.database.transport_idle_minutes = 7;
        let var = |service: &str, name: &str| {
            config
                .service_env_vars(service)
                .into_iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v)
        };
        assert_eq!(
            var("access", "VAUBAN_DB_MAX_MANDATE_MINUTES").as_deref(),
            Some("45")
        );
        // vauban-access counts the transports of a mandate.
        assert_eq!(
            var("access", "VAUBAN_DB_MAX_TRANSPORTS_PER_MANDATE").as_deref(),
            Some("3")
        );
        // And the SQL connections of a transport.
        assert_eq!(
            var("access", "VAUBAN_DB_MAX_CHANNELS_PER_TRANSPORT").as_deref(),
            Some("9")
        );
        assert_eq!(
            var("proxy_db", "VAUBAN_DB_MAX_TRANSPORTS_PER_MANDATE").as_deref(),
            Some("3")
        );
        assert_eq!(
            var("proxy_db", "VAUBAN_DB_MAX_CHANNELS_PER_TRANSPORT").as_deref(),
            Some("9")
        );
        assert_eq!(
            var("proxy_db", "VAUBAN_DB_TRANSPORT_IDLE_MINUTES").as_deref(),
            Some("7")
        );
        assert_eq!(
            var("proxy_db", "VAUBAN_RECORDING_ENABLED").as_deref(),
            Some("true")
        );
        // The opening window is a matter for vauban-access alone.
        assert_eq!(var("proxy_db", "VAUBAN_DB_MAX_MANDATE_MINUTES"), None);
        for service in [
            "web",
            "auth",
            "vault",
            "audit",
            "proxy_ssh",
            "proxy_rdp",
            "proxy_iacs",
            "proxy_mcp",
            "mailer",
        ] {
            assert!(
                !config
                    .service_env_vars(service)
                    .iter()
                    .any(|(k, _)| k.starts_with("VAUBAN_DB_")),
                "{service}"
            );
        }
        // No SFTP variable reaches the SQL proxy.
        assert!(
            !config
                .service_env_vars("proxy_db")
                .iter()
                .any(|(k, _)| k.starts_with("VAUBAN_SFTP_"))
        );
    }

    #[test]
    fn test_service_env_vars_access() {
        let config = test_config();
        let vars = config.service_env_vars("access");
        assert_eq!(vars.len(), 8);
        assert_eq!(vars[4].0, "VAUBAN_SFTP_MAX_MANDATE_MINUTES");
        assert_eq!(vars[4].1, "15");
        assert_eq!(vars[5].0, "VAUBAN_DB_MAX_MANDATE_MINUTES");
        assert_eq!(vars[5].1, "15");
        assert_eq!(vars[6].0, "VAUBAN_DB_MAX_TRANSPORTS_PER_MANDATE");
        assert_eq!(vars[6].1, "4");
        assert_eq!(vars[7].0, "VAUBAN_DB_MAX_CHANNELS_PER_TRANSPORT");
        assert_eq!(vars[7].1, "16");
        assert_eq!(vars[0].0, "VAUBAN_ACCESS_MODEL_PATH");
        assert_eq!(vars[0].1, "config/access/model.conf");
        assert_eq!(vars[1].0, "VAUBAN_ACCESS_POLICY_PATH");
        assert_eq!(vars[1].1, "config/access/default_policy.csv");
        assert_eq!(vars[2].0, "VAUBAN_DATABASE_URL");
        assert_eq!(vars[3].0, "MCP_SESSION_TTL_SECONDS");
        assert_eq!(vars[3].1, "3600");
    }

    /// The leaf is told the recording root audit is told, so that its
    /// logs name the real directory.
    #[test]
    fn test_service_env_vars_proxy_mcp_carries_the_recording_root() {
        let mut config = test_config();
        config.recording.storage_path = "/var/vauban/recordings".to_string();
        let of = |service: &str| {
            config
                .service_env_vars(service)
                .into_iter()
                .find(|(k, _)| k == "VAUBAN_RECORDING_STORAGE_PATH")
                .map(|(_, v)| v)
        };
        assert_eq!(of("proxy_mcp").as_deref(), Some("/var/vauban/recordings"));
        assert_eq!(of("proxy_mcp"), of("audit"));
    }

    #[test]
    fn test_service_env_vars_proxy_mcp_ttl() {
        let config = test_config();
        let vars = config.service_env_vars("proxy_mcp");
        let map: std::collections::HashMap<_, _> = vars.into_iter().collect();
        assert_eq!(
            map.get("SESSION_TTL_SECONDS").map(String::as_str),
            Some("3600")
        );
        assert_eq!(
            map.get("HITL_PENDING_TTL_SECONDS").map(String::as_str),
            Some("900")
        );
    }

    #[test]
    fn test_recording_config_defaults() {
        let config = test_config();
        assert!(config.recording.enabled);
        assert!(config.recording.rdp);
        assert!(config.recording.ssh);
        assert!(config.recording.iacs);
        assert_eq!(config.recording.storage_path, "recordings");
    }

    #[test]
    fn test_audit_config_defaults_are_separate_from_recordings() {
        let audit = AuditConfig::default();
        // The WORM log lives in its OWN tree, never under recordings.
        assert_eq!(audit.log_path(), "audit");
        assert!(audit.signing_key_path.is_none());
        assert_eq!(
            audit.signing_key_path(),
            std::path::PathBuf::from("audit/signing_key.sealed")
        );
    }

    #[test]
    fn test_audit_signing_key_path_derives_from_log_path() {
        let audit = AuditConfig {
            log_path: "/var/vauban/audit".to_string(),
            ..Default::default()
        };
        assert_eq!(
            audit.signing_key_path(),
            std::path::PathBuf::from("/var/vauban/audit/signing_key.sealed")
        );
    }

    #[test]
    fn test_audit_signing_key_path_explicit_override_wins() {
        let audit = AuditConfig {
            log_path: "/var/vauban/audit".to_string(),
            signing_key_path: Some("/secrets/audit.sealed".to_string()),
        };
        assert_eq!(
            audit.signing_key_path(),
            std::path::PathBuf::from("/secrets/audit.sealed")
        );

        // A blank override falls back to the log-path derivation.
        let audit = AuditConfig {
            log_path: "/var/vauban/audit".to_string(),
            signing_key_path: Some("   ".to_string()),
        };
        assert_eq!(
            audit.signing_key_path(),
            std::path::PathBuf::from("/var/vauban/audit/signing_key.sealed")
        );
    }

    // ==================== Server Bind Config Tests ====================

    #[test]
    fn test_server_bind_config_default() {
        let sbc = ServerBindConfig::default();
        assert_eq!(sbc.host, "0.0.0.0");
        assert_eq!(sbc.port, 8443);
    }

    #[test]
    fn test_server_bind_config_loaded_from_toml() {
        let config = test_config();
        assert_eq!(config.server.host, "0.0.0.0");
        assert_eq!(config.server.port, 8443);
    }

    #[test]
    fn test_server_bind_config_production() {
        let config_dir = test_config_dir();
        let config = SupervisorConfig::load_from_dir_with_env(&config_dir, Environment::Production)
            .expect("Failed to load production config");
        assert_eq!(config.server.host, "0.0.0.0");
        assert!(config.server.port > 0, "port should be set");
    }

    // ==================== Mailer SSRF whitelist (Issue #10) ====================

    fn mailer(enabled: bool, host: &str, port: u16) -> MailerConfig {
        MailerConfig {
            enabled,
            smtp_host: host.to_string(),
            smtp_port: port,
            ..MailerConfig::default()
        }
    }

    #[test]
    fn mailer_allows_exact_host_port_when_enabled() {
        let m = mailer(true, "smtp.example.com", 587);
        assert!(m.allows("smtp.example.com", 587));
    }

    #[test]
    fn mailer_denies_when_disabled_even_if_match() {
        let m = mailer(false, "smtp.example.com", 587);
        assert!(!m.allows("smtp.example.com", 587));
    }

    #[test]
    fn mailer_denies_wrong_host() {
        let m = mailer(true, "smtp.example.com", 587);
        assert!(!m.allows("evil.example.com", 587));
    }

    #[test]
    fn mailer_denies_wrong_port() {
        let m = mailer(true, "smtp.example.com", 587);
        assert!(!m.allows("smtp.example.com", 25));
    }

    #[test]
    fn mailer_denies_empty_host() {
        let m = mailer(true, "", 587);
        // even when "match" formally holds (host.eq_ignore_ascii_case(""))
        // we MUST fail-closed because an empty whitelist must not
        // implicitly allow an empty target.
        assert!(!m.allows("", 587));
    }

    #[test]
    fn mailer_host_match_is_case_insensitive() {
        let m = mailer(true, "smtp.example.com", 587);
        assert!(m.allows("SMTP.Example.Com", 587));
    }

    #[test]
    fn mailer_default_is_disabled_and_denies_everything() {
        let m = MailerConfig::default();
        assert!(!m.enabled);
        assert!(!m.allows("any", 1));
        assert!(!m.allows("", 0));
    }

    #[test]
    fn mailer_loaded_from_default_toml_is_disabled() {
        let config = load_default_toml_only();
        assert!(
            !config.mailer.enabled,
            "default.toml ships with mailer disabled (operator must opt-in)"
        );
    }

    #[test]
    fn mailer_development_toml_opts_in() {
        let config = test_config();
        assert!(
            config.mailer.enabled,
            "development.toml enables the sealed mailer for the local SMTP sink"
        );
    }

    // ==================== LDAPS config tests ====================

    fn ldap(enabled: bool, url: &str) -> LdapConfig {
        LdapConfig {
            enabled,
            url: url.to_string(),
            dn_template: "{username}@example.com".to_string(),
            ..LdapConfig::default()
        }
    }

    #[test]
    fn ldap_default_is_disabled_and_denies_everything() {
        let l = LdapConfig::default();
        assert!(!l.enabled);
        assert!(!l.allows("dc1.example.com", 636));
        assert!(!l.allows("", 0));
        // Disabled is always a valid config.
        assert!(l.validate().is_ok());
    }

    #[test]
    fn ldap_loaded_from_default_toml_is_disabled() {
        let config = test_config();
        assert!(
            !config.auth.ldaps.enabled,
            "default.toml ships with ldaps disabled (operator must opt-in)"
        );
    }

    #[test]
    fn ldap_endpoint_parses_host_and_explicit_port() {
        let l = ldap(true, "ldaps://dc1.example.com:3269");
        assert_eq!(l.endpoint(), Some(("dc1.example.com".to_string(), 3269)));
    }

    #[test]
    fn ldap_endpoint_defaults_port_636() {
        let l = ldap(true, "ldaps://dc1.example.com");
        assert_eq!(l.endpoint(), Some(("dc1.example.com".to_string(), 636)));
    }

    #[test]
    fn ldap_endpoint_supports_bracketed_ipv6() {
        let l = ldap(true, "ldaps://[2001:db8::1]:636");
        assert_eq!(l.endpoint(), Some(("2001:db8::1".to_string(), 636)));
        let l2 = ldap(true, "ldaps://[2001:db8::1]");
        assert_eq!(l2.endpoint(), Some(("2001:db8::1".to_string(), 636)));
    }

    #[test]
    fn ldap_endpoint_rejects_plaintext_scheme() {
        let l = ldap(true, "ldap://dc1.example.com:389");
        assert_eq!(l.endpoint(), None);
    }

    #[test]
    fn ldap_allows_exact_host_port_when_enabled() {
        let l = ldap(true, "ldaps://dc1.example.com:636");
        assert!(l.allows("dc1.example.com", 636));
        assert!(l.allows("DC1.Example.COM", 636)); // case-insensitive
    }

    #[test]
    fn ldap_denies_when_disabled_even_if_match() {
        let l = ldap(false, "ldaps://dc1.example.com:636");
        assert!(!l.allows("dc1.example.com", 636));
    }

    #[test]
    fn ldap_denies_wrong_host_or_port() {
        let l = ldap(true, "ldaps://dc1.example.com:636");
        assert!(!l.allows("evil.example.com", 636));
        assert!(!l.allows("dc1.example.com", 389));
    }

    #[test]
    fn ldap_validate_rejects_plaintext_url_when_enabled() {
        let l = ldap(true, "ldap://dc1.example.com");
        let err = l.validate().unwrap_err().to_string();
        assert!(
            err.contains("ldaps://"),
            "expected scheme-downgrade rejection, got: {err}"
        );
    }

    #[test]
    fn ldap_validate_rejects_empty_url_when_enabled() {
        let l = ldap(true, "");
        assert!(l.validate().is_err());
    }

    #[test]
    fn ldap_validate_rejects_empty_dn_template_when_enabled() {
        let l = LdapConfig {
            enabled: true,
            url: "ldaps://dc1.example.com:636".to_string(),
            dn_template: String::new(),
            ..LdapConfig::default()
        };
        let err = l.validate().unwrap_err().to_string();
        assert!(err.contains("dn_template"), "got: {err}");
    }

    #[test]
    fn ldap_validate_accepts_valid_enabled_config() {
        let l = ldap(true, "ldaps://dc1.example.com:636");
        assert!(l.validate().is_ok());
    }

    #[test]
    fn ldap_default_login_mins_match_shared_floors() {
        let l = LdapConfig::default();
        assert_eq!(
            l.login_username_min_length,
            shared::validation::LDAP_LOGIN_USERNAME_MIN_FLOOR
        );
        assert_eq!(
            l.login_password_min_length,
            shared::validation::LDAP_LOGIN_PASSWORD_MIN_FLOOR
        );
        assert!(l.validate().is_ok());
    }

    #[test]
    fn ldap_validate_rejects_login_mins_below_floors_even_when_disabled() {
        let short_user = LdapConfig {
            enabled: false,
            login_username_min_length: 2,
            ..LdapConfig::default()
        };
        let err = short_user.validate().unwrap_err().to_string();
        assert!(err.contains("login_username_min_length"), "got: {err}");

        let short_pass = LdapConfig {
            enabled: false,
            login_password_min_length: 11,
            ..LdapConfig::default()
        };
        let err = short_pass.validate().unwrap_err().to_string();
        assert!(err.contains("login_password_min_length"), "got: {err}");
    }

    #[test]
    fn ldap_validate_accepts_raised_login_mins() {
        let l = LdapConfig {
            enabled: true,
            url: "ldaps://dc1.example.com:636".to_string(),
            dn_template: "{username}@example.com".to_string(),
            login_username_min_length: 8,
            login_password_min_length: 20,
            ..LdapConfig::default()
        };
        assert!(l.validate().is_ok());
    }

    #[test]
    fn comments_only_mapping_refuses_boot_when_aggregation_on() {
        let shipped =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../config/access/ldaps_mapping.conf");
        let l = LdapConfig {
            enabled: true,
            url: "ldaps://dc1.example.com:636".to_string(),
            dn_template: "{username}@example.com".to_string(),
            mapping_path: shipped.to_string_lossy().into_owned(),
            aggregation_enabled: true,
            ..LdapConfig::default()
        };
        let err = l.validate().unwrap_err().to_string();
        assert!(
            err.contains("resolve"),
            "comments-only catalogue must refuse boot: {err}"
        );
    }

    #[test]
    fn aggregation_on_accepts_file_with_resolve() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ldaps_mapping.conf");
        std::fs::write(&path, "resolve  user-attr  memberOf\n").unwrap();
        let l = LdapConfig {
            enabled: true,
            url: "ldaps://dc1.example.com:636".to_string(),
            dn_template: "{username}@example.com".to_string(),
            mapping_path: path.to_string_lossy().into_owned(),
            aggregation_enabled: true,
            ..LdapConfig::default()
        };
        assert!(l.validate().is_ok());
    }

    #[test]
    fn vauban_conf_has_no_groups_base_dn() {
        let conf = include_str!("../../config/vauban.conf");
        assert!(
            !conf.contains("groups_base_dn"),
            "groups_base_dn must not appear in vauban.conf"
        );
        assert!(conf.contains("mapping_path"));
        assert!(conf.contains("aggregation_enabled"));
        assert!(conf.contains("aggregation_fail_closed_threshold"));
    }

    #[test]
    fn pkg_installs_mapping_next_to_policy() {
        let pkg = include_str!("../../pkg/build-pkg.sh");
        assert!(pkg.contains("ldaps_mapping.conf"));
        assert!(pkg.contains("access/ldaps_mapping.conf"));
        assert!(pkg.contains("policy.csv"));
    }

    #[test]
    fn oversized_mapping_file_refuses_validate() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ldaps_mapping.conf");
        let mut body = vec![b'#'; shared::ldap_mapping::MAX_MAPPING_FILE_BYTES + 1];
        body[0] = b'\n';
        std::fs::write(&path, &body).unwrap();
        let l = LdapConfig {
            enabled: true,
            url: "ldaps://dc1.example.com:636".to_string(),
            dn_template: "{username}@example.com".to_string(),
            mapping_path: path.to_string_lossy().into_owned(),
            aggregation_enabled: true,
            ..LdapConfig::default()
        };
        let err = l.validate().unwrap_err().to_string();
        assert!(err.contains("128 KiB") || err.contains("exceeds"), "{err}");
    }

    #[test]
    fn battle_mapping_parse_under_barrier() {
        use std::sync::{Arc, Barrier};
        use std::thread;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ldaps_mapping.conf");
        std::fs::write(&path, "resolve  user-attr  memberOf\n").unwrap();
        let path = Arc::new(path.to_string_lossy().into_owned());
        const N: usize = 8;
        let barrier = Arc::new(Barrier::new(N));
        let mut handles = Vec::with_capacity(N);
        for _ in 0..N {
            let barrier = Arc::clone(&barrier);
            let path = Arc::clone(&path);
            handles.push(thread::spawn(move || {
                barrier.wait();
                let l = LdapConfig {
                    enabled: true,
                    url: "ldaps://dc1.example.com:636".to_string(),
                    dn_template: "{username}@example.com".to_string(),
                    mapping_path: (*path).clone(),
                    aggregation_enabled: true,
                    ..LdapConfig::default()
                };
                l.validate()
                    .expect("resolve file must parse under contention");
            }));
        }
        for h in handles {
            h.join().expect("worker panicked");
        }
    }

    #[test]
    fn config_load_rejects_plaintext_ldap_url() {
        let toml = r#"
bin_path = "./target/debug"

[supervisor]
privsep = false
heartbeat_interval_secs = 5
heartbeat_timeout_secs = 2
max_missed_heartbeats = 3
max_respawns_per_hour = 10

[logging]
level = "debug"

[auth.ldaps]
enabled = true
url = "ldap://dc1.example.com:389"
dn_template = "{username}@example.com"

[services]
"#;
        let dir = std::env::temp_dir().join(format!("vauban-ldap-cfg-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("bad.toml");
        std::fs::write(&path, toml).unwrap();
        let result = SupervisorConfig::load(&path);
        std::fs::remove_file(&path).ok();
        assert!(
            result.is_err(),
            "loading a config with a plaintext ldap:// url must fail"
        );
        assert!(
            result.unwrap_err().to_string().contains("ldaps://"),
            "error should explain the ldaps:// requirement"
        );
    }

    // ===================== [auth.kerberos] tests =====================

    fn krb(enabled: bool, realm: &str, kdc_host: &str) -> KerberosConfig {
        KerberosConfig {
            enabled,
            realm: realm.to_string(),
            kdc_host: kdc_host.to_string(),
            ..KerberosConfig::default()
        }
    }

    #[test]
    fn kerberos_default_is_disabled_and_port_88() {
        let k = KerberosConfig::default();
        assert!(!k.enabled);
        assert_eq!(k.kdc_port, 88);
        assert!(!k.allows());
        assert!(k.endpoint().is_none());
    }

    #[test]
    fn kerberos_allows_only_when_enabled_and_configured() {
        assert!(!krb(false, "EXAMPLE.COM", "dc1.example.com").allows());
        assert!(!krb(true, "EXAMPLE.COM", "").allows());
        assert!(krb(true, "EXAMPLE.COM", "dc1.example.com").allows());
    }

    #[test]
    fn kerberos_endpoint_uses_configured_host_and_port() {
        let mut k = krb(true, "EXAMPLE.COM", "dc1.example.com");
        k.kdc_port = 8888;
        assert_eq!(k.endpoint(), Some(("dc1.example.com".to_string(), 8888)));
    }

    #[test]
    fn kerberos_validate_disabled_is_always_ok() {
        assert!(KerberosConfig::default().validate().is_ok());
    }

    #[test]
    fn kerberos_validate_rejects_missing_realm() {
        let k = krb(true, "", "dc1.example.com");
        let err = k.validate().unwrap_err().to_string();
        assert!(err.contains("realm"), "got: {err}");
    }

    #[test]
    fn kerberos_validate_rejects_missing_kdc_host() {
        let k = krb(true, "EXAMPLE.COM", "");
        let err = k.validate().unwrap_err().to_string();
        assert!(err.contains("kdc_host"), "got: {err}");
    }

    #[test]
    fn kerberos_validate_rejects_zero_port() {
        let mut k = krb(true, "EXAMPLE.COM", "dc1.example.com");
        k.kdc_port = 0;
        let err = k.validate().unwrap_err().to_string();
        assert!(err.contains("kdc_port"), "got: {err}");
    }

    fn krb_realms(realms: &[(&str, &[&str])]) -> KerberosConfig {
        KerberosConfig {
            enabled: true,
            realms: realms
                .iter()
                .map(|(realm, hosts)| KerberosRealmConfig {
                    realm: (*realm).to_string(),
                    kdc_hosts: hosts.iter().map(|h| (*h).to_string()).collect(),
                    kdc_port: 88,
                })
                .collect(),
            ..KerberosConfig::default()
        }
    }

    fn realm(s: &str) -> shared::kerberos::Realm {
        shared::kerberos::normalize_realm(s).unwrap()
    }

    #[test]
    fn kerberos_realm_table_lists_single_realm_then_realms() {
        let mut k = krb_realms(&[(
            "lab.example.net",
            &["kdc1.lab.example.net", "kdc2.lab.example.net"],
        )]);
        k.realm = "EXAMPLE.COM".to_string();
        k.kdc_host = "dc1.example.com".to_string();
        let table = k.realm_table();
        assert_eq!(table.len(), 2);
        assert_eq!(table[0].0, realm("example.com"));
        assert_eq!(table[0].1, vec![("dc1.example.com".to_string(), 88)]);
        assert_eq!(table[1].0, realm("lab.example.net"));
        assert_eq!(
            table[1].1,
            vec![
                ("kdc1.lab.example.net".to_string(), 88),
                ("kdc2.lab.example.net".to_string(), 88),
            ]
        );
        assert!(k.validate().is_ok());
        assert!(k.allows());
    }

    #[test]
    fn kerberos_realms_only_config_is_valid_without_single_realm_keys() {
        let k = krb_realms(&[("corp.example.com", &["dc1.corp.example.com"])]);
        assert!(k.validate().is_ok());
        assert!(k.allows());
        assert!(k.endpoint().is_none(), "single-realm keys stay empty");
        assert_eq!(
            k.endpoints_for(&realm("CORP.EXAMPLE.COM")),
            Some(vec![("dc1.corp.example.com".to_string(), 88)])
        );
        assert!(k.endpoints_for(&realm("other.example.com")).is_none());
    }

    #[test]
    fn kerberos_sole_realm_endpoints_requires_exactly_one_realm() {
        let one = krb_realms(&[("corp.example.com", &["dc1.corp.example.com"])]);
        assert!(one.sole_realm_endpoints().is_some());
        let two = krb_realms(&[
            ("corp.example.com", &["dc1.corp.example.com"]),
            ("lab.example.net", &["kdc.lab.example.net"]),
        ]);
        assert!(two.sole_realm_endpoints().is_none());
        assert!(KerberosConfig::default().sole_realm_endpoints().is_none());
    }

    #[test]
    fn kerberos_validate_rejects_a_netbios_realm() {
        let err = krb(true, "CORP", "dc1.example.com")
            .validate()
            .unwrap_err()
            .to_string();
        assert!(err.contains("not a valid Kerberos realm"), "got: {err}");

        let err = krb_realms(&[("CORP", &["dc1.example.com"])])
            .validate()
            .unwrap_err()
            .to_string();
        assert!(err.contains("realms") && err.contains("#0"), "got: {err}");
    }

    #[test]
    fn kerberos_validate_rejects_duplicate_realms() {
        let err = krb_realms(&[
            ("corp.example.com", &["dc1.corp.example.com"]),
            ("CORP.EXAMPLE.COM", &["dc2.corp.example.com"]),
        ])
        .validate()
        .unwrap_err()
        .to_string();
        assert!(err.contains("declared twice"), "got: {err}");

        let mut k = krb_realms(&[("example.com", &["dc2.example.com"])]);
        k.realm = "EXAMPLE.COM".to_string();
        k.kdc_host = "dc1.example.com".to_string();
        assert!(
            k.validate()
                .unwrap_err()
                .to_string()
                .contains("declared twice")
        );
    }

    #[test]
    fn kerberos_validate_rejects_empty_or_blank_kdc_hosts() {
        let err = krb_realms(&[("corp.example.com", &[])])
            .validate()
            .unwrap_err()
            .to_string();
        assert!(err.contains("kdc_hosts must not be empty"), "got: {err}");
        let err = krb_realms(&[("corp.example.com", &["dc1.corp.example.com", "  "])])
            .validate()
            .unwrap_err()
            .to_string();
        assert!(err.contains("blank entry"), "got: {err}");
    }

    #[test]
    fn kerberos_validate_rejects_zero_port_in_a_realm_entry() {
        let mut k = krb_realms(&[("corp.example.com", &["dc1.corp.example.com"])]);
        k.realms[0].kdc_port = 0;
        assert!(k.validate().unwrap_err().to_string().contains("kdc_port"));
    }

    #[test]
    fn kerberos_realms_table_parses_from_toml() {
        let k: KerberosConfig = toml::from_str(
            r#"
enabled = true
timeout_secs = 4

[[realms]]
realm = "CORP.EXAMPLE.COM"
kdc_hosts = ["dc1.corp.example.com", "dc2.corp.example.com"]

[[realms]]
realm = "lab.example.net"
kdc_hosts = ["kdc.lab.example.net"]
kdc_port = 8088
"#,
        )
        .unwrap();
        assert!(k.validate().is_ok());
        let table = k.realm_table();
        assert_eq!(table.len(), 2);
        assert_eq!(table[0].1.len(), 2);
        assert_eq!(table[1].1, vec![("kdc.lab.example.net".to_string(), 8088)]);
    }

    #[test]
    fn kerberos_validate_accepts_valid_enabled_config() {
        assert!(
            krb(true, "EXAMPLE.COM", "dc1.example.com")
                .validate()
                .is_ok()
        );
    }
}
