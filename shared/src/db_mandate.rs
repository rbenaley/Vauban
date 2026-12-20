//! SQL mandate: the secret a SQL client's SSH tunnel presents, and the
//! bounds of the listener that receives it.
//!
//! A developer keeps the SQL client they already use. After a TOTP
//! step-up in the web interface, vauban-web shows a secret once. The
//! SSH tab of the client signs in as [`SSH_USERNAME`] with that secret
//! on the listener of `[ssh.database]`, and opens `direct-tcpip`
//! channels through it. The mandate names the user, the asset and the
//! engine; the address and the port the client asks for are never used
//! to route.
//!
//! Four objects, two clocks:
//!
//! - the **mandate** bounds the opening of new SSH transports
//!   (`max_mandate_minutes`);
//! - a **transport** is authenticated once inside that window and then
//!   lives as long as a terminal session would;
//! - a **channel** is a new opening on a valid transport, checked
//!   again each time;
//! - a **SQL session** is one connection to the engine, with one
//!   journal.
//!
//! What every mandate family shares lives in [`crate::mandate`]. This
//! module keeps what is SQL's own: its prefix, its engines, its bounds
//! and its configuration section. It is pure: no I/O, no clock.

use crate::mandate::SecretFormat;
pub use crate::mandate::{
    DISPLAY_PREFIX_LEN, REVOKE_REASON_OWNER, REVOKE_REASON_POLICY, REVOKE_REASON_SUPERSEDED,
    REVOKE_REASON_SUPERVISOR, SECRET_HEX_LEN, SSH_USERNAME, SecretHash, canonical_ip,
    is_requestable_revoke_reason, is_valid_advertised_host, parse_canonical_ip, same_address,
};

/// Prefix of a SQL mandate secret. Distinct from the SFTP mandate
/// prefix (`vbs_`), the API key prefix (`vbn_`) and the MCP ticket
/// prefix (`vbw_`): a secret pasted into the wrong client has the
/// wrong shape and is refused before anything is read.
pub const SECRET_PREFIX: &str = "vbd_";

/// The shape of a SQL mandate secret.
pub const SECRET_FORMAT: SecretFormat = SecretFormat::new(SECRET_PREFIX);

/// Total length of a secret.
pub const SECRET_LEN: usize = SECRET_FORMAT.secret_len();

/// Access-rule protocol and session type of a MySQL or MariaDB asset.
pub const PROTOCOL_MYSQL: &str = "mysql";
/// Access-rule protocol and session type of a PostgreSQL asset.
pub const PROTOCOL_POSTGRES: &str = "postgres";

/// The SQL engines the listener serves. MariaDB is a [`Engine::Mysql`]
/// asset: it speaks the same wire protocol.
///
/// A closed type: the same values for the web interface, the API, the
/// stored rows and the pipes. An unknown engine is refused; nothing
/// falls back to another one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Engine {
    Mysql,
    Postgres,
}

impl Engine {
    pub const ALL: [Engine; 2] = [Engine::Mysql, Engine::Postgres];

    /// The access-rule protocol, the asset type and the session type.
    pub const fn protocol(self) -> &'static str {
        match self {
            Engine::Mysql => PROTOCOL_MYSQL,
            Engine::Postgres => PROTOCOL_POSTGRES,
        }
    }

    /// Read a protocol. `None` for anything else, case included.
    pub fn from_protocol(protocol: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|e| e.protocol() == protocol)
    }

    /// The port proposed when an asset is created, and the logical
    /// port a client is told to put in its SQL tab.
    pub const fn default_port(self) -> u16 {
        match self {
            Engine::Mysql => 3306,
            Engine::Postgres => 5432,
        }
    }

    /// Name of the journal file of a session, under
    /// `YYYY/MM/<session>/`.
    pub const fn journal_file_name(self) -> &'static str {
        match self {
            Engine::Mysql => "session.mysql.jsonl",
            Engine::Postgres => "session.postgres.jsonl",
        }
    }

    /// Value of `proxy_sessions.recording_format` for that journal.
    pub const fn recording_format(self) -> &'static str {
        match self {
            Engine::Mysql => "mysql-jsonl-v1",
            Engine::Postgres => "postgres-jsonl-v1",
        }
    }
}

/// Environment variables the supervisor hands to the children. One
/// definition, so the two ends of each hand-off cannot drift.
pub mod env {
    /// To vauban-proxy-db: the pre-bound listening socket.
    pub const LISTENER_FD: &str = "VAUBAN_DB_LISTENER_FD";
    /// To vauban-proxy-db: read-only descriptor on the host key file.
    pub const HOST_KEY_FD: &str = "VAUBAN_DB_HOST_KEY_FD";
    /// To vauban-proxy-db: read-only descriptor on the operator's CA
    /// bundle, when `[ssh.database].ca_cert_file` is set.
    pub const CA_BUNDLE_FD: &str = "VAUBAN_DB_CA_BUNDLE_FD";
    /// To vauban-proxy-db: `true` when `[ssh.database].ca_cert_file`
    /// is set. The proxy then requires [`CA_BUNDLE_FD`] and refuses to
    /// start without it: a bundle that could not be opened is never
    /// replaced by the public roots.
    pub const CA_BUNDLE_EXPECTED: &str = "VAUBAN_DB_CA_BUNDLE_EXPECTED";
    /// To vauban-proxy-db: `[ssh.database].max_transports_per_mandate`.
    pub const MAX_TRANSPORTS_PER_MANDATE: &str = "VAUBAN_DB_MAX_TRANSPORTS_PER_MANDATE";
    /// To vauban-proxy-db: `[ssh.database].max_channels_per_transport`.
    pub const MAX_CHANNELS_PER_TRANSPORT: &str = "VAUBAN_DB_MAX_CHANNELS_PER_TRANSPORT";
    /// To vauban-proxy-db: `[ssh.database].transport_idle_minutes`.
    pub const TRANSPORT_IDLE_MINUTES: &str = "VAUBAN_DB_TRANSPORT_IDLE_MINUTES";
    /// To vauban-access: `[ssh.database].max_mandate_minutes`.
    pub const MAX_MANDATE_MINUTES: &str = "VAUBAN_DB_MAX_MANDATE_MINUTES";
    /// To vauban-web: SHA-256 fingerprint of the listener's host key,
    /// shown next to the secret so the developer can check the server.
    pub const HOST_KEY_FINGERPRINT: &str = "VAUBAN_DB_HOST_KEY_FINGERPRINT";
}

/// Default of `[ssh.database].max_mandate_minutes`.
pub const DEFAULT_MAX_MANDATE_MINUTES: u32 = 15;
/// Largest `[ssh.database].max_mandate_minutes` (one day, as for SFTP).
pub const MAX_MANDATE_MINUTES_CEILING: u32 = 24 * 60;
/// Default of `[ssh.database].max_transports_per_mandate`.
pub const DEFAULT_MAX_TRANSPORTS_PER_MANDATE: u32 = 4;
/// Largest `[ssh.database].max_transports_per_mandate`.
pub const MAX_TRANSPORTS_PER_MANDATE_CEILING: u32 = 16;
/// Default of `[ssh.database].max_channels_per_transport`.
pub const DEFAULT_MAX_CHANNELS_PER_TRANSPORT: u32 = 16;
/// Largest `[ssh.database].max_channels_per_transport`.
pub const MAX_CHANNELS_PER_TRANSPORT_CEILING: u32 = 64;
/// Default of `[ssh.database].transport_idle_minutes`.
pub const DEFAULT_TRANSPORT_IDLE_MINUTES: u32 = 30;
/// Largest `[ssh.database].transport_idle_minutes` (one day).
pub const TRANSPORT_IDLE_MINUTES_CEILING: u32 = 24 * 60;

/// Default port of the listener: distinct from the SFTP listener
/// (2222) and from the IACS tunnel listener (22322).
pub const DEFAULT_PORT: u16 = 2223;

/// Bounds of the listener.
///
/// They are constants of the code, not configuration: a bound that an
/// operator could set to zero is not a bound. Changing one is a
/// release. Reaching one refuses or closes; nothing is dropped
/// silently. The bounds of each SQL protocol are added with it.
pub mod limits {
    use std::time::Duration;

    /// Password attempts per connection. One: a wrong secret is not
    /// retried on the same connection.
    pub const MAX_AUTH_ATTEMPTS: usize = 1;

    /// Authentication requests the SSH layer lets through per
    /// connection. Two: OpenSSH and the SSH libraries of SQL clients
    /// ask for the method `none` before the password, and that probe
    /// is a request. With one, no real client signs in. The handler
    /// still accepts [`MAX_AUTH_ATTEMPTS`] passwords.
    pub const MAX_AUTH_REQUESTS: usize = MAX_AUTH_ATTEMPTS + 1;

    /// Connections from one address that have not authenticated yet.
    pub const MAX_UNAUTHENTICATED_PER_ADDRESS: usize = 4;

    /// SSH transports held by the process, authenticated or not.
    pub const MAX_TRANSPORTS: usize = 256;

    /// SQL channels held by the process, over all transports.
    pub const MAX_CHANNELS: usize = 1024;

    /// Time a client has to authenticate.
    pub const AUTH_TIMEOUT: Duration = Duration::from_secs(30);

    /// Mandates remembered as revoked, so that an opening in flight
    /// when the revocation arrives is refused when it lands.
    pub const MAX_REVOKED_REMEMBERED: usize = 4096;
}

/// True when `candidate` has the exact shape of a SQL mandate secret.
pub fn is_well_formed_secret(candidate: &str) -> bool {
    SECRET_FORMAT.is_well_formed(candidate)
}

/// Hash what a client presented as its SSH password. `None` when the
/// value does not have the shape of a SQL mandate secret: it is then
/// rejected without asking vauban-access anything.
pub fn hash_secret(candidate: &str) -> Option<SecretHash> {
    SECRET_FORMAT.hash(candidate)
}

/// Build the secret from 32 random bytes drawn by the caller.
pub fn format_secret(random: &[u8; 32]) -> String {
    SECRET_FORMAT.format(random)
}

/// Leading characters of a secret, kept for display. Empty for a value
/// that is not a secret.
pub fn display_prefix(secret: &str) -> &str {
    SECRET_FORMAT.display_prefix(secret)
}

// ---------------------------------------------------------------------------
// Route of a SQL asset
// ---------------------------------------------------------------------------

pub use crate::messages::DbRouteMode;

/// The two destinations a loopback route accepts, compared as written:
/// no trimming, no case folding, no name. `localhost`, `127.0.0.2` or
/// `0:0:0:0:0:0:0:1` are refused.
pub const LOOPBACK_LITERALS: [&str; 2] = ["127.0.0.1", "::1"];

/// Longest name a certificate is checked against (a DNS name).
pub const MAX_TLS_SERVER_NAME_BYTES: usize = 253;

/// Largest private CA an asset may carry, PEM text.
pub const MAX_CA_PEM_BYTES: usize = 64 * 1024;

/// Most certificates a private CA bundle of an asset may hold.
pub const MAX_CA_CERTIFICATES: usize = 16;

/// Key of `connection_config`: private CA of the asset, PEM. When
/// present it is the only trust root for this asset.
pub const CONFIG_TLS_CA_PEM: &str = "db_tls_ca_pem";
/// Key of `connection_config`: SHA-256 of the engine's leaf
/// certificate (DER), 64 lowercase hexadecimal digits. An extra
/// condition, never a substitute for the chain or the name.
pub const CONFIG_TLS_CERT_PIN: &str = "db_tls_cert_pin";
/// Key of `connection_config`: initial database, when the asset names
/// one. Not an authorization boundary: the engine decides what the
/// role may reach.
pub const CONFIG_DATABASE: &str = "db_database";

/// Why a route is not one of the three.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RouteError {
    #[error("unknown route mode; expected direct_tls, ssh_tls or ssh_loopback")]
    UnknownMode,
    #[error("a direct route has no SSH gateway")]
    GatewayNotAllowed,
    #[error("this route needs an SSH gateway asset")]
    GatewayRequired,
    #[error("this route needs the name the server certificate must carry")]
    TlsNameRequired,
    #[error("the TLS server name must be a host name or an IP address")]
    TlsNameInvalid,
    #[error("a loopback route has no SQL TLS: no server name, no CA, no pin")]
    TlsNotAllowed,
    #[error("a loopback route targets 127.0.0.1 or ::1, written exactly so")]
    LoopbackLiteralRequired,
    #[error("the route columns do not describe a SQL route")]
    Incomplete,
}

/// The route of a SQL asset: one of three shapes, and no other.
///
/// The same type validates what a form or the API submits, what a row
/// holds and what a pipe carries. There is no plain TCP shape, and
/// nothing turns an invalid route into another one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Route {
    /// TCP from the bastion to the engine, then verified TLS.
    DirectTls { tls_server_name: String },
    /// Through an SSH gateway asset, then verified TLS inside the
    /// channel.
    SshTls {
        gateway_asset_id: i32,
        tls_server_name: String,
    },
    /// Through an SSH gateway asset to its own loopback, no SQL TLS.
    SshLoopback { gateway_asset_id: i32 },
}

fn checked_tls_name(name: Option<&str>) -> Result<String, RouteError> {
    let name = name.ok_or(RouteError::TlsNameRequired)?;
    if name.is_empty() {
        return Err(RouteError::TlsNameRequired);
    }
    if name.len() > MAX_TLS_SERVER_NAME_BYTES || !is_valid_advertised_host(name) {
        return Err(RouteError::TlsNameInvalid);
    }
    Ok(name.to_string())
}

impl Route {
    /// Build a route from its parts. `hostname` is the SQL destination
    /// of the asset, exactly as it is stored. Absent means absent: a
    /// caller turns a blank form field into `None` before it calls.
    pub fn build(
        mode: DbRouteMode,
        hostname: &str,
        gateway_asset_id: Option<i32>,
        tls_server_name: Option<&str>,
    ) -> Result<Self, RouteError> {
        match mode {
            DbRouteMode::DirectTls => {
                if gateway_asset_id.is_some() {
                    return Err(RouteError::GatewayNotAllowed);
                }
                Ok(Route::DirectTls {
                    tls_server_name: checked_tls_name(tls_server_name)?,
                })
            }
            DbRouteMode::SshTls => Ok(Route::SshTls {
                gateway_asset_id: gateway_asset_id.ok_or(RouteError::GatewayRequired)?,
                tls_server_name: checked_tls_name(tls_server_name)?,
            }),
            DbRouteMode::SshLoopback => {
                let gateway_asset_id = gateway_asset_id.ok_or(RouteError::GatewayRequired)?;
                if tls_server_name.is_some() {
                    return Err(RouteError::TlsNotAllowed);
                }
                if !LOOPBACK_LITERALS.contains(&hostname) {
                    return Err(RouteError::LoopbackLiteralRequired);
                }
                Ok(Route::SshLoopback { gateway_asset_id })
            }
        }
    }

    /// Read the route columns of a SQL asset. An unknown mode, or
    /// columns that do not fit their mode, is an invalid route: it is
    /// not read as another one.
    pub fn from_columns(
        mode: Option<&str>,
        hostname: &str,
        gateway_asset_id: Option<i32>,
        tls_server_name: Option<&str>,
    ) -> Result<Self, RouteError> {
        let mode = mode.ok_or(RouteError::Incomplete)?;
        let mode = DbRouteMode::parse(mode).ok_or(RouteError::UnknownMode)?;
        Self::build(mode, hostname, gateway_asset_id, tls_server_name)
    }

    pub const fn mode(&self) -> DbRouteMode {
        match self {
            Route::DirectTls { .. } => DbRouteMode::DirectTls,
            Route::SshTls { .. } => DbRouteMode::SshTls,
            Route::SshLoopback { .. } => DbRouteMode::SshLoopback,
        }
    }

    /// The SSH gateway asset, when the route uses one.
    pub const fn gateway_asset_id(&self) -> Option<i32> {
        match self {
            Route::DirectTls { .. } => None,
            Route::SshTls {
                gateway_asset_id, ..
            }
            | Route::SshLoopback { gateway_asset_id } => Some(*gateway_asset_id),
        }
    }

    /// The name the engine's certificate must carry, when the route is
    /// under SQL TLS.
    pub fn tls_server_name(&self) -> Option<&str> {
        match self {
            Route::DirectTls { tls_server_name }
            | Route::SshTls {
                tls_server_name, ..
            } => Some(tls_server_name),
            Route::SshLoopback { .. } => None,
        }
    }
}

/// True when `host`, as written, names the bastion itself or no
/// machine at all: a loopback, unspecified or link-local address, or
/// the name `localhost`. A direct route to such a destination is
/// refused unless `[ssh.database].allow_loopback_targets` is set. The
/// supervisor checks again after name resolution; this is the early,
/// readable refusal.
pub fn is_bastion_local_literal(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") || host.to_ascii_lowercase().ends_with(".localhost") {
        return true;
    }
    match host.parse::<std::net::IpAddr>().map(canonical_ip) {
        Ok(std::net::IpAddr::V4(ip)) => {
            ip.is_loopback() || ip.is_unspecified() || ip.is_link_local()
        }
        Ok(std::net::IpAddr::V6(ip)) => {
            ip.is_loopback() || ip.is_unspecified() || (ip.segments()[0] & 0xffc0) == 0xfe80
        }
        Err(_) => false,
    }
}

/// Why a trust anchor of an asset is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AnchorError {
    #[error("the CA bundle is larger than {MAX_CA_PEM_BYTES} bytes")]
    CaTooLarge,
    #[error("the CA bundle holds no certificate")]
    CaEmpty,
    #[error("the CA bundle holds more than {MAX_CA_CERTIFICATES} certificates")]
    CaTooMany,
    #[error("the CA bundle is not PEM, or holds something that is not an X.509 certificate")]
    CaInvalid,
    #[error("the certificate pin must be 64 lowercase hexadecimal digits (SHA-256 of the leaf)")]
    PinInvalid,
}

const PEM_BEGIN: &str = "-----BEGIN CERTIFICATE-----";
const PEM_END: &str = "-----END CERTIFICATE-----";

/// Check a private CA bundle: bounded, made only of `CERTIFICATE`
/// blocks, each of which decodes to an X.509 certificate. Returns the
/// number of certificates. Nothing is learned from a server: the
/// bundle is what an administrator pasted.
pub fn validate_ca_pem(pem: &str) -> Result<usize, AnchorError> {
    use base64::Engine as _;
    use x509_cert::der::Decode as _;

    if pem.len() > MAX_CA_PEM_BYTES {
        return Err(AnchorError::CaTooLarge);
    }
    let mut rest = pem.trim();
    let mut count = 0usize;
    while !rest.is_empty() {
        let body = rest.strip_prefix(PEM_BEGIN).ok_or(AnchorError::CaInvalid)?;
        let (encoded, after) = body.split_once(PEM_END).ok_or(AnchorError::CaInvalid)?;
        let compact: String = encoded
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        let der = base64::engine::general_purpose::STANDARD
            .decode(compact.as_bytes())
            .map_err(|_| AnchorError::CaInvalid)?;
        x509_cert::Certificate::from_der(&der).map_err(|_| AnchorError::CaInvalid)?;
        count += 1;
        if count > MAX_CA_CERTIFICATES {
            return Err(AnchorError::CaTooMany);
        }
        rest = after.trim_start();
    }
    if count == 0 {
        return Err(AnchorError::CaEmpty);
    }
    Ok(count)
}

/// Check a leaf certificate pin: exactly 64 lowercase hexadecimal
/// digits.
pub fn validate_cert_pin(pin: &str) -> Result<(), AnchorError> {
    if SecretHash::from_hex(pin).is_some() {
        Ok(())
    } else {
        Err(AnchorError::PinInvalid)
    }
}

/// True when a change from `old` to `new` must bump the revision of
/// the asset's route: a mandate or a transport bound to the earlier
/// revision then opens nothing.
///
/// Everything a connection is routed by or trusts counts: the route
/// itself (mode, gateway, TLS name), the destination, the SQL role and
/// the two trust anchors.
pub fn route_revision_must_change(old: &RouteFingerprint<'_>, new: &RouteFingerprint<'_>) -> bool {
    old != new
}

/// What a route revision stands for. Two equal fingerprints route and
/// trust the same way.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteFingerprint<'a> {
    pub route: &'a Route,
    pub hostname: &'a str,
    pub port: i32,
    pub sql_role: &'a str,
    pub tls_ca_pem: Option<&'a str>,
    pub tls_cert_pin: Option<&'a str>,
}

/// The keys of `[ssh.database]`, as read from the configuration file.
///
/// The supervisor and vauban-web each read the file; both validate
/// with [`ListenerSettings::validate`], so a value one accepts the
/// other accepts too.
#[derive(Debug, Clone, Copy)]
pub struct ListenerSettings<'a> {
    pub bind_addr: &'a str,
    pub advertised_host: &'a str,
    pub host_key_path: &'a str,
    pub max_mandate_minutes: u32,
    pub max_transports_per_mandate: u32,
    pub max_channels_per_transport: u32,
    pub transport_idle_minutes: u32,
}

/// The configuration section, as an operator reads it.
pub const CONFIG_SECTION: &str = "[ssh.database]";

impl ListenerSettings<'_> {
    /// Check the settings of an **enabled** listener and return the
    /// address to bind. The error names the key at fault.
    ///
    /// What depends on the rest of the configuration or on the file
    /// system is checked by the caller: the host key distinct from the
    /// other listeners', the listening sockets that must not overlap,
    /// the CA bundle that must be readable, the recording that must be
    /// on.
    pub fn validate(&self) -> Result<std::net::SocketAddr, String> {
        let addr = crate::mandate::validate_listener(
            CONFIG_SECTION,
            self.bind_addr,
            self.advertised_host,
            self.host_key_path,
        )?;
        for (key, value, ceiling) in [
            (
                "max_mandate_minutes",
                self.max_mandate_minutes,
                MAX_MANDATE_MINUTES_CEILING,
            ),
            (
                "max_transports_per_mandate",
                self.max_transports_per_mandate,
                MAX_TRANSPORTS_PER_MANDATE_CEILING,
            ),
            (
                "max_channels_per_transport",
                self.max_channels_per_transport,
                MAX_CHANNELS_PER_TRANSPORT_CEILING,
            ),
            (
                "transport_idle_minutes",
                self.transport_idle_minutes,
                TRANSPORT_IDLE_MINUTES_CEILING,
            ),
        ] {
            crate::mandate::check_bound(CONFIG_SECTION, key, value, ceiling)?;
        }
        Ok(addr)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings() -> ListenerSettings<'static> {
        ListenerSettings {
            bind_addr: "192.0.2.10:2223",
            advertised_host: "bastion.contoso.com",
            host_key_path: "/var/lib/vauban/database_host_ed25519",
            max_mandate_minutes: DEFAULT_MAX_MANDATE_MINUTES,
            max_transports_per_mandate: DEFAULT_MAX_TRANSPORTS_PER_MANDATE,
            max_channels_per_transport: DEFAULT_MAX_CHANNELS_PER_TRANSPORT,
            transport_idle_minutes: DEFAULT_TRANSPORT_IDLE_MINUTES,
        }
    }

    #[test]
    fn secret_has_its_own_prefix_and_the_common_shape() {
        let secret = format_secret(&[0x5a; 32]);
        assert_eq!(secret.len(), SECRET_LEN);
        assert_eq!(SECRET_LEN, 68);
        assert!(secret.starts_with("vbd_"));
        assert!(is_well_formed_secret(&secret));
        assert_eq!(display_prefix(&secret), "vbd_5a5a");
        assert!(hash_secret(&secret).is_some());
        assert!(crate::mandate::KNOWN_PREFIXES.contains(&SECRET_PREFIX));
    }

    /// A secret of the SFTP family pasted on the SQL listener, and the
    /// reverse, is refused at its shape. Same random bytes on purpose.
    #[cfg(feature = "sftp-mandate")]
    #[test]
    fn attack_sftp_secret_is_rejected_by_the_database_listener() {
        let random = [0x33; 32];
        let sftp = crate::sftp_mandate::format_secret(&random);
        let sql = format_secret(&random);
        assert!(!is_well_formed_secret(&sftp));
        assert!(hash_secret(&sftp).is_none());
        assert_eq!(display_prefix(&sftp), "");
        assert!(!crate::sftp_mandate::is_well_formed_secret(&sql));
        assert!(crate::sftp_mandate::hash_secret(&sql).is_none());
        // And were the shape check ever skipped, the hashes differ.
        let a = hash_secret(&sql).expect("hash");
        let b = crate::sftp_mandate::hash_secret(&sftp).expect("hash");
        assert!(!a.matches(&b));
    }

    #[test]
    fn attack_other_credentials_are_rejected_at_the_shape() {
        let tail = "0".repeat(SECRET_HEX_LEN);
        for prefix in crate::mandate::KNOWN_PREFIXES {
            let candidate = format!("{prefix}{tail}");
            assert_eq!(
                is_well_formed_secret(&candidate),
                prefix == SECRET_PREFIX,
                "{prefix}"
            );
        }
        for other in ["", "vbd_", "password", "VBD_0000", &"0".repeat(SECRET_LEN)] {
            assert!(hash_secret(other).is_none(), "{other:?}");
        }
    }

    #[test]
    fn engines_are_a_closed_set() {
        assert_eq!(Engine::from_protocol("mysql"), Some(Engine::Mysql));
        assert_eq!(Engine::from_protocol("postgres"), Some(Engine::Postgres));
        for other in [
            "",
            "MySQL",
            "mariadb",
            "postgresql",
            "ssh",
            "sftp",
            "mysql ",
        ] {
            assert_eq!(Engine::from_protocol(other), None, "{other:?}");
        }
        assert_eq!(Engine::Mysql.default_port(), 3306);
        assert_eq!(Engine::Postgres.default_port(), 5432);
        for engine in Engine::ALL {
            assert_eq!(Engine::from_protocol(engine.protocol()), Some(engine));
            assert_eq!(
                engine.journal_file_name(),
                format!("session.{}.jsonl", engine.protocol())
            );
            assert_eq!(
                engine.recording_format(),
                format!("{}-jsonl-v1", engine.protocol())
            );
        }
        assert_ne!(
            Engine::Mysql.recording_format(),
            Engine::Postgres.recording_format()
        );
    }

    #[test]
    fn listener_settings_accept_the_documented_example() {
        let addr = settings().validate().expect("valid");
        assert_eq!(addr.port(), DEFAULT_PORT);
        assert!(
            ListenerSettings {
                bind_addr: "[2001:db8::10]:2223",
                advertised_host: "2001:db8::10",
                ..settings()
            }
            .validate()
            .is_ok()
        );
    }

    #[test]
    fn listener_settings_refuse_each_bad_value() {
        let cases: Vec<(ListenerSettings<'static>, &str)> = vec![
            (
                ListenerSettings {
                    bind_addr: "",
                    ..settings()
                },
                "bind_addr",
            ),
            (
                ListenerSettings {
                    bind_addr: "bastion.contoso.com:2223",
                    ..settings()
                },
                "bind_addr",
            ),
            (
                ListenerSettings {
                    bind_addr: "192.0.2.10:0",
                    ..settings()
                },
                "bind_addr",
            ),
            (
                ListenerSettings {
                    advertised_host: "",
                    ..settings()
                },
                "advertised_host",
            ),
            (
                ListenerSettings {
                    advertised_host: "mysql://bastion",
                    ..settings()
                },
                "advertised_host",
            ),
            (
                ListenerSettings {
                    host_key_path: " ",
                    ..settings()
                },
                "host_key_path",
            ),
            (
                ListenerSettings {
                    max_mandate_minutes: 0,
                    ..settings()
                },
                "max_mandate_minutes",
            ),
            (
                ListenerSettings {
                    max_mandate_minutes: 1441,
                    ..settings()
                },
                "max_mandate_minutes",
            ),
            (
                ListenerSettings {
                    max_transports_per_mandate: 0,
                    ..settings()
                },
                "max_transports_per_mandate",
            ),
            (
                ListenerSettings {
                    max_transports_per_mandate: 17,
                    ..settings()
                },
                "max_transports_per_mandate",
            ),
            (
                ListenerSettings {
                    max_channels_per_transport: 0,
                    ..settings()
                },
                "max_channels_per_transport",
            ),
            (
                ListenerSettings {
                    max_channels_per_transport: 65,
                    ..settings()
                },
                "max_channels_per_transport",
            ),
            (
                ListenerSettings {
                    transport_idle_minutes: 0,
                    ..settings()
                },
                "transport_idle_minutes",
            ),
            (
                ListenerSettings {
                    transport_idle_minutes: 1441,
                    ..settings()
                },
                "transport_idle_minutes",
            ),
        ];
        for (bad, key) in cases {
            let err = bad.validate().expect_err(key);
            assert!(err.starts_with("[ssh.database] "), "{err}");
            assert!(err.contains(key), "{err}");
        }
    }

    #[test]
    fn listener_settings_accept_each_bound() {
        for (minutes, transports, channels, idle) in [(1, 1, 1, 1), (1440, 16, 64, 1440)] {
            assert!(
                ListenerSettings {
                    max_mandate_minutes: minutes,
                    max_transports_per_mandate: transports,
                    max_channels_per_transport: channels,
                    transport_idle_minutes: idle,
                    ..settings()
                }
                .validate()
                .is_ok()
            );
        }
    }

    // ── route ─────────────────────────────────────────────────────

    const CA: &str = include_str!("../tests/fixtures/db_test_ca.pem");

    #[test]
    fn the_three_routes_build_and_read_back() {
        let direct = Route::build(
            DbRouteMode::DirectTls,
            "db01.contoso.com",
            None,
            Some("db01.contoso.com"),
        )
        .expect("direct");
        assert_eq!(direct.mode(), DbRouteMode::DirectTls);
        assert_eq!(direct.gateway_asset_id(), None);
        assert_eq!(direct.tls_server_name(), Some("db01.contoso.com"));

        // The certificate name may differ from the routed address.
        let tunnel = Route::build(
            DbRouteMode::SshTls,
            "10.0.0.5",
            Some(7),
            Some("db.contoso.com"),
        )
        .expect("ssh_tls");
        assert_eq!(tunnel.gateway_asset_id(), Some(7));
        assert_eq!(tunnel.tls_server_name(), Some("db.contoso.com"));

        for host in LOOPBACK_LITERALS {
            let local = Route::build(DbRouteMode::SshLoopback, host, Some(7), None).expect(host);
            assert_eq!(local.mode(), DbRouteMode::SshLoopback);
            assert_eq!(local.tls_server_name(), None);
            assert_eq!(local.gateway_asset_id(), Some(7));
        }
        for route in [direct, tunnel] {
            let back = Route::from_columns(
                Some(route.mode().as_str()),
                "db01.contoso.com",
                route.gateway_asset_id(),
                route.tls_server_name(),
            );
            assert_eq!(back, Ok(route));
        }
    }

    #[test]
    fn attack_route_combinations_outside_the_three_are_rejected() {
        use DbRouteMode::{DirectTls, SshLoopback, SshTls};
        let b = Route::build;
        // A direct route with a gateway, or without the name to verify.
        assert_eq!(
            b(
                DirectTls,
                "db01.contoso.com",
                Some(7),
                Some("db01.contoso.com")
            ),
            Err(RouteError::GatewayNotAllowed)
        );
        assert_eq!(
            b(DirectTls, "db01.contoso.com", None, None),
            Err(RouteError::TlsNameRequired)
        );
        assert_eq!(
            b(DirectTls, "db01.contoso.com", None, Some("")),
            Err(RouteError::TlsNameRequired)
        );
        // A tunnelled route without its gateway or its name.
        assert_eq!(
            b(SshTls, "10.0.0.5", None, Some("db.contoso.com")),
            Err(RouteError::GatewayRequired)
        );
        assert_eq!(
            b(SshTls, "10.0.0.5", Some(7), None),
            Err(RouteError::TlsNameRequired)
        );
        // A loopback route with TLS material, or without a gateway.
        assert_eq!(
            b(SshLoopback, "127.0.0.1", Some(7), Some("db.contoso.com")),
            Err(RouteError::TlsNotAllowed)
        );
        assert_eq!(
            b(SshLoopback, "127.0.0.1", None, None),
            Err(RouteError::GatewayRequired)
        );
        // Names that are not names.
        for bad in [
            "db 01",
            "https://db01",
            "db01:5432",
            "-db01",
            &"a".repeat(254),
        ] {
            assert_eq!(
                b(DirectTls, "db01.contoso.com", None, Some(bad)),
                Err(RouteError::TlsNameInvalid),
                "{bad:?}"
            );
        }
    }

    /// The loopback destination is one of two literals, compared as
    /// written, before any normalisation.
    #[test]
    fn attack_loopback_route_to_anything_but_the_two_literals_is_rejected() {
        for host in [
            "localhost",
            "LOCALHOST",
            "127.0.0.2",
            "127.1",
            "0.0.0.0",
            "::",
            "0:0:0:0:0:0:0:1",
            "::ffff:127.0.0.1",
            " 127.0.0.1",
            "127.0.0.1 ",
            "db01.contoso.com",
            "",
        ] {
            assert_eq!(
                Route::build(DbRouteMode::SshLoopback, host, Some(7), None),
                Err(RouteError::LoopbackLiteralRequired),
                "{host:?}"
            );
        }
    }

    /// Stored columns that do not describe a route are an invalid
    /// route. Nothing is read as plain TCP or as another mode.
    #[test]
    fn attack_unknown_or_incomplete_stored_route_is_not_read_as_another() {
        let f = Route::from_columns;
        assert_eq!(
            f(None, "db01.contoso.com", None, None),
            Err(RouteError::Incomplete)
        );
        for mode in ["tcp", "plain", "direct", "DIRECT_TLS", "ssh", ""] {
            assert_eq!(
                f(
                    Some(mode),
                    "db01.contoso.com",
                    None,
                    Some("db01.contoso.com")
                ),
                Err(RouteError::UnknownMode),
                "{mode:?}"
            );
        }
        // A tunnelled row that lost its gateway is not a direct route.
        assert_eq!(
            f(
                Some("ssh_tls"),
                "db01.contoso.com",
                None,
                Some("db01.contoso.com")
            ),
            Err(RouteError::GatewayRequired)
        );
        assert_eq!(
            f(Some("ssh_loopback"), "db01.contoso.com", Some(7), None),
            Err(RouteError::LoopbackLiteralRequired)
        );
    }

    #[test]
    fn bastion_local_destinations_are_recognised() {
        for host in [
            "127.0.0.1",
            "127.8.9.10",
            "::1",
            "0.0.0.0",
            "::",
            "fe80::1",
            "::ffff:127.0.0.1",
            "localhost",
            "LocalHost",
            "db.localhost",
        ] {
            assert!(is_bastion_local_literal(host), "{host}");
        }
        // An IPv4 link-local address, built from its octets: the
        // repository holds no such literal.
        let link_local = std::net::Ipv4Addr::new(169, 254, 10, 1).to_string();
        assert!(is_bastion_local_literal(&link_local));
        for host in [
            "db01.contoso.com",
            "192.0.2.10",
            "2001:db8::10",
            "localhost.contoso.com",
            "",
        ] {
            assert!(!is_bastion_local_literal(host), "{host}");
        }
    }

    #[test]
    fn ca_bundle_must_be_bounded_pem_of_certificates() {
        assert_eq!(validate_ca_pem(CA), Ok(1));
        let two = format!("{CA}\n{CA}");
        assert_eq!(validate_ca_pem(&two), Ok(2));
        assert_eq!(validate_ca_pem(""), Err(AnchorError::CaEmpty));
        assert_eq!(validate_ca_pem("  \n"), Err(AnchorError::CaEmpty));
        for bad in [
            "not pem",
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----",
            "-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----",
            "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----",
            "-----BEGIN CERTIFICATE-----\nAAAA",
        ] {
            assert_eq!(validate_ca_pem(bad), Err(AnchorError::CaInvalid), "{bad}");
        }
        // A certificate followed by something else is refused whole.
        let trailing = format!("{CA}\ngarbage");
        assert_eq!(validate_ca_pem(&trailing), Err(AnchorError::CaInvalid));
        let many = vec![CA; MAX_CA_CERTIFICATES + 1].join("\n");
        assert_eq!(validate_ca_pem(&many), Err(AnchorError::CaTooMany));
        let huge = "x".repeat(MAX_CA_PEM_BYTES + 1);
        assert_eq!(validate_ca_pem(&huge), Err(AnchorError::CaTooLarge));
    }

    #[test]
    fn certificate_pin_is_a_sha256_in_lowercase_hex() {
        assert_eq!(validate_cert_pin(&"ab".repeat(32)), Ok(()));
        for bad in [
            "",
            "ab",
            &"AB".repeat(32),
            &"zz".repeat(32),
            &"ab".repeat(33),
            "SHA256:abcd",
        ] {
            assert_eq!(
                validate_cert_pin(bad),
                Err(AnchorError::PinInvalid),
                "{bad:?}"
            );
        }
    }

    /// Everything a connection is routed by or trusts moves the
    /// revision; nothing else is part of the fingerprint.
    #[test]
    fn route_revision_changes_with_each_routing_or_trust_fact() {
        let direct = Route::DirectTls {
            tls_server_name: "db01.contoso.com".into(),
        };
        let base = RouteFingerprint {
            route: &direct,
            hostname: "db01.contoso.com",
            port: 5432,
            sql_role: "app",
            tls_ca_pem: None,
            tls_cert_pin: None,
        };
        assert!(!route_revision_must_change(&base, &base.clone()));
        let renamed = Route::DirectTls {
            tls_server_name: "db02.contoso.com".into(),
        };
        let tunnel = Route::SshTls {
            gateway_asset_id: 7,
            tls_server_name: "db01.contoso.com".into(),
        };
        let other_gateway = Route::SshTls {
            gateway_asset_id: 8,
            tls_server_name: "db01.contoso.com".into(),
        };
        let pin = "ab".repeat(32);
        let changed = [
            RouteFingerprint {
                route: &renamed,
                ..base.clone()
            },
            RouteFingerprint {
                route: &tunnel,
                ..base.clone()
            },
            RouteFingerprint {
                hostname: "db02.contoso.com",
                ..base.clone()
            },
            RouteFingerprint {
                port: 5433,
                ..base.clone()
            },
            RouteFingerprint {
                sql_role: "admin",
                ..base.clone()
            },
            RouteFingerprint {
                tls_ca_pem: Some(CA),
                ..base.clone()
            },
            RouteFingerprint {
                tls_cert_pin: Some(&pin),
                ..base.clone()
            },
        ];
        for new in &changed {
            assert!(route_revision_must_change(&base, new), "{new:?}");
        }
        let a = RouteFingerprint {
            route: &tunnel,
            ..base.clone()
        };
        let b = RouteFingerprint {
            route: &other_gateway,
            ..base.clone()
        };
        assert!(route_revision_must_change(&a, &b), "another gateway");
    }

    /// The defaults are the documented ones, and the probe leaves room
    /// for exactly one password.
    #[test]
    fn defaults_and_limits_are_the_documented_ones() {
        assert_eq!(DEFAULT_MAX_MANDATE_MINUTES, 15);
        assert_eq!(DEFAULT_MAX_TRANSPORTS_PER_MANDATE, 4);
        assert_eq!(DEFAULT_MAX_CHANNELS_PER_TRANSPORT, 16);
        assert_eq!(DEFAULT_TRANSPORT_IDLE_MINUTES, 30);
        assert_eq!(DEFAULT_PORT, 2223);
        assert_eq!(limits::MAX_AUTH_ATTEMPTS, 1);
        assert_eq!(limits::MAX_AUTH_REQUESTS, 2);
    }

    /// No variable of this listener has the name of an SFTP one.
    #[cfg(feature = "sftp-mandate")]
    #[test]
    fn environment_variables_do_not_collide_with_sftp() {
        let db = [
            env::LISTENER_FD,
            env::HOST_KEY_FD,
            env::CA_BUNDLE_FD,
            env::CA_BUNDLE_EXPECTED,
            env::MAX_TRANSPORTS_PER_MANDATE,
            env::MAX_CHANNELS_PER_TRANSPORT,
            env::TRANSPORT_IDLE_MINUTES,
            env::MAX_MANDATE_MINUTES,
            env::HOST_KEY_FINGERPRINT,
        ];
        let sftp = [
            crate::sftp_mandate::env::LISTENER_FD,
            crate::sftp_mandate::env::HOST_KEY_FD,
            crate::sftp_mandate::env::MAX_CONNECTIONS_PER_MANDATE,
            crate::sftp_mandate::env::MAX_MANDATE_MINUTES,
            crate::sftp_mandate::env::HOST_KEY_FINGERPRINT,
        ];
        for (i, a) in db.iter().enumerate() {
            assert!(a.starts_with("VAUBAN_DB_"), "{a}");
            assert!(!sftp.contains(a), "{a}");
            for b in &db[i + 1..] {
                assert_ne!(a, b);
            }
        }
    }
}
