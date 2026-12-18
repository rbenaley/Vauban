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
