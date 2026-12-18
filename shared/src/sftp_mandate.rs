//! SFTP mandate: the secret an SFTP client presents, and the bounds of
//! the listener that receives it.
//!
//! A mandate lets a user keep an ordinary SFTP client. After a TOTP
//! step-up in the web interface, vauban-web shows a secret once. The
//! client presents it as the SSH password of the fixed user
//! [`SSH_USERNAME`]. The secret is a bearer credential: it authenticates
//! the client and selects one mandate row, which names the target. It
//! carries neither the target nor any credential of the target.
//!
//! What every mandate family shares (the shape of a secret behind its
//! prefix, its hash, the canonical client address, the reasons a
//! mandate ends) lives in [`crate::mandate`] and is re-exported here.
//! This module keeps what is SFTP's own: its prefix, its limits and
//! its configuration section.
//!
//! This module is pure: no I/O, no clock, no allocation beyond the
//! values it returns. Three services use it:
//!
//! - vauban-web draws the secret ([`format_secret`]) and sends only its
//!   hash to vauban-access;
//! - vauban-access stores the hash and compares it;
//! - vauban-proxy-ssh hashes what a client presents ([`hash_secret`]),
//!   then forgets the secret.
//!
//! The server side only ever stores the SHA3-256 of the secret, as for
//! API keys. The secret is 256 bits of randomness, so the hash needs no
//! salt and no slow function.

use crate::mandate::SecretFormat;
pub use crate::mandate::{
    DISPLAY_PREFIX_LEN, REVOKE_REASON_OWNER, REVOKE_REASON_POLICY, REVOKE_REASON_SUPERSEDED,
    REVOKE_REASON_SUPERVISOR, SECRET_HEX_LEN, SSH_USERNAME, SecretHash, canonical_ip,
    is_requestable_revoke_reason, is_valid_advertised_host, parse_canonical_ip, same_address,
};

/// Prefix of a mandate secret. Distinct from the API key prefix (`vbn_`)
/// and from the MCP ticket prefix (`vbw_`): a credential of another kind
/// pasted into an SFTP client has the wrong shape and reaches no row.
pub const SECRET_PREFIX: &str = "vbs_";

/// The shape of an SFTP mandate secret.
pub const SECRET_FORMAT: SecretFormat = SecretFormat::new(SECRET_PREFIX);

/// Total length of a secret.
pub const SECRET_LEN: usize = SECRET_FORMAT.secret_len();

/// Name of the journal file of an SFTP session, under
/// `YYYY/MM/<session>/`.
pub const JOURNAL_FILE_NAME: &str = "session.sftp.jsonl";

/// Value of `proxy_sessions.recording_format` for an SFTP journal.
pub const RECORDING_FORMAT: &str = "sftp-jsonl-v1";

/// Environment variables the supervisor hands to the children. One
/// definition, so the two ends of each hand-off cannot drift.
pub mod env {
    /// To vauban-proxy-ssh: the pre-bound listening socket.
    pub const LISTENER_FD: &str = "VAUBAN_SFTP_LISTENER_FD";
    /// To vauban-proxy-ssh: read-only descriptor on the host key file.
    pub const HOST_KEY_FD: &str = "VAUBAN_SFTP_HOST_KEY_FD";
    /// To vauban-proxy-ssh: `[ssh.sftp].max_connections_per_mandate`.
    pub const MAX_CONNECTIONS_PER_MANDATE: &str = "VAUBAN_SFTP_MAX_CONNECTIONS_PER_MANDATE";
    /// To vauban-access: `[ssh.sftp].max_mandate_minutes`.
    pub const MAX_MANDATE_MINUTES: &str = "VAUBAN_SFTP_MAX_MANDATE_MINUTES";
    /// To vauban-web: SHA-256 fingerprint of the listener's host key,
    /// shown next to the secret so the user can check the server.
    pub const HOST_KEY_FINGERPRINT: &str = "VAUBAN_SFTP_HOST_KEY_FINGERPRINT";
}

/// Default of `[ssh.sftp].max_mandate_minutes`.
pub const DEFAULT_MAX_MANDATE_MINUTES: u32 = 15;
/// Largest `[ssh.sftp].max_mandate_minutes` (one day).
pub const MAX_MANDATE_MINUTES_CEILING: u32 = 24 * 60;
/// Default of `[ssh.sftp].max_connections_per_mandate`.
pub const DEFAULT_MAX_CONNECTIONS_PER_MANDATE: u32 = 2;
/// Largest `[ssh.sftp].max_connections_per_mandate`.
pub const MAX_CONNECTIONS_PER_MANDATE_CEILING: u32 = 16;

/// Bounds of the listener and of the SFTP decoder.
///
/// They are constants of the code, not configuration: a bound that an
/// operator could set to zero is not a bound. Changing one is a release.
/// Reaching one closes the connection; nothing is dropped silently.
pub mod limits {
    use std::time::Duration;

    /// Password attempts per connection. One: a wrong secret is not
    /// retried on the same connection.
    pub const MAX_AUTH_ATTEMPTS: usize = 1;

    /// Connections from one address that have not authenticated yet.
    pub const MAX_UNAUTHENTICATED_PER_ADDRESS: usize = 4;

    /// Connections held by the process, authenticated or not.
    pub const MAX_CONNECTIONS: usize = 256;

    /// Time a client has to authenticate.
    pub const AUTH_TIMEOUT: Duration = Duration::from_secs(30);

    /// Largest SFTP packet, length prefix excluded. The size common
    /// servers accept at most.
    pub const MAX_PACKET_BYTES: usize = 256 * 1024;

    /// File and directory handles open on one connection.
    pub const MAX_OPEN_HANDLES: usize = 64;

    /// Requests sent and not answered yet on one connection. Clients
    /// send several dozen ahead of the replies.
    pub const MAX_PENDING_REQUESTS: usize = 128;

    /// Longest path, in bytes.
    pub const MAX_PATH_BYTES: usize = 4096;
}

/// True when `candidate` has the exact shape of a mandate secret:
/// [`SECRET_PREFIX`] followed by [`SECRET_HEX_LEN`] lowercase
/// hexadecimal digits, and nothing else.
pub fn is_well_formed_secret(candidate: &str) -> bool {
    SECRET_FORMAT.is_well_formed(candidate)
}

/// Hash what a client presented as its password.
///
/// `None` when the value does not have the shape of a secret: it is then
/// rejected without asking vauban-access anything, so an API key, a
/// ticket or an account password typed into an SFTP client never leaves
/// the proxy, not even as a hash.
pub fn hash_secret(candidate: &str) -> Option<SecretHash> {
    SECRET_FORMAT.hash(candidate)
}

/// Build the secret from 32 random bytes drawn by the caller.
///
/// The caller owns the randomness (the operating system generator); this
/// function only fixes the shape, so that every producer and every
/// parser agree on it.
pub fn format_secret(random: &[u8; 32]) -> String {
    SECRET_FORMAT.format(random)
}

/// Leading characters of a secret, kept for display. Empty for a value
/// that is not a secret.
pub fn display_prefix(secret: &str) -> &str {
    SECRET_FORMAT.display_prefix(secret)
}

/// The keys of `[ssh.sftp]`, as read from the configuration file.
///
/// The supervisor and vauban-web each read the file; both validate with
/// [`ListenerSettings::validate`], so a value one accepts the other
/// accepts too.
#[derive(Debug, Clone, Copy)]
pub struct ListenerSettings<'a> {
    pub bind_addr: &'a str,
    pub advertised_host: &'a str,
    pub host_key_path: &'a str,
    pub max_mandate_minutes: u32,
    pub max_connections_per_mandate: u32,
}

impl ListenerSettings<'_> {
    /// Check the settings of an **enabled** listener and return the
    /// address to bind. The error names the key at fault.
    pub fn validate(&self) -> Result<std::net::SocketAddr, String> {
        const SECTION: &str = "[ssh.sftp]";
        let addr = crate::mandate::validate_listener(
            SECTION,
            self.bind_addr,
            self.advertised_host,
            self.host_key_path,
        )?;
        crate::mandate::check_bound(
            SECTION,
            "max_mandate_minutes",
            self.max_mandate_minutes,
            MAX_MANDATE_MINUTES_CEILING,
        )?;
        crate::mandate::check_bound(
            SECTION,
            "max_connections_per_mandate",
            self.max_connections_per_mandate,
            MAX_CONNECTIONS_PER_MANDATE_CEILING,
        )?;
        Ok(addr)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha3::{Digest, Sha3_256};
    use std::net::IpAddr;

    fn settings() -> ListenerSettings<'static> {
        ListenerSettings {
            bind_addr: "192.0.2.10:2222",
            advertised_host: "bastion.contoso.com",
            host_key_path: "/var/lib/vauban/sftp_host_ed25519",
            max_mandate_minutes: 15,
            max_connections_per_mandate: 2,
        }
    }

    #[test]
    fn listener_settings_accept_the_documented_example() {
        let addr = settings().validate().expect("valid");
        assert_eq!(addr.port(), 2222);
        assert!(
            ListenerSettings {
                bind_addr: "[2001:db8::10]:22",
                advertised_host: "2001:db8::10",
                ..settings()
            }
            .validate()
            .is_ok()
        );
    }

    #[test]
    fn listener_settings_refuse_each_bad_value() {
        let cases: [(ListenerSettings<'static>, &str); 12] = [
            (
                ListenerSettings {
                    bind_addr: "",
                    ..settings()
                },
                "bind_addr",
            ),
            (
                ListenerSettings {
                    bind_addr: "bastion.contoso.com:22",
                    ..settings()
                },
                "bind_addr",
            ),
            (
                ListenerSettings {
                    bind_addr: "192.0.2.10",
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
                    advertised_host: "sftp://bastion",
                    ..settings()
                },
                "advertised_host",
            ),
            (
                ListenerSettings {
                    advertised_host: "bastion.contoso.com:22",
                    ..settings()
                },
                "advertised_host",
            ),
            (
                ListenerSettings {
                    advertised_host: "bas tion",
                    ..settings()
                },
                "advertised_host",
            ),
            (
                ListenerSettings {
                    host_key_path: "  ",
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
                    max_connections_per_mandate: 0,
                    ..settings()
                },
                "max_connections_per_mandate",
            ),
        ];
        for (candidate, key) in cases {
            let err = candidate.validate().expect_err(key);
            assert!(err.contains(key), "{err}");
        }
        assert!(
            ListenerSettings {
                max_connections_per_mandate: 17,
                ..settings()
            }
            .validate()
            .is_err()
        );
    }

    #[test]
    fn advertised_host_shape() {
        for good in [
            "bastion",
            "bastion.contoso.com",
            "192.0.2.10",
            "2001:db8::10",
            "a-b.c",
        ] {
            assert!(is_valid_advertised_host(good), "{good}");
        }
        let long = "a".repeat(254);
        for bad in [
            "",
            "-a.com",
            "a-.com",
            "a..b",
            "a_b",
            "a/b",
            "a b",
            "a:22",
            long.as_str(),
        ] {
            assert!(!is_valid_advertised_host(bad), "{bad}");
        }
    }

    #[test]
    fn configuration_defaults_and_env_names_are_pinned() {
        assert_eq!(DEFAULT_MAX_MANDATE_MINUTES, 15);
        assert_eq!(MAX_MANDATE_MINUTES_CEILING, 1440);
        assert_eq!(DEFAULT_MAX_CONNECTIONS_PER_MANDATE, 2);
        assert_eq!(MAX_CONNECTIONS_PER_MANDATE_CEILING, 16);
        assert_eq!(env::LISTENER_FD, "VAUBAN_SFTP_LISTENER_FD");
        assert_eq!(env::HOST_KEY_FD, "VAUBAN_SFTP_HOST_KEY_FD");
        assert_eq!(
            env::MAX_CONNECTIONS_PER_MANDATE,
            "VAUBAN_SFTP_MAX_CONNECTIONS_PER_MANDATE"
        );
        assert_eq!(env::MAX_MANDATE_MINUTES, "VAUBAN_SFTP_MAX_MANDATE_MINUTES");
        assert_eq!(
            env::HOST_KEY_FINGERPRINT,
            "VAUBAN_SFTP_HOST_KEY_FINGERPRINT"
        );
        assert!(is_requestable_revoke_reason(REVOKE_REASON_OWNER));
        assert!(is_requestable_revoke_reason(REVOKE_REASON_SUPERVISOR));
        assert!(is_requestable_revoke_reason(REVOKE_REASON_POLICY));
        assert!(!is_requestable_revoke_reason(REVOKE_REASON_SUPERSEDED));
        assert!(!is_requestable_revoke_reason(""));
    }

    const SAMPLE: [u8; 32] = [
        0x00, 0x01, 0x02, 0x03, 0x0a, 0x0b, 0x0c, 0x0d, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70,
        0x80, 0x90, 0xa0, 0xb0, 0xc0, 0xd0, 0xe0, 0xf0, 0xff, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
        0x77, 0x88,
    ];

    #[test]
    fn secret_has_the_documented_shape() {
        let secret = format_secret(&SAMPLE);
        assert_eq!(secret.len(), SECRET_LEN);
        assert_eq!(SECRET_LEN, 68);
        assert!(secret.starts_with("vbs_"));
        assert!(is_well_formed_secret(&secret));
        assert_eq!(&secret[4..12], "00010203");
    }

    #[test]
    fn hash_is_the_sha3_256_of_the_whole_secret() {
        let secret = format_secret(&SAMPLE);
        let hash = hash_secret(&secret).expect("well formed");
        let expected = Sha3_256::digest(secret.as_bytes());
        assert_eq!(hash.to_bytes().as_slice(), expected.as_slice());
        // Deterministic, and sensitive to every character.
        assert!(hash.matches(&hash_secret(&secret).expect("again")));
        let mut other = SAMPLE;
        other[31] ^= 1;
        let other_hash = hash_secret(&format_secret(&other)).expect("well formed");
        assert!(!hash.matches(&other_hash));
    }

    #[test]
    fn hex_round_trips_and_is_strict() {
        let hash = hash_secret(&format_secret(&SAMPLE)).expect("well formed");
        let hex = hash.to_hex();
        assert_eq!(hex.len(), 64);
        assert!(
            SecretHash::from_hex(&hex)
                .expect("round trip")
                .matches(&hash)
        );
        assert!(
            SecretHash::from_hex(&hex.to_uppercase()).is_none(),
            "uppercase"
        );
        assert!(SecretHash::from_hex(&hex[..63]).is_none(), "short");
        assert!(SecretHash::from_hex(&format!("{hex}0")).is_none(), "long");
        assert!(SecretHash::from_hex(&hex.replace('a', "g")).is_none() || !hex.contains('a'));
    }

    #[test]
    fn malformed_candidates_are_refused_without_hashing() {
        let good = format_secret(&SAMPLE);
        let cases = [
            String::new(),
            "vbs_".to_string(),
            good[..67].to_string(),
            format!("{good}0"),
            good.to_uppercase(),
            good.replacen("vbs_", "VBS_", 1),
            format!(" {}", &good[..67]),
            good.replace('0', "g"),
            format!("{}\n", &good[..67]),
        ];
        for case in cases {
            assert!(!is_well_formed_secret(&case), "accepted {case:?}");
            assert!(hash_secret(&case).is_none(), "hashed {case:?}");
        }
    }

    /// A credential of another kind has the right length class but the
    /// wrong prefix. It must not even be hashed: nothing derived from an
    /// API key or an MCP ticket is ever sent to vauban-access as if it
    /// were a mandate.
    #[test]
    fn attack_secret_with_foreign_prefix_is_rejected() {
        let tail = &format_secret(&SAMPLE)[4..];
        for prefix in ["vbn_", "vbw_", "vbs-", "xvbs", "vbs", ""] {
            let forged = format!("{prefix}{tail}");
            assert!(!is_well_formed_secret(&forged), "accepted {forged:?}");
            assert!(hash_secret(&forged).is_none());
            assert_eq!(display_prefix(&forged), "");
        }
    }

    #[test]
    fn display_prefix_never_reveals_more_than_eight_characters() {
        let secret = format_secret(&SAMPLE);
        assert_eq!(display_prefix(&secret), "vbs_0001");
        assert_eq!(display_prefix(&secret).len(), DISPLAY_PREFIX_LEN);
    }

    #[test]
    fn debug_of_a_hash_prints_nothing_of_it() {
        let hash = hash_secret(&format_secret(&SAMPLE)).expect("well formed");
        let printed = format!("{hash:?}");
        assert_eq!(printed, "SecretHash([REDACTED])");
        assert!(!printed.contains(&hash.to_hex()[..8]));
    }

    #[test]
    fn canonical_form_folds_mapped_ipv4() {
        let v4: IpAddr = "192.0.2.10".parse().expect("v4");
        let mapped: IpAddr = "::ffff:192.0.2.10".parse().expect("mapped");
        let v6: IpAddr = "2001:db8::1".parse().expect("v6");
        assert_eq!(canonical_ip(mapped), v4);
        assert_eq!(canonical_ip(v4), v4);
        assert_eq!(canonical_ip(v6), v6);
        assert!(same_address(v4, mapped));
        assert!(!same_address(v4, v6));
    }

    /// The mapped form of another address is another address: folding
    /// must not make two different clients equal.
    #[test]
    fn attack_mapped_ipv4_does_not_bypass_address_match() {
        let allowed: IpAddr = "192.0.2.10".parse().expect("v4");
        for other in [
            "::ffff:192.0.2.11",
            "192.0.2.11",
            "::ffff:198.51.100.10",
            "2001:db8::c000:20a",
            "::192.0.2.10",
            "::1",
        ] {
            let other: IpAddr = other.parse().expect("address");
            assert!(!same_address(allowed, other), "{other} matched {allowed}");
        }
    }

    #[test]
    fn address_text_is_parsed_strictly() {
        assert!(parse_canonical_ip("192.0.2.10").is_some());
        assert_eq!(
            parse_canonical_ip("::ffff:192.0.2.10"),
            parse_canonical_ip("192.0.2.10")
        );
        for bad in [
            "",
            " 192.0.2.10",
            "192.0.2.10 ",
            "192.0.2.10:22",
            "bastion.contoso.com",
            "fe80::1%eth0",
            "192.0.2",
        ] {
            assert!(parse_canonical_ip(bad).is_none(), "accepted {bad:?}");
        }
    }

    /// The bounds are part of the contract: a change must be a deliberate
    /// edit of this test, not a side effect.
    #[test]
    fn limits_are_pinned() {
        use limits::*;
        assert_eq!(MAX_AUTH_ATTEMPTS, 1);
        assert_eq!(MAX_UNAUTHENTICATED_PER_ADDRESS, 4);
        assert_eq!(MAX_CONNECTIONS, 256);
        assert_eq!(AUTH_TIMEOUT.as_secs(), 30);
        assert_eq!(MAX_PACKET_BYTES, 262_144);
        assert_eq!(MAX_OPEN_HANDLES, 64);
        assert_eq!(MAX_PENDING_REQUESTS, 128);
        assert_eq!(MAX_PATH_BYTES, 4096);
    }

    #[test]
    fn names_are_pinned() {
        assert_eq!(SSH_USERNAME, "vauban");
        assert_eq!(JOURNAL_FILE_NAME, "session.sftp.jsonl");
        assert_eq!(RECORDING_FORMAT, "sftp-jsonl-v1");
    }
}
