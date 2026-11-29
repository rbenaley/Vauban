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

use std::net::IpAddr;

use sha3::{Digest, Sha3_256};
use subtle::ConstantTimeEq;

/// SSH user name every SFTP client presents. It is not an account: the
/// session is attributed to the owner of the mandate.
pub const SSH_USERNAME: &str = "vauban";

/// Prefix of a mandate secret. Distinct from the API key prefix (`vbn_`)
/// and from the MCP ticket prefix (`vbw_`): a credential of another kind
/// pasted into an SFTP client has the wrong shape and reaches no row.
pub const SECRET_PREFIX: &str = "vbs_";

/// Number of hexadecimal digits after the prefix (32 random bytes).
pub const SECRET_HEX_LEN: usize = 64;

/// Total length of a secret.
pub const SECRET_LEN: usize = SECRET_PREFIX.len() + SECRET_HEX_LEN;

/// Number of leading characters kept for display in the mandate list.
pub const DISPLAY_PREFIX_LEN: usize = 8;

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

/// `sftp_mandates.revoke_reason`: the owner revoked the mandate.
pub const REVOKE_REASON_OWNER: &str = "owner";
/// `sftp_mandates.revoke_reason`: a holder of `sessions:supervise` did.
pub const REVOKE_REASON_SUPERVISOR: &str = "supervisor";
/// `sftp_mandates.revoke_reason`: a newer mandate for the same user and
/// asset replaced it. Written by vauban-access only, never requested.
pub const REVOKE_REASON_SUPERSEDED: &str = "superseded";

/// `sftp_mandates.revoke_reason`: what the mandate rested on was
/// withdrawn (account disabled, asset deleted, access revoked).
pub const REVOKE_REASON_POLICY: &str = "policy";

/// The reasons a caller may give when it revokes a mandate.
///
/// `superseded` is absent on purpose: vauban-access writes it itself
/// when a new mandate replaces the previous one.
pub fn is_requestable_revoke_reason(reason: &str) -> bool {
    reason == REVOKE_REASON_OWNER
        || reason == REVOKE_REASON_SUPERVISOR
        || reason == REVOKE_REASON_POLICY
}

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

/// SHA3-256 of a mandate secret.
///
/// Compared in constant time. `Debug` prints nothing of it: a hash that
/// reaches a log lets its reader ask vauban-access for the target.
#[derive(Clone, Copy)]
pub struct SecretHash([u8; 32]);

impl SecretHash {
    /// Wrap 32 bytes received over a pipe or read from the database.
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The 32 bytes, for a pipe message.
    pub const fn to_bytes(self) -> [u8; 32] {
        self.0
    }

    /// Lowercase hexadecimal form, for the `secret_hash` column.
    pub fn to_hex(self) -> String {
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(64);
        for byte in self.0 {
            out.push(char::from(DIGITS[usize::from(byte >> 4)]));
            out.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
        }
        out
    }

    /// Read the hexadecimal form. Exactly 64 lowercase digits.
    pub fn from_hex(hex: &str) -> Option<Self> {
        let digits = hex.as_bytes();
        if digits.len() != 64 {
            return None;
        }
        let mut out = [0u8; 32];
        for (slot, pair) in out.iter_mut().zip(digits.as_chunks::<2>().0) {
            let hi = lower_hex_value(pair[0])?;
            let lo = lower_hex_value(pair[1])?;
            *slot = (hi << 4) | lo;
        }
        Some(Self(out))
    }

    /// Constant-time equality.
    pub fn matches(&self, other: &SecretHash) -> bool {
        bool::from(self.0.ct_eq(&other.0))
    }
}

impl std::fmt::Debug for SecretHash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretHash([REDACTED])")
    }
}

fn lower_hex_value(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        _ => None,
    }
}

/// True when `candidate` has the exact shape of a mandate secret:
/// [`SECRET_PREFIX`] followed by [`SECRET_HEX_LEN`] lowercase
/// hexadecimal digits, and nothing else.
pub fn is_well_formed_secret(candidate: &str) -> bool {
    let bytes = candidate.as_bytes();
    bytes.len() == SECRET_LEN
        && bytes.starts_with(SECRET_PREFIX.as_bytes())
        && bytes[SECRET_PREFIX.len()..]
            .iter()
            .all(|b| lower_hex_value(*b).is_some())
}

/// Hash what a client presented as its password.
///
/// `None` when the value does not have the shape of a secret: it is then
/// rejected without asking vauban-access anything, so an API key, a
/// ticket or an account password typed into an SFTP client never leaves
/// the proxy, not even as a hash.
pub fn hash_secret(candidate: &str) -> Option<SecretHash> {
    if !is_well_formed_secret(candidate) {
        return None;
    }
    let digest = Sha3_256::digest(candidate.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Some(SecretHash(out))
}

/// Build the secret from 32 random bytes drawn by the caller.
///
/// The caller owns the randomness (the operating system generator); this
/// function only fixes the shape, so that every producer and every
/// parser agree on it.
pub fn format_secret(random: &[u8; 32]) -> String {
    let mut out = String::with_capacity(SECRET_LEN);
    out.push_str(SECRET_PREFIX);
    out.push_str(&SecretHash(*random).to_hex());
    out
}

/// Leading characters of a secret, kept for display. Empty for a value
/// that is not a secret.
pub fn display_prefix(secret: &str) -> &str {
    if is_well_formed_secret(secret) {
        &secret[..DISPLAY_PREFIX_LEN]
    } else {
        ""
    }
}

/// Canonical form of a peer address.
///
/// An IPv4 address seen through a dual-stack socket arrives as an
/// IPv4-mapped IPv6 address (`::ffff:192.0.2.10`). The web interface and
/// the SFTP listener may each see either form of the same client; both
/// sides compare canonical forms.
pub fn canonical_ip(ip: IpAddr) -> IpAddr {
    ip.to_canonical()
}

/// Parse an address received as text and return its canonical form.
/// `None` for anything that is not an address: no host name, no port,
/// no zone, no surrounding space.
pub fn parse_canonical_ip(text: &str) -> Option<IpAddr> {
    text.parse::<IpAddr>().ok().map(canonical_ip)
}

/// True when two addresses, each in any accepted form, are the same
/// client address.
pub fn same_address(a: IpAddr, b: IpAddr) -> bool {
    canonical_ip(a) == canonical_ip(b)
}

/// True when `host` may be shown to a user as the server to connect to:
/// an IP literal, or a DNS name made of labels of letters, digits and
/// hyphens. No scheme, no port, no path, no space.
pub fn is_valid_advertised_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    if host.parse::<IpAddr>().is_ok() {
        return true;
    }
    host.split('.').all(|label| {
        (1..=63).contains(&label.len())
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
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
        let addr: std::net::SocketAddr = self.bind_addr.parse().map_err(|_| {
            format!(
                "[ssh.sftp] bind_addr = {:?} is not an address of the form ip:port",
                self.bind_addr
            )
        })?;
        if addr.port() == 0 {
            return Err("[ssh.sftp] bind_addr must name a port other than 0".to_string());
        }
        if !is_valid_advertised_host(self.advertised_host) {
            return Err(format!(
                "[ssh.sftp] advertised_host = {:?} must be a host name or an IP address",
                self.advertised_host
            ));
        }
        if self.host_key_path.trim().is_empty() {
            return Err("[ssh.sftp] host_key_path must not be empty".to_string());
        }
        if !(1..=MAX_MANDATE_MINUTES_CEILING).contains(&self.max_mandate_minutes) {
            return Err(format!(
                "[ssh.sftp] max_mandate_minutes = {} must be between 1 and {}",
                self.max_mandate_minutes, MAX_MANDATE_MINUTES_CEILING
            ));
        }
        if !(1..=MAX_CONNECTIONS_PER_MANDATE_CEILING).contains(&self.max_connections_per_mandate) {
            return Err(format!(
                "[ssh.sftp] max_connections_per_mandate = {} must be between 1 and {}",
                self.max_connections_per_mandate, MAX_CONNECTIONS_PER_MANDATE_CEILING
            ));
        }
        Ok(addr)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
