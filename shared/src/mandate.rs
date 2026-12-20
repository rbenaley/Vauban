//! Mandate primitives shared by the listeners that authenticate a
//! native client with a short-lived secret.
//!
//! A mandate lets a user keep an ordinary client (an SFTP client, a
//! SQL client). After a TOTP step-up in the web interface, vauban-web
//! shows a secret once. The client presents it as the SSH password of
//! the fixed user [`SSH_USERNAME`]. The secret is a bearer credential:
//! it authenticates the client and selects one mandate row, which
//! names the target. It carries neither the target nor any credential
//! of the target.
//!
//! This module holds what every mandate family has in common: the
//! shape of a secret behind its prefix, its hash, the canonical form
//! of a client address, the reasons a mandate ends, and the checks of
//! a listener's settings. What belongs to one family stays in its own
//! module: its prefix, its limits, its configuration section
//! ([`crate::sftp_mandate`], [`crate::db_mandate`]).
//!
//! It is pure: no I/O, no clock, no allocation beyond the values it
//! returns.
//!
//! The server side only ever stores the SHA3-256 of a secret, as for
//! API keys. A secret is 256 bits of randomness, so the hash needs no
//! salt and no slow function.

use std::net::{IpAddr, SocketAddr};

use sha3::{Digest, Sha3_256};
use subtle::ConstantTimeEq;

/// SSH user name every mandate client presents. It is not an account:
/// the session is attributed to the owner of the mandate.
pub const SSH_USERNAME: &str = "vauban";

/// Length of a secret prefix, underscore included.
pub const SECRET_PREFIX_LEN: usize = 4;

/// Number of hexadecimal digits after the prefix (32 random bytes).
pub const SECRET_HEX_LEN: usize = 64;

/// Number of leading characters kept for display in a mandate list.
pub const DISPLAY_PREFIX_LEN: usize = 8;

/// Every credential prefix of the product. A credential of one kind
/// pasted where another is expected has the wrong shape and reaches
/// no row. A new family adds its prefix here; the tests of this
/// module then check that it collides with none.
pub const KNOWN_PREFIXES: [&str; 4] = [
    // API key.
    "vbn_", // MCP visit ticket.
    "vbw_", // SFTP mandate.
    "vbs_", // SQL mandate.
    "vbd_",
];

/// The shape of the secrets of one mandate family: a prefix of
/// [`SECRET_PREFIX_LEN`] characters, then [`SECRET_HEX_LEN`] lowercase
/// hexadecimal digits.
///
/// The prefix is part of what is hashed. Two families never share a
/// hash, even for the same 32 random bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecretFormat {
    prefix: &'static str,
}

impl SecretFormat {
    /// A format for `prefix`. Used in a constant, a prefix of the
    /// wrong length stops the build.
    pub const fn new(prefix: &'static str) -> Self {
        assert!(
            prefix.len() == SECRET_PREFIX_LEN,
            "a mandate secret prefix is four characters"
        );
        Self { prefix }
    }

    /// The prefix of this family.
    pub const fn prefix(self) -> &'static str {
        self.prefix
    }

    /// Total length of a secret of this family.
    pub const fn secret_len(self) -> usize {
        SECRET_PREFIX_LEN + SECRET_HEX_LEN
    }

    /// True when `candidate` has the exact shape of a secret of this
    /// family, and nothing else.
    pub fn is_well_formed(self, candidate: &str) -> bool {
        let bytes = candidate.as_bytes();
        bytes.len() == self.secret_len()
            && bytes.starts_with(self.prefix.as_bytes())
            && bytes[SECRET_PREFIX_LEN..]
                .iter()
                .all(|b| lower_hex_value(*b).is_some())
    }

    /// Hash what a client presented as its password.
    ///
    /// `None` when the value does not have the shape of a secret of
    /// this family: it is then rejected without asking vauban-access
    /// anything, so an API key, a ticket, a secret of another family
    /// or an account password typed into a client never leaves the
    /// proxy, not even as a hash.
    pub fn hash(self, candidate: &str) -> Option<SecretHash> {
        if !self.is_well_formed(candidate) {
            return None;
        }
        let digest = Sha3_256::digest(candidate.as_bytes());
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        Some(SecretHash(out))
    }

    /// Build a secret from 32 random bytes drawn by the caller.
    ///
    /// The caller owns the randomness (the operating system
    /// generator); this function only fixes the shape, so that every
    /// producer and every parser agree on it.
    pub fn format(self, random: &[u8; 32]) -> String {
        let mut out = String::with_capacity(self.secret_len());
        out.push_str(self.prefix);
        out.push_str(&SecretHash(*random).to_hex());
        out
    }

    /// Leading characters of a secret, kept for display. Empty for a
    /// value that is not a secret of this family.
    pub fn display_prefix(self, secret: &str) -> &str {
        if self.is_well_formed(secret) {
            &secret[..DISPLAY_PREFIX_LEN]
        } else {
            ""
        }
    }

    /// True when `prefix` is what [`Self::display_prefix`] returns for
    /// some secret of this family: the family prefix, then lowercase
    /// hexadecimal digits, [`DISPLAY_PREFIX_LEN`] characters in all.
    pub fn is_valid_display_prefix(self, prefix: &str) -> bool {
        let bytes = prefix.as_bytes();
        bytes.len() == DISPLAY_PREFIX_LEN
            && bytes.starts_with(self.prefix.as_bytes())
            && bytes[SECRET_PREFIX_LEN..]
                .iter()
                .all(|b| lower_hex_value(*b).is_some())
    }
}

/// SHA3-256 of a mandate secret.
///
/// Compared in constant time. `Debug` prints nothing of it: a hash
/// that reaches a log lets its reader ask vauban-access for the
/// target.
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

    /// Lowercase hexadecimal form, for a `secret_hash` column.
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

// ---------------------------------------------------------------------------
// Client address
// ---------------------------------------------------------------------------

/// Canonical form of a peer address.
///
/// An IPv4 address seen through a dual-stack socket arrives as an
/// IPv4-mapped IPv6 address (`::ffff:192.0.2.10`). The web interface
/// and a listener may each see either form of the same client; both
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

// ---------------------------------------------------------------------------
// Why a mandate ends
// ---------------------------------------------------------------------------

/// `revoke_reason`: the owner revoked the mandate.
pub const REVOKE_REASON_OWNER: &str = "owner";
/// `revoke_reason`: a holder of `sessions:supervise` did.
pub const REVOKE_REASON_SUPERVISOR: &str = "supervisor";
/// `revoke_reason`: a newer mandate for the same user and asset
/// replaced it. Written by vauban-access only, never requested.
pub const REVOKE_REASON_SUPERSEDED: &str = "superseded";
/// `revoke_reason`: what the mandate rested on was withdrawn (account
/// disabled, asset deleted, access revoked).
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

// ---------------------------------------------------------------------------
// Listener settings
// ---------------------------------------------------------------------------

/// True when `host` may be shown to a user as the server to connect
/// to: an IP literal, or a DNS name made of labels of letters, digits
/// and hyphens. No scheme, no port, no path, no space.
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

/// Check the three keys every **enabled** mandate listener has, and
/// return the address to bind. `section` is the configuration section
/// as an operator reads it (`[ssh.sftp]`); the error names the key at
/// fault.
pub fn validate_listener(
    section: &str,
    bind_addr: &str,
    advertised_host: &str,
    host_key_path: &str,
) -> Result<SocketAddr, String> {
    let addr: SocketAddr = bind_addr.parse().map_err(|_| {
        format!("{section} bind_addr = {bind_addr:?} is not an address of the form ip:port")
    })?;
    if addr.port() == 0 {
        return Err(format!("{section} bind_addr must name a port other than 0"));
    }
    if !is_valid_advertised_host(advertised_host) {
        return Err(format!(
            "{section} advertised_host = {advertised_host:?} must be a host name or an IP address"
        ));
    }
    if host_key_path.trim().is_empty() {
        return Err(format!("{section} host_key_path must not be empty"));
    }
    Ok(addr)
}

/// Check that `value` is between 1 and `ceiling`. The error names the
/// section and the key.
pub fn check_bound(section: &str, key: &str, value: u32, ceiling: u32) -> Result<(), String> {
    if (1..=ceiling).contains(&value) {
        Ok(())
    } else {
        Err(format!(
            "{section} {key} = {value} must be between 1 and {ceiling}"
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: SecretFormat = SecretFormat::new("vbs_");
    const B: SecretFormat = SecretFormat::new("vbd_");

    fn random(byte: u8) -> [u8; 32] {
        [byte; 32]
    }

    #[test]
    fn a_secret_has_the_documented_shape() {
        let secret = A.format(&random(0xab));
        assert_eq!(secret.len(), 68);
        assert_eq!(A.secret_len(), 68);
        assert!(secret.starts_with("vbs_"));
        assert!(A.is_well_formed(&secret));
        assert_eq!(A.display_prefix(&secret), "vbs_abab");
        assert!(A.is_valid_display_prefix("vbs_abab"));
    }

    #[test]
    fn known_prefixes_are_distinct_and_of_one_length() {
        for (i, a) in KNOWN_PREFIXES.iter().enumerate() {
            assert_eq!(a.len(), SECRET_PREFIX_LEN, "{a}");
            assert!(a.ends_with('_'), "{a}");
            for b in &KNOWN_PREFIXES[i + 1..] {
                assert_ne!(a, b);
            }
        }
        for format in [A, B] {
            assert!(KNOWN_PREFIXES.contains(&format.prefix()));
        }
    }

    /// The same 32 random bytes give two secrets, one per family, and
    /// neither is accepted by the other family.
    #[test]
    fn attack_secret_of_another_family_is_rejected() {
        let a = A.format(&random(7));
        let b = B.format(&random(7));
        assert_ne!(a, b);
        assert!(A.is_well_formed(&a) && !A.is_well_formed(&b));
        assert!(B.is_well_formed(&b) && !B.is_well_formed(&a));
        assert!(A.hash(&b).is_none(), "refused at the shape, before a hash");
        assert!(B.hash(&a).is_none());
        assert_eq!(A.display_prefix(&b), "");
        assert!(!A.is_valid_display_prefix(B.display_prefix(&b)));
    }

    /// The prefix is hashed: the same random bytes never give the same
    /// hash in two families.
    #[test]
    fn attack_two_families_never_share_a_hash() {
        let a = A.hash(&A.format(&random(7))).expect("hash");
        let b = B.hash(&B.format(&random(7))).expect("hash");
        assert!(!a.matches(&b));
        assert_ne!(a.to_hex(), b.to_hex());
    }

    #[test]
    fn every_other_known_prefix_is_refused_by_a_family() {
        let tail = "0".repeat(SECRET_HEX_LEN);
        for prefix in KNOWN_PREFIXES {
            let candidate = format!("{prefix}{tail}");
            assert_eq!(A.is_well_formed(&candidate), prefix == "vbs_", "{prefix}");
            assert_eq!(B.is_well_formed(&candidate), prefix == "vbd_", "{prefix}");
        }
    }

    #[test]
    fn malformed_secrets_are_refused() {
        let good = A.format(&random(1));
        let upper = good.to_uppercase();
        let short = &good[..good.len() - 1];
        let long = format!("{good}0");
        let spaced = format!(" {good}");
        let non_hex = format!("vbs_{}", "g".repeat(SECRET_HEX_LEN));
        for bad in ["", "vbs_", short, &long, &upper, &spaced, &non_hex] {
            assert!(!A.is_well_formed(bad), "{bad:?}");
            assert!(A.hash(bad).is_none(), "{bad:?}");
            assert_eq!(A.display_prefix(bad), "");
        }
    }

    #[test]
    fn display_prefix_validation_is_exact() {
        for bad in [
            "",
            "vbs_",
            "vbs_abc",
            "vbs_abcde",
            "vbd_abcd",
            "vbs_ABCD",
            "vbs_abcg",
        ] {
            assert!(!A.is_valid_display_prefix(bad), "{bad:?}");
        }
        assert!(A.is_valid_display_prefix("vbs_0f9a"));
    }

    #[test]
    fn hash_round_trips_through_hex_and_bytes() {
        let hash = A.hash(&A.format(&random(3))).expect("hash");
        let hex = hash.to_hex();
        assert_eq!(hex.len(), 64);
        assert!(SecretHash::from_hex(&hex).expect("hex").matches(&hash));
        assert!(SecretHash::from_bytes(hash.to_bytes()).matches(&hash));
        assert!(SecretHash::from_hex(&hex.to_uppercase()).is_none());
        assert!(SecretHash::from_hex(&hex[..63]).is_none());
        assert_eq!(format!("{hash:?}"), "SecretHash([REDACTED])");
    }

    #[test]
    fn mapped_and_plain_ipv4_are_the_same_address() {
        let plain: IpAddr = "192.0.2.10".parse().expect("ip");
        let mapped: IpAddr = "::ffff:192.0.2.10".parse().expect("ip");
        assert!(same_address(plain, mapped));
        assert_eq!(parse_canonical_ip("::ffff:192.0.2.10"), Some(plain));
        assert!(!same_address(plain, "192.0.2.11".parse().expect("ip")));
        for bad in [
            "",
            "bastion.contoso.com",
            "192.0.2.10:22",
            " 192.0.2.10",
            "fe80::1%em0",
        ] {
            assert_eq!(parse_canonical_ip(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn requestable_reasons_exclude_superseded() {
        assert!(is_requestable_revoke_reason(REVOKE_REASON_OWNER));
        assert!(is_requestable_revoke_reason(REVOKE_REASON_SUPERVISOR));
        assert!(is_requestable_revoke_reason(REVOKE_REASON_POLICY));
        assert!(!is_requestable_revoke_reason(REVOKE_REASON_SUPERSEDED));
        assert!(!is_requestable_revoke_reason(""));
        assert!(!is_requestable_revoke_reason("Owner"));
    }

    #[test]
    fn listener_checks_name_the_section_and_the_key() {
        let ok = validate_listener(
            "[ssh.test]",
            "192.0.2.10:2222",
            "bastion.contoso.com",
            "/var/lib/vauban/key",
        );
        assert_eq!(ok.map(|a| a.port()), Ok(2222));
        for (bind, host, key, needle) in [
            ("", "bastion.contoso.com", "/k", "bind_addr"),
            (
                "bastion.contoso.com:22",
                "bastion.contoso.com",
                "/k",
                "bind_addr",
            ),
            ("192.0.2.10:0", "bastion.contoso.com", "/k", "bind_addr"),
            ("192.0.2.10:22", "", "/k", "advertised_host"),
            ("192.0.2.10:22", "sftp://bastion", "/k", "advertised_host"),
            (
                "192.0.2.10:22",
                "bastion.contoso.com:22",
                "/k",
                "advertised_host",
            ),
            (
                "192.0.2.10:22",
                "bastion.contoso.com",
                "  ",
                "host_key_path",
            ),
        ] {
            let err = validate_listener("[ssh.test]", bind, host, key).expect_err("refused");
            assert!(err.starts_with("[ssh.test] "), "{err}");
            assert!(err.contains(needle), "{err}");
        }
    }

    #[test]
    fn bound_check_is_inclusive_and_refuses_zero() {
        assert!(check_bound("[s]", "k", 1, 16).is_ok());
        assert!(check_bound("[s]", "k", 16, 16).is_ok());
        for bad in [0, 17, u32::MAX] {
            let err = check_bound("[s]", "k", bad, 16).expect_err("refused");
            assert_eq!(err, format!("[s] k = {bad} must be between 1 and 16"));
        }
    }
}
