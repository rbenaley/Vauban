//! Vault ciphertext envelope shape detection (parse-only).
//!
//! Encrypted values produced by `vauban-vault` use the wire form
//! `"v{digits}:{payload}"` (typically base64 after the colon). This module
//! classifies that shape **without** validating base64, decrypting, or
//! touching any key material (I1). Crypto stays exclusively in
//! `vauban-vault`; consumers that only need the plaintext-vs-envelope branch
//! (web MFA / credentials, supervisor `migrate_secrets`) share this single
//! definition (I2).

/// Check whether `value` looks like a vauban-vault versioned envelope.
///
/// Encrypted values have the format `"v{digit(s)}:{non_empty_payload}"`.
/// This function does **not** validate the base64 payload or attempt
/// decryption.
///
/// # Invariants
///
/// - I1: shape-only (no crypto, no base64 decode)
/// - I3: `len >= 4`, prefix `v`, ASCII digits between `v` and `:`,
///   non-empty payload after `:` (so `"v1:"` is rejected via length)
pub fn is_vault_envelope(value: &str) -> bool {
    if value.len() < 4 {
        return false;
    }
    if !value.starts_with('v') {
        return false;
    }
    let Some(colon_pos) = value.find(':') else {
        return false;
    };
    if colon_pos < 2 {
        return false;
    }
    // Non-empty payload after the colon (I3).
    if colon_pos + 1 >= value.len() {
        return false;
    }
    value[1..colon_pos].chars().all(|c| c.is_ascii_digit())
}

/// Extract the version number from a vault envelope, if the shape is valid.
///
/// Still parse-only: does not validate or decode the payload.
pub fn vault_envelope_version(value: &str) -> Option<u32> {
    if !is_vault_envelope(value) {
        return None;
    }
    let colon_pos = value.find(':')?;
    value[1..colon_pos].parse().ok()
}

/// Vault key domain for the upstream secret of an MCP asset (the bearer
/// the proxy sends as `Authorization`). Only the bound verbs reach it:
/// every ciphertext is sealed for one asset UUID.
pub const DOMAIN_MCP_CREDENTIALS: &str = "mcp_credentials";

/// Vault key domain for the Ed25519 seed an MCP asset signs its visits'
/// identity with. Bound to one asset UUID like [`DOMAIN_MCP_CREDENTIALS`],
/// and a separate key, so a bearer can never be opened as a seed or the
/// reverse.
pub const DOMAIN_MCP_IDENTITY: &str = "mcp_identity";

/// The key domains whose ciphertexts are sealed for one asset.
pub const BOUND_DOMAINS: [&str; 2] = [DOMAIN_MCP_CREDENTIALS, DOMAIN_MCP_IDENTITY];

/// Whether `domain` only takes ciphertexts sealed for one asset.
pub fn is_bound_domain(domain: &str) -> bool {
    BOUND_DOMAINS.contains(&domain)
}

/// First bytes of the payload of a ciphertext sealed for one asset,
/// before the asset UUID (16 bytes), the nonce and the sealed text.
pub const BOUND_MAGIC: [u8; 8] = *b"VBOUND01";

/// Length of the clear header of a bound payload: magic and asset UUID.
pub const BOUND_HEADER_LEN: usize = 24;

/// The 16 bytes of an asset UUID written in its canonical form
/// (lowercase, hyphenated, 36 characters), as web and the proxy name
/// assets. Any other spelling is refused, so one asset has one binding.
pub fn canonical_uuid_bytes(uuid: &str) -> Option<[u8; 16]> {
    let b = uuid.as_bytes();
    if b.len() != 36 {
        return None;
    }
    let mut out = [0u8; 16];
    let mut nibbles = 0usize;
    for (i, &c) in b.iter().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            if c != b'-' {
                return None;
            }
            continue;
        }
        let v = match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            _ => return None,
        };
        out[nibbles / 2] |= if nibbles.is_multiple_of(2) { v << 4 } else { v };
        nibbles += 1;
    }
    Some(out)
}

/// The clear header sealing a ciphertext for `asset_uuid`, or `None`
/// when the UUID is not canonical.
pub fn bound_header(asset_uuid: &str) -> Option<[u8; BOUND_HEADER_LEN]> {
    let id = canonical_uuid_bytes(asset_uuid)?;
    let mut h = [0u8; BOUND_HEADER_LEN];
    h[..8].copy_from_slice(&BOUND_MAGIC);
    h[8..].copy_from_slice(&id);
    Some(h)
}

/// The associated data authenticated with a bound ciphertext: the domain
/// and the header (so the asset UUID). A ciphertext moved to another asset
/// or another domain fails its tag.
pub fn bound_aad(domain: &str, header: &[u8; BOUND_HEADER_LEN]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(16 + domain.len() + 1 + BOUND_HEADER_LEN);
    aad.extend_from_slice(b"vauban:bound:v1\0");
    aad.extend_from_slice(domain.as_bytes());
    aad.push(0);
    aad.extend_from_slice(header);
    aad
}

/// What a ciphertext says about the asset it is sealed for, read without
/// any key (the tag is checked by the vault only).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoundCheck {
    /// Sealed for the expected asset (the vault still checks the tag).
    ForAsset,
    /// A vault envelope with no binding: sealed in a shared domain
    /// (`credentials`), as before MCP secrets were bound.
    NotBound,
    /// Sealed for another asset.
    OtherAsset,
    /// Not a vault envelope at all (plaintext or garbage).
    NotEnvelope,
}

/// Read the binding of `envelope` against `asset_uuid`. Parse only: the
/// vault alone proves the binding (its tag covers the header).
#[cfg(feature = "vault-bound")]
pub fn check_bound(envelope: &str, asset_uuid: &str) -> BoundCheck {
    use base64::Engine as _;
    if !is_vault_envelope(envelope) {
        return BoundCheck::NotEnvelope;
    }
    // An envelope has a ':' (checked above).
    let b64 = envelope.split_once(':').map_or("", |(_, p)| p);
    let Ok(payload) = base64::engine::general_purpose::STANDARD.decode(b64) else {
        return BoundCheck::NotEnvelope;
    };
    if payload.len() < BOUND_HEADER_LEN || payload[..8] != BOUND_MAGIC {
        return BoundCheck::NotBound;
    }
    match bound_header(asset_uuid) {
        Some(h) if payload[..BOUND_HEADER_LEN] == h => BoundCheck::ForAsset,
        _ => BoundCheck::OtherAsset,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Barrier};
    use std::thread;

    #[test]
    fn test_is_vault_envelope_valid() {
        assert!(is_vault_envelope("v1:x"));
        assert!(is_vault_envelope("v1:SGVsbG8="));
        assert!(is_vault_envelope("v12:AAAA"));
        assert!(is_vault_envelope("v999:longdata"));
    }

    #[test]
    fn test_is_vault_envelope_invalid() {
        assert!(!is_vault_envelope(""));
        assert!(!is_vault_envelope("v1:"));
        assert!(!is_vault_envelope("v1"));
        assert!(!is_vault_envelope("v:data"));
        assert!(!is_vault_envelope("v1data"));
        assert!(!is_vault_envelope("va:data"));
        assert!(!is_vault_envelope("plaintext"));
        assert!(!is_vault_envelope("abc"));
        // Fresh TOTP base32 must never look like an envelope (issue #11).
        assert!(!is_vault_envelope("JBSWY3DPEHPK3PXP"));
    }

    #[test]
    fn test_vault_envelope_version() {
        assert_eq!(vault_envelope_version("v12:x"), Some(12));
        assert_eq!(vault_envelope_version("v1:AAAA"), Some(1));
        assert_eq!(vault_envelope_version("v999:long"), Some(999));
        assert_eq!(vault_envelope_version("plaintext"), None);
        assert_eq!(vault_envelope_version("v1:"), None);
        assert_eq!(vault_envelope_version("va:data"), None);
    }

    const ASSET_A: &str = "0f6c2a8e-1b2d-4c3e-9f4a-5b6c7d8e9f01";

    /// Wire: the domain names the vault keys are derived from, the magic
    /// and the associated data are a frozen contract (a change makes every
    /// sealed MCP secret unreadable).
    #[test]
    fn bound_literals_are_frozen() {
        assert_eq!(DOMAIN_MCP_CREDENTIALS, "mcp_credentials");
        assert_eq!(DOMAIN_MCP_IDENTITY, "mcp_identity");
        assert_eq!(&BOUND_MAGIC, b"VBOUND01");
        let h = bound_header(ASSET_A).unwrap();
        assert_eq!(
            h.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            "56424f554e4430310f6c2a8e1b2d4c3e9f4a5b6c7d8e9f01"
        );
        let aad = bound_aad("mcp_credentials", &h);
        assert!(aad.starts_with(b"vauban:bound:v1\0mcp_credentials\0VBOUND01"));
        assert_eq!(aad.len(), 16 + 15 + 1 + 24);
        assert!(is_bound_domain("mcp_identity"));
        for d in [
            "credentials",
            "mfa",
            "audit",
            "secrets",
            "MCP_CREDENTIALS",
            "",
        ] {
            assert!(!is_bound_domain(d), "{d}");
        }
    }

    #[test]
    fn only_the_canonical_uuid_form_binds() {
        assert_eq!(
            canonical_uuid_bytes("00000000-0000-0000-0000-0000000000ff").unwrap()[15],
            0xff
        );
        for bad in [
            "",
            "asset",
            "0F6C2A8E-1B2D-4C3E-9F4A-5B6C7D8E9F01",
            "0f6c2a8e1b2d4c3e9f4a5b6c7d8e9f01",
            "0f6c2a8e-1b2d-4c3e-9f4a-5b6c7d8e9f0g",
            "0f6c2a8e_1b2d-4c3e-9f4a-5b6c7d8e9f01",
            " 0f6c2a8e-1b2d-4c3e-9f4a-5b6c7d8e9f0",
        ] {
            assert!(canonical_uuid_bytes(bad).is_none(), "{bad}");
            assert!(bound_header(bad).is_none(), "{bad}");
        }
    }

    #[cfg(feature = "vault-bound")]
    #[test]
    fn check_bound_reads_the_asset_without_a_key() {
        use base64::Engine as _;
        let b64 = |raw: &[u8]| base64::engine::general_purpose::STANDARD.encode(raw);
        let mut sealed = bound_header(ASSET_A).unwrap().to_vec();
        sealed.extend_from_slice(&[7u8; 40]);
        let env = format!("v1:{}", b64(&sealed));
        assert_eq!(check_bound(&env, ASSET_A), BoundCheck::ForAsset);
        assert_eq!(
            check_bound(&env, "7a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d"),
            BoundCheck::OtherAsset
        );
        assert_eq!(check_bound(&env, "not-a-uuid"), BoundCheck::OtherAsset);
        // A shared-domain ciphertext: nonce first, no magic.
        assert_eq!(
            check_bound(&format!("v1:{}", b64(&[9u8; 60])), ASSET_A),
            BoundCheck::NotBound
        );
        assert_eq!(
            check_bound(&format!("v1:{}", b64(&BOUND_MAGIC)), ASSET_A),
            BoundCheck::NotBound
        );
        for junk in ["", "Bearer sk-live", "v1:not base64!", "v1:"] {
            assert_eq!(
                check_bound(junk, ASSET_A),
                BoundCheck::NotEnvelope,
                "{junk}"
            );
        }
    }

    /// Battle: concurrent classification on a fixed corpus yields identical
    /// results across threads (pure, race-free).
    #[test]
    fn battle_concurrent_classification_is_deterministic() {
        let corpus: Arc<Vec<(&str, bool)>> = Arc::new(vec![
            ("v1:data", true),
            ("v12:AAAA", true),
            ("v999:longdata", true),
            ("plaintext", false),
            ("", false),
            ("v1:", false),
            ("v:data", false),
            ("v1data", false),
            ("va:data", false),
            ("JBSWY3DPEHPK3PXP", false),
        ]);
        let n = 8usize;
        let barrier = Arc::new(Barrier::new(n));
        let mut handles = Vec::with_capacity(n);
        for _ in 0..n {
            let corpus = Arc::clone(&corpus);
            let barrier = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                barrier.wait();
                corpus
                    .iter()
                    .map(|(s, expected)| (is_vault_envelope(s), *expected))
                    .collect::<Vec<_>>()
            }));
        }
        let mut results = Vec::with_capacity(n);
        for h in handles {
            results.push(h.join().expect("thread"));
        }
        let first = &results[0];
        for row in &results[1..] {
            assert_eq!(row, first);
        }
        for (got, expected) in first {
            assert_eq!(got, expected);
        }
    }
}
