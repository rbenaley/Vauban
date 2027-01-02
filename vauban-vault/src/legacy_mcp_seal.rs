//! Reads the former format of MCP secrets, for `migrate-asset-secrets`.
//!
//! For a time the secrets of an MCP asset had two key domains of their
//! own, and the vault sealed each ciphertext for the asset's UUID. They now
//! live in `credentials` with a label inside the text
//! (`shared::mcp_secret`). The offline migration opens what was written
//! then; the vault service neither derives these keys nor reads this
//! format (`scripts/check_vault_authz.sh`), and nothing writes it any more.
//!
//! A sealed ciphertext is
//! `"v{N}:{base64(header || nonce || ciphertext || tag)}"`. The header is
//! `VBOUND01` and the 16 bytes of the asset UUID; the tag also covers
//! `vauban:bound:v1\0{domain}\0{header}`.

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit};
use zeroize::Zeroizing;

use crate::crypto::CryptoError;
use crate::keyring::{KeyError, Keyring};

/// The former key domain of an MCP asset's upstream bearer.
pub const DOMAIN_BEARER: &str = "mcp_credentials";
/// The former key domain of an MCP asset's identity signing seed.
pub const DOMAIN_IDENTITY: &str = "mcp_identity";

const MAGIC: [u8; 8] = *b"VBOUND01";
const HEADER_LEN: usize = 24;
const NONCE_LEN: usize = 12;

/// Whose seal a ciphertext shows, read without a key: only [`open`] proves
/// it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Seal {
    /// The header names the asset.
    ThisAsset,
    /// The header names another asset.
    OtherAsset,
    /// Not in the former format.
    None,
}

/// Read the header of `ciphertext` against `asset_uuid`.
pub fn seal_of(ciphertext: &str, asset_uuid: &str) -> Seal {
    match Keyring::parse_versioned_ciphertext(ciphertext) {
        Ok((_, raw)) if raw.starts_with(&MAGIC) => match header(asset_uuid) {
            Some(h) if raw.starts_with(&h) => Seal::ThisAsset,
            _ => Seal::OtherAsset,
        },
        _ => Seal::None,
    }
}

/// Open a ciphertext sealed for `asset_uuid` in the domain of `keyring`.
/// Any other one fails: another asset, another domain, a rewritten header,
/// or a ciphertext that was never sealed.
pub fn open(
    keyring: &Keyring,
    ciphertext: &str,
    asset_uuid: &str,
) -> Result<Zeroizing<Vec<u8>>, KeyError> {
    let refused = || KeyError::CryptoError(CryptoError::DecryptionFailed.to_string());
    let header = header(asset_uuid).ok_or_else(refused)?;
    let (version, raw) = Keyring::parse_versioned_ciphertext(ciphertext)?;
    let sealed = raw.strip_prefix(&header).ok_or_else(refused)?;
    let (nonce, msg) = sealed.split_at_checked(NONCE_LEN).ok_or_else(refused)?;
    let aad = aad(keyring.domain(), &header);
    Aes256Gcm::new(keyring.get_key(version)?)
        .decrypt(
            aes_gcm::Nonce::from_slice(nonce),
            Payload { msg, aad: &aad },
        )
        .map(Zeroizing::new)
        .map_err(|_| refused())
}

fn header(asset_uuid: &str) -> Option<[u8; HEADER_LEN]> {
    if !shared::mcp_secret::is_canonical_uuid(asset_uuid) {
        return None;
    }
    let id = u128::from_str_radix(&asset_uuid.replace('-', ""), 16).ok()?;
    let mut h = [0u8; HEADER_LEN];
    h[..MAGIC.len()].copy_from_slice(&MAGIC);
    h[MAGIC.len()..].copy_from_slice(&id.to_be_bytes());
    Some(h)
}

fn aad(domain: &str, header: &[u8; HEADER_LEN]) -> Vec<u8> {
    [b"vauban:bound:v1\0", domain.as_bytes(), b"\0", header].concat()
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes_gcm::AeadCore;
    use aes_gcm::aead::OsRng;
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use proptest::prelude::*;

    const MASTER: [u8; 32] = [7u8; 32];
    const A: &str = "0f6c2a8e-1b2d-4c3e-9f4a-5b6c7d8e9f01";
    const B: &str = "7a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d";

    /// Written by the release that sealed MCP secrets for their asset
    /// (commit 8a497129), with [`MASTER`] and for [`A`].
    const BEARER_V1: &str =
        "v1:VkJPVU5EMDEPbCqOGy1MPp9KW2x9jp8Bwx3MgLbK3wWaNv2/xJGovx7LXwZyFi+XfLOIOWaBzOtGDC8o";
    const BEARER_V2: &str =
        "v2:VkJPVU5EMDEPbCqOGy1MPp9KW2x9jp8B7VyyKJACmeRPhefj5azJe2K63Mk682e8IvppOVgp4PtOkxum";
    const SEED_V1: &str = "v1:VkJPVU5EMDEPbCqOGy1MPp9KW2x9jp8BmJrGPKRXtcAJj+AE8g8H+qH1esRHVF8r3C7nvi7/bcpyNJ3qE1NpbP7exSdrIIr0tvSWFmCOKX1z3kwZ2xYAv303r747UgQB";

    fn ring(domain: &str, version: u32) -> Keyring {
        Keyring::new(&MASTER, domain, version)
    }

    /// The former writer, for texts no longer written.
    fn seal(ring: &Keyring, plaintext: &[u8], asset: &str) -> String {
        let h = header(asset).unwrap();
        let version = ring.current_version();
        let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
        let aad = aad(ring.domain(), &h);
        let msg = Payload {
            msg: plaintext,
            aad: &aad,
        };
        let sealed = Aes256Gcm::new(ring.get_key(version).unwrap())
            .encrypt(&nonce, msg)
            .unwrap();
        let raw = [h.as_slice(), &nonce, &sealed].concat();
        format!("v{version}:{}", STANDARD.encode(raw))
    }

    /// Wire: what the former release really wrote still opens, an old key
    /// version included.
    #[test]
    fn secrets_written_by_the_former_release_open() {
        for (ct, domain, want) in [
            (BEARER_V1, "mcp_credentials", "bearer-a"),
            (BEARER_V2, "mcp_credentials", "bearer-a"),
            (
                SEED_V1,
                "mcp_identity",
                "BQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQU=",
            ),
        ] {
            assert_eq!(seal_of(ct, A), Seal::ThisAsset);
            assert_eq!(seal_of(ct, B), Seal::OtherAsset);
            assert_eq!(*open(&ring(domain, 2), ct, A).unwrap(), want.as_bytes());
            assert!(open(&ring(domain, 2), ct, B).is_err());
        }
        assert_eq!(DOMAIN_BEARER, "mcp_credentials");
        assert_eq!(DOMAIN_IDENTITY, "mcp_identity");
        // A key version this appliance does not have.
        assert!(matches!(
            open(&ring(DOMAIN_BEARER, 1), BEARER_V2, A),
            Err(KeyError::UnknownVersion { version: 2, .. })
        ));
    }

    /// A text of another format is not read, and one cut short does not
    /// panic.
    #[test]
    fn attack_what_was_never_sealed_does_not_open() {
        let bearer = ring(DOMAIN_BEARER, 1);
        let ssh = ring("credentials", 1).encrypt(b"root-password").unwrap();
        assert_eq!(seal_of(&ssh, A), Seal::None);
        assert!(open(&bearer, &ssh, A).is_err());
        for junk in ["", "bearer", "v1:", "v1:not base64!", "v1:AAAA"] {
            assert_eq!(seal_of(junk, A), Seal::None, "{junk}");
            assert!(open(&bearer, junk, A).is_err(), "{junk}");
        }
        let only_header = format!("v1:{}", STANDARD.encode(header(A).unwrap()));
        assert_eq!(seal_of(&only_header, A), Seal::ThisAsset);
        assert!(open(&bearer, &only_header, A).is_err());
        assert_eq!(seal_of(BEARER_V1, "asset-a"), Seal::OtherAsset);
        assert!(open(&bearer, BEARER_V1, "asset-a").is_err());
    }

    fn uuid_of(id: u128) -> String {
        let h = format!("{id:032x}");
        [&h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..]].join("-")
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(96))]

        /// Any secret opens for the asset and domain it was sealed for, and
        /// no other; a header rewritten to name another asset fails.
        #[test]
        fn prop_a_former_seal_opens_for_its_asset_and_domain_only(
            a in any::<u128>(),
            b in any::<u128>(),
            secret in prop::collection::vec(any::<u8>(), 0..300),
        ) {
            prop_assume!(a != b);
            let (a, b) = (uuid_of(a), uuid_of(b));
            let (bearer, identity) = (ring(DOMAIN_BEARER, 1), ring(DOMAIN_IDENTITY, 1));
            let ct = seal(&bearer, &secret, &a);
            prop_assert_eq!(&*open(&bearer, &ct, &a).unwrap(), &secret);
            prop_assert!(open(&bearer, &ct, &b).is_err());
            prop_assert!(open(&identity, &ct, &a).is_err());
            let mut raw = STANDARD.decode(&ct[3..]).unwrap();
            raw[..HEADER_LEN].copy_from_slice(&header(&b).unwrap());
            let moved = format!("v1:{}", STANDARD.encode(raw));
            prop_assert_eq!(seal_of(&moved, &b), Seal::ThisAsset);
            prop_assert!(open(&bearer, &moved, &b).is_err());
        }
    }
}
