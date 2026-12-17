//! Property tests for MCP secrets sealed for one asset: a ciphertext of
//! asset A never opens for asset B, nor in the other MCP domain, nor in
//! the shared credentials domain.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use proptest::prelude::*;
use vauban_vault::keyring::Keyring;

fn uuid_from(b: [u8; 16]) -> String {
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(96))]

    #[test]
    fn prop_a_secret_of_asset_a_never_opens_for_asset_b(
        master in any::<[u8; 32]>(),
        a in any::<[u8; 16]>(),
        b in any::<[u8; 16]>(),
        secret in prop::collection::vec(any::<u8>(), 0..512),
        version in 1u32..4,
    ) {
        prop_assume!(a != b);
        let (asset_a, asset_b) = (uuid_from(a), uuid_from(b));
        let bearer = Keyring::new(&master, "mcp_credentials", version);
        let identity = Keyring::new(&master, "mcp_identity", version);
        let shared = Keyring::new(&master, "credentials", version);
        let sealed = bearer.encrypt_bound(&secret, &asset_a).unwrap();
        prop_assert_eq!(bearer.decrypt_bound(&sealed, &asset_a).unwrap(), secret);
        prop_assert!(bearer.decrypt_bound(&sealed, &asset_b).is_err());
        prop_assert!(identity.decrypt_bound(&sealed, &asset_a).is_err());
        prop_assert!(identity.decrypt_bound(&sealed, &asset_b).is_err());
        prop_assert!(shared.decrypt(&sealed).is_err());
        prop_assert_eq!(
            shared::vault_envelope::check_bound(&sealed, &asset_a),
            shared::vault_envelope::BoundCheck::ForAsset
        );
        prop_assert_eq!(
            shared::vault_envelope::check_bound(&sealed, &asset_b),
            shared::vault_envelope::BoundCheck::OtherAsset
        );
    }

    /// Any shared-domain ciphertext (an SSH or RDP secret) is refused by
    /// both MCP domains, for any asset.
    #[test]
    fn prop_a_shared_domain_secret_never_opens_as_an_mcp_secret(
        master in any::<[u8; 32]>(),
        a in any::<[u8; 16]>(),
        secret in prop::collection::vec(any::<u8>(), 0..512),
    ) {
        let asset = uuid_from(a);
        let shared_ct = Keyring::new(&master, "credentials", 1).encrypt(&secret).unwrap();
        for domain in ["mcp_credentials", "mcp_identity"] {
            prop_assert!(Keyring::new(&master, domain, 1).decrypt_bound(&shared_ct, &asset).is_err());
        }
        prop_assert_eq!(
            shared::vault_envelope::check_bound(&shared_ct, &asset),
            shared::vault_envelope::BoundCheck::NotBound
        );
    }

    /// Any byte of the header rewritten (the magic or the asset id) fails:
    /// read for the asset it was sealed for, for the asset the rewritten
    /// header now names, in either MCP domain. A whole header swapped to
    /// name another asset fails the tag for that asset.
    #[test]
    fn prop_any_rewritten_header_byte_fails(
        master in any::<[u8; 32]>(),
        a in any::<[u8; 16]>(),
        b in any::<[u8; 16]>(),
        secret in prop::collection::vec(any::<u8>(), 0..256),
        at in 0usize..shared::vault_envelope::BOUND_HEADER_LEN,
        flip in 1u8..=255,
        domain in prop::sample::select(vec!["mcp_credentials", "mcp_identity"]),
    ) {
        use base64::Engine as _;
        let b64 = base64::engine::general_purpose::STANDARD;
        let asset_a = uuid_from(a);
        let ring = Keyring::new(&master, domain, 1);
        let sealed = ring.encrypt_bound(&secret, &asset_a).unwrap();
        let (version, payload) = sealed.split_once(':').unwrap();
        let raw = b64.decode(payload).unwrap();
        let header_len = shared::vault_envelope::BOUND_HEADER_LEN;

        let mut flipped = raw.clone();
        flipped[at] ^= flip;
        let forged = format!("{version}:{}", b64.encode(&flipped));
        prop_assert!(ring.decrypt_bound(&forged, &asset_a).is_err());
        if at >= 8 {
            // The id bytes now name another asset (any bytes form a UUID).
            let mut id = [0u8; 16];
            id.copy_from_slice(&flipped[8..header_len]);
            prop_assert!(ring.decrypt_bound(&forged, &uuid_from(id)).is_err());
        }
        for other in ["mcp_credentials", "mcp_identity"] {
            prop_assert!(Keyring::new(&master, other, 1).decrypt_bound(&forged, &asset_a).is_err());
        }

        prop_assume!(a != b);
        let asset_b = uuid_from(b);
        let mut moved = raw;
        moved[..header_len]
            .copy_from_slice(&shared::vault_envelope::bound_header(&asset_b).unwrap());
        let moved = format!("{version}:{}", b64.encode(&moved));
        prop_assert!(ring.decrypt_bound(&moved, &asset_b).is_err());
        prop_assert!(ring.decrypt_bound(&moved, &asset_a).is_err());
    }
}
