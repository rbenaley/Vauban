//! Property tests for the mandate primitives shared by the mandate
//! families (`shared::mandate`), exercised through the two families.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use proptest::prelude::*;
use shared::mandate::{KNOWN_PREFIXES, SecretHash, canonical_ip, parse_canonical_ip, same_address};
use shared::{db_mandate, sftp_mandate};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// Any 32 random bytes give one well-formed secret per family, and
    /// each family refuses the other's at its shape.
    #[test]
    fn attack_secrets_of_the_two_families_are_never_interchangeable(
        random in prop::array::uniform32(any::<u8>()),
    ) {
        let sftp = sftp_mandate::format_secret(&random);
        let sql = db_mandate::format_secret(&random);
        prop_assert!(sftp_mandate::is_well_formed_secret(&sftp));
        prop_assert!(db_mandate::is_well_formed_secret(&sql));
        prop_assert!(!sftp_mandate::is_well_formed_secret(&sql));
        prop_assert!(!db_mandate::is_well_formed_secret(&sftp));
        prop_assert!(sftp_mandate::hash_secret(&sql).is_none());
        prop_assert!(db_mandate::hash_secret(&sftp).is_none());
        // The prefix is hashed: same bytes, two hashes.
        let a = sftp_mandate::hash_secret(&sftp).expect("hash");
        let b = db_mandate::hash_secret(&sql).expect("hash");
        prop_assert!(!a.matches(&b));
        // The tails are the same 64 digits; only the prefix differs.
        prop_assert_eq!(&sftp[4..], &sql[4..]);
        prop_assert_eq!(sftp_mandate::display_prefix(&sftp).len(), 8);
        prop_assert_eq!(db_mandate::display_prefix(&sql).len(), 8);
    }

    /// A hash is a function of the secret, survives hex and bytes, and
    /// two secrets of a family never share one.
    #[test]
    fn hash_is_stable_and_injective_on_distinct_secrets(
        a in prop::array::uniform32(any::<u8>()),
        b in prop::array::uniform32(any::<u8>()),
    ) {
        let sa = db_mandate::format_secret(&a);
        let sb = db_mandate::format_secret(&b);
        let ha = db_mandate::hash_secret(&sa).expect("hash");
        let again = db_mandate::hash_secret(&sa).expect("hash");
        prop_assert!(ha.matches(&again));
        prop_assert!(SecretHash::from_hex(&ha.to_hex()).expect("hex").matches(&ha));
        prop_assert!(SecretHash::from_bytes(ha.to_bytes()).matches(&ha));
        let hb = db_mandate::hash_secret(&sb).expect("hash");
        prop_assert_eq!(ha.matches(&hb), a == b);
    }

    /// Arbitrary text is a secret only when it has the exact shape,
    /// and a string under another known prefix never is.
    #[test]
    fn attack_arbitrary_text_is_refused_unless_it_has_the_shape(
        text in ".{0,96}",
        tail in "[0-9a-f]{64}",
        prefix_index in 0usize..KNOWN_PREFIXES.len(),
    ) {
        let shaped = text.len() == db_mandate::SECRET_LEN
            && text.starts_with(db_mandate::SECRET_PREFIX)
            && text.as_bytes()[4..].iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        prop_assert_eq!(db_mandate::is_well_formed_secret(&text), shaped);
        prop_assert_eq!(db_mandate::hash_secret(&text).is_some(), shaped);
        let prefix = KNOWN_PREFIXES[prefix_index];
        let candidate = format!("{prefix}{tail}");
        prop_assert_eq!(
            db_mandate::is_well_formed_secret(&candidate),
            prefix == db_mandate::SECRET_PREFIX
        );
        prop_assert_eq!(
            sftp_mandate::is_well_formed_secret(&candidate),
            prefix == sftp_mandate::SECRET_PREFIX
        );
        // One changed character of the tail breaks the shape or
        // changes the hash, never neither.
        let upper = format!("{}{}", db_mandate::SECRET_PREFIX, tail.to_uppercase());
        if tail.chars().any(|c| c.is_ascii_lowercase()) {
            prop_assert!(!db_mandate::is_well_formed_secret(&upper));
        }
    }

    /// The canonical form is idempotent, survives text, and an IPv4
    /// address is the same client under its mapped IPv6 form.
    #[test]
    fn canonical_address_is_idempotent_and_merges_mapped_ipv4(
        v4 in any::<u32>(),
        v6 in any::<u128>(),
    ) {
        let plain = IpAddr::V4(Ipv4Addr::from(v4));
        let mapped = IpAddr::V6(Ipv4Addr::from(v4).to_ipv6_mapped());
        prop_assert!(same_address(plain, mapped));
        prop_assert_eq!(canonical_ip(mapped), plain);
        prop_assert_eq!(canonical_ip(canonical_ip(mapped)), plain);
        prop_assert_eq!(parse_canonical_ip(&mapped.to_string()), Some(plain));
        let other = IpAddr::V6(Ipv6Addr::from(v6));
        let canon = canonical_ip(other);
        prop_assert_eq!(canonical_ip(canon), canon);
        prop_assert_eq!(parse_canonical_ip(&other.to_string()), Some(canon));
        // Text with anything around an address is not an address.
        let padded = format!(" {plain}");
        let ported = format!("{plain}:22");
        prop_assert_eq!(parse_canonical_ip(&padded), None);
        prop_assert_eq!(parse_canonical_ip(&ported), None);
    }

    /// The settings of the SQL listener are accepted exactly inside
    /// their bounds.
    #[test]
    fn database_listener_bounds_are_exact(
        minutes in 0u32..2000,
        transports in 0u32..40,
        channels in 0u32..100,
        idle in 0u32..2000,
    ) {
        let settings = db_mandate::ListenerSettings {
            bind_addr: "192.0.2.10:2223",
            advertised_host: "bastion.contoso.com",
            host_key_path: "/var/lib/vauban/database_host_ed25519",
            max_mandate_minutes: minutes,
            max_transports_per_mandate: transports,
            max_channels_per_transport: channels,
            transport_idle_minutes: idle,
        };
        let inside = (1..=1440).contains(&minutes)
            && (1..=16).contains(&transports)
            && (1..=64).contains(&channels)
            && (1..=1440).contains(&idle);
        prop_assert_eq!(settings.validate().is_ok(), inside);
    }
}
