//! Property tests for `shared::sftp_mandate`: the shape of the secret,
//! its hash, and the canonical form of a client address.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use proptest::prelude::*;
use shared::messages::{AccessRequest, AccessResponse, Message, SftpCloseCause, SftpIssuedFrom};
use shared::sftp_mandate::{
    SECRET_LEN, SecretHash, canonical_ip, display_prefix, format_secret, hash_secret,
    is_well_formed_secret, parse_canonical_ip, same_address,
};

fn encode<T: serde::Serialize>(v: &T) -> Vec<u8> {
    bincode::serde::encode_to_vec(v, bincode::config::standard()).unwrap()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// Every secret built from 32 bytes is well formed, hashes, and its
    /// hash depends on nothing but the secret.
    #[test]
    fn every_formatted_secret_is_accepted(random in any::<[u8; 32]>()) {
        let secret = format_secret(&random);
        prop_assert_eq!(secret.len(), SECRET_LEN);
        prop_assert!(is_well_formed_secret(&secret));
        let a = hash_secret(&secret).expect("well formed");
        let b = hash_secret(&secret).expect("well formed");
        prop_assert!(a.matches(&b));
        prop_assert_eq!(display_prefix(&secret).len(), 8);
    }

    /// Two different secrets never share a hash (a collision here would
    /// be a SHA3-256 collision), and the comparison is symmetric.
    #[test]
    fn different_secrets_have_different_hashes(a in any::<[u8; 32]>(), b in any::<[u8; 32]>()) {
        prop_assume!(a != b);
        let ha = hash_secret(&format_secret(&a)).expect("well formed");
        let hb = hash_secret(&format_secret(&b)).expect("well formed");
        prop_assert!(!ha.matches(&hb));
        prop_assert!(!hb.matches(&ha));
    }

    /// Anything that is not exactly `vbs_` + 64 lowercase hex digits is
    /// refused and never hashed.
    #[test]
    fn arbitrary_strings_are_refused(s in ".{0,96}") {
        let shaped = s.len() == SECRET_LEN
            && s.starts_with("vbs_")
            && s[4..].bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        prop_assert_eq!(is_well_formed_secret(&s), shaped);
        prop_assert_eq!(hash_secret(&s).is_some(), shaped);
        if !shaped {
            prop_assert_eq!(display_prefix(&s), "");
        }
    }

    /// One altered character makes a secret either malformed or another
    /// secret: never the same hash.
    #[test]
    fn a_single_altered_character_changes_the_outcome(
        random in any::<[u8; 32]>(),
        position in 0usize..SECRET_LEN,
        replacement in any::<char>(),
    ) {
        let secret = format_secret(&random);
        let original = secret.chars().nth(position).expect("in range");
        prop_assume!(replacement != original);
        let altered: String = secret
            .chars()
            .enumerate()
            .map(|(i, c)| if i == position { replacement } else { c })
            .collect();
        let reference = hash_secret(&secret).expect("well formed");
        match hash_secret(&altered) {
            None => {}
            Some(other) => prop_assert!(!reference.matches(&other)),
        }
    }

    /// The hexadecimal form of a hash round-trips.
    #[test]
    fn hash_hex_round_trips(bytes in any::<[u8; 32]>()) {
        let hash = SecretHash::from_bytes(bytes);
        let hex = hash.to_hex();
        prop_assert_eq!(hex.len(), 64);
        let back = SecretHash::from_hex(&hex).expect("round trip");
        prop_assert_eq!(back.to_bytes(), bytes);
    }

    /// Canonicalization is idempotent, and an IPv4 address equals its
    /// IPv4-mapped IPv6 form and no other mapped form.
    #[test]
    fn mapped_ipv4_equals_its_ipv4_and_nothing_else(a in any::<u32>(), b in any::<u32>()) {
        let v4 = IpAddr::V4(Ipv4Addr::from(a));
        let mapped = IpAddr::V6(Ipv4Addr::from(a).to_ipv6_mapped());
        prop_assert_eq!(canonical_ip(canonical_ip(mapped)), canonical_ip(mapped));
        prop_assert!(same_address(v4, mapped));
        if a != b {
            let other = IpAddr::V6(Ipv4Addr::from(b).to_ipv6_mapped());
            prop_assert!(!same_address(v4, other));
        }
    }

    /// A native IPv6 address is its own canonical form unless it is a
    /// mapped IPv4 address.
    #[test]
    fn native_ipv6_is_left_alone(segments in any::<[u16; 8]>()) {
        let v6 = Ipv6Addr::from(segments);
        let ip = IpAddr::V6(v6);
        if v6.to_ipv4_mapped().is_none() {
            prop_assert_eq!(canonical_ip(ip), ip);
        }
        // Text form parses back to the same canonical address.
        prop_assert_eq!(parse_canonical_ip(&ip.to_string()), Some(canonical_ip(ip)));
    }

    /// The appended IPC variants survive an encode / decode round trip
    /// for arbitrary field values.
    #[test]
    fn sftp_ipc_variants_round_trip(
        hash in any::<[u8; 32]>(),
        text in "[ -~]{0,48}",
        window in any::<i64>(),
        counters in any::<[u64; 3]>(),
    ) {
        let request = AccessRequest::IssueSftpMandate {
            user_uuid: text.clone(),
            asset_uuid: text.clone(),
            secret_hash: hash,
            secret_prefix: text.clone(),
            client_ip: text.clone(),
            issued_from: SftpIssuedFrom::AssetList,
            parent_session_id: Some(text.clone()),
        };
        let bytes = encode(&request);
        let (back, used): (AccessRequest, usize) =
            bincode::serde::decode_from_slice(&bytes, bincode::config::standard()).unwrap();
        prop_assert_eq!(used, bytes.len());
        prop_assert_eq!(encode(&back), bytes);

        let response = AccessResponse::SftpMandateIssued {
            mandate_uuid: text.clone(),
            window_ends_at: window,
        };
        let bytes = encode(&response);
        let (back, _): (AccessResponse, usize) =
            bincode::serde::decode_from_slice(&bytes, bincode::config::standard()).unwrap();
        prop_assert_eq!(encode(&back), bytes);

        for cause in SftpCloseCause::ALL {
            let message = Message::SftpSessionClosed {
                session_id: text.clone(),
                cause,
                bytes_read: counters[0],
                bytes_written: counters[1],
                requests: counters[2],
                recording_dir: text.clone(),
            };
            let bytes = encode(&message);
            let (back, _): (Message, usize) =
                bincode::serde::decode_from_slice(&bytes, bincode::config::standard()).unwrap();
            prop_assert_eq!(encode(&back), bytes);
        }
    }
}
