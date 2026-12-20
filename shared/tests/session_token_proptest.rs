//! Property tests for SessionToken mint / serialize / verify.
//!
//! Does not cover ReplayCache (see `session_token/replay_cache.rs` proptest).

#![allow(clippy::expect_used, clippy::unwrap_used)]

use proptest::prelude::*;
use shared::messages::Service;
use shared::session_token::{
    MAX_TOKEN_BYTES, SessionToken, SessionTokenParams, TokenError, TokenIssuerKey, TokenRoute,
    TokenVerifyingKey, Verifier, token_ttl_for,
};
use std::sync::OnceLock;

/// One key pair for the whole file: drawing one per case would spend
/// the run on key generation.
fn key() -> &'static TokenIssuerKey {
    static KEY: OnceLock<TokenIssuerKey> = OnceLock::new();
    KEY.get_or_init(|| TokenIssuerKey::generate().expect("random"))
}

fn other_key() -> &'static TokenIssuerKey {
    static KEY: OnceLock<TokenIssuerKey> = OnceLock::new();
    KEY.get_or_init(|| TokenIssuerKey::generate().expect("random"))
}

fn public() -> TokenVerifyingKey {
    key().verifying_key()
}

fn supervisor(params: &SessionTokenParams) -> Verifier {
    Verifier::Supervisor {
        host: params.host.clone(),
        port: params.port,
        target_service: params.target_service.as_token_discriminant(),
        session_id: params.session_id.clone(),
    }
}

fn services() -> impl Strategy<Value = Service> {
    prop_oneof![
        Just(Service::ProxySsh),
        Just(Service::ProxyRdp),
        Just(Service::ProxyIacs),
        Just(Service::Mailer),
        Just(Service::ProxyMcp),
        Just(Service::Web),
    ]
}

fn params_strategy() -> impl Strategy<Value = SessionTokenParams> {
    (
        "[A-Za-z0-9_-]{8,36}",
        "[A-Za-z0-9_-]{8,36}",
        "[A-Za-z0-9_-]{8,36}",
        prop_oneof![Just("ssh"), Just("rdp"), Just("iacs_tunnel")],
        "[a-z0-9.-]{3,32}",
        1u16..=65535u16,
        services(),
    )
        .prop_map(
            |(session_id, user_uuid, asset_uuid, protocol, host, port, target_service)| {
                SessionTokenParams {
                    session_id,
                    user_uuid,
                    asset_uuid,
                    protocol: protocol.to_string(),
                    host,
                    port,
                    target_service,
                }
            },
        )
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// Mint → to_bytes → verify_bytes succeeds for a matching Supervisor view.
    #[test]
    fn mint_verify_roundtrip_bytes(
        params in params_strategy(),
        now in 1_700_000_000u64..1_900_000_000u64,
    ) {
        let token = SessionToken::mint(key(), now, params.clone()).expect("mint");
        let bytes = token.to_bytes().expect("serialize");
        let back = SessionToken::verify_bytes(&bytes, &public(), now, &supervisor(&params))
            .expect("verify");
        prop_assert!(bytes.len() <= MAX_TOKEN_BYTES);
        prop_assert_eq!(back.session_id, params.session_id);
        prop_assert_eq!(back.host, params.host);
        prop_assert_eq!(back.port, params.port);
        prop_assert_eq!(
            back.expires_at,
            now.saturating_add(token_ttl_for(params.target_service))
        );
    }

    /// A token signed by another key pair is always refused on its
    /// signature: what a proxy could forge.
    #[test]
    fn attack_wrong_key_is_always_a_bad_signature(
        params in params_strategy(),
        now in 1_700_000_000u64..1_900_000_000u64,
    ) {
        let token = SessionToken::mint(other_key(), now, params.clone()).expect("mint");
        let bytes = token.to_bytes().expect("serialize");
        let verifier = Verifier::Proxy {
            user_uuid: params.user_uuid.clone(),
            asset_uuid: params.asset_uuid.clone(),
            protocol: params.protocol.clone(),
            session_id: params.session_id.clone(),
        };
        let err = SessionToken::verify_bytes(&bytes, &public(), now, &verifier)
            .expect_err("wrong key");
        prop_assert_eq!(err, TokenError::BadSignature);
    }

    /// Flipping any single bit of the encoded token fails verify,
    /// in the body and in either half of the signature.
    #[test]
    fn attack_any_single_bit_flip_fails_verify(
        params in params_strategy(),
        now in 1_700_000_000u64..1_900_000_000u64,
        idx_seed in any::<usize>(),
        bit in 0u8..8,
    ) {
        let token = SessionToken::mint(key(), now, params.clone()).expect("mint");
        let mut bytes = token.to_bytes().expect("serialize");
        let i = idx_seed % bytes.len();
        bytes[i] ^= 1 << bit;
        let err = SessionToken::verify_bytes(&bytes, &public(), now, &supervisor(&params));
        prop_assert!(
            err.is_err(),
            "flipped bit {bit} of byte {i} must fail verify"
        );
    }

    /// A token cut anywhere, or followed by anything, is refused
    /// without a panic.
    #[test]
    fn attack_truncated_or_extended_token_is_refused(
        params in params_strategy(),
        now in 1_700_000_000u64..1_900_000_000u64,
        cut_seed in any::<usize>(),
        tail in prop::collection::vec(any::<u8>(), 1..64),
    ) {
        let token = SessionToken::mint(key(), now, params.clone()).expect("mint");
        let bytes = token.to_bytes().expect("serialize");
        let cut = cut_seed % bytes.len();
        prop_assert!(
            SessionToken::verify_bytes(&bytes[..cut], &public(), now, &supervisor(&params))
                .is_err()
        );
        let mut long = bytes.clone();
        long.extend_from_slice(&tail);
        prop_assert!(
            SessionToken::verify_bytes(&long, &public(), now, &supervisor(&params)).is_err()
        );
    }

    /// Arbitrary bytes never decode to a token that verifies, and
    /// never panic. The version byte is forced to the current one in
    /// half of the cases so the parser is reached.
    #[test]
    fn attack_arbitrary_bytes_never_verify(
        mut bytes in prop::collection::vec(any::<u8>(), 0..(MAX_TOKEN_BYTES + 64)),
        force_version in any::<bool>(),
        now in 1_700_000_000u64..1_900_000_000u64,
    ) {
        if force_version && let Some(first) = bytes.first_mut() {
            *first = 2;
        }
        let verifier = Verifier::Supervisor {
            host: "host.example".into(),
            port: 22,
            target_service: Service::ProxySsh.as_token_discriminant(),
            session_id: "sess".into(),
        };
        prop_assert!(SessionToken::verify_bytes(&bytes, &public(), now, &verifier).is_err());
        // Decoding alone neither panics nor accepts trailing bytes.
        if let Ok(token) = SessionToken::from_bytes(&bytes) {
            prop_assert_eq!(token.to_bytes().expect("encode"), bytes);
        }
    }

    /// A routed token verifies for its own route and for no other.
    #[test]
    fn routed_token_binds_gateway_and_revision(
        params in params_strategy(),
        now in 1_700_000_000u64..1_900_000_000u64,
        gateway in "[a-f0-9-]{0,36}",
        revision in any::<u32>(),
        other_gateway in "[a-f0-9-]{0,36}",
        other_revision in any::<u32>(),
    ) {
        let route = TokenRoute { gateway_asset_uuid: gateway, route_revision: revision };
        let other = TokenRoute { gateway_asset_uuid: other_gateway, route_revision: other_revision };
        let token = SessionToken::mint_routed(key(), now, params.clone(), None, route.clone())
            .expect("mint");
        let view = |route: TokenRoute| Verifier::RoutedProxy {
            user_uuid: params.user_uuid.clone(),
            asset_uuid: params.asset_uuid.clone(),
            protocol: params.protocol.clone(),
            session_id: params.session_id.clone(),
            route,
        };
        prop_assert!(token.verify(&public(), now, &view(route.clone())).is_ok());
        prop_assert_eq!(
            token.verify(&public(), now, &view(other.clone())).is_ok(),
            other == route
        );
    }

    /// TTL on the minted token matches `token_ttl_for`.
    #[test]
    fn ttl_matches_token_ttl_for(
        service in services(),
        now in 1_700_000_000u64..1_900_000_000u64,
    ) {
        let params = SessionTokenParams {
            session_id: "sess".into(),
            user_uuid: "user".into(),
            asset_uuid: "asset".into(),
            protocol: "ssh".into(),
            host: "host.example".into(),
            port: 22,
            target_service: service,
        };
        let token = SessionToken::mint(key(), now, params).expect("mint");
        prop_assert_eq!(
            token.expires_at.saturating_sub(token.issued_at),
            token_ttl_for(service)
        );
    }
}
