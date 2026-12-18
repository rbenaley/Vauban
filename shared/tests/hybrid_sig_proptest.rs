//! Property and contention tests for `shared::hybrid_sig`.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use proptest::prelude::*;
use shared::hybrid_sig::{
    ED25519_SIGNATURE_BYTES, HybridSigError, HybridSignature, HybridSigningKey, HybridVerifyingKey,
    SIGNATURE_BYTES, SIGNING_SEED_BYTES, VERIFYING_KEY_BYTES,
};
use std::sync::{Arc, Barrier, OnceLock};
use std::thread;

const DOMAIN: &[u8] = b"vauban:test:hybrid-proptest";

fn key() -> &'static HybridSigningKey {
    static KEY: OnceLock<HybridSigningKey> = OnceLock::new();
    KEY.get_or_init(|| HybridSigningKey::generate().expect("random"))
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    /// Any message signs and verifies, through the byte encodings.
    #[test]
    fn sign_verify_round_trip(msg in prop::collection::vec(any::<u8>(), 0..512)) {
        let sig = key().sign(DOMAIN, &msg).expect("sign");
        let bytes = sig.to_bytes();
        prop_assert_eq!(bytes.len(), SIGNATURE_BYTES);
        let sig = HybridSignature::from_bytes(&bytes).expect("decode");
        let vk = HybridVerifyingKey::from_bytes(&key().verifying_key().to_bytes()).expect("key");
        prop_assert_eq!(vk.verify(DOMAIN, &msg, &sig), Ok(()));
    }

    /// Any seed is a key, and the key is a function of the seed.
    #[test]
    fn any_seed_is_a_key(seed in prop::array::uniform32(any::<u8>()), tail in prop::array::uniform32(any::<u8>())) {
        let mut both = [0u8; SIGNING_SEED_BYTES];
        both[..32].copy_from_slice(&seed);
        both[32..].copy_from_slice(&tail);
        let a = HybridSigningKey::from_seed(&both);
        let b = HybridSigningKey::from_seed(&both);
        let seed_back = a.to_seed();
        prop_assert_eq!(seed_back.as_slice(), both.as_slice());
        prop_assert_eq!(a.verifying_key(), b.verifying_key());
        prop_assert_eq!(a.verifying_key().to_bytes().len(), VERIFYING_KEY_BYTES);
    }

    /// One flipped bit anywhere in the signature is refused, in the
    /// classical half and in the post-quantum half.
    #[test]
    fn attack_any_flipped_signature_bit_is_refused(
        msg in prop::collection::vec(any::<u8>(), 0..64),
        index in 0usize..SIGNATURE_BYTES,
        bit in 0u8..8,
    ) {
        let mut bytes = key().sign(DOMAIN, &msg).expect("sign").to_bytes();
        bytes[index] ^= 1 << bit;
        let vk = key().verifying_key();
        let refused = match HybridSignature::from_bytes(&bytes) {
            Ok(sig) => vk.verify(DOMAIN, &msg, &sig) == Err(HybridSigError::Verification),
            Err(e) => e == HybridSigError::Encoding,
        };
        prop_assert!(refused, "bit {bit} of byte {index} (classical half: {})", index < ED25519_SIGNATURE_BYTES);
    }

    /// One changed byte of the message or of the label is refused.
    #[test]
    fn attack_any_changed_input_is_refused(
        msg in prop::collection::vec(any::<u8>(), 1..64),
        index in any::<usize>(),
        other_domain in prop::collection::vec(any::<u8>(), 1..64),
    ) {
        let sig = key().sign(DOMAIN, &msg).expect("sign");
        let vk = key().verifying_key();
        let mut changed = msg.clone();
        let i = index % changed.len();
        changed[i] ^= 0x01;
        prop_assert_eq!(vk.verify(DOMAIN, &changed, &sig), Err(HybridSigError::Verification));
        if other_domain != DOMAIN {
            prop_assert_eq!(vk.verify(&other_domain, &msg, &sig), Err(HybridSigError::Verification));
        }
    }

    /// Arbitrary bytes are never a signature that verifies, and
    /// decoding them never panics.
    #[test]
    fn attack_arbitrary_bytes_never_verify(
        bytes in prop::collection::vec(any::<u8>(), 0..(SIGNATURE_BYTES + 16)),
        exact in prop::collection::vec(any::<u8>(), SIGNATURE_BYTES..=SIGNATURE_BYTES),
    ) {
        let vk = key().verifying_key();
        for candidate in [&bytes, &exact] {
            if let Ok(sig) = HybridSignature::from_bytes(candidate) {
                prop_assert_eq!(vk.verify(DOMAIN, b"m", &sig), Err(HybridSigError::Verification));
            }
        }
        // A verifying key of the right length made of anything either
        // fails to decode or verifies nothing signed by the real key.
        let mut key_bytes = exact.clone();
        key_bytes.truncate(VERIFYING_KEY_BYTES);
        if let Ok(other) = HybridVerifyingKey::from_bytes(&key_bytes) {
            let sig = key().sign(DOMAIN, b"m").expect("sign");
            prop_assert_eq!(other.verify(DOMAIN, b"m", &sig), Err(HybridSigError::Verification));
        }
    }
}

/// Generate, sign and verify from several threads released together.
#[test]
fn battle_generate_sign_verify_under_barrier() {
    const THREADS: usize = 8;
    const ITERS: usize = 6;
    let barrier = Arc::new(Barrier::new(THREADS));
    let shared_key = Arc::new(HybridSigningKey::generate().expect("random"));
    let handles: Vec<_> = (0..THREADS)
        .map(|t| {
            let barrier = Arc::clone(&barrier);
            let shared_key = Arc::clone(&shared_key);
            thread::spawn(move || {
                barrier.wait();
                for i in 0..ITERS {
                    let msg = format!("battle-{t}-{i}").into_bytes();
                    // A key of its own.
                    let own = HybridSigningKey::generate().expect("random");
                    let sig = own.sign(DOMAIN, &msg).expect("sign");
                    assert_eq!(own.verifying_key().verify(DOMAIN, &msg, &sig), Ok(()));
                    // The key every thread shares, as the one issuer does.
                    let sig = shared_key.sign(DOMAIN, &msg).expect("sign");
                    let vk = shared_key.verifying_key();
                    assert_eq!(vk.verify(DOMAIN, &msg, &sig), Ok(()));
                    assert_eq!(
                        own.verifying_key().verify(DOMAIN, &msg, &sig),
                        Err(HybridSigError::Verification),
                        "thread {t} iter {i}: another key must not verify"
                    );
                }
            })
        })
        .collect();
    for h in handles {
        h.join().expect("battle thread");
    }
}
