//! Property and contention tests for `shared::composite_sig`.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use proptest::prelude::*;
use shared::composite_sig::{
    CompositePublicKey, CompositeSigError, CompositeSigningKey, PUBLIC_KEY_BYTES, SEED_BYTES,
    SIGNATURE_BYTES,
};
use std::sync::{Arc, Barrier, OnceLock};
use std::thread;

const REFUSED: Result<(), CompositeSigError> = Err(CompositeSigError::Verification);

fn key() -> &'static CompositeSigningKey {
    static KEY: OnceLock<CompositeSigningKey> = OnceLock::new();
    KEY.get_or_init(|| CompositeSigningKey::generate().expect("random"))
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    /// Any message under any context signs and verifies, through the
    /// encoding of the public key.
    #[test]
    fn sign_verify_round_trip(
        msg in prop::collection::vec(any::<u8>(), 0..512),
        ctx in prop::collection::vec(any::<u8>(), 0..=255),
    ) {
        let sig = key().sign(&ctx, &msg).expect("sign");
        prop_assert_eq!(sig.len(), SIGNATURE_BYTES);
        let pk = CompositePublicKey::from_bytes(&key().public_key().to_bytes()).expect("key");
        prop_assert_eq!(pk.verify(&ctx, &msg, &sig), Ok(()));
    }

    /// Any seed is a key, and the key is a function of the seed.
    #[test]
    fn any_seed_is_a_key(seed in prop::collection::vec(any::<u8>(), SEED_BYTES)) {
        let seed: [u8; SEED_BYTES] = seed.try_into().unwrap();
        let sk = CompositeSigningKey::from_seed(&seed);
        prop_assert_eq!(*sk.to_seed(), seed);
        let public = sk.public_key().to_bytes();
        prop_assert_eq!(public.len(), PUBLIC_KEY_BYTES);
        prop_assert_eq!(CompositeSigningKey::from_seed(&seed).public_key().to_bytes(), public);
    }

    /// One flipped bit anywhere in the signature is refused, in either half.
    #[test]
    fn attack_any_flipped_signature_bit_is_rejected(
        msg in prop::collection::vec(any::<u8>(), 0..64),
        index in 0usize..SIGNATURE_BYTES,
        bit in 0u8..8,
    ) {
        let mut sig = key().sign(b"", &msg).expect("sign");
        sig[index] ^= 1 << bit;
        prop_assert_eq!(key().public_key().verify(b"", &msg, &sig), REFUSED, "bit {} of byte {}", bit, index);
    }

    /// One changed byte of the message, or another context, is refused.
    #[test]
    fn attack_any_changed_input_is_rejected(
        msg in prop::collection::vec(any::<u8>(), 1..64),
        index in any::<usize>(),
        ctx in prop::collection::vec(any::<u8>(), 1..64),
    ) {
        let sig = key().sign(b"", &msg).expect("sign");
        let pk = key().public_key();
        let mut changed = msg.clone();
        let i = index % changed.len();
        changed[i] ^= 0x01;
        prop_assert_eq!(pk.verify(b"", &changed, &sig), REFUSED);
        prop_assert_eq!(pk.verify(&ctx, &msg, &sig), REFUSED);
    }

    /// Bytes that come from nowhere never verify, and never panic.
    #[test]
    fn attack_arbitrary_bytes_never_verify(
        any_len in prop::collection::vec(any::<u8>(), 0..(SIGNATURE_BYTES + 16)),
        exact in prop::collection::vec(any::<u8>(), SIGNATURE_BYTES),
    ) {
        for candidate in [&any_len, &exact] {
            prop_assert_eq!(key().public_key().verify(b"", b"m", candidate), REFUSED);
        }
        if let Ok(other) = CompositePublicKey::from_bytes(&exact[..PUBLIC_KEY_BYTES]) {
            let sig = key().sign(b"", b"m").expect("sign");
            prop_assert_eq!(other.verify(b"", b"m", &sig), REFUSED);
        }
    }
}

/// Generate, sign and verify from several threads released together, on a
/// key of their own and on one they share, as the visits of an asset do.
#[test]
fn battle_generate_sign_verify_under_barrier() {
    const THREADS: usize = 8;
    const ITERS: usize = 6;
    let barrier = Arc::new(Barrier::new(THREADS));
    let handles: Vec<_> = (0..THREADS)
        .map(|t| {
            let barrier = Arc::clone(&barrier);
            thread::spawn(move || {
                barrier.wait();
                for i in 0..ITERS {
                    let msg = format!("battle-{t}-{i}").into_bytes();
                    let own = CompositeSigningKey::generate().expect("random");
                    let sig = own.sign(b"", &msg).expect("sign");
                    assert_eq!(own.public_key().verify(b"", &msg, &sig), Ok(()));
                    let sig = key().sign(b"", &msg).expect("sign");
                    assert_eq!(key().public_key().verify(b"", &msg, &sig), Ok(()));
                    assert_eq!(own.public_key().verify(b"", &msg, &sig), REFUSED);
                }
            })
        })
        .collect();
    for h in handles {
        h.join().expect("battle thread");
    }
}
