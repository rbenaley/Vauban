//! Hybrid signature: Ed25519 and ML-DSA-65 (FIPS 204), both required.
//!
//! A signature is valid when its two halves are valid over the same
//! bytes. Breaking one of the two algorithms is not enough to forge.
//!
//! What this module adds to the two crates it wraps:
//!
//! - **Domain separation.** Every signature covers a caller-chosen
//!   label, framed by its length, then the message. A signature made
//!   for one use of a key pair is not valid for another.
//! - **Byte encodings** of fixed length for the verifying key and the
//!   signature, so a caller can bound and slice before it decodes.
//! - **Seeds.** The signing key is carried as two 32-byte seeds
//!   ([`SIGNING_SEED_BYTES`]), not as an expanded key.
//!
//! Written for the session token (`shared::session_token`), which is
//! what signs and verifies with it.

use ed25519_dalek::{
    Signature as EdSignature, Signer as _, SigningKey as EdSigningKey,
    VerifyingKey as EdVerifyingKey,
};
use ml_dsa::{
    EncodedVerifyingKey, Keypair as _, MlDsa65, Seed as PqSeed, Signature as PqSignature,
    SigningKey as PqSigningKey, Verifier as _, VerifyingKey as PqVerifyingKey,
};
use zeroize::{ZeroizeOnDrop, Zeroizing};

/// Ed25519 seed length.
pub const ED25519_SEED_BYTES: usize = 32;
/// ML-DSA-65 seed length (FIPS 204, the preferred secret encoding).
pub const ML_DSA_65_SEED_BYTES: usize = 32;
/// Encoded signing key: the Ed25519 seed, then the ML-DSA-65 seed.
pub const SIGNING_SEED_BYTES: usize = ED25519_SEED_BYTES + ML_DSA_65_SEED_BYTES;

/// Ed25519 public key length.
pub const ED25519_PUBLIC_KEY_BYTES: usize = 32;
/// ML-DSA-65 public key length (FIPS 204).
pub const ML_DSA_65_PUBLIC_KEY_BYTES: usize = 1952;
/// Encoded verifying key: Ed25519, then ML-DSA-65.
pub const VERIFYING_KEY_BYTES: usize = ED25519_PUBLIC_KEY_BYTES + ML_DSA_65_PUBLIC_KEY_BYTES;

/// Ed25519 signature length.
pub const ED25519_SIGNATURE_BYTES: usize = 64;
/// ML-DSA-65 signature length (FIPS 204).
pub const ML_DSA_65_SIGNATURE_BYTES: usize = 3309;
/// Encoded signature: Ed25519, then ML-DSA-65.
pub const SIGNATURE_BYTES: usize = ED25519_SIGNATURE_BYTES + ML_DSA_65_SIGNATURE_BYTES;

/// Longest domain label. It is framed by one length byte.
pub const MAX_DOMAIN_BYTES: usize = 255;

/// Why a hybrid operation failed. Verification gives one reason for
/// both halves: a caller must not learn which half was wrong.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum HybridSigError {
    #[error("domain label is empty or longer than {MAX_DOMAIN_BYTES} bytes")]
    Domain,
    #[error("encoded key has the wrong length or is not a valid key")]
    Key,
    #[error("encoded signature has the wrong length or is not a valid signature")]
    Encoding,
    #[error("the operating system gave no random bytes")]
    Random,
    #[error("signing failed")]
    Signing,
    #[error("signature verification failed")]
    Verification,
}

/// Signing key. Both halves are wiped on drop by their own crates.
#[derive(ZeroizeOnDrop)]
pub struct HybridSigningKey {
    #[zeroize(skip)]
    classical: EdSigningKey,
    #[zeroize(skip)]
    post_quantum: PqSigningKey<MlDsa65>,
}

/// Verifying key. Not a secret.
#[derive(Clone)]
pub struct HybridVerifyingKey {
    classical: EdVerifyingKey,
    post_quantum: PqVerifyingKey<MlDsa65>,
}

/// The two signatures over the same bytes.
#[derive(Clone)]
pub struct HybridSignature {
    classical: EdSignature,
    post_quantum: PqSignature<MlDsa65>,
}

/// The bytes both algorithms sign: the label length, the label, then
/// the message. The length byte makes the split unambiguous: no
/// `(label, message)` pair shares its bytes with another pair.
fn signed_input(domain: &[u8], message: &[u8]) -> Result<Vec<u8>, HybridSigError> {
    let len = u8::try_from(domain.len()).map_err(|_| HybridSigError::Domain)?;
    if len == 0 {
        return Err(HybridSigError::Domain);
    }
    let mut out = Vec::with_capacity(1 + domain.len() + message.len());
    out.push(len);
    out.extend_from_slice(domain);
    out.extend_from_slice(message);
    Ok(out)
}

impl HybridSigningKey {
    /// Draw a fresh key from the operating system.
    pub fn generate() -> Result<Self, HybridSigError> {
        let mut seed = Zeroizing::new([0u8; SIGNING_SEED_BYTES]);
        getrandom::fill(seed.as_mut_slice()).map_err(|_| HybridSigError::Random)?;
        Ok(Self::from_seed(&seed))
    }

    /// Rebuild the key from its two seeds. Any 64 bytes are a key.
    pub fn from_seed(seed: &[u8; SIGNING_SEED_BYTES]) -> Self {
        let mut classical = Zeroizing::new([0u8; ED25519_SEED_BYTES]);
        classical.copy_from_slice(&seed[..ED25519_SEED_BYTES]);
        let mut post_quantum = Zeroizing::new([0u8; ML_DSA_65_SEED_BYTES]);
        post_quantum.copy_from_slice(&seed[ED25519_SEED_BYTES..]);
        let mut pq_seed = PqSeed::from(*post_quantum);
        let key = Self {
            classical: EdSigningKey::from_bytes(&classical),
            post_quantum: PqSigningKey::<MlDsa65>::from_seed(&pq_seed),
        };
        zeroize::Zeroize::zeroize(&mut pq_seed);
        key
    }

    /// The two seeds, for transport to the one process that signs.
    pub fn to_seed(&self) -> Zeroizing<[u8; SIGNING_SEED_BYTES]> {
        let mut out = Zeroizing::new([0u8; SIGNING_SEED_BYTES]);
        let classical = Zeroizing::new(self.classical.to_bytes());
        out[..ED25519_SEED_BYTES].copy_from_slice(classical.as_slice());
        out[ED25519_SEED_BYTES..].copy_from_slice(self.post_quantum.as_seed().as_slice());
        out
    }

    /// The matching verifying key.
    pub fn verifying_key(&self) -> HybridVerifyingKey {
        HybridVerifyingKey {
            classical: self.classical.verifying_key(),
            post_quantum: self.post_quantum.verifying_key().clone(),
        }
    }

    /// Sign `message` under `domain` with both algorithms.
    pub fn sign(&self, domain: &[u8], message: &[u8]) -> Result<HybridSignature, HybridSigError> {
        let input = signed_input(domain, message)?;
        let classical = self
            .classical
            .try_sign(&input)
            .map_err(|_| HybridSigError::Signing)?;
        let post_quantum = ml_dsa::Signer::try_sign(&self.post_quantum, &input)
            .map_err(|_| HybridSigError::Signing)?;
        Ok(HybridSignature {
            classical,
            post_quantum,
        })
    }
}

impl std::fmt::Debug for HybridSigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HybridSigningKey([REDACTED])")
    }
}

impl HybridVerifyingKey {
    /// Encode as [`VERIFYING_KEY_BYTES`] bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(VERIFYING_KEY_BYTES);
        out.extend_from_slice(&self.classical.to_bytes());
        out.extend_from_slice(self.post_quantum.encode().as_slice());
        out
    }

    /// Decode a key. The length is checked before anything is read.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, HybridSigError> {
        if bytes.len() != VERIFYING_KEY_BYTES {
            return Err(HybridSigError::Key);
        }
        let (classical, post_quantum) = bytes.split_at(ED25519_PUBLIC_KEY_BYTES);
        let classical: &[u8; ED25519_PUBLIC_KEY_BYTES] =
            classical.try_into().map_err(|_| HybridSigError::Key)?;
        let classical = EdVerifyingKey::from_bytes(classical).map_err(|_| HybridSigError::Key)?;
        let encoded = EncodedVerifyingKey::<MlDsa65>::try_from(post_quantum)
            .map_err(|_| HybridSigError::Key)?;
        Ok(Self {
            classical,
            post_quantum: PqVerifyingKey::<MlDsa65>::decode(&encoded),
        })
    }

    /// Verify both halves over `domain` and `message`. Both are always
    /// evaluated, so the time taken does not say which one failed.
    pub fn verify(
        &self,
        domain: &[u8],
        message: &[u8],
        signature: &HybridSignature,
    ) -> Result<(), HybridSigError> {
        let input = signed_input(domain, message)?;
        let classical = self
            .classical
            .verify_strict(&input, &signature.classical)
            .is_ok();
        let post_quantum = self
            .post_quantum
            .verify(&input, &signature.post_quantum)
            .is_ok();
        if classical & post_quantum {
            Ok(())
        } else {
            Err(HybridSigError::Verification)
        }
    }
}

impl PartialEq for HybridVerifyingKey {
    fn eq(&self, other: &Self) -> bool {
        self.to_bytes() == other.to_bytes()
    }
}

impl Eq for HybridVerifyingKey {}

impl std::fmt::Debug for HybridVerifyingKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HybridVerifyingKey(..)")
    }
}

impl HybridSignature {
    /// Encode as [`SIGNATURE_BYTES`] bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(SIGNATURE_BYTES);
        out.extend_from_slice(&self.classical.to_bytes());
        out.extend_from_slice(self.post_quantum.encode().as_slice());
        out
    }

    /// Decode a signature. The length is checked before anything is
    /// read; nothing is allocated from a length found in the input.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, HybridSigError> {
        if bytes.len() != SIGNATURE_BYTES {
            return Err(HybridSigError::Encoding);
        }
        let (classical, post_quantum) = bytes.split_at(ED25519_SIGNATURE_BYTES);
        let classical: &[u8; ED25519_SIGNATURE_BYTES] =
            classical.try_into().map_err(|_| HybridSigError::Encoding)?;
        Ok(Self {
            classical: EdSignature::from_bytes(classical),
            post_quantum: PqSignature::<MlDsa65>::try_from(post_quantum)
                .map_err(|_| HybridSigError::Encoding)?,
        })
    }
}

impl std::fmt::Debug for HybridSignature {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HybridSignature(..)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DOMAIN: &[u8] = b"vauban:test:hybrid";

    fn key(byte: u8) -> HybridSigningKey {
        HybridSigningKey::from_seed(&[byte; SIGNING_SEED_BYTES])
    }

    #[test]
    fn sign_then_verify() {
        let sk = HybridSigningKey::generate().expect("random");
        let sig = sk.sign(DOMAIN, b"message").expect("sign");
        assert_eq!(sk.verifying_key().verify(DOMAIN, b"message", &sig), Ok(()));
    }

    #[test]
    fn encoded_sizes_are_the_documented_ones() {
        let sk = key(7);
        assert_eq!(sk.to_seed().len(), 64);
        assert_eq!(sk.verifying_key().to_bytes().len(), 1984);
        let sig = sk.sign(DOMAIN, b"m").expect("sign");
        assert_eq!(sig.to_bytes().len(), 3373);
    }

    #[test]
    fn seed_round_trip_gives_the_same_key() {
        let sk = HybridSigningKey::generate().expect("random");
        let again = HybridSigningKey::from_seed(&sk.to_seed());
        assert_eq!(sk.verifying_key(), again.verifying_key());
        // A signature of the rebuilt key verifies under the first one.
        let sig = again.sign(DOMAIN, b"m").expect("sign");
        assert_eq!(sk.verifying_key().verify(DOMAIN, b"m", &sig), Ok(()));
    }

    #[test]
    fn two_generated_keys_differ() {
        let a = HybridSigningKey::generate().expect("random");
        let b = HybridSigningKey::generate().expect("random");
        assert_ne!(a.verifying_key(), b.verifying_key());
    }

    #[test]
    fn verifying_key_and_signature_round_trip_through_bytes() {
        let sk = key(1);
        let vk = HybridVerifyingKey::from_bytes(&sk.verifying_key().to_bytes()).expect("key");
        assert_eq!(vk, sk.verifying_key());
        let sig = sk.sign(DOMAIN, b"m").expect("sign");
        let sig = HybridSignature::from_bytes(&sig.to_bytes()).expect("signature");
        assert_eq!(vk.verify(DOMAIN, b"m", &sig), Ok(()));
    }

    #[test]
    fn attack_signature_of_another_key_is_rejected() {
        let sig = key(1).sign(DOMAIN, b"m").expect("sign");
        assert_eq!(
            key(2).verifying_key().verify(DOMAIN, b"m", &sig),
            Err(HybridSigError::Verification)
        );
    }

    #[test]
    fn attack_signature_of_another_message_is_rejected() {
        let sk = key(1);
        let sig = sk.sign(DOMAIN, b"m").expect("sign");
        assert_eq!(
            sk.verifying_key().verify(DOMAIN, b"n", &sig),
            Err(HybridSigError::Verification)
        );
    }

    #[test]
    fn attack_signature_of_another_domain_is_rejected() {
        let sk = key(1);
        let sig = sk.sign(b"vauban:test:other", b"m").expect("sign");
        assert_eq!(
            sk.verifying_key().verify(DOMAIN, b"m", &sig),
            Err(HybridSigError::Verification)
        );
    }

    /// Moving a byte from the label to the message keeps the
    /// concatenation but not the framing.
    #[test]
    fn attack_label_and_message_cannot_trade_bytes() {
        let sk = key(1);
        let sig = sk.sign(b"ab", b"cd").expect("sign");
        let vk = sk.verifying_key();
        assert_eq!(vk.verify(b"ab", b"cd", &sig), Ok(()));
        assert_eq!(
            vk.verify(b"abc", b"d", &sig),
            Err(HybridSigError::Verification)
        );
        assert_eq!(
            vk.verify(b"a", b"bcd", &sig),
            Err(HybridSigError::Verification)
        );
    }

    /// A valid classical half with the post-quantum half of another
    /// key is refused, and the reverse.
    #[test]
    fn attack_one_valid_half_is_not_enough() {
        let good = key(1);
        let other = key(2);
        let good_sig = good.sign(DOMAIN, b"m").expect("sign").to_bytes();
        let other_sig = other.sign(DOMAIN, b"m").expect("sign").to_bytes();
        let vk = good.verifying_key();

        let mut classical_only = good_sig[..ED25519_SIGNATURE_BYTES].to_vec();
        classical_only.extend_from_slice(&other_sig[ED25519_SIGNATURE_BYTES..]);
        let sig = HybridSignature::from_bytes(&classical_only).expect("decodes");
        assert_eq!(
            vk.verify(DOMAIN, b"m", &sig),
            Err(HybridSigError::Verification)
        );

        let mut post_quantum_only = other_sig[..ED25519_SIGNATURE_BYTES].to_vec();
        post_quantum_only.extend_from_slice(&good_sig[ED25519_SIGNATURE_BYTES..]);
        let sig = HybridSignature::from_bytes(&post_quantum_only).expect("decodes");
        assert_eq!(
            vk.verify(DOMAIN, b"m", &sig),
            Err(HybridSigError::Verification)
        );
    }

    #[test]
    fn empty_or_long_domain_is_refused() {
        let sk = key(1);
        assert_eq!(sk.sign(b"", b"m").err(), Some(HybridSigError::Domain));
        let long = [b'x'; MAX_DOMAIN_BYTES + 1];
        assert_eq!(sk.sign(&long, b"m").err(), Some(HybridSigError::Domain));
        assert!(sk.sign(&long[..MAX_DOMAIN_BYTES], b"m").is_ok());
        let sig = sk.sign(DOMAIN, b"m").expect("sign");
        assert_eq!(
            sk.verifying_key().verify(b"", b"m", &sig),
            Err(HybridSigError::Domain)
        );
    }

    #[test]
    fn wrong_lengths_are_refused_before_decoding() {
        let sk = key(1);
        let vk = sk.verifying_key().to_bytes();
        let sig = sk.sign(DOMAIN, b"m").expect("sign").to_bytes();
        for cut in [0, 1, VERIFYING_KEY_BYTES - 1] {
            assert_eq!(
                HybridVerifyingKey::from_bytes(&vk[..cut]).err(),
                Some(HybridSigError::Key)
            );
        }
        let mut long = vk.clone();
        long.push(0);
        assert_eq!(
            HybridVerifyingKey::from_bytes(&long).err(),
            Some(HybridSigError::Key)
        );
        for cut in [0, 1, ED25519_SIGNATURE_BYTES, SIGNATURE_BYTES - 1] {
            assert_eq!(
                HybridSignature::from_bytes(&sig[..cut]).err(),
                Some(HybridSigError::Encoding)
            );
        }
        let mut long = sig.clone();
        long.push(0);
        assert_eq!(
            HybridSignature::from_bytes(&long).err(),
            Some(HybridSigError::Encoding)
        );
    }

    #[test]
    fn debug_output_shows_no_key_material() {
        let sk = key(0x41);
        let text = format!("{sk:?}");
        assert_eq!(text, "HybridSigningKey([REDACTED])");
    }

    /// The signing key wipes itself through the two crates' own drop
    /// code: no hand-written `Drop` here.
    #[test]
    fn signing_key_derives_zeroize_on_drop() {
        let src = include_str!("hybrid_sig.rs");
        let prod = src.split("#[cfg(test)]").next().expect("production half");
        assert!(prod.contains("#[derive(ZeroizeOnDrop)]\npub struct HybridSigningKey"));
        assert!(!prod.contains("impl Drop for"));
        assert!(!prod.contains("unsafe"));
    }
}
