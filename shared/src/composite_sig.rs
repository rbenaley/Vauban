//! Composite signature `id-MLDSA65-Ed25519-SHA512` (RFC 10073).
//!
//! ML-DSA-65 and Ed25519 used as one algorithm, both halves required,
//! in the encoding of a public standard: what Vauban signs with it can
//! be verified by software Vauban does not ship.
//!
//! ```text
//! M'         "CompositeAlgorithmSignatures2025" || Label
//!            || len(ctx) || ctx || SHA-512(M)
//! signature  ML-DSA-65.Sign(M', ctx = Label) || Ed25519.Sign(M')
//! ```
//!
//! The ML-DSA half comes first in the seed, the public key and the
//! signature. [`crate::hybrid_sig`] is another construction, private to
//! the bastion: neither verifies what the other signs.
//!
//! The RFC gives existential unforgeability, not the uniqueness of a
//! signature: a caller that refuses replays compares an identifier inside
//! the message, never the signature.
//!
//! Used for the identity an MCP asset forwards to its server
//! (`vauban-web` draws the pair, `vauban-proxy-mcp` signs).

use ed25519_dalek::{
    Signature as EdSignature, Signer as _, SigningKey as EdSigningKey,
    VerifyingKey as EdVerifyingKey,
};
use ml_dsa::{
    EncodedVerifyingKey, Keypair as _, MlDsa65, Seed as PqSeed, Signature as PqSignature,
    SigningKey as PqSigningKey, VerifyingKey as PqVerifyingKey,
};
use sha2::{Digest as _, Sha512};
use zeroize::{Zeroize as _, ZeroizeOnDrop, Zeroizing};

/// ML-DSA-65 seed length (FIPS 204).
const ML_DSA_65_SEED_BYTES: usize = 32;
/// Ed25519 seed length.
const ED25519_SEED_BYTES: usize = 32;
/// Encoded signing key: the ML-DSA-65 seed, then the Ed25519 seed.
pub const SEED_BYTES: usize = ML_DSA_65_SEED_BYTES + ED25519_SEED_BYTES;

/// ML-DSA-65 public key length (FIPS 204).
pub const ML_DSA_65_PUBLIC_KEY_BYTES: usize = 1952;
/// Encoded public key: ML-DSA-65, then Ed25519.
pub const PUBLIC_KEY_BYTES: usize = ML_DSA_65_PUBLIC_KEY_BYTES + 32;

/// ML-DSA-65 signature length (FIPS 204).
pub const ML_DSA_65_SIGNATURE_BYTES: usize = 3309;
/// Encoded signature: ML-DSA-65, then Ed25519.
pub const SIGNATURE_BYTES: usize = ML_DSA_65_SIGNATURE_BYTES + 64;

/// First bytes of every message representative (RFC 10073, 2.2).
pub const PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";
/// The label of this combination (RFC 10073, 6). It is also the context
/// of the ML-DSA half.
pub const LABEL: &[u8] = b"COMPSIG-MLDSA65-Ed25519-SHA512";

/// Longest application context. Its length is one byte of the message
/// representative.
pub const MAX_CONTEXT_BYTES: usize = 255;

/// Why a composite operation failed. Verification gives one reason for
/// both halves: a caller must not learn which half was wrong.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CompositeSigError {
    #[error("application context is longer than {MAX_CONTEXT_BYTES} bytes")]
    Context,
    #[error("encoded key has the wrong length or is not a valid key")]
    Key,
    #[error("the operating system gave no random bytes")]
    Random,
    #[error("signing failed")]
    Signing,
    #[error("signature verification failed")]
    Verification,
}

/// Signing key. Both halves are wiped on drop by their own crates.
#[derive(ZeroizeOnDrop)]
pub struct CompositeSigningKey {
    #[zeroize(skip)]
    post_quantum: PqSigningKey<MlDsa65>,
    #[zeroize(skip)]
    classical: EdSigningKey,
}

/// Public key. Not a secret.
#[derive(Clone)]
pub struct CompositePublicKey {
    post_quantum: PqVerifyingKey<MlDsa65>,
    classical: EdVerifyingKey,
}

/// The message representative `M'`, the bytes both halves sign.
fn representative(context: &[u8], message: &[u8]) -> Result<Vec<u8>, CompositeSigError> {
    let len = u8::try_from(context.len()).map_err(|_| CompositeSigError::Context)?;
    let digest = Sha512::digest(message);
    let mut out = Vec::with_capacity(PREFIX.len() + LABEL.len() + 1 + context.len() + digest.len());
    out.extend_from_slice(PREFIX);
    out.extend_from_slice(LABEL);
    out.push(len);
    out.extend_from_slice(context);
    out.extend_from_slice(&digest);
    Ok(out)
}

impl CompositeSigningKey {
    /// Draw a fresh pair from the operating system. Both halves are new:
    /// the RFC forbids a component key used anywhere else.
    pub fn generate() -> Result<Self, CompositeSigError> {
        let mut seed = Zeroizing::new([0u8; SEED_BYTES]);
        getrandom::fill(seed.as_mut_slice()).map_err(|_| CompositeSigError::Random)?;
        Ok(Self::from_seed(&seed))
    }

    /// Rebuild the key from its encoded seeds. Any 64 bytes are a key.
    pub fn from_seed(seed: &[u8; SEED_BYTES]) -> Self {
        let mut post_quantum = Zeroizing::new([0u8; ML_DSA_65_SEED_BYTES]);
        post_quantum.copy_from_slice(&seed[..ML_DSA_65_SEED_BYTES]);
        let mut classical = Zeroizing::new([0u8; ED25519_SEED_BYTES]);
        classical.copy_from_slice(&seed[ML_DSA_65_SEED_BYTES..]);
        let mut pq_seed = PqSeed::from(*post_quantum);
        let key = Self {
            post_quantum: PqSigningKey::<MlDsa65>::from_seed(&pq_seed),
            classical: EdSigningKey::from_bytes(&classical),
        };
        pq_seed.zeroize();
        key
    }

    /// The encoded seeds, for the vault.
    pub fn to_seed(&self) -> Zeroizing<[u8; SEED_BYTES]> {
        let mut out = Zeroizing::new([0u8; SEED_BYTES]);
        let classical = Zeroizing::new(self.classical.to_bytes());
        out[..ML_DSA_65_SEED_BYTES].copy_from_slice(self.post_quantum.as_seed().as_slice());
        out[ML_DSA_65_SEED_BYTES..].copy_from_slice(classical.as_slice());
        out
    }

    /// The matching public key.
    pub fn public_key(&self) -> CompositePublicKey {
        CompositePublicKey {
            post_quantum: self.post_quantum.verifying_key().clone(),
            classical: self.classical.verifying_key(),
        }
    }

    /// Sign `message` under the application context `context` (empty when
    /// the caller has none). [`SIGNATURE_BYTES`] bytes.
    ///
    /// The ML-DSA half uses the deterministic variant FIPS 204 allows, as
    /// the session token does: signing needs no random bytes.
    pub fn sign(&self, context: &[u8], message: &[u8]) -> Result<Vec<u8>, CompositeSigError> {
        let input = representative(context, message)?;
        let post_quantum = self
            .post_quantum
            .expanded_key()
            .sign_deterministic(&input, LABEL)
            .map_err(|_| CompositeSigError::Signing)?;
        let classical = self
            .classical
            .try_sign(&input)
            .map_err(|_| CompositeSigError::Signing)?;
        let mut out = Vec::with_capacity(SIGNATURE_BYTES);
        out.extend_from_slice(post_quantum.encode().as_slice());
        out.extend_from_slice(&classical.to_bytes());
        Ok(out)
    }
}

impl std::fmt::Debug for CompositeSigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CompositeSigningKey([REDACTED])")
    }
}

impl CompositePublicKey {
    /// Encode as [`PUBLIC_KEY_BYTES`] bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(PUBLIC_KEY_BYTES);
        out.extend_from_slice(self.post_quantum.encode().as_slice());
        out.extend_from_slice(&self.classical.to_bytes());
        out
    }

    /// Decode a key. The length is checked before anything is read.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CompositeSigError> {
        if bytes.len() != PUBLIC_KEY_BYTES {
            return Err(CompositeSigError::Key);
        }
        let (post_quantum, classical) = bytes.split_at(ML_DSA_65_PUBLIC_KEY_BYTES);
        let encoded = EncodedVerifyingKey::<MlDsa65>::try_from(post_quantum)
            .map_err(|_| CompositeSigError::Key)?;
        let classical: &[u8; 32] = classical.try_into().map_err(|_| CompositeSigError::Key)?;
        Ok(Self {
            post_quantum: PqVerifyingKey::<MlDsa65>::decode(&encoded),
            classical: EdVerifyingKey::from_bytes(classical).map_err(|_| CompositeSigError::Key)?,
        })
    }

    /// Verify both halves of `signature`. A signature of another length,
    /// or whose ML-DSA half does not decode, does not verify.
    pub fn verify(
        &self,
        context: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), CompositeSigError> {
        let input = representative(context, message)?;
        if signature.len() != SIGNATURE_BYTES {
            return Err(CompositeSigError::Verification);
        }
        let (post_quantum, classical) = signature.split_at(ML_DSA_65_SIGNATURE_BYTES);
        let post_quantum = PqSignature::<MlDsa65>::try_from(post_quantum)
            .is_ok_and(|s| self.post_quantum.verify_with_context(&input, LABEL, &s));
        let classical = EdSignature::from_slice(classical)
            .is_ok_and(|s| self.classical.verify_strict(&input, &s).is_ok());
        if post_quantum & classical {
            Ok(())
        } else {
            Err(CompositeSigError::Verification)
        }
    }
}

impl PartialEq for CompositePublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.to_bytes() == other.to_bytes()
    }
}

impl Eq for CompositePublicKey {}

impl std::fmt::Debug for CompositePublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CompositePublicKey(..)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;

    const NONE: &[u8] = b"";
    const REFUSED: Result<(), CompositeSigError> = Err(CompositeSigError::Verification);

    fn key(byte: u8) -> CompositeSigningKey {
        CompositeSigningKey::from_seed(&[byte; SEED_BYTES])
    }

    /// One field of the RFC vector, decoded.
    fn vector(field: &str) -> Vec<u8> {
        let json: serde_json::Value =
            serde_json::from_str(include_str!("../tests/data/rfc10073_mldsa65_ed25519.json"))
                .expect("vector file");
        STANDARD
            .decode(json[field].as_str().expect("field"))
            .expect("base64")
    }

    /// RFC 10073, appendix E: the public key derived from the private one,
    /// and both signatures, without and with an application context.
    #[test]
    fn the_rfc_10073_vector_verifies() {
        let seed: [u8; SEED_BYTES] = vector("sk").try_into().expect("64 bytes");
        let sk = CompositeSigningKey::from_seed(&seed);
        assert_eq!(sk.public_key().to_bytes(), vector("pk"));
        assert_eq!(sk.to_seed().as_slice(), seed);

        let pk = CompositePublicKey::from_bytes(&vector("pk")).expect("key");
        let (m, ctx) = (vector("m"), vector("ctx"));
        assert_eq!(pk.verify(NONE, &m, &vector("s")), Ok(()));
        assert_eq!(pk.verify(&ctx, &m, &vector("sWithContext")), Ok(()));
        // The context is part of what is signed.
        assert_eq!(pk.verify(&ctx, &m, &vector("s")), REFUSED);
        assert_eq!(pk.verify(NONE, &m, &vector("sWithContext")), REFUSED);
        // What this module signs with that key verifies too.
        let ours = sk.sign(&ctx, &m).expect("sign");
        assert_eq!(pk.verify(&ctx, &m, &ours), Ok(()));
    }

    /// The Ed25519 half is deterministic: ours is the one of the RFC, byte
    /// for byte, so the message representative is the same.
    #[test]
    fn the_ed25519_half_is_the_one_of_the_rfc() {
        let seed: [u8; SEED_BYTES] = vector("sk").try_into().expect("64 bytes");
        let ours = CompositeSigningKey::from_seed(&seed)
            .sign(NONE, &vector("m"))
            .expect("sign");
        assert_eq!(
            ours[ML_DSA_65_SIGNATURE_BYTES..],
            vector("s")[ML_DSA_65_SIGNATURE_BYTES..]
        );
    }

    /// Wire: a server verifies with these values; they never change.
    #[test]
    fn the_parameters_of_the_rfc_are_frozen() {
        assert_eq!(PREFIX, b"CompositeAlgorithmSignatures2025");
        assert_eq!(LABEL, b"COMPSIG-MLDSA65-Ed25519-SHA512");
        assert_eq!(
            (SEED_BYTES, PUBLIC_KEY_BYTES, SIGNATURE_BYTES),
            (64, 1984, 3373)
        );
        let m = representative(b"ctx", b"m").expect("short context");
        let mut wanted = [PREFIX, LABEL, &[3], b"ctx"].concat();
        wanted.extend_from_slice(&Sha512::digest(b"m"));
        assert_eq!(m, wanted);
    }

    #[test]
    fn a_generated_pair_signs_and_survives_its_encodings() {
        let sk = CompositeSigningKey::generate().expect("random");
        let sig = sk.sign(NONE, b"message").expect("sign");
        assert_eq!(sig.len(), SIGNATURE_BYTES);
        let pk = CompositePublicKey::from_bytes(&sk.public_key().to_bytes()).expect("key");
        assert_eq!(pk, sk.public_key());
        assert_eq!(pk.verify(NONE, b"message", &sig), Ok(()));
        let again = CompositeSigningKey::from_seed(&sk.to_seed());
        assert_eq!(again.public_key(), pk);
        let other = CompositeSigningKey::generate().expect("random");
        assert_ne!(other.public_key(), pk);
    }

    #[test]
    fn attack_another_key_message_or_context_is_rejected() {
        let sk = key(1);
        let sig = sk.sign(b"a", b"m").expect("sign");
        let pk = sk.public_key();
        assert_eq!(pk.verify(b"a", b"m", &sig), Ok(()));
        assert_eq!(key(2).public_key().verify(b"a", b"m", &sig), REFUSED);
        assert_eq!(pk.verify(b"a", b"n", &sig), REFUSED);
        assert_eq!(pk.verify(b"b", b"m", &sig), REFUSED);
    }

    /// One algorithm broken: a valid half beside the half of another key.
    #[test]
    fn forged_signature_with_one_valid_half_is_rejected() {
        let (good, other) = (key(1), key(2));
        let good_sig = good.sign(NONE, b"m").expect("sign");
        let other_sig = other.sign(NONE, b"m").expect("sign");
        let cut = ML_DSA_65_SIGNATURE_BYTES;
        let pk = good.public_key();
        let ml_dsa_only = [&good_sig[..cut], &other_sig[cut..]].concat();
        assert_eq!(pk.verify(NONE, b"m", &ml_dsa_only), REFUSED);
        let ed25519_only = [&other_sig[..cut], &good_sig[cut..]].concat();
        assert_eq!(pk.verify(NONE, b"m", &ed25519_only), REFUSED);
    }

    #[test]
    fn attack_swapped_halves_are_rejected() {
        let sk = key(1);
        let sig = sk.sign(NONE, b"m").expect("sign");
        let swapped = [
            &sig[ML_DSA_65_SIGNATURE_BYTES..],
            &sig[..ML_DSA_65_SIGNATURE_BYTES],
        ]
        .concat();
        assert_eq!(sk.public_key().verify(NONE, b"m", &swapped), REFUSED);
    }

    /// The ML-DSA half made without the label as its context, as a plain
    /// ML-DSA signer would make it.
    #[test]
    fn attack_an_ml_dsa_half_without_its_context_is_rejected() {
        let sk = key(1);
        let mut sig = sk.sign(NONE, b"m").expect("sign");
        let input = representative(NONE, b"m").expect("context");
        let plain = sk
            .post_quantum
            .expanded_key()
            .sign_deterministic(&input, b"")
            .expect("sign");
        sig[..ML_DSA_65_SIGNATURE_BYTES].copy_from_slice(plain.encode().as_slice());
        assert_eq!(sk.public_key().verify(NONE, b"m", &sig), REFUSED);
    }

    /// The same two keys in the construction of the session token: neither
    /// verifies what the other signs.
    #[cfg(feature = "hybrid-sig")]
    #[test]
    fn attack_a_signature_of_hybrid_sig_is_rejected() {
        use crate::hybrid_sig::{ED25519_SIGNATURE_BYTES, HybridSignature, HybridSigningKey};
        let sk = key(1);
        let hybrid = HybridSigningKey::from_seed(&[1; SEED_BYTES]);
        for domain in [LABEL, b"vauban:v2:session_token"] {
            let sig = hybrid.sign(domain, b"m").expect("sign").to_bytes();
            assert_eq!(sk.public_key().verify(NONE, b"m", &sig), REFUSED);
            let reordered = [
                &sig[ED25519_SIGNATURE_BYTES..],
                &sig[..ED25519_SIGNATURE_BYTES],
            ]
            .concat();
            assert_eq!(sk.public_key().verify(NONE, b"m", &reordered), REFUSED);
            let ours = sk.sign(NONE, b"m").expect("sign");
            let ours = [
                &ours[ML_DSA_65_SIGNATURE_BYTES..],
                &ours[..ML_DSA_65_SIGNATURE_BYTES],
            ]
            .concat();
            let ours = HybridSignature::from_bytes(&ours).expect("both halves decode");
            assert!(hybrid.verifying_key().verify(domain, b"m", &ours).is_err());
        }
    }

    #[test]
    fn wrong_lengths_are_refused() {
        let sk = key(1);
        let pk = sk.public_key().to_bytes();
        for len in [0, 32, PUBLIC_KEY_BYTES - 1] {
            assert_eq!(
                CompositePublicKey::from_bytes(&pk[..len]).err(),
                Some(CompositeSigError::Key)
            );
        }
        assert_eq!(
            CompositePublicKey::from_bytes(&[&pk[..], &[0]].concat()).err(),
            Some(CompositeSigError::Key)
        );
        let sig = sk.sign(NONE, b"m").expect("sign");
        for len in [0, 64, ML_DSA_65_SIGNATURE_BYTES, SIGNATURE_BYTES - 1] {
            assert_eq!(sk.public_key().verify(NONE, b"m", &sig[..len]), REFUSED);
        }
        let long = [&sig[..], &[0]].concat();
        assert_eq!(sk.public_key().verify(NONE, b"m", &long), REFUSED);
    }

    #[test]
    fn a_context_too_long_is_refused() {
        let sk = key(1);
        let long = [b'x'; MAX_CONTEXT_BYTES + 1];
        assert_eq!(sk.sign(&long, b"m"), Err(CompositeSigError::Context));
        assert_eq!(
            sk.public_key().verify(&long, b"m", b""),
            Err(CompositeSigError::Context)
        );
        assert!(sk.sign(&long[..MAX_CONTEXT_BYTES], b"m").is_ok());
    }

    #[test]
    fn debug_shows_no_key() {
        assert_eq!(format!("{:?}", key(1)), "CompositeSigningKey([REDACTED])");
        assert_eq!(
            format!("{:?}", key(1).public_key()),
            "CompositePublicKey(..)"
        );
    }
}
