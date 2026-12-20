/// VAUBAN Web - Post-Quantum Cryptography (PQC) module.
///
/// Implements the hybrid key encapsulation (X25519 + ML-KEM-768) via the
/// RustCrypto `ml-kem` crate. The hybrid signature (Ed25519 + ML-DSA-65)
/// lives in `shared::hybrid_sig`, next to the session token that uses it.
use getrandom::SysRng;
use getrandom::rand_core::UnwrapErr;
use hkdf::Hkdf;
use ml_kem::kem::Kem;
use ml_kem::{
    Ciphertext as MlKemCiphertext, Decapsulate, DecapsulationKey768, Encapsulate,
    EncapsulationKey768, KeyExport as _, MlKem768,
};
use sha3::Sha3_256;
use subtle::ConstantTimeEq;
use thiserror::Error;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// OS CSPRNG for dalek 3 (`rand_core` 0.10). `rand` 0.8 `OsRng` does not
/// implement that trait; the rest of vauban-web keeps using it.
fn dalek_csprng() -> UnwrapErr<SysRng> {
    UnwrapErr(SysRng)
}

/// FIPS 203 ML-KEM-768 encapsulation-key size (bytes).
pub const ML_KEM_768_PUBLIC_KEY_BYTES: usize = 1184;
/// FIPS 203 ML-KEM-768 expanded decapsulation-key size (bytes).
pub const ML_KEM_768_SECRET_KEY_BYTES: usize = 2400;
/// FIPS 203 ML-KEM-768 seed size (preferred secret serialization).
pub const ML_KEM_768_SEED_BYTES: usize = 64;
/// FIPS 203 ML-KEM-768 ciphertext size (bytes).
pub const ML_KEM_768_CIPHERTEXT_BYTES: usize = 1088;

#[derive(Error, Debug)]
pub enum CryptoError {
    #[error("Key derivation failed")]
    KeyDerivationFailed,
    #[error("Invalid key format")]
    InvalidKey,
    #[error("Signature verification failed")]
    SignatureVerificationFailed,
    #[error("KEM encapsulation failed")]
    KemEncapsulationFailed,
    #[error("KEM decapsulation failed")]
    KemDecapsulationFailed,
}

pub type CryptoResult<T> = Result<T, CryptoError>;

// ==================== Hybrid KEM (X25519 + ML-KEM-768) ====================

/// Hybrid KEM public key.
pub struct HybridKemPublicKey {
    pub classical: X25519PublicKey,
    pub post_quantum: EncapsulationKey768,
}

/// Hybrid KEM secret key.
///
/// `ZeroizeOnDrop` covers both the X25519 `StaticSecret` and the ML-KEM-768
/// decapsulation key (RustCrypto `zeroize` feature). Raw pointer overwrite
/// of secret key bytes is not required.
#[derive(ZeroizeOnDrop)]
pub struct HybridKemSecretKey {
    pub classical: StaticSecret,
    pub post_quantum: DecapsulationKey768,
}

/// Hybrid KEM ciphertext: ephemeral X25519 public + ML-KEM-768 ciphertext.
pub struct HybridKemCiphertext {
    pub classical: X25519PublicKey,
    pub post_quantum: MlKemCiphertext<MlKem768>,
}

impl HybridKemSecretKey {
    /// Generate a new hybrid keypair.
    pub fn generate() -> (HybridKemPublicKey, Self) {
        let mut rng = dalek_csprng();
        let classical_secret = StaticSecret::random_from_rng(&mut rng);
        let classical_public = X25519PublicKey::from(&classical_secret);

        let (pq_secret, pq_public) = MlKem768::generate_keypair();

        (
            HybridKemPublicKey {
                classical: classical_public,
                post_quantum: pq_public,
            },
            Self {
                classical: classical_secret,
                post_quantum: pq_secret,
            },
        )
    }

    /// Encoded ML-KEM-768 seed length (preferred secret serialization, 64 B).
    ///
    /// The FIPS 203 expanded decapsulation key is
    /// [`ML_KEM_768_SECRET_KEY_BYTES`]; RustCrypto serializes the seed.
    pub fn pq_secret_key_len(&self) -> usize {
        self.post_quantum.to_bytes().len()
    }

    /// Decapsulate a hybrid ciphertext and HKDF-combine with X25519 DH.
    pub fn decapsulate(&self, ciphertext: &HybridKemCiphertext) -> CryptoResult<[u8; 32]> {
        if ciphertext.pq_ciphertext_len() != ML_KEM_768_CIPHERTEXT_BYTES {
            return Err(CryptoError::KemDecapsulationFailed);
        }
        let classical_shared = self.classical.diffie_hellman(&ciphertext.classical);
        let pq_shared = self.post_quantum.decapsulate(&ciphertext.post_quantum);
        combine_shared_secrets(classical_shared.as_bytes(), pq_shared.as_slice())
    }
}

impl HybridKemPublicKey {
    /// Encoded ML-KEM-768 encapsulation-key length (FIPS 203).
    pub fn pq_public_key_len(&self) -> usize {
        self.post_quantum.to_bytes().len()
    }

    /// Encapsulate a hybrid shared secret to this public key.
    ///
    /// Combines an ephemeral X25519 Diffie-Hellman share with ML-KEM-768
    /// encapsulation, then HKDF-SHA3-256 (`vauban-hybrid-kem-v1`).
    pub fn encapsulate(&self) -> CryptoResult<([u8; 32], HybridKemCiphertext)> {
        let mut rng = dalek_csprng();
        let eph = StaticSecret::random_from_rng(&mut rng);
        let eph_pub = X25519PublicKey::from(&eph);
        let classical_shared = eph.diffie_hellman(&self.classical);

        let (pq_ct, pq_shared) = self.post_quantum.encapsulate();
        if pq_ct.len() != ML_KEM_768_CIPHERTEXT_BYTES {
            return Err(CryptoError::KemEncapsulationFailed);
        }

        let hybrid = combine_shared_secrets(classical_shared.as_bytes(), pq_shared.as_slice())?;
        Ok((
            hybrid,
            HybridKemCiphertext {
                classical: eph_pub,
                post_quantum: pq_ct,
            },
        ))
    }
}

impl HybridKemCiphertext {
    /// Encoded ML-KEM-768 ciphertext length (FIPS 203).
    pub fn pq_ciphertext_len(&self) -> usize {
        self.post_quantum.len()
    }
}

/// Combine classical and post-quantum shared secrets using HKDF SHA3-256.
pub fn combine_shared_secrets(classical: &[u8], pq: &[u8]) -> CryptoResult<[u8; 32]> {
    let mut ikm = Vec::with_capacity(classical.len() + pq.len());
    ikm.extend_from_slice(classical);
    ikm.extend_from_slice(pq);

    let hkdf = Hkdf::<Sha3_256>::new(None, &ikm);
    let mut output = [0u8; 32];
    hkdf.expand(b"vauban-hybrid-kem-v1", &mut output)
        .map_err(|_| CryptoError::KeyDerivationFailed)?;

    ikm.zeroize();
    Ok(output)
}

/// Constant-time comparison to prevent timing attacks (bytes).
pub fn constant_time_compare(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

/// Constant-time string comparison to prevent timing attacks.
///
/// Canonical implementation used by CSRF, flash cookie, and API key validation.
/// Delegates to the byte-level `constant_time_compare` for consistent behavior.
pub fn constant_time_compare_str(a: &str, b: &str) -> bool {
    constant_time_compare(a.as_bytes(), b.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hybrid_kem_keypair_generation() {
        let (pk, sk) = HybridKemSecretKey::generate();
        assert_eq!(pk.pq_public_key_len(), ML_KEM_768_PUBLIC_KEY_BYTES);
        assert_eq!(sk.pq_secret_key_len(), ML_KEM_768_SEED_BYTES);
        assert_eq!(ML_KEM_768_SECRET_KEY_BYTES, 2400);
    }

    #[test]
    fn test_hybrid_kem_encapsulate_decapsulate_same_secret() {
        let (pk, sk) = HybridKemSecretKey::generate();
        let (send, ct) = unwrap_ok!(pk.encapsulate());
        let recv = unwrap_ok!(sk.decapsulate(&ct));
        assert_eq!(send, recv);
        assert_ne!(send, [0u8; 32]);
        assert_eq!(ct.pq_ciphertext_len(), ML_KEM_768_CIPHERTEXT_BYTES);
    }

    #[test]
    fn attack_hybrid_kem_foreign_decapsulate_does_not_match() {
        let (pk, _sk) = HybridKemSecretKey::generate();
        let (_pk_other, sk_other) = HybridKemSecretKey::generate();
        let (send, ct) = unwrap_ok!(pk.encapsulate());
        let foreign = unwrap_ok!(sk_other.decapsulate(&ct));
        assert_ne!(send, foreign);
    }

    #[test]
    fn test_combine_shared_secrets() {
        let classical = [1u8; 32];
        let pq = [2u8; 32];
        let combined = unwrap_ok!(combine_shared_secrets(&classical, &pq));
        assert_ne!(combined, [0u8; 32]);

        let combined2 = unwrap_ok!(combine_shared_secrets(&classical, &pq));
        assert_eq!(combined, combined2);
    }

    #[test]
    fn test_combine_shared_secrets_differs_on_ikm_change() {
        let a = unwrap_ok!(combine_shared_secrets(&[1u8; 32], &[2u8; 32]));
        let b = unwrap_ok!(combine_shared_secrets(&[1u8; 32], &[3u8; 32]));
        assert_ne!(a, b);
    }

    #[test]
    fn test_constant_time_compare() {
        let a = [1, 2, 3];
        let b = [1, 2, 3];
        let c = [1, 2, 4];
        assert!(constant_time_compare(&a, &b));
        assert!(!constant_time_compare(&a, &c));
        assert!(!constant_time_compare(&a, &[1, 2]));
    }

    #[test]
    fn test_constant_time_compare_str() {
        assert!(constant_time_compare_str("csrf", "csrf"));
        assert!(!constant_time_compare_str("csrf", "CSRF"));
        assert!(!constant_time_compare_str("csrf", "csr"));
    }

    #[test]
    fn test_kem_still_works_with_zeroize_on_drop() {
        let (pk, sk) = HybridKemSecretKey::generate();
        let (send, ct) = unwrap_ok!(pk.encapsulate());
        let recv = unwrap_ok!(sk.decapsulate(&ct));
        assert_eq!(send, recv);
        assert_eq!(sk.pq_secret_key_len(), ML_KEM_768_SEED_BYTES);
    }

    #[test]
    fn test_crypto_source_uses_rustcrypto_zeroize_on_drop() {
        let source = include_str!("crypto.rs");
        let prod = source
            .split("#[cfg(test)]")
            .next()
            .expect("production half");
        assert!(
            !prod.contains("pqcrypto"),
            "crypto.rs production half must not import pqcrypto"
        );
        assert!(
            !prod.contains("zeroize_pq_secret_key"),
            "legacy unsafe zeroize helper must be gone"
        );
        assert!(
            !prod.contains("unsafe {") && !prod.contains("unsafe fn") && !prod.contains("as *mut"),
            "crypto.rs must not use an unsafe block after the RustCrypto swap"
        );
        assert!(
            source.contains("#[derive(ZeroizeOnDrop)]"),
            "hybrid secret keys must derive ZeroizeOnDrop"
        );
        assert!(
            source.contains("vauban-hybrid-kem-v1"),
            "HKDF label must stay vauban-hybrid-kem-v1"
        );
    }
}
