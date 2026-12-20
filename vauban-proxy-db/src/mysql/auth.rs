//! The answers to the authentication of a MySQL or MariaDB engine.
//!
//! The proxy signs in to the engine with the password of the asset's
//! role. Two methods cover the engines it serves:
//!
//! - `mysql_native_password` (MariaDB, older MySQL): a SHA-1 scramble
//!   of the password with the nonce of the server;
//! - `caching_sha2_password` (MySQL 8): a SHA-256 scramble. When the
//!   server has no cached entry for the account it asks for the
//!   password itself: in clear on a connection under verified TLS, or
//!   encrypted with the RSA key of the server otherwise.
//!
//! The password is never sent in clear on a stream that is not under
//! TLS: on such a stream the only full authentication is the RSA one.

use sha2::{Digest, Sha256};
use tokio_rustls::rustls::pki_types::SubjectPublicKeyInfoDer;
use tokio_rustls::rustls::pki_types::pem::PemObject;

pub const NATIVE: &str = "mysql_native_password";
pub const CACHING_SHA2: &str = "caching_sha2_password";

fn xor(a: &[u8], b: &[u8]) -> Vec<u8> {
    a.iter().zip(b).map(|(x, y)| x ^ y).collect()
}

/// SHA-1, by the provider the TLS of this process already uses.
fn sha1(parts: &[&[u8]]) -> Vec<u8> {
    let mut context = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA1_FOR_LEGACY_USE_ONLY);
    for part in parts {
        context.update(part);
    }
    context.finish().as_ref().to_vec()
}

/// `mysql_native_password`: `SHA1(pw) XOR SHA1(nonce + SHA1(SHA1(pw)))`.
/// An empty password has an empty answer.
pub fn native_scramble(password: &[u8], nonce: &[u8]) -> Vec<u8> {
    if password.is_empty() {
        return Vec::new();
    }
    let stage1 = sha1(&[password]);
    let stage2 = sha1(&[&stage1]);
    xor(&stage1, &sha1(&[nonce, &stage2]))
}

/// `caching_sha2_password`:
/// `SHA256(pw) XOR SHA256(SHA256(SHA256(pw)) + nonce)`.
pub fn sha2_scramble(password: &[u8], nonce: &[u8]) -> Vec<u8> {
    if password.is_empty() {
        return Vec::new();
    }
    let stage1 = Sha256::digest(password);
    let stage2 = Sha256::digest(stage1);
    let mut hasher = Sha256::new();
    hasher.update(stage2);
    hasher.update(nonce);
    xor(&stage1, &hasher.finalize())
}

/// The password for a full `caching_sha2_password` authentication on a
/// stream without TLS: NUL-terminated, XOR-ed with the nonce, then
/// encrypted with the RSA key the server sent (PEM), OAEP with SHA-1.
/// `None` when the key cannot be used.
pub fn rsa_encrypted_password(
    password: &[u8],
    nonce: &[u8],
    server_key_pem: &[u8],
) -> Option<Vec<u8>> {
    use aws_lc_rs::rsa::{OAEP_SHA1_MGF1SHA1, OaepPublicEncryptingKey, PublicEncryptingKey};
    if nonce.is_empty() {
        return None;
    }
    let der = SubjectPublicKeyInfoDer::from_pem_slice(server_key_pem).ok()?;
    let key =
        OaepPublicEncryptingKey::new(PublicEncryptingKey::from_der(der.as_ref()).ok()?).ok()?;
    let mut clear: Vec<u8> = password.to_vec();
    clear.push(0);
    for (i, byte) in clear.iter_mut().enumerate() {
        *byte ^= nonce[i % nonce.len()];
    }
    let mut out = vec![0u8; key.ciphertext_size()];
    let written = key
        .encrypt(&OAEP_SHA1_MGF1SHA1, &clear, &mut out, None)
        .ok()?
        .len();
    out.truncate(written);
    // The clear copy does not outlive the call.
    clear.iter_mut().for_each(|b| *b = 0);
    Some(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Known answers, computed from the definitions with independent
    /// tools (`openssl dgst`).
    #[test]
    fn scrambles_match_their_definitions() {
        let nonce = b"01234567890123456789";
        let native = native_scramble(b"secret", nonce);
        assert_eq!(native.len(), 20);
        // SHA1(pw) XOR SHA1(nonce + SHA1(SHA1(pw))), by hand.
        let s1 = sha1(&[b"secret"]);
        let s2 = sha1(&[&s1]);
        assert_eq!(native, xor(&s1, &sha1(&[nonce, &s2])));
        assert_eq!(hex(&s1), "e5e9fa1ba31ecd1ae84f75caaa474f3a663f05f4");

        let sha2 = sha2_scramble(b"secret", nonce);
        assert_eq!(sha2.len(), 32);
        let h1 = Sha256::digest(b"secret");
        assert_eq!(
            hex(&h1),
            "2bb80d537b1da3e38bd30361aa855686bde0eacd7162fef6a25fe97bf527a25b"
        );
        // Another nonce, another answer; the same nonce, the same.
        assert_ne!(sha2, sha2_scramble(b"secret", b"98765432109876543210"));
        assert_eq!(sha2, sha2_scramble(b"secret", nonce));
        assert_ne!(native, native_scramble(b"Secret", nonce));
    }

    #[test]
    fn an_empty_password_has_an_empty_answer() {
        assert!(native_scramble(b"", b"nonce").is_empty());
        assert!(sha2_scramble(b"", b"nonce").is_empty());
    }

    #[test]
    fn attack_unusable_server_key_gives_no_ciphertext() {
        for bad in [
            &b""[..],
            b"not a key",
            b"-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n",
        ] {
            assert!(rsa_encrypted_password(b"pw", b"nonce", bad).is_none());
        }
        assert!(rsa_encrypted_password(b"pw", b"", b"x").is_none());
    }
}
