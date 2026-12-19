//! What every SSH client of the bastion has in common.
//!
//! The bastion connects to SSH servers from more than one process:
//! the terminal and file-transfer sessions of `vauban-proxy-ssh`, and
//! the gateway hop of a routed SQL connection in `vauban-proxy-db`.
//! Each of them must negotiate the same algorithms, announce the same
//! identification, and above all take the same decision on the host
//! key a server presents. A copy per process would let them drift:
//! this module is the one definition.
//!
//! The decision on a host key, [`judge_host_key`]:
//!
//! - the server must present a plain host key. Vauban pins plain keys
//!   and has no host CA: a host certificate is refused;
//! - a pin must be present. A server without a pinned key is never
//!   connected to, and nothing is learned from what it presents;
//! - the presented key must be the pinned one, compared in OpenSSH
//!   format.

use russh::Preferred;
use russh::client;
use std::borrow::Cow;
use std::sync::Arc;

/// Identification string sent to every server (RFC 4253, section 4.2).
///
/// The library's default is `SSH-2.0-russh_<version>`: every server,
/// and anyone who can read its logs or the network in between, would
/// learn which library the bastion runs and its exact release. This
/// one names neither the library nor a version, of it or of Vauban.
pub const CLIENT_ID: &str = "SSH-2.0-Vauban";

/// Supported key exchange algorithms, ordered from most secure to
/// legacy. Legacy algorithms (DH group exchange, DH G1) are included
/// for compatibility with older SSH servers.
pub const PREFERRED_KEX: &[russh::kex::Name] = &[
    russh::kex::CURVE25519,
    russh::kex::CURVE25519_PRE_RFC_8731,
    russh::kex::ECDH_SHA2_NISTP256,
    russh::kex::ECDH_SHA2_NISTP384,
    russh::kex::ECDH_SHA2_NISTP521,
    russh::kex::DH_G16_SHA512,
    russh::kex::DH_G14_SHA256,
    russh::kex::DH_GEX_SHA256, // diffie-hellman-group-exchange-sha256
    russh::kex::DH_GEX_SHA1,   // diffie-hellman-group-exchange-sha1
    russh::kex::DH_G14_SHA1,
    russh::kex::DH_G1_SHA1,
];

/// Supported cipher algorithms, ordered from most secure to legacy.
/// CBC ciphers are included for compatibility with servers that do
/// not advertise CTR/GCM modes.
pub const PREFERRED_CIPHER: &[russh::cipher::Name] = &[
    russh::cipher::CHACHA20_POLY1305,
    russh::cipher::AES_256_GCM,
    russh::cipher::AES_128_GCM,
    russh::cipher::AES_256_CTR,
    russh::cipher::AES_192_CTR,
    russh::cipher::AES_128_CTR,
    russh::cipher::AES_256_CBC,
    russh::cipher::AES_192_CBC,
    russh::cipher::AES_128_CBC,
];

/// The client configuration of every SSH handshake of the bastion.
///
/// `Preferred::host_key_certificates` stays empty: the client never
/// advertises a certificate algorithm, so a compliant server never
/// sends one. [`judge_host_key`] is the backstop if that changes.
pub fn config() -> Arc<client::Config> {
    Arc::new(client::Config {
        client_id: russh::SshId::Standard(Cow::Borrowed(CLIENT_ID)),
        preferred: Preferred {
            kex: Cow::Borrowed(PREFERRED_KEX),
            cipher: Cow::Borrowed(PREFERRED_CIPHER),
            ..Preferred::default()
        },
        ..client::Config::default()
    })
}

/// Why a host key was refused. A closed set: the caller reports the
/// code, never the text of a library error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum HostKeyRefusal {
    /// The presented key is not the pinned one.
    Mismatch = 1,
    /// No key is pinned for this server.
    NoPin = 2,
    /// The server presented a host certificate.
    Certificate = 3,
}

impl HostKeyRefusal {
    /// Stable code, for the journal and the logs.
    pub const fn code(self) -> &'static str {
        match self {
            HostKeyRefusal::Mismatch => "ssh_host_key_mismatch",
            HostKeyRefusal::NoPin => "ssh_host_key_not_pinned",
            HostKeyRefusal::Certificate => "ssh_host_certificate_refused",
        }
    }

    /// The refusal a `u8` stands for, as stored by a handler that
    /// shares its verdict with its caller. Zero, and any other value,
    /// is no refusal.
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            1 => Some(HostKeyRefusal::Mismatch),
            2 => Some(HostKeyRefusal::NoPin),
            3 => Some(HostKeyRefusal::Certificate),
            _ => None,
        }
    }
}

/// The plain host key the server proved possession of, or `None` when
/// it presented an OpenSSH host certificate instead.
pub fn plain_host_key(
    presented: &russh::keys::PublicKeyOrCertificate,
) -> Option<&russh::keys::PublicKey> {
    match presented {
        russh::keys::PublicKeyOrCertificate::PublicKey { key, .. } => Some(key),
        russh::keys::PublicKeyOrCertificate::Certificate(_) => None,
    }
}

/// True when a pin is stated: present and not blank.
pub fn pin_present(expected: Option<&str>) -> bool {
    expected.is_some_and(|value| !value.trim().is_empty())
}

/// Decide whether `presented` is the server pinned as `expected`
/// (OpenSSH format, e.g. `ssh-ed25519 AAAA...`).
///
/// Order: a certificate is refused before anything is compared; then
/// a missing pin; then the comparison. Nothing is ever accepted
/// because it could not be compared.
pub fn judge_host_key(
    presented: &russh::keys::PublicKeyOrCertificate,
    expected: Option<&str>,
) -> Result<(), HostKeyRefusal> {
    let Some(key) = plain_host_key(presented) else {
        return Err(HostKeyRefusal::Certificate);
    };
    if !pin_present(expected) {
        return Err(HostKeyRefusal::NoPin);
    }
    // A key that cannot be written in OpenSSH format matches no pin.
    let Ok(received) = key.to_openssh() else {
        return Err(HostKeyRefusal::Mismatch);
    };
    if received.trim() == expected.unwrap_or("").trim() {
        Ok(())
    } else {
        Err(HostKeyRefusal::Mismatch)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use russh::keys::{Algorithm, PrivateKey, PublicKeyOrCertificate};

    fn key(seed: u8) -> PrivateKey {
        let mut bytes = [seed; 32];
        bytes[0] = seed.wrapping_add(1);
        PrivateKey::from(russh::keys::ssh_key::private::Ed25519Keypair::from_seed(
            &bytes,
        ))
    }

    fn presented(private: &PrivateKey) -> PublicKeyOrCertificate {
        PublicKeyOrCertificate::PublicKey {
            key: private.public_key().clone(),
            hash_alg: None,
        }
    }

    #[test]
    fn the_pinned_key_is_accepted_and_only_it() {
        let server = key(1);
        let other = key(2);
        let pin = server.public_key().to_openssh().unwrap();
        assert_eq!(server.algorithm(), Algorithm::Ed25519);
        assert_eq!(judge_host_key(&presented(&server), Some(&pin)), Ok(()));
        // Surrounding blanks in the stored pin do not matter.
        assert_eq!(
            judge_host_key(&presented(&server), Some(&format!("  {pin}\n"))),
            Ok(())
        );
        assert_eq!(
            judge_host_key(&presented(&other), Some(&pin)),
            Err(HostKeyRefusal::Mismatch)
        );
    }

    #[test]
    fn attack_server_without_a_pin_is_never_accepted() {
        let server = key(3);
        for missing in [None, Some(""), Some("   "), Some("\n\t")] {
            assert_eq!(
                judge_host_key(&presented(&server), missing),
                Err(HostKeyRefusal::NoPin),
                "{missing:?}"
            );
        }
    }

    #[test]
    fn attack_pin_that_is_a_prefix_or_a_comment_variant_does_not_match() {
        let server = key(4);
        let pin = server.public_key().to_openssh().unwrap();
        let shorter = &pin[..pin.len() - 2];
        let with_comment = format!("{pin} root@contoso");
        for wrong in [shorter, with_comment.as_str(), "ssh-ed25519", "*"] {
            assert_eq!(
                judge_host_key(&presented(&server), Some(wrong)),
                Err(HostKeyRefusal::Mismatch),
                "{wrong}"
            );
        }
    }

    #[test]
    fn the_configuration_names_no_library_and_asks_for_no_certificate() {
        let config = config();
        match &config.client_id {
            russh::SshId::Standard(id) => assert_eq!(id.as_ref(), CLIENT_ID),
            other => panic!("unexpected identification {other:?}"),
        }
        assert!(CLIENT_ID.starts_with("SSH-2.0-"));
        assert!(!CLIENT_ID.to_lowercase().contains("russh"));
        assert!(
            !CLIENT_ID
                .chars()
                .any(|c| c.is_ascii_digit() && c != '2' && c != '0')
        );
        assert!(config.preferred.host_key_certificates.is_empty());
        assert_eq!(config.preferred.kex.as_ref(), PREFERRED_KEX);
        assert_eq!(config.preferred.cipher.as_ref(), PREFERRED_CIPHER);
    }

    #[test]
    fn refusals_have_codes_and_round_trip_through_a_byte() {
        for refusal in [
            HostKeyRefusal::Mismatch,
            HostKeyRefusal::NoPin,
            HostKeyRefusal::Certificate,
        ] {
            assert!(refusal.code().starts_with("ssh_host_"));
            assert_eq!(HostKeyRefusal::from_u8(refusal as u8), Some(refusal));
        }
        assert_eq!(HostKeyRefusal::from_u8(0), None);
        assert_eq!(HostKeyRefusal::from_u8(4), None);
    }
}
