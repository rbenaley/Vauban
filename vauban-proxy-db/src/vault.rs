//! Decryption of the credentials the proxy signs in with.
//!
//! vauban-access answers a channel authorization with vault
//! ciphertexts: the password of the SQL role of the asset, and the
//! credential of its SSH gateway when the route has one. This module
//! asks vauban-vault for the clear value, at the moment it is needed
//! and for the one connection that needs it.
//!
//! Two domains, `credentials_db` and `credentials_gateway`, and one verb,
//! decryption: it is all the vault grants this process (ADR 016). The
//! vault does not know whose secret it opens: the text names its asset
//! and its use, and both are compared here with what was asked for. A value that is not a vault envelope is
//! never taken for a clear credential and used as it is: it is
//! refused.
//!
//! The clear value is returned in a [`SecretString`], erased when it
//! is dropped. It is in no log line, no error and no `Debug` output of
//! this module.

use std::collections::HashMap;
use std::os::fd::RawFd;
use std::sync::Mutex;
use std::time::Duration;

use secrecy::SecretString;
use shared::asset_secret::{DOMAIN_GATEWAY, DOMAIN_SQL, SecretUse, unlabel};
use shared::correlated_ipc::CorrelatedIpcCore;
use shared::messages::{Message, SensitiveString};
use shared::vault_envelope::is_vault_envelope;
use tokio::sync::oneshot;
use tracing::{debug, warn};

/// The domain the secrets of a use are sealed in.
const fn domain_of(used_for: SecretUse) -> &'static str {
    match used_for {
        SecretUse::SqlPassword | SecretUse::RdpPassword => DOMAIN_SQL,
        SecretUse::SshPushPassword
        | SecretUse::SshPassword
        | SecretUse::SshPrivateKey
        | SecretUse::SshPassphrase => DOMAIN_GATEWAY,
    }
}

/// How long an answer of vauban-vault is waited for.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Why a credential was not obtained. A closed set; none of the
/// variants carries the value or a part of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum VaultError {
    #[error("the stored credential is not a vault envelope")]
    NotAnEnvelope,
    #[error("vauban-vault refused to decrypt the credential")]
    Refused,
    #[error("vauban-vault did not answer")]
    Unavailable,
    /// Opened, and not the secret that was asked for: it names another
    /// asset, another use, or nothing.
    #[error("the stored credential is not the one of this asset")]
    NotOfAsset,
}

impl VaultError {
    /// Stable code, for the journal and the logs.
    pub const fn code(self) -> &'static str {
        match self {
            VaultError::NotAnEnvelope => "vault_not_an_envelope",
            VaultError::Refused => "vault_refused",
            VaultError::Unavailable => "vault_unavailable",
            VaultError::NotOfAsset => "vault_not_of_asset",
        }
    }
}

type Outcome = Result<SensitiveString, ()>;

/// The pipe to vauban-vault.
pub struct VaultClient {
    core: CorrelatedIpcCore,
    pending: Mutex<HashMap<u64, oneshot::Sender<Outcome>>>,
    timeout: Duration,
}

impl VaultClient {
    /// Build from the pipe ends the supervisor hands over. Must be
    /// called before the sandbox is entered.
    pub fn from_fds(read_fd: RawFd, write_fd: RawFd) -> std::io::Result<Self> {
        Ok(Self {
            core: CorrelatedIpcCore::from_fds(read_fd, write_fd)?,
            pending: Mutex::new(HashMap::new()),
            timeout: REQUEST_TIMEOUT,
        })
    }

    /// As [`VaultClient::from_fds`], with another deadline (tests).
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Requests waiting for an answer.
    pub fn pending(&self) -> usize {
        self.pending.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// Read the pipe until it closes. One reader for the pipe: this
    /// task.
    pub async fn run(&self) -> Result<(), shared::correlated_ipc::CorrelatedIpcError> {
        self.core
            .process_loop(|message| async move {
                match message {
                    Message::VaultDecryptResponse {
                        request_id,
                        plaintext,
                        error,
                    } => {
                        let outcome = match (plaintext, error) {
                            (Some(clear), None) => Ok(clear),
                            // The text of the refusal stays here: it
                            // may quote what was sent.
                            _ => Err(()),
                        };
                        if !CorrelatedIpcCore::deliver(&self.pending, request_id, outcome) {
                            debug!(request_id, "vault answer without a waiter; dropped");
                        }
                    }
                    _ => warn!("unexpected message from vauban-vault; dropped"),
                }
            })
            .await
    }

    /// Decrypt one stored credential of `asset_uuid`, for this use.
    ///
    /// `ciphertext` must be a vault envelope. Anything else is refused
    /// here, without a word to the vault: a clear value found where an
    /// envelope belongs is never used as a credential.
    pub async fn decrypt(
        &self,
        used_for: SecretUse,
        asset_uuid: &str,
        ciphertext: &str,
    ) -> Result<SecretString, VaultError> {
        if !is_vault_envelope(ciphertext) {
            return Err(VaultError::NotAnEnvelope);
        }
        let request_id = self.core.alloc_id();
        let answer = self
            .core
            .request(
                &self.pending,
                request_id,
                &Message::VaultDecrypt {
                    request_id,
                    domain: domain_of(used_for).to_string(),
                    ciphertext: ciphertext.to_string(),
                },
                Some(self.timeout),
            )
            .await;
        match answer {
            Ok(Ok(clear)) => match unlabel(clear.as_str(), used_for, asset_uuid) {
                Ok(secret) => Ok(SecretString::from(secret.to_string())),
                Err(error) => {
                    warn!(
                        asset_uuid,
                        used_for = used_for.as_str(),
                        ?error,
                        "secret refused"
                    );
                    Err(VaultError::NotOfAsset)
                }
            },
            Ok(Err(())) => Err(VaultError::Refused),
            Err(e) => {
                warn!(error = %e, "VaultDecrypt got no answer");
                Err(VaultError::Unavailable)
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use secrecy::ExposeSecret;
    use shared::ipc::IpcChannel;
    use std::sync::Arc;

    const ASSET: &str = "00000000-0000-4000-8000-00000000000a";
    const OTHER: &str = "00000000-0000-4000-8000-00000000000b";

    fn labelled(asset: &str, used_for: SecretUse, secret: &str) -> String {
        shared::asset_secret::label(used_for, asset, secret)
            .expect("label")
            .to_string()
    }

    /// The vault opens what it is given: the secret of another asset,
    /// the role's password in place of the gateway's, a text from before
    /// the labels. None of them is used.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn attack_a_ciphertext_moved_between_assets_is_rejected() {
        let (client, vault) = pair();
        let (sql, ssh) = (SecretUse::SqlPassword, SecretUse::SshPassword);
        for (asked, domain, opened, accepted) in [
            (sql, "credentials_db", labelled(ASSET, sql, "pw"), true),
            (ssh, "credentials_gateway", labelled(ASSET, ssh, "pw"), true),
            (sql, "credentials_db", labelled(OTHER, sql, "pw"), false),
            (
                ssh,
                "credentials_gateway",
                labelled(OTHER, ssh, "pw"),
                false,
            ),
            (
                ssh,
                "credentials_gateway",
                labelled(ASSET, sql, "pw"),
                false,
            ),
            (sql, "credentials_db", "pw".to_string(), false),
        ] {
            let ask = {
                let client = Arc::clone(&client);
                tokio::spawn(async move { client.decrypt(asked, ASSET, "v1:QUJD").await })
            };
            let (request_id, named, _) = next(Arc::clone(&vault)).await;
            assert_eq!(named, domain);
            vault
                .send(&Message::VaultDecryptResponse {
                    request_id,
                    plaintext: Some(SensitiveString::new(opened.clone())),
                    error: None,
                })
                .unwrap();
            let got = ask.await.unwrap().map(|s| s.expose_secret().to_string());
            let want = if accepted {
                Ok("pw".to_string())
            } else {
                Err(VaultError::NotOfAsset)
            };
            assert_eq!(got, want, "{opened}");
        }
    }

    fn pair() -> (Arc<VaultClient>, Arc<IpcChannel>) {
        let (proxy_side, vault_side) = IpcChannel::pair().expect("ipc pair");
        let (read_fd, write_fd) = (proxy_side.read_fd(), proxy_side.write_fd());
        std::mem::forget(proxy_side);
        let client = Arc::new(
            VaultClient::from_fds(read_fd, write_fd)
                .expect("client")
                .with_timeout(Duration::from_millis(400)),
        );
        let reader = Arc::clone(&client);
        tokio::spawn(async move {
            let _ = reader.run().await;
        });
        (client, Arc::new(vault_side))
    }

    async fn next(vault: Arc<IpcChannel>) -> (u64, String, String) {
        tokio::task::spawn_blocking(move || match vault.recv().expect("request") {
            Message::VaultDecrypt {
                request_id,
                domain,
                ciphertext,
            } => (request_id, domain, ciphertext),
            other => panic!("unexpected {other:?}"),
        })
        .await
        .unwrap()
    }

    /// The shape is the one every service uses: one definition.
    #[test]
    fn the_envelope_shape_is_the_shared_one() {
        let src = include_str!("vault.rs");
        let shipped = src.split("#[cfg(test)]").next().unwrap();
        assert!(shipped.contains("use shared::vault_envelope::is_vault_envelope;"));
        assert!(!shipped.contains("fn is_envelope"));
        assert!(is_vault_envelope("v1:QUJD"));
        for bad in ["", "hunter2", "v1:", "vx:abc", "V1:abc"] {
            assert!(!is_vault_envelope(bad), "{bad:?}");
        }
    }

    /// One round trip: the request names the `credentials` domain and
    /// the envelope, the answer comes back as a secret.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_envelope_is_decrypted_in_the_credentials_domain() {
        let (client, vault) = pair();
        let ask = {
            let client = Arc::clone(&client);
            tokio::spawn(async move {
                client
                    .decrypt(SecretUse::SqlPassword, ASSET, "v1:QUJD")
                    .await
            })
        };
        let (id, domain, ciphertext) = next(Arc::clone(&vault)).await;
        assert_eq!(domain, "credentials_db");
        assert_eq!(ciphertext, "v1:QUJD");
        vault
            .send(&Message::VaultDecryptResponse {
                request_id: id,
                plaintext: Some(SensitiveString::new(labelled(
                    ASSET,
                    SecretUse::SqlPassword,
                    "s3cret-role-password",
                ))),
                error: None,
            })
            .unwrap();
        let secret = ask.await.unwrap().expect("secret");
        assert_eq!(secret.expose_secret(), "s3cret-role-password");
        // The wrapper does not show it.
        assert!(!format!("{secret:?}").contains("s3cret"));
        assert_eq!(client.pending(), 0);
    }

    /// A clear value where an envelope belongs is refused without a
    /// word to the vault, and never returned as the credential.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn attack_clear_value_in_place_of_an_envelope_is_refused() {
        let (client, vault) = pair();
        for clear in ["hunter2", "", "v1:", "password=v1:abc"] {
            assert_eq!(
                client
                    .decrypt(SecretUse::SqlPassword, ASSET, clear)
                    .await
                    .map(|_| ()),
                Err(VaultError::NotAnEnvelope),
                "{clear:?}"
            );
        }
        // Nothing was sent: the next thing the vault reads is the
        // request made now.
        let ask = {
            let client = Arc::clone(&client);
            tokio::spawn(async move {
                client
                    .decrypt(SecretUse::SqlPassword, ASSET, "v1:after")
                    .await
                    .map(|_| ())
            })
        };
        let (id, _, ciphertext) = next(Arc::clone(&vault)).await;
        assert_eq!(ciphertext, "v1:after");
        vault
            .send(&Message::VaultDecryptResponse {
                request_id: id,
                plaintext: None,
                error: Some("unknown key version".into()),
            })
            .unwrap();
        assert_eq!(ask.await.unwrap(), Err(VaultError::Refused));
    }

    /// A refusal, an answer with both a value and an error, and
    /// silence: no credential in any of them, and the cause is told
    /// apart only between "refused" and "no answer".
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn refusal_and_silence_give_no_credential() {
        let (client, vault) = pair();
        for (plaintext, error) in [
            (None, Some("denied".to_string())),
            (None, None),
            (
                Some(SensitiveString::new("half".into())),
                Some("and an error".to_string()),
            ),
        ] {
            let ask = {
                let client = Arc::clone(&client);
                tokio::spawn(async move {
                    client
                        .decrypt(SecretUse::SqlPassword, ASSET, "v1:QUJD")
                        .await
                        .map(|_| ())
                })
            };
            let (id, _, _) = next(Arc::clone(&vault)).await;
            vault
                .send(&Message::VaultDecryptResponse {
                    request_id: id,
                    plaintext,
                    error,
                })
                .unwrap();
            assert_eq!(ask.await.unwrap(), Err(VaultError::Refused));
        }
        let ask = {
            let client = Arc::clone(&client);
            tokio::spawn(async move {
                client
                    .decrypt(SecretUse::SqlPassword, ASSET, "v1:QUJD")
                    .await
                    .map(|_| ())
            })
        };
        let _ = next(Arc::clone(&vault)).await;
        assert_eq!(ask.await.unwrap(), Err(VaultError::Unavailable));
        assert_eq!(client.pending(), 0);
    }

    /// The module names one domain and one verb, and its errors carry
    /// no value.
    #[test]
    fn the_module_asks_for_credentials_decryption_and_nothing_else() {
        let src = include_str!("vault.rs");
        let shipped = src.split("#[cfg(test)]").next().unwrap();
        assert_eq!(shipped.matches("Message::VaultDecrypt {").count(), 1);
        for forbidden in [
            "VaultEncrypt",
            "VaultMfa",
            "\"mfa\"",
            "\"secrets\"",
            "\"audit\"",
        ] {
            assert!(!shipped.contains(forbidden), "`{forbidden}`");
        }
        assert_eq!(domain_of(SecretUse::SqlPassword), "credentials_db");
        for used_for in [
            SecretUse::SshPassword,
            SecretUse::SshPrivateKey,
            SecretUse::SshPassphrase,
        ] {
            assert_eq!(domain_of(used_for), "credentials_gateway");
        }
        for error in [
            VaultError::NotAnEnvelope,
            VaultError::Refused,
            VaultError::Unavailable,
            VaultError::NotOfAsset,
        ] {
            assert!(error.code().starts_with("vault_"));
        }
        // The refusal text of the vault is not kept nor logged.
        assert!(!shipped.contains("error = %error") && !shipped.contains("{error}"));
    }
}
