//! Decrypt-only IPC client for vauban-vault.
//!
//! SECURITY (least privilege): vauban-proxy-ssh only ever needs to
//! *decrypt* the SSH credentials vauban-web sealed at create/edit time. The
//! vault opens the `credentials_ssh` domain for it and no other (ADR 016,
//! `vauban-vault/src/authz.rs`), and the vault does not know whose secret it
//! opens. So the one thing this client gives is
//! [`VaultDecryptClient::open`]: the secret of a named asset, for a named
//! use. A text whose label says another asset or another use is wiped here.
//!
//! This is the seam that removes weakness #4 (credentials in clear on
//! the web->proxy IPC): vauban-web now ships only vault ciphertexts in
//! `SshSessionOpen`, and the proxy materialises the plaintext here,
//! moments before it builds the russh credential, entirely inside its
//! own sandboxed address space.

use crate::ipc::AsyncIpcChannel;
use secrecy::{ExposeSecret, SecretString};
use shared::asset_secret::{DOMAIN_SSH, SecretUse, refusal, unlabel};
use shared::ipc::IpcChannel;
use shared::messages::Message;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::{Mutex, oneshot};
use tracing::{debug, error, info, warn};

/// Longest a session waits for the vault to open one secret.
const VAULT_WITHIN: std::time::Duration = std::time::Duration::from_secs(10);

/// Outcome of a single decrypt request, routed back to the awaiting
/// caller via the `pending_requests` map.
#[derive(Debug)]
struct DecryptOutcome {
    plaintext: Option<shared::messages::SensitiveString>,
    error: Option<String>,
}

/// Async, decrypt-only IPC client for vauban-vault.
///
/// One instance is created at proxy boot (when the supervisor wired the
/// `VAUBAN_VAULT_IPC_READ` / `VAUBAN_VAULT_IPC_WRITE` pipe). A single
/// background task drives [`VaultDecryptClient::process_incoming`];
/// every [`open`](Self::open) call registers a oneshot in
/// `pending_requests` keyed by `request_id` and awaits the reply.
pub struct VaultDecryptClient {
    channel: AsyncIpcChannel,
    next_request_id: AtomicU64,
    pending_requests: Mutex<HashMap<u64, oneshot::Sender<DecryptOutcome>>>,
}

impl VaultDecryptClient {
    /// Build a decrypt-only client from a raw vault IPC channel.
    ///
    /// The channel's read end is switched to non-blocking and wrapped in
    /// a tokio `AsyncFd` (inside [`AsyncIpcChannel::new`]); this MUST run
    /// in a tokio runtime context but BEFORE Capsicum so the reactor
    /// registration is not refused by the sandbox.
    pub fn new(channel: IpcChannel) -> std::io::Result<Arc<Self>> {
        let channel = AsyncIpcChannel::new(channel)?;
        Ok(Arc::new(Self {
            channel,
            next_request_id: AtomicU64::new(shared::ipc::random_first_id()),
            pending_requests: Mutex::new(HashMap::new()),
        }))
    }

    /// The secret of `asset_uuid` for this use, as a `SecretString`
    /// (zeroize-on-drop) ready to feed a russh credential.
    ///
    /// `asset_uuid` is the asset of the session token the caller verified. A
    /// ciphertext of another asset, which whoever writes in the database can
    /// put there, is opened by the vault and refused here.
    pub async fn open(
        &self,
        used_for: SecretUse,
        asset_uuid: &str,
        ciphertext: &str,
    ) -> Result<SecretString, String> {
        // A value in clear is no secret of ours, and is not sent further.
        if !shared::vault_envelope::is_vault_envelope(ciphertext) {
            return Err("the stored secret is not a vault envelope: enter it again".to_string());
        }
        let opened = self.decrypt(ciphertext).await?;
        match unlabel(opened.expose_secret(), used_for, asset_uuid) {
            Ok(secret) => Ok(SecretString::from(secret.to_string())),
            Err(error) => {
                warn!(
                    asset_uuid,
                    used_for = used_for.as_str(),
                    ?error,
                    "secret refused"
                );
                Err(refusal(error).to_string())
            }
        }
    }

    async fn decrypt(&self, ciphertext: &str) -> Result<SecretString, String> {
        let request_id = self.next_request_id.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = oneshot::channel();
        self.pending_requests.lock().await.insert(request_id, tx);

        let msg = Message::VaultDecrypt {
            request_id,
            domain: DOMAIN_SSH.to_string(),
            ciphertext: ciphertext.to_string(),
        };
        if let Err(e) = self.channel.send(&msg) {
            // Drop the dangling pending entry so it cannot leak.
            self.pending_requests.lock().await.remove(&request_id);
            return Err(format!("vault send error: {e}"));
        }
        debug!(request_id, "VaultDecrypt request sent");

        let outcome = match tokio::time::timeout(VAULT_WITHIN, rx).await {
            Ok(answer) => answer.map_err(|_| "vault response channel dropped".to_string())?,
            Err(_) => {
                self.pending_requests.lock().await.remove(&request_id);
                return Err("vault did not answer".to_string());
            }
        };

        match outcome {
            DecryptOutcome {
                plaintext: Some(pt),
                error: None,
            } => Ok(SecretString::from(pt.into_inner())),
            DecryptOutcome { error: Some(e), .. } => Err(format!("vault decrypt error: {e}")),
            _ => Err("unexpected vault decrypt response".to_string()),
        }
    }

    /// Background reader loop. Spawn once via `tokio::spawn` after the
    /// sandbox is entered (mirrors the AccessGuard dispatcher). Routes
    /// every `VaultDecryptResponse` to the matching pending oneshot.
    pub async fn process_incoming(self: Arc<Self>) {
        loop {
            match self.channel.recv().await {
                Ok(Message::VaultDecryptResponse {
                    request_id,
                    plaintext,
                    error,
                }) => {
                    let outcome = DecryptOutcome { plaintext, error };
                    if let Some(tx) = self.pending_requests.lock().await.remove(&request_id) {
                        let _ = tx.send(outcome);
                    } else {
                        warn!(request_id, "No pending vault request for decrypt response");
                    }
                }
                Ok(other) => {
                    debug!(?other, "Ignoring unexpected message from vault");
                }
                Err(crate::error::IpcError::ConnectionClosed) => {
                    info!("Vault IPC connection closed; decrypt client stopping");
                    return;
                }
                Err(e) => {
                    error!(error = %e, "Vault IPC receive error");
                    return;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use secrecy::ExposeSecret;
    use shared::messages::SensitiveString;

    const ASSET: &str = "00000000-0000-4000-8000-00000000000a";
    const OTHER: &str = "00000000-0000-4000-8000-00000000000b";

    fn labelled(used_for: SecretUse, asset: &str, secret: &str) -> String {
        shared::asset_secret::label(used_for, asset, secret)
            .unwrap()
            .to_string()
    }

    /// SECURITY: a secret stored in clear is refused before the vault hears of
    /// it, and the refusal does not repeat it.
    #[tokio::test]
    async fn attack_a_clear_ssh_secret_is_rejected_before_the_vault() {
        let (client_ch, vault_ch) = IpcChannel::pair().unwrap();
        let client = VaultDecryptClient::new(client_ch).unwrap();
        for clear in ["hunter2", "", "vacances:2026", "v+1:QUJD", " v1:QUJD"] {
            let said = client
                .open(SecretUse::SshPassword, ASSET, clear)
                .await
                .expect_err("refused");
            assert!(said.contains("not a vault envelope"), "{said}");
        }
        assert!(vault_ch.try_recv().is_err(), "nothing was asked");
    }

    /// What the vault opens is used for its asset and its use only: the
    /// secret of another asset, the passphrase in place of the password, a
    /// secret from before the labels.
    #[tokio::test]
    async fn attack_a_ciphertext_moved_between_assets_is_rejected() {
        for (opened, accepted) in [
            (labelled(SecretUse::SshPassword, ASSET, "pw"), true),
            (labelled(SecretUse::SshPassword, OTHER, "pw"), false),
            (labelled(SecretUse::SshPassphrase, ASSET, "pw"), false),
            (labelled(SecretUse::SqlPassword, ASSET, "pw"), false),
            ("pw".to_string(), false),
        ] {
            let (client_ch, vault_ch) = IpcChannel::pair().unwrap();
            let client = VaultDecryptClient::new(client_ch).unwrap();
            let reader = tokio::spawn(Arc::clone(&client).process_incoming());
            let text = opened.clone();
            let vault = tokio::task::spawn_blocking(move || {
                let request_id = vault_ch.recv().unwrap().request_id().unwrap();
                vault_ch
                    .send(&Message::VaultDecryptResponse {
                        request_id,
                        plaintext: Some(SensitiveString::new(text)),
                        error: None,
                    })
                    .unwrap();
                vault_ch
            });
            let got = client.open(SecretUse::SshPassword, ASSET, "v1:CT").await;
            assert_eq!(got.is_ok(), accepted, "{opened}");
            match got {
                Ok(secret) => assert_eq!(secret.expose_secret(), "pw"),
                // The refusal says what to do, not what the text was.
                Err(said) => assert!(!said.contains("pw") && !said.contains(OTHER), "{said}"),
            }
            let _ = vault.await;
            reader.abort();
        }
    }

    /// End-to-end round-trip over an in-process pipe: a fake vault peer
    /// answers a `VaultDecrypt` with a `VaultDecryptResponse`, and the
    /// client surfaces the plaintext as a `SecretString`.
    #[tokio::test]
    async fn decrypt_round_trip_returns_secret() {
        let (client_ch, vault_ch) = IpcChannel::pair().unwrap();
        let client = VaultDecryptClient::new(client_ch).unwrap();
        tokio::spawn(Arc::clone(&client).process_incoming());

        // Fake vault: read the request, reply with the "plaintext".
        let vault_handle = tokio::task::spawn_blocking(move || {
            let req: Message = vault_ch.recv().unwrap();
            let (request_id, domain, ciphertext) = match req {
                Message::VaultDecrypt {
                    request_id,
                    domain,
                    ciphertext,
                } => (request_id, domain, ciphertext),
                other => panic!("expected VaultDecrypt, got {other:?}"),
            };
            assert_eq!(domain, "credentials_ssh");
            assert_eq!(ciphertext, "v1:CIPHER");
            vault_ch
                .send(&Message::VaultDecryptResponse {
                    request_id,
                    plaintext: Some(SensitiveString::new(labelled(
                        SecretUse::SshPassword,
                        ASSET,
                        "super-secret",
                    ))),
                    error: None,
                })
                .unwrap();
        });

        let secret = client
            .open(SecretUse::SshPassword, ASSET, "v1:CIPHER")
            .await
            .expect("decrypt ok");
        assert_eq!(secret.expose_secret(), "super-secret");
        vault_handle.await.unwrap();
    }

    #[tokio::test]
    async fn decrypt_propagates_vault_error() {
        let (client_ch, vault_ch) = IpcChannel::pair().unwrap();
        let client = VaultDecryptClient::new(client_ch).unwrap();
        tokio::spawn(Arc::clone(&client).process_incoming());

        let vault_handle = tokio::task::spawn_blocking(move || {
            let req: Message = vault_ch.recv().unwrap();
            let request_id = req.request_id().unwrap();
            vault_ch
                .send(&Message::VaultDecryptResponse {
                    request_id,
                    plaintext: None,
                    error: Some("key version unknown".to_string()),
                })
                .unwrap();
        });

        let err = client
            .open(SecretUse::SshPassword, ASSET, "v9:BAD")
            .await
            .expect_err("must surface vault error");
        assert!(err.contains("key version unknown"), "got: {err}");
        vault_handle.await.unwrap();
    }
}
