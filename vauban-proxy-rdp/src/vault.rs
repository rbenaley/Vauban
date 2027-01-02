//! Decrypt-only IPC client for RDP target passwords.
//!
//! The web process forwards the stored value, a vault envelope. The vault
//! opens the `credentials_rdp` domain for this process and no other, and does
//! not know whose secret it opens: the text names its asset, compared here
//! with the one of the session token (ADR 016). A value that is no envelope is
//! refused: a password in clear in the database is never used.

use crate::error::IpcError;
use crate::ipc::AsyncIpcChannel;
use secrecy::{ExposeSecret, SecretString};
use shared::asset_secret::{DOMAIN_RDP, SecretUse, refusal, unlabel};
use shared::ipc::IpcChannel;
use shared::messages::Message;
use shared::vault_envelope::is_vault_envelope;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::{Mutex, oneshot};
use tracing::{debug, error, info, warn};

/// Longest a session waits for the vault to open one secret.
const VAULT_WITHIN: std::time::Duration = std::time::Duration::from_secs(10);

#[derive(Debug)]
struct DecryptOutcome {
    plaintext: Option<shared::messages::SensitiveString>,
    error: Option<String>,
}

pub struct VaultDecryptClient {
    channel: AsyncIpcChannel,
    next_request_id: AtomicU64,
    pending_requests: Mutex<HashMap<u64, oneshot::Sender<DecryptOutcome>>>,
}

impl VaultDecryptClient {
    pub fn new(channel: IpcChannel) -> std::io::Result<Arc<Self>> {
        let channel = AsyncIpcChannel::new(channel)?;
        Ok(Arc::new(Self {
            channel,
            next_request_id: AtomicU64::new(shared::ipc::random_first_id()),
            pending_requests: Mutex::new(HashMap::new()),
        }))
    }

    async fn decrypt(&self, ciphertext: &str) -> Result<SecretString, String> {
        let request_id = self.next_request_id.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = oneshot::channel();
        self.pending_requests.lock().await.insert(request_id, tx);

        let msg = Message::VaultDecrypt {
            request_id,
            domain: DOMAIN_RDP.to_string(),
            ciphertext: ciphertext.to_string(),
        };
        if let Err(e) = self.channel.send(&msg) {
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
                Err(IpcError::ConnectionClosed) => {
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

/// The password of `asset_uuid`, the asset of the verified session token.
/// `None` when the asset has none.
pub async fn materialise_rdp_password(
    vault: Option<&Arc<VaultDecryptClient>>,
    asset_uuid: &str,
    stored: Option<shared::messages::SensitiveString>,
) -> Result<Option<SecretString>, String> {
    let Some(stored) = stored.filter(|s| !s.as_str().trim().is_empty()) else {
        return Ok(None);
    };
    let ciphertext = stored.as_str().trim();
    if !is_vault_envelope(ciphertext) {
        return Err("the stored password is not a vault envelope: enter it again".to_string());
    }
    let vault = vault.ok_or_else(|| "vault client not available".to_string())?;
    let opened = vault.decrypt(ciphertext).await?;
    match unlabel(opened.expose_secret(), SecretUse::RdpPassword, asset_uuid) {
        Ok(secret) => Ok(Some(SecretString::from(secret.to_string()))),
        Err(error) => {
            warn!(asset_uuid, ?error, "secret refused");
            Err(refusal(error).to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use shared::messages::SensitiveString;

    const ASSET: &str = "00000000-0000-4000-8000-00000000000a";
    const OTHER: &str = "00000000-0000-4000-8000-00000000000b";

    fn labelled(used_for: SecretUse, asset: &str) -> String {
        shared::asset_secret::label(used_for, asset, "super-secret")
            .expect("label")
            .to_string()
    }

    /// What a session of [`ASSET`] gets when the vault opens `text`.
    async fn with_opened(text: String) -> Result<Option<SecretString>, String> {
        let (client_ch, vault_ch) = IpcChannel::pair().expect("pair");
        let client = VaultDecryptClient::new(client_ch).expect("client");
        tokio::spawn(Arc::clone(&client).process_incoming());
        let vault = tokio::task::spawn_blocking(move || {
            let Message::VaultDecrypt {
                request_id,
                domain,
                ciphertext,
            } = vault_ch.recv().unwrap()
            else {
                panic!("expected VaultDecrypt");
            };
            assert_eq!(domain, "credentials_rdp");
            assert_eq!(ciphertext, "v1:CIPHER");
            vault_ch
                .send(&Message::VaultDecryptResponse {
                    request_id,
                    plaintext: Some(SensitiveString::new(text)),
                    error: None,
                })
                .unwrap();
            vault_ch
        });
        let stored = Some(SensitiveString::new("v1:CIPHER".to_string()));
        let got = materialise_rdp_password(Some(&client), ASSET, stored).await;
        let _ = vault.await;
        got
    }

    #[tokio::test]
    async fn the_password_of_the_asset_is_opened() {
        let got = with_opened(labelled(SecretUse::RdpPassword, ASSET)).await;
        assert_eq!(
            got.expect("opened").expect("password").expose_secret(),
            "super-secret"
        );
        let none = materialise_rdp_password(None, ASSET, None).await;
        assert!(none.expect("no password").is_none());
        let blank = Some(SensitiveString::new("  ".to_string()));
        let none = materialise_rdp_password(None, ASSET, blank).await;
        assert!(none.expect("no password").is_none());
    }

    #[tokio::test]
    async fn attack_a_ciphertext_moved_between_assets_is_rejected() {
        for text in [
            labelled(SecretUse::RdpPassword, OTHER),
            labelled(SecretUse::SshPassword, ASSET),
            "super-secret".to_string(),
        ] {
            let said = with_opened(text).await.expect_err("refused");
            assert!(!said.contains("super-secret") && !said.contains(OTHER));
        }
    }

    proptest::proptest! {
        /// A value in clear, a truncated envelope: never a password.
        #[test]
        fn attack_a_password_in_clear_is_rejected(text in "[ -~]{1,40}") {
            prop_assume!(!is_vault_envelope(text.trim()) && !text.trim().is_empty());
            let got = tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap()
                .block_on(materialise_rdp_password(
                    None,
                    ASSET,
                    Some(SensitiveString::new(text)),
                ));
            prop_assert!(got.expect_err("refused").contains("not a vault envelope"));
        }
    }
}
