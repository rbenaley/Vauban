// Relax strict clippy lints in test code where unwrap/expect/panic are idiomatic.
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::print_stdout,
        clippy::print_stderr
    )
)]

//! Decrypt-only IPC client for vauban-vault (MCP mirror of proxy-ssh).
//!
//! SECURITY: vauban-web ships only vault ciphertext in
//! `McpSessionOpen.credential_blob` and `McpSessionSigningKey.key_blob`,
//! each sealed for one asset (`mcp_credentials` / `mcp_identity`, the asset
//! UUID authenticated with the text). This client materialises them inside
//! the Capsicum-sealed proxy address space, for the asset the session token
//! names and nothing else. Authz: `VaultPeer::ProxyMcp` →
//! `DecryptBound{mcp_credentials, mcp_identity}` only
//! (`vauban-vault/src/authz.rs`); the shared `credentials` domain (SSH /
//! RDP secrets) is out of its reach.

use crate::async_ipc::{AsyncIpcChannel, IpcError};
use secrecy::{ExposeSecret, SecretString};
use shared::ipc::IpcChannel;
use shared::messages::Message;
use shared::vault_envelope::{
    BoundCheck, DOMAIN_MCP_CREDENTIALS, DOMAIN_MCP_IDENTITY, check_bound,
};
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::{Mutex, oneshot};
use tracing::{debug, error, info, warn};

/// Why a secret saved before MCP secrets were bound is refused, and what
/// the operator runs once to re-seal it.
pub const SECRET_NOT_SEALED_FOR_ASSET: &str = "the secret is not sealed for this MCP asset \
(saved before the upgrade, or taken from another asset): run `vauban-supervisor \
migrate-mcp-secrets`, or enter the secret again";

/// Why a secret sealed for another asset is refused.
pub const SECRET_OF_ANOTHER_ASSET: &str = "the secret is sealed for another asset (refused)";

/// Which secret of an open a refusal is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretKind {
    /// `McpSessionOpen.credential_blob` / `McpDiscover.credential_blob`.
    Bearer,
    /// `McpSessionSigningKey.key_blob`.
    IdentityKey,
}

impl SecretKind {
    /// The name the audit line gives the secret.
    pub fn as_str(self) -> &'static str {
        match self {
            SecretKind::Bearer => "bearer",
            SecretKind::IdentityKey => "identity_key",
        }
    }

    fn domain(self) -> &'static str {
        match self {
            SecretKind::Bearer => DOMAIN_MCP_CREDENTIALS,
            SecretKind::IdentityKey => DOMAIN_MCP_IDENTITY,
        }
    }
}

/// A secret refused before the vault is asked: what it is, the reason
/// code the audit records, and the sentence the open returns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretRefused {
    pub secret: SecretKind,
    /// `missing`, `plaintext`, `not_sealed_for_asset`, `sealed_for_another_asset`.
    pub reason: &'static str,
    pub message: String,
}

impl std::fmt::Display for SecretRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

/// The ciphertext of `blob` when it is sealed for `asset_id`, read without
/// any key. An empty blob is `Ok(None)`; plaintext, a shared-domain
/// ciphertext (an SSH or RDP secret, or an MCP secret not yet re-sealed)
/// and a ciphertext of another asset are refused before any decryption.
pub fn sealed_for_asset(
    secret: SecretKind,
    blob: &[u8],
    asset_id: &str,
) -> Result<Option<String>, SecretRefused> {
    let refuse = |reason, message: &str| SecretRefused {
        secret,
        reason,
        message: message.to_string(),
    };
    let plaintext = match secret {
        SecretKind::Bearer => "credential_blob is not a vault envelope (plaintext refused)",
        SecretKind::IdentityKey => "the signing key is not vault ciphertext (refused)",
    };
    if blob.is_empty() {
        return Ok(None);
    }
    let Ok(ct) = std::str::from_utf8(blob) else {
        return Err(refuse("plaintext", plaintext));
    };
    match check_bound(ct, asset_id) {
        BoundCheck::ForAsset => Ok(Some(ct.to_string())),
        BoundCheck::NotEnvelope => Err(refuse("plaintext", plaintext)),
        BoundCheck::NotBound => Err(refuse("not_sealed_for_asset", SECRET_NOT_SEALED_FOR_ASSET)),
        BoundCheck::OtherAsset => Err(refuse("sealed_for_another_asset", SECRET_OF_ANOTHER_ASSET)),
    }
}

/// The identity key of a visit that forwards identity: required.
fn identity_key_for_asset(key_blob: &[u8], asset_id: &str) -> Result<String, SecretRefused> {
    sealed_for_asset(SecretKind::IdentityKey, key_blob, asset_id)?.ok_or_else(|| SecretRefused {
        secret: SecretKind::IdentityKey,
        reason: "missing",
        message: "no signing key arrived for this visit".to_string(),
    })
}

/// Check every secret of an open before the upstream is touched: the
/// bearer, and the identity key when the visit forwards identity. Nothing
/// is decrypted here.
pub fn check_open_secrets(
    credential_blob: &[u8],
    identity_key: Option<&[u8]>,
    asset_id: &str,
) -> Result<(), SecretRefused> {
    sealed_for_asset(SecretKind::Bearer, credential_blob, asset_id)?;
    if let Some(key) = identity_key {
        identity_key_for_asset(key, asset_id)?;
    }
    Ok(())
}

#[derive(Debug)]
struct DecryptOutcome {
    plaintext: Option<shared::messages::SensitiveString>,
    error: Option<String>,
}

/// Async, decrypt-only IPC client for vauban-vault.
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
            next_request_id: AtomicU64::new(1),
            pending_requests: Mutex::new(HashMap::new()),
        }))
    }

    /// Open a secret sealed for `asset_id` in one of the MCP domains. The
    /// only decrypt this client sends: it never names a shared domain.
    async fn decrypt_bound(
        &self,
        secret: SecretKind,
        asset_id: &str,
        ciphertext: &str,
    ) -> Result<SecretString, String> {
        let domain = secret.domain();
        let request_id = self.next_request_id.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = oneshot::channel();
        self.pending_requests.lock().await.insert(request_id, tx);

        let msg = Message::VaultDecryptBound {
            request_id,
            domain: domain.to_string(),
            asset_id: asset_id.to_string(),
            ciphertext: ciphertext.to_string(),
        };
        if let Err(e) = self.channel.send(&msg) {
            self.pending_requests.lock().await.remove(&request_id);
            return Err(format!("vault send error: {e}"));
        }
        debug!(request_id, domain, "VaultDecryptBound request sent");

        let outcome = rx
            .await
            .map_err(|_| "vault response channel dropped".to_string())?;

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

/// Materialise an upstream Bearer from `McpSessionOpen.credential_blob`.
///
/// The secret lives in a buffer wiped on drop, shared by every copy of
/// the visit: the last copy to go (end of visit, sweep) wipes it.
pub type UpstreamBearer = Arc<zeroize::Zeroizing<String>>;

/// - Empty blob → `Ok(None)` (auth_type none / no upstream secret).
/// - Non-empty → must be vault ciphertext sealed for `asset_id` in
///   `mcp_credentials`; anything else is refused before the vault is asked
///   (fail-closed), then the vault checks the seal.
pub async fn materialise_upstream_bearer(
    vault: Option<&Arc<VaultDecryptClient>>,
    credential_blob: Vec<u8>,
    asset_id: &str,
) -> Result<Option<UpstreamBearer>, String> {
    let Some(ct) =
        sealed_for_asset(SecretKind::Bearer, &credential_blob, asset_id).map_err(|r| r.message)?
    else {
        return Ok(None);
    };
    let vault = vault.ok_or_else(|| "vault client not available".to_string())?;
    let secret = vault
        .decrypt_bound(SecretKind::Bearer, asset_id, &ct)
        .await?;
    Ok(Some(Arc::new(zeroize::Zeroizing::new(
        secret.expose_secret().to_string(),
    ))))
}

/// The asset's identity signing seed from `McpSessionSigningKey.key_blob`:
/// vault ciphertext sealed for `asset_id` in `mcp_identity`, decrypted here.
/// A missing key, plaintext, a key of another asset or one not sealed for
/// an asset, or a vault that cannot answer is refused.
pub async fn materialise_identity_seed(
    vault: Option<&Arc<VaultDecryptClient>>,
    key_blob: Vec<u8>,
    asset_id: &str,
) -> Result<zeroize::Zeroizing<String>, String> {
    let ct = identity_key_for_asset(&key_blob, asset_id).map_err(|r| r.message)?;
    let vault = vault.ok_or_else(|| "vault client not available".to_string())?;
    let seed = vault
        .decrypt_bound(SecretKind::IdentityKey, asset_id, &ct)
        .await?;
    Ok(zeroize::Zeroizing::new(seed.expose_secret().to_string()))
}

/// Test fixtures: a ciphertext shaped like one the vault sealed for an
/// asset (the header is real, the sealed part is not: the test vaults
/// answer without a key).
#[cfg(test)]
pub(crate) fn test_sealed_for(asset_id: &str) -> Vec<u8> {
    use base64::Engine as _;
    let mut raw = shared::vault_envelope::bound_header(asset_id)
        .expect("canonical test asset id")
        .to_vec();
    raw.extend_from_slice(&[0x5a; 44]);
    format!(
        "v1:{}",
        base64::engine::general_purpose::STANDARD.encode(raw)
    )
    .into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    use shared::messages::SensitiveString;

    const ASSET_A: &str = "0f6c2a8e-1b2d-4c3e-9f4a-5b6c7d8e9f01";
    const ASSET_B: &str = "7a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d";

    /// A shared-domain ciphertext (an SSH password): nonce first, no seal.
    const SHARED_DOMAIN_CT: &[u8] = b"v1:CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk=";

    #[tokio::test]
    async fn empty_blob_is_none() {
        let got = materialise_upstream_bearer(None, Vec::new(), ASSET_A)
            .await
            .expect("ok");
        assert!(got.is_none());
    }

    #[tokio::test]
    async fn plaintext_blob_refused() {
        for blob in [b"super-secret-token".to_vec(), vec![0xff, 0xfe]] {
            let err = materialise_upstream_bearer(None, blob, ASSET_A)
                .await
                .expect_err("must refuse plaintext");
            assert_eq!(
                err,
                "credential_blob is not a vault envelope (plaintext refused)"
            );
        }
    }

    /// Wire: the sentences an operator reads on a refused open.
    #[test]
    fn refusal_sentences_are_frozen() {
        assert_eq!(
            SECRET_NOT_SEALED_FOR_ASSET,
            "the secret is not sealed for this MCP asset (saved before the upgrade, \
             or taken from another asset): run `vauban-supervisor migrate-mcp-secrets`, \
             or enter the secret again"
        );
        assert_eq!(
            SECRET_OF_ANOTHER_ASSET,
            "the secret is sealed for another asset (refused)"
        );
        assert_eq!(SecretKind::Bearer.as_str(), "bearer");
        assert_eq!(SecretKind::IdentityKey.as_str(), "identity_key");
    }

    /// A shared-domain ciphertext or another asset's secret is refused with
    /// no vault at all: nothing is decrypted.
    #[tokio::test]
    async fn a_secret_not_sealed_for_the_asset_is_refused_before_any_decrypt() {
        let other = test_sealed_for(ASSET_B);
        for (blob, why) in [
            (SHARED_DOMAIN_CT.to_vec(), SECRET_NOT_SEALED_FOR_ASSET),
            (other.clone(), SECRET_OF_ANOTHER_ASSET),
        ] {
            assert_eq!(
                materialise_upstream_bearer(None, blob.clone(), ASSET_A)
                    .await
                    .unwrap_err(),
                why
            );
            assert_eq!(
                materialise_identity_seed(None, blob, ASSET_A)
                    .await
                    .unwrap_err(),
                why
            );
        }
        // An asset id the open could not bind refuses its own secret too.
        assert_eq!(
            materialise_upstream_bearer(None, other, "asset-b")
                .await
                .unwrap_err(),
            SECRET_OF_ANOTHER_ASSET
        );
    }

    #[test]
    fn check_open_secrets_names_the_refused_secret() {
        let ok = test_sealed_for(ASSET_A);
        assert_eq!(check_open_secrets(&ok, Some(&ok), ASSET_A), Ok(()));
        assert_eq!(check_open_secrets(&[], None, ASSET_A), Ok(()));
        let r = check_open_secrets(SHARED_DOMAIN_CT, None, ASSET_A).unwrap_err();
        assert_eq!(
            (r.secret, r.reason, r.to_string().as_str()),
            (
                SecretKind::Bearer,
                "not_sealed_for_asset",
                SECRET_NOT_SEALED_FOR_ASSET
            )
        );
        let r = check_open_secrets(&ok, Some(&test_sealed_for(ASSET_B)), ASSET_A).unwrap_err();
        assert_eq!(
            (r.secret, r.reason),
            (SecretKind::IdentityKey, "sealed_for_another_asset")
        );
        let r = check_open_secrets(&ok, Some(&[]), ASSET_A).unwrap_err();
        assert_eq!(
            (r.secret, r.reason, r.message.as_str()),
            (
                SecretKind::IdentityKey,
                "missing",
                "no signing key arrived for this visit"
            )
        );
        let r = check_open_secrets(b"Bearer sk", None, ASSET_A).unwrap_err();
        assert_eq!((r.secret, r.reason), (SecretKind::Bearer, "plaintext"));
    }

    #[tokio::test]
    async fn an_identity_seed_is_vault_ciphertext_or_refused() {
        for (blob, why) in [
            (Vec::new(), "no signing key arrived for this visit"),
            (
                b"seed-in-clear".to_vec(),
                "the signing key is not vault ciphertext (refused)",
            ),
            (
                vec![0xff, 0xfe],
                "the signing key is not vault ciphertext (refused)",
            ),
            (test_sealed_for(ASSET_A), "vault client not available"),
        ] {
            assert_eq!(
                materialise_identity_seed(None, blob, ASSET_A)
                    .await
                    .unwrap_err(),
                why
            );
        }
    }

    #[tokio::test]
    async fn envelope_without_vault_refused() {
        let err = materialise_upstream_bearer(None, test_sealed_for(ASSET_A), ASSET_A)
            .await
            .expect_err("must need vault");
        assert_eq!(err, "vault client not available");
    }

    /// The only decrypt the proxy sends: the bound verb, an MCP domain, the
    /// asset of the open. Never the shared credentials domain.
    #[tokio::test]
    async fn decrypt_round_trip_names_the_mcp_domain_and_the_asset() {
        let (client_ch, vault_ch) = IpcChannel::pair().unwrap();
        let client = VaultDecryptClient::new(client_ch).unwrap();
        tokio::spawn(Arc::clone(&client).process_incoming());
        let sealed = test_sealed_for(ASSET_A);
        let expect_ct = String::from_utf8(sealed.clone()).unwrap();

        let vault_handle = tokio::task::spawn_blocking(move || {
            for (want_domain, answer) in [
                ("mcp_credentials", "upstream-bearer"),
                ("mcp_identity", "identity-seed"),
            ] {
                let req: Message = vault_ch.recv().unwrap();
                let Message::VaultDecryptBound {
                    request_id,
                    domain,
                    asset_id,
                    ciphertext,
                } = req
                else {
                    panic!("expected VaultDecryptBound, got {req:?}");
                };
                assert_eq!(domain, want_domain);
                assert_eq!(asset_id, ASSET_A);
                assert_eq!(ciphertext, expect_ct);
                vault_ch
                    .send(&Message::VaultDecryptResponse {
                        request_id,
                        plaintext: Some(SensitiveString::new(answer.to_string())),
                        error: None,
                    })
                    .unwrap();
            }
            // The vault refuses: the error comes back as is.
            let Message::VaultDecryptBound { request_id, .. } = vault_ch.recv().unwrap() else {
                panic!("expected VaultDecryptBound");
            };
            vault_ch
                .send(&Message::VaultDecryptResponse {
                    request_id,
                    plaintext: None,
                    error: Some("binding refused: ciphertext is sealed for another asset".into()),
                })
                .unwrap();
        });

        let got = materialise_upstream_bearer(Some(&client), sealed.clone(), ASSET_A)
            .await
            .expect("decrypt ok");
        assert_eq!(got.as_deref().map(|b| b.as_str()), Some("upstream-bearer"));
        let seed = materialise_identity_seed(Some(&client), sealed.clone(), ASSET_A)
            .await
            .expect("decrypt ok");
        assert_eq!(seed.as_str(), "identity-seed");
        assert_eq!(
            materialise_upstream_bearer(Some(&client), sealed, ASSET_A)
                .await
                .unwrap_err(),
            "vault decrypt error: binding refused: ciphertext is sealed for another asset"
        );
        vault_handle.await.unwrap();
    }

    /// Invariant: this client never names the shared credentials domain nor
    /// sends the unbound decrypt verb (source scan of the production part).
    #[test]
    fn the_proxy_never_asks_the_shared_credentials_domain() {
        let src = include_str!("vault.rs");
        let prod = &src[..src.find("#[cfg(test)]\nmod tests").unwrap()];
        assert!(!prod.contains("\"credentials\""));
        assert!(!prod.contains("DOMAIN_CREDENTIALS"));
        assert!(!prod.contains("Message::VaultDecrypt {"));
        assert!(prod.contains("Message::VaultDecryptBound {"));
        for f in [
            "main.rs",
            "upstream_http.rs",
            "tunnel.rs",
            "upstream_rebroker.rs",
        ] {
            let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("src")
                .join(f);
            let body = std::fs::read_to_string(&path).unwrap();
            assert!(!body.contains("Message::VaultDecrypt {"), "{f}");
            assert!(!body.contains("vault::DOMAIN_CREDENTIALS"), "{f}");
        }
    }
}
