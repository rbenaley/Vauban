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
//! `McpSessionOpen.credential_blob` and `McpSessionSigningKey.key_blob`.
//! The vault opens any secret of the `credentials_mcp` domain without knowing
//! whose it is; authz: `VaultPeer::ProxyMcp` → `Decrypt{credentials_mcp}` only
//! (`vauban-vault/src/authz.rs`): never an SSH, RDP or SQL secret. So this
//! client reads the label inside the opened text (`shared::mcp_secret`)
//! and gives back a secret only when it names the asset of the session
//! token and what the secret is asked for: a compromised web can hand over
//! any ciphertext, but cannot open one to label it. A text it refuses is
//! wiped and never leaves this module.

use crate::async_ipc::{AsyncIpcChannel, IpcError};
use secrecy::{ExposeSecret, SecretString};
use shared::ipc::IpcChannel;
use shared::mcp_secret::{LabelError, unlabel};
use shared::messages::Message;
use shared::vault_envelope::is_vault_envelope;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::sync::{Mutex, oneshot};
use tracing::{debug, error, info, warn};

/// What the vault opens is for one of these (`bearer`, `identity_key` in
/// the audit).
pub use shared::mcp_secret::McpSecretKind as SecretKind;

/// The vault domain of the secrets of MCP assets (ADR 016).
const DOMAIN: &str = shared::asset_secret::DOMAIN_MCP;

/// Why a secret without a label is refused, and what the operator runs
/// once to label those saved before the upgrade.
pub const SECRET_NOT_SEALED_FOR_ASSET: &str = "the secret is not sealed for this MCP asset \
(saved before the upgrade, or taken from another asset): run `vauban-supervisor \
migrate-asset-secrets`, or enter the secret again";

/// Why a secret labelled for another asset is refused.
pub const SECRET_OF_ANOTHER_ASSET: &str = "the secret is sealed for another asset (refused)";

/// Why the other secret of the asset is refused: its bearer as a signing
/// key would sign with a text the MCP server knows, its signing key as a
/// bearer would send the key.
pub const SECRET_OF_ANOTHER_KIND: &str =
    "the secret is this asset's other secret (upstream secret and identity key swapped, refused)";

/// Why a secret whose label cannot be read is refused.
pub const SECRET_LABEL_UNREADABLE: &str =
    "the label of the secret cannot be read (refused): enter the secret again";

/// Reason code of a secret the vault's key does not open: forged, damaged,
/// or of another domain (an MCP secret not yet migrated from the former
/// domains included). Audited as a forgery: a critical WORM line.
pub const VAULT_REFUSED_SEAL: &str = "vault_refused_seal";

/// Reason code of a secret the vault could not open for a reason other
/// than its seal (a capability denied, an unknown domain or key version, a
/// malformed ciphertext): the open fails closed, audited, but it is no
/// forgery.
pub const VAULT_ERROR: &str = "vault_error";

/// Reason code of a secret the vault did not answer for (its pipe closed
/// or stalled, past [`VAULT_DECRYPT_DEADLINE`]): an availability failure,
/// the open fails closed and may be tried again.
pub const VAULT_UNAVAILABLE: &str = "vault_unavailable";

/// What an open reads when the vault cannot open a secret with its key.
/// The vault's own words go to the log only.
pub const SECRET_SEAL_REFUSED: &str = "the vault cannot open the secret (forged, damaged, or \
saved before the upgrade; refused): run `vauban-supervisor migrate-asset-secrets`, or enter the \
secret again";

/// What an open reads first when the vault cannot answer; the detail
/// (which way the pipe failed) follows.
pub const VAULT_UNAVAILABLE_SENTENCE: &str = shared::mcp_policy::OPEN_VAULT_UNAVAILABLE;

/// How the vault words a ciphertext its key does not open: the AES-GCM tag
/// failed (pinned against the vault's source by a test here).
const VAULT_SEAL_ERROR: &str = "crypto error: decryption failed";

/// The vault's `error` says the seal does not open (a forgery), not that
/// the vault could not try.
fn is_seal_refusal(error: &str) -> bool {
    error.starts_with(VAULT_SEAL_ERROR)
}

/// Longest an open waits for the vault to take one decrypt and answer it;
/// past it the open fails closed and the request is forgotten.
pub const VAULT_DECRYPT_DEADLINE: Duration = Duration::from_secs(10);

/// Requests waiting for the writer thread. The pipe's write end blocks
/// when the vault stops reading: the write runs on its own thread, so a
/// wedged vault holds that thread, never a runtime one, and the decrypt
/// still fails within its deadline. Past this queue a decrypt fails at
/// once.
const VAULT_SEND_QUEUE: usize = 64;

/// A request for the writer thread, and where it says how the write went.
type Outgoing = (Message, oneshot::Sender<Result<(), String>>);

/// A refused or unopened secret: what it is, the reason code the audit
/// records, and the sentence the open returns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretRefused {
    pub secret: SecretKind,
    /// `missing`, `plaintext` (before any decrypt); `not_sealed_for_asset`,
    /// `sealed_for_another_asset`, `wrong_secret_kind`, `unreadable_label`
    /// (the label of the opened text); `public_key_replaced`
    /// ([`check_public_key`]); [`VAULT_REFUSED_SEAL`],
    /// [`VAULT_ERROR`] or [`VAULT_UNAVAILABLE`] (the vault's answer, or its
    /// silence).
    pub reason: &'static str,
    pub message: String,
}

impl std::fmt::Display for SecretRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

/// Why a secret could not be opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretError {
    /// Refused for what it is: no ciphertext, a ciphertext the vault's key
    /// does not open ([`VAULT_REFUSED_SEAL`]), or a label that is not this
    /// asset's and kind's. Audited by the caller as a privilege escalation
    /// attempt.
    Refused(SecretRefused),
    /// The vault answered with an error that is not about the seal
    /// ([`VAULT_ERROR`]): the open fails closed, audited as no forgery.
    VaultError(SecretRefused),
    /// The vault did not answer: its pipe closed, stalled or is full
    /// ([`VAULT_UNAVAILABLE`]). The open fails closed with a retryable
    /// sentence, audited as no forgery.
    Unavailable(SecretRefused),
    /// No vault client, an answer that says nothing, or an opened seed
    /// that is unusable: the open fails closed, logged.
    Failed(String),
}

impl std::fmt::Display for SecretError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SecretError::Refused(r) | SecretError::VaultError(r) | SecretError::Unavailable(r) => {
                f.write_str(&r.message)
            }
            SecretError::Failed(e) => f.write_str(e),
        }
    }
}

impl From<SecretRefused> for SecretError {
    fn from(r: SecretRefused) -> Self {
        SecretError::Refused(r)
    }
}

/// The vault ciphertext in `blob`; an empty blob is `Ok(None)`, plaintext is
/// refused. Whose secret it is, only the opened text says ([`labelled`]).
fn ciphertext_of(secret: SecretKind, blob: &[u8]) -> Result<Option<&str>, SecretRefused> {
    if blob.is_empty() {
        return Ok(None);
    }
    match std::str::from_utf8(blob) {
        Ok(ct) if is_vault_envelope(ct) => Ok(Some(ct)),
        _ => Err(SecretRefused {
            secret,
            reason: "plaintext",
            message: match secret {
                SecretKind::Bearer => "credential_blob is not a vault envelope (plaintext refused)",
                SecretKind::IdentityKey => "the signing key is not vault ciphertext (refused)",
            }
            .to_string(),
        }),
    }
}

/// The identity key web sends before an open: the seed as vault ciphertext,
/// and the public key the asset page shows.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IdentityKey {
    pub blob: Vec<u8>,
    pub public_key: String,
}

/// Why a signing key whose public half is not the one shown is refused.
pub const PUBLIC_KEY_REPLACED: &str = "the public key shown for this asset is not the one of its \
signing key (changed in the database; refused): do not give it to the server, and have the \
asset's identity key made again";

/// Refuse a signing key whose public half is not `shown`, the one the asset
/// page gives to administrators. Somebody who can write in the database, but
/// open no secret, would otherwise have them hand a key of their own to the
/// server, and speak to it in the name of anybody.
pub(crate) fn check_public_key(
    signer: &crate::identity_jwt::IdentitySigner,
    shown: &str,
) -> Result<(), SecretRefused> {
    if signer.public_key() == shown {
        return Ok(());
    }
    Err(SecretRefused {
        secret: SecretKind::IdentityKey,
        reason: "public_key_replaced",
        message: PUBLIC_KEY_REPLACED.to_string(),
    })
}

/// The identity key of a visit that forwards identity: required.
fn identity_ciphertext(key_blob: &[u8]) -> Result<&str, SecretRefused> {
    ciphertext_of(SecretKind::IdentityKey, key_blob)?.ok_or_else(|| SecretRefused {
        secret: SecretKind::IdentityKey,
        reason: "missing",
        message: "no signing key arrived for this visit".to_string(),
    })
}

/// Check, without the vault, that every secret of an open is there and is
/// ciphertext: the bearer, and the identity key when the visit forwards
/// identity. Whose they are is checked when they are opened.
pub fn check_open_secrets(
    credential_blob: &[u8],
    identity_key: Option<&[u8]>,
) -> Result<(), SecretRefused> {
    ciphertext_of(SecretKind::Bearer, credential_blob)?;
    if let Some(key) = identity_key {
        identity_ciphertext(key)?;
    }
    Ok(())
}

/// The secret in an opened text, when its label names `asset_id` and
/// `secret`. The refusal never holds any of the text.
pub(crate) fn labelled<'a>(
    secret: SecretKind,
    opened: &'a str,
    asset_id: &str,
) -> Result<&'a str, SecretRefused> {
    unlabel(opened, secret, asset_id).map_err(|e| {
        let (reason, message) = match e {
            LabelError::Unlabelled => ("not_sealed_for_asset", SECRET_NOT_SEALED_FOR_ASSET),
            LabelError::OtherAsset => ("sealed_for_another_asset", SECRET_OF_ANOTHER_ASSET),
            LabelError::WrongKind => ("wrong_secret_kind", SECRET_OF_ANOTHER_KIND),
            LabelError::Unreadable => ("unreadable_label", SECRET_LABEL_UNREADABLE),
        };
        SecretRefused {
            secret,
            reason,
            message: message.to_string(),
        }
    })
}

#[derive(Debug)]
struct DecryptOutcome {
    plaintext: Option<shared::messages::SensitiveString>,
    error: Option<String>,
}

/// What the vault's answer to one decrypt of `secret` means. When its key
/// does not open the ciphertext, the caller audits a forgery (the vault's
/// words stay out of the sentence). Any other error of the vault is none.
fn read_answer(secret: SecretKind, outcome: DecryptOutcome) -> Result<SecretString, SecretError> {
    match outcome {
        DecryptOutcome {
            plaintext: Some(pt),
            error: None,
        } => Ok(SecretString::from(pt.into_inner())),
        DecryptOutcome { error: Some(e), .. } if is_seal_refusal(&e) => {
            let kind = secret.as_str();
            warn!(kind, vault_error = %e, "the vault's key does not open a secret");
            Err(SecretError::Refused(SecretRefused {
                secret,
                reason: VAULT_REFUSED_SEAL,
                message: SECRET_SEAL_REFUSED.to_string(),
            }))
        }
        DecryptOutcome { error: Some(e), .. } => Err(SecretError::VaultError(SecretRefused {
            secret,
            reason: VAULT_ERROR,
            message: format!("vault decrypt error: {e}"),
        })),
        _ => Err(SecretError::Failed(
            "unexpected vault decrypt response".into(),
        )),
    }
}

/// Async, decrypt-only IPC client for vauban-vault.
pub struct VaultDecryptClient {
    channel: Arc<AsyncIpcChannel>,
    /// The writer thread's queue ([`VAULT_SEND_QUEUE`]).
    writer: std::sync::mpsc::SyncSender<Outgoing>,
    next_request_id: AtomicU64,
    /// `None` once the vault pipe is closed: every request waiting then is
    /// answered (dropped) and a new one fails at once, never hangs.
    pending_requests: Mutex<Option<HashMap<u64, oneshot::Sender<DecryptOutcome>>>>,
    /// [`VAULT_DECRYPT_DEADLINE`], shorter in tests.
    deadline_ms: AtomicU64,
}

impl VaultDecryptClient {
    pub fn new(channel: IpcChannel) -> std::io::Result<Arc<Self>> {
        let channel = Arc::new(AsyncIpcChannel::new(channel)?);
        let (writer, queue) = std::sync::mpsc::sync_channel::<Outgoing>(VAULT_SEND_QUEUE);
        let pipe = Arc::clone(&channel);
        // Ends with the client: its queue closes.
        std::thread::Builder::new()
            .name("mcp-vault-send".into())
            .spawn(move || {
                while let Ok((msg, done)) = queue.recv() {
                    let _ = done.send(pipe.send(&msg).map_err(|e| e.to_string()));
                }
            })?;
        Ok(Self::with_writer(channel, writer))
    }

    fn with_writer(
        channel: Arc<AsyncIpcChannel>,
        writer: std::sync::mpsc::SyncSender<Outgoing>,
    ) -> Arc<Self> {
        Arc::new(Self {
            channel,
            writer,
            // This pipe outlives the proxy when it restarts with web.
            next_request_id: AtomicU64::new(shared::correlated_ipc::random_first_id()),
            pending_requests: Mutex::new(Some(HashMap::new())),
            deadline_ms: AtomicU64::new(VAULT_DECRYPT_DEADLINE.as_millis() as u64),
        })
    }

    /// The same client with a shorter deadline (tests only).
    #[cfg(test)]
    pub(crate) fn with_deadline(self: Arc<Self>, d: Duration) -> Arc<Self> {
        self.deadline_ms
            .store(d.as_millis() as u64, Ordering::Relaxed);
        self
    }

    /// Forget a request that will not be answered.
    async fn forget(&self, request_id: u64) {
        if let Some(pending) = self.pending_requests.lock().await.as_mut() {
            pending.remove(&request_id);
        }
    }

    /// Open the ciphertext of `secret` and give it back only when its label
    /// names `asset_id` and `secret`. The one way out of this client.
    async fn open(
        &self,
        secret: SecretKind,
        asset_id: &str,
        ciphertext: &str,
    ) -> Result<zeroize::Zeroizing<String>, SecretError> {
        let opened = self.decrypt(secret, ciphertext).await?;
        let own = labelled(secret, opened.expose_secret(), asset_id)?;
        Ok(zeroize::Zeroizing::new(own.to_string()))
    }

    /// Ask the vault for the text of `ciphertext`, label included: for
    /// [`Self::open`] only.
    async fn decrypt(
        &self,
        secret: SecretKind,
        ciphertext: &str,
    ) -> Result<SecretString, SecretError> {
        let unavailable = |detail: &str| {
            SecretError::Unavailable(SecretRefused {
                secret,
                reason: VAULT_UNAVAILABLE,
                message: format!("{VAULT_UNAVAILABLE_SENTENCE}: {detail}"),
            })
        };
        let request_id = self.next_request_id.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = oneshot::channel();
        match self.pending_requests.lock().await.as_mut() {
            Some(pending) => pending.insert(request_id, tx),
            None => return Err(unavailable("vault connection closed")),
        };

        let msg = Message::VaultDecrypt {
            request_id,
            domain: DOMAIN.to_string(),
            ciphertext: ciphertext.to_string(),
        };
        // The write and the answer share one deadline.
        let deadline_at = tokio::time::Instant::now()
            + Duration::from_millis(self.deadline_ms.load(Ordering::Relaxed));
        let (done, written) = oneshot::channel();
        let sent = match self.writer.try_send((msg, done)) {
            Err(std::sync::mpsc::TrySendError::Full(_)) => Err("vault send queue full".to_string()),
            Err(std::sync::mpsc::TrySendError::Disconnected(_)) => {
                Err("vault send error: writer stopped".to_string())
            }
            Ok(()) => match tokio::time::timeout_at(deadline_at, written).await {
                Ok(Ok(Ok(()))) => Ok(()),
                Ok(Ok(Err(e))) => Err(format!("vault send error: {e}")),
                Ok(Err(_)) => Err("vault send error: writer stopped".to_string()),
                Err(_elapsed) => Err("vault did not take the request in time".to_string()),
            },
        };
        if let Err(e) = sent {
            self.forget(request_id).await;
            warn!(request_id, error = %e, "vault decrypt not sent");
            return Err(unavailable(&e));
        }
        debug!(request_id, "VaultDecrypt request sent");

        let outcome = match tokio::time::timeout_at(deadline_at, rx).await {
            Ok(Ok(outcome)) => outcome,
            Ok(Err(_)) => return Err(unavailable("vault response channel dropped")),
            Err(_elapsed) => {
                self.forget(request_id).await;
                warn!(request_id, "vault did not answer a decrypt in time");
                return Err(unavailable("vault did not answer in time"));
            }
        };

        read_answer(secret, outcome)
    }

    /// The vault pipe is gone: answer every waiting request (its sender is
    /// dropped) and refuse new ones.
    async fn close(&self) {
        self.pending_requests.lock().await.take();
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
                    let waiting = self
                        .pending_requests
                        .lock()
                        .await
                        .as_mut()
                        .and_then(|p| p.remove(&request_id));
                    if let Some(tx) = waiting {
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
                    self.close().await;
                    return;
                }
                Err(e) => {
                    error!(error = %e, "Vault IPC receive error");
                    self.close().await;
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
/// - Non-empty → vault ciphertext whose text is labelled as the bearer of
///   `asset_id`; anything else is a [`SecretError::Refused`] (fail-closed).
pub async fn materialise_upstream_bearer(
    vault: Option<&Arc<VaultDecryptClient>>,
    credential_blob: Vec<u8>,
    asset_id: &str,
) -> Result<Option<UpstreamBearer>, SecretError> {
    let Some(ct) = ciphertext_of(SecretKind::Bearer, &credential_blob)? else {
        return Ok(None);
    };
    let vault = vault.ok_or_else(no_vault)?;
    let bearer = vault.open(SecretKind::Bearer, asset_id, ct).await?;
    Ok(Some(Arc::new(bearer)))
}

/// The asset's identity signing seed from `McpSessionSigningKey.key_blob`:
/// vault ciphertext whose text is labelled as the identity key of
/// `asset_id`. A missing key, plaintext, any other secret, one the vault
/// cannot open, or a vault that cannot answer is refused.
pub async fn materialise_identity_seed(
    vault: Option<&Arc<VaultDecryptClient>>,
    key_blob: Vec<u8>,
    asset_id: &str,
) -> Result<zeroize::Zeroizing<String>, SecretError> {
    let ct = identity_ciphertext(&key_blob)?;
    let vault = vault.ok_or_else(no_vault)?;
    vault.open(SecretKind::IdentityKey, asset_id, ct).await
}

fn no_vault() -> SecretError {
    SecretError::Failed("vault client not available".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{credentials_vault, sealed, sealed_for, unlabelled};
    use shared::messages::SensitiveString;

    const ASSET_A: &str = "0f6c2a8e-1b2d-4c3e-9f4a-5b6c7d8e9f01";
    const ASSET_B: &str = "7a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d";

    /// A vault that did not answer for `secret`, which way it failed.
    fn gone(secret: SecretKind, detail: &str) -> SecretError {
        SecretError::Unavailable(SecretRefused {
            secret,
            reason: "vault_unavailable",
            message: format!("the vault is unavailable, try again: {detail}"),
        })
    }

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
                err.to_string(),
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
             or taken from another asset): run `vauban-supervisor migrate-asset-secrets`, \
             or enter the secret again"
        );
        assert_eq!(
            SECRET_OF_ANOTHER_ASSET,
            "the secret is sealed for another asset (refused)"
        );
        assert_eq!(
            SECRET_OF_ANOTHER_KIND,
            "the secret is this asset's other secret (upstream secret and identity key \
             swapped, refused)"
        );
        assert_eq!(
            SECRET_LABEL_UNREADABLE,
            "the label of the secret cannot be read (refused): enter the secret again"
        );
        assert_eq!(SecretKind::Bearer.as_str(), "bearer");
        assert_eq!(SecretKind::IdentityKey.as_str(), "identity_key");
    }

    /// SECURITY: the vault opens each of these, and none comes out: a
    /// secret without a label (an SSH password, an MCP secret saved before
    /// labels), another asset's, the asset's other secret, a label that
    /// cannot be read. No refusal, nor the log, holds any of the text.
    #[tokio::test]
    async fn attack_an_opened_secret_comes_out_for_its_asset_and_kind_only() {
        let (_guard, logs) = crate::test_support::capture_logs();
        let vault = credentials_vault();
        let own = |kind| sealed(kind, ASSET_A, "s3cret");
        for (kind, other) in [
            (SecretKind::Bearer, SecretKind::IdentityKey),
            (SecretKind::IdentityKey, SecretKind::Bearer),
        ] {
            let open = |blob: Vec<u8>, asset: &'static str| {
                let vault = Arc::clone(&vault);
                async move {
                    match kind {
                        SecretKind::Bearer => {
                            materialise_upstream_bearer(Some(&vault), blob, asset)
                                .await
                                .map(|b| b.unwrap().to_string())
                        }
                        SecretKind::IdentityKey => {
                            materialise_identity_seed(Some(&vault), blob, asset)
                                .await
                                .map(|s| s.to_string())
                        }
                    }
                }
            };
            assert_eq!(open(own(kind), ASSET_A).await, Ok("s3cret".to_string()));
            for (blob, asset, reason, message) in [
                (
                    unlabelled("s3cret"),
                    ASSET_A,
                    "not_sealed_for_asset",
                    SECRET_NOT_SEALED_FOR_ASSET,
                ),
                (
                    own(kind),
                    ASSET_B,
                    "sealed_for_another_asset",
                    SECRET_OF_ANOTHER_ASSET,
                ),
                // An asset id the token wrote otherwise is another asset.
                (
                    own(kind),
                    "asset-a",
                    "sealed_for_another_asset",
                    SECRET_OF_ANOTHER_ASSET,
                ),
                (
                    own(other),
                    ASSET_A,
                    "wrong_secret_kind",
                    SECRET_OF_ANOTHER_KIND,
                ),
                (
                    unlabelled("vauban-mcp-secret:v2:s3cret"),
                    ASSET_A,
                    "unreadable_label",
                    SECRET_LABEL_UNREADABLE,
                ),
            ] {
                let got = open(blob, asset).await.unwrap_err();
                assert!(!format!("{got:?}").contains("s3cret"));
                assert_eq!(
                    got,
                    SecretError::Refused(SecretRefused {
                        secret: kind,
                        reason,
                        message: message.to_string(),
                    })
                );
            }
        }
        assert!(!logs.text().contains("s3cret"));
    }

    #[test]
    fn check_open_secrets_names_the_refused_secret() {
        // Whose secret it is, only the opened text says.
        let ok = unlabelled("root-password");
        assert_eq!(check_open_secrets(&ok, Some(&ok)), Ok(()));
        assert_eq!(check_open_secrets(&[], None), Ok(()));
        let r = check_open_secrets(&ok, Some(&[])).unwrap_err();
        assert_eq!(
            (r.secret, r.reason, r.message.as_str()),
            (
                SecretKind::IdentityKey,
                "missing",
                "no signing key arrived for this visit"
            )
        );
        let r = check_open_secrets(b"Bearer sk", None).unwrap_err();
        assert_eq!((r.secret, r.reason), (SecretKind::Bearer, "plaintext"));
        let r = check_open_secrets(&ok, Some(b"seed")).unwrap_err();
        assert_eq!((r.secret, r.reason), (SecretKind::IdentityKey, "plaintext"));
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
            (sealed_for(ASSET_A), "vault client not available"),
        ] {
            assert_eq!(
                materialise_identity_seed(None, blob, ASSET_A)
                    .await
                    .unwrap_err()
                    .to_string(),
                why
            );
        }
    }

    #[tokio::test]
    async fn envelope_without_vault_refused() {
        let err = materialise_upstream_bearer(None, sealed_for(ASSET_A), ASSET_A)
            .await
            .expect_err("must need vault");
        assert_eq!(
            err,
            SecretError::Failed("vault client not available".into())
        );
    }

    /// The only decrypt the proxy sends names the `credentials_mcp` domain and
    /// carries the ciphertext as web gave it.
    #[tokio::test]
    async fn the_proxy_asks_the_vault_in_the_credentials_domain() {
        let (client_ch, vault_ch) = IpcChannel::pair().unwrap();
        let client = VaultDecryptClient::new(client_ch).unwrap();
        let blobs = [sealed_for(ASSET_A), unlabelled("seed")];
        let want = blobs.clone().map(|b| String::from_utf8(b).unwrap());
        let vault = tokio::task::spawn_blocking(move || {
            let asked = [vault_ch.recv().unwrap(), vault_ch.recv().unwrap()];
            drop(vault_ch);
            asked
        });
        let reader = tokio::spawn(Arc::clone(&client).process_incoming());
        let [bearer, seed] = blobs;
        let _ = tokio::join!(
            materialise_upstream_bearer(Some(&client), bearer, ASSET_A),
            materialise_identity_seed(Some(&client), seed, ASSET_A),
        );
        let asked = vault.await.unwrap().map(|m| match m {
            Message::VaultDecrypt {
                domain, ciphertext, ..
            } => (domain, ciphertext),
            other => panic!("expected VaultDecrypt, got {other:?}"),
        });
        assert_eq!(asked, want.map(|ct| ("credentials_mcp".to_string(), ct)));
        reader.await.unwrap();
    }

    /// Attack: the proxy restarts while the vault is slow. The secret of
    /// another server, opened for the proxy before it on the same pipe, is
    /// never taken for the one this proxy asks.
    #[tokio::test]
    async fn attack_a_secret_opened_for_the_proxy_before_is_never_used() {
        let (client_ch, vault_ch) = IpcChannel::pair().unwrap();
        let client = VaultDecryptClient::new(client_ch).unwrap();
        tokio::spawn(Arc::clone(&client).process_incoming());
        let vault = tokio::task::spawn_blocking(move || {
            let Ok(Message::VaultDecrypt { request_id, .. }) = vault_ch.recv() else {
                return vault_ch;
            };
            let label = |s: &str| {
                let text = shared::mcp_secret::label(SecretKind::Bearer, ASSET_A, s);
                text.unwrap().to_string()
            };
            let late = (1..=5).map(|id| (id, "another-server"));
            for (request_id, secret) in late.chain([(request_id, "own")]) {
                let _ = vault_ch.send(&Message::VaultDecryptResponse {
                    request_id,
                    plaintext: Some(SensitiveString::new(label(secret))),
                    error: None,
                });
            }
            vault_ch
        });
        let got = materialise_upstream_bearer(Some(&client), sealed_for(ASSET_A), ASSET_A)
            .await
            .expect("decrypt ok");
        assert_eq!(got.as_deref().map(|b| b.as_str()), Some("own"));
        let _vault_ch = vault.await.unwrap();
    }

    /// A closed vault pipe answers every waiting decrypt and every later
    /// one: an open fails closed, it never waits forever.
    #[tokio::test]
    async fn a_closed_vault_pipe_fails_every_decrypt_instead_of_hanging() {
        let (client_ch, vault_ch) = IpcChannel::pair().unwrap();
        let client = VaultDecryptClient::new(client_ch).unwrap();
        let reader = tokio::spawn(Arc::clone(&client).process_incoming());
        let sealed = sealed_for(ASSET_A);
        let waiting = {
            let client = Arc::clone(&client);
            let sealed = sealed.clone();
            tokio::spawn(async move {
                materialise_upstream_bearer(Some(&client), sealed, ASSET_A).await
            })
        };
        // The request is on the pipe; the vault goes away without answering.
        let asked = tokio::task::spawn_blocking(move || {
            let got = vault_ch.recv().is_ok();
            drop(vault_ch);
            got
        });
        assert!(asked.await.unwrap());
        let limit = std::time::Duration::from_secs(5);
        let got = tokio::time::timeout(limit, waiting).await.unwrap().unwrap();
        assert_eq!(
            got.unwrap_err(),
            gone(SecretKind::Bearer, "vault response channel dropped")
        );
        tokio::time::timeout(limit, reader).await.unwrap().unwrap();
        let later = tokio::time::timeout(
            limit,
            materialise_identity_seed(Some(&client), sealed, ASSET_A),
        )
        .await
        .unwrap();
        assert_eq!(
            later.unwrap_err(),
            gone(SecretKind::IdentityKey, "vault connection closed")
        );
        assert_eq!(VAULT_REFUSED_SEAL, "vault_refused_seal");
    }

    /// The other ways the vault pipe fails, each failing the decrypt
    /// (never a refusal to audit): a send on a closed pipe, an answer with
    /// neither plaintext nor error, a frame the client cannot read (which
    /// also stops the client and answers every waiting decrypt).
    #[tokio::test]
    async fn every_broken_vault_pipe_fails_the_decrypt() {
        let limit = std::time::Duration::from_secs(5);
        let sealed = sealed_for(ASSET_A);

        // The vault is gone before the request is written.
        let (client_ch, vault_ch) = IpcChannel::pair().unwrap();
        let client = VaultDecryptClient::new(client_ch).unwrap();
        drop(vault_ch);
        let err = materialise_upstream_bearer(Some(&client), sealed.clone(), ASSET_A)
            .await
            .unwrap_err();
        assert!(
            matches!(&err, SecretError::Unavailable(r) if r.reason == VAULT_UNAVAILABLE
                && r.message.starts_with("the vault is unavailable, try again: vault send error: ")),
            "{err:?}"
        );

        // An answer that says nothing.
        let (client_ch, vault_ch) = IpcChannel::pair().unwrap();
        let client = VaultDecryptClient::new(client_ch).unwrap();
        tokio::spawn(Arc::clone(&client).process_incoming());
        let vault = tokio::task::spawn_blocking(move || {
            if let Ok(Message::VaultDecrypt { request_id, .. }) = vault_ch.recv() {
                let _ = vault_ch.send(&Message::VaultDecryptResponse {
                    request_id,
                    plaintext: None,
                    error: None,
                });
            }
            vault_ch
        });
        let got = tokio::time::timeout(
            limit,
            materialise_identity_seed(Some(&client), sealed.clone(), ASSET_A),
        )
        .await
        .unwrap();
        assert_eq!(
            got.unwrap_err(),
            SecretError::Failed("unexpected vault decrypt response".into())
        );

        // A frame the client cannot read: a zero length header.
        let vault_ch = vault.await.unwrap();
        let waiting = {
            let client = Arc::clone(&client);
            let sealed = sealed.clone();
            tokio::spawn(async move {
                materialise_upstream_bearer(Some(&client), sealed, ASSET_A).await
            })
        };
        let vault_ch = tokio::task::spawn_blocking(move || {
            let asked = vault_ch.recv().is_ok();
            // SAFETY: a valid fd owned by `vault_ch`, four bytes from a
            // live array.
            let n = unsafe { libc::write(vault_ch.write_fd(), [0u8; 4].as_ptr().cast(), 4) };
            (asked, n, vault_ch)
        })
        .await
        .unwrap();
        assert!(vault_ch.0 && vault_ch.1 == 4);
        let got = tokio::time::timeout(limit, waiting).await.unwrap().unwrap();
        assert_eq!(
            got.unwrap_err(),
            gone(SecretKind::Bearer, "vault response channel dropped")
        );
    }

    /// A test vault answering every decrypt with `error`.
    fn erring_vault(error: &'static str) -> Arc<VaultDecryptClient> {
        let (client_ch, vault_ch) = IpcChannel::pair().unwrap();
        let client = VaultDecryptClient::new(client_ch).unwrap();
        tokio::spawn(Arc::clone(&client).process_incoming());
        std::thread::spawn(move || {
            while let Ok(Message::VaultDecrypt { request_id, .. }) = vault_ch.recv() {
                let _ = vault_ch.send(&Message::VaultDecryptResponse {
                    request_id,
                    plaintext: None,
                    error: Some(error.to_string()),
                });
            }
        });
        client
    }

    /// Only the vault's words for a ciphertext its key does not open (the
    /// AES-GCM tag) are a refused seal, audited as a forgery. Any other error (an unknown
    /// domain, a capability denied, an unknown key version, a malformed
    /// ciphertext) fails the open with `vault_error`, no forgery.
    #[tokio::test]
    async fn only_a_seal_the_vault_cannot_open_is_a_refused_seal() {
        let limit = std::time::Duration::from_secs(5);
        for (error, forgery) in [
            (
                "crypto error: decryption failed (wrong key or tampered data)",
                true,
            ),
            ("unknown domain: 'credentials'", false),
            ("unauthorized: vault capability denied", false),
            ("unknown key version 9 for domain 'credentials'", false),
            ("invalid ciphertext format: invalid base64: x", false),
            ("crypto error: invalid ciphertext (too short)", false),
            ("", false),
        ] {
            let vault = erring_vault(error);
            let got = tokio::time::timeout(
                limit,
                materialise_upstream_bearer(Some(&vault), sealed_for(ASSET_A), ASSET_A),
            )
            .await
            .unwrap()
            .unwrap_err();
            let want = if forgery {
                SecretError::Refused(SecretRefused {
                    secret: SecretKind::Bearer,
                    reason: VAULT_REFUSED_SEAL,
                    message: SECRET_SEAL_REFUSED.into(),
                })
            } else {
                SecretError::VaultError(SecretRefused {
                    secret: SecretKind::Bearer,
                    reason: VAULT_ERROR,
                    message: format!("vault decrypt error: {error}"),
                })
            };
            assert_eq!(got, want, "{error}");
        }
        assert_eq!(VAULT_ERROR, "vault_error");
    }

    /// A vault that reads the request and never answers fails the open
    /// past the deadline; the waiting request is forgotten.
    #[tokio::test]
    async fn a_vault_that_never_answers_fails_the_decrypt_past_the_deadline() {
        assert_eq!(VAULT_DECRYPT_DEADLINE, std::time::Duration::from_secs(10));
        let (client_ch, vault_ch) = IpcChannel::pair().unwrap();
        let client = VaultDecryptClient::new(client_ch)
            .unwrap()
            .with_deadline(std::time::Duration::from_millis(50));
        tokio::spawn(Arc::clone(&client).process_incoming());
        let asked = tokio::task::spawn_blocking(move || {
            let got = vault_ch.recv().is_ok();
            // Silent from now on, the pipe kept open.
            (got, vault_ch)
        });
        let got = tokio::time::timeout(
            crate::test_support::WAIT_LIMIT,
            materialise_identity_seed(Some(&client), sealed_for(ASSET_A), ASSET_A),
        )
        .await
        .expect("the deadline answers");
        assert_eq!(
            got.unwrap_err(),
            gone(SecretKind::IdentityKey, "vault did not answer in time")
        );
        let (read, _vault_ch) = asked.await.unwrap();
        assert!(read, "the request reached the vault");
        assert!(
            client
                .pending_requests
                .lock()
                .await
                .as_ref()
                .is_some_and(HashMap::is_empty),
            "the waiting request is forgotten"
        );
    }

    /// Battle: a wedged vault that never reads its pipe. A request larger
    /// than the pipe's buffer cannot be written; the decrypt still fails
    /// within its deadline, on a one-thread runtime that stays free (a
    /// blocking write on it would stop the deadline itself), and so does
    /// the next one queued behind it.
    #[test]
    fn battle_a_wedged_vault_pipe_never_blocks_the_runtime_past_the_deadline() {
        let (client_ch, vault_ch) = IpcChannel::pair().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let got = rt.block_on(async {
                let client = VaultDecryptClient::new(client_ch)
                    .unwrap()
                    .with_deadline(Duration::from_millis(100));
                let big = "A".repeat(200 * 1024);
                let first = client.decrypt(SecretKind::Bearer, &big).await;
                let second = client.decrypt(SecretKind::IdentityKey, "v1:AAAA").await;
                let forgotten = client
                    .pending_requests
                    .lock()
                    .await
                    .as_ref()
                    .is_some_and(HashMap::is_empty);
                (first.map(|_| ()), second.map(|_| ()), forgotten)
            });
            let _ = tx.send(got);
        });
        let (first, second, forgotten) = rx
            .recv_timeout(crate::test_support::WAIT_LIMIT)
            .expect("the decrypt answers within its deadline though the vault never reads");
        let late = "vault did not take the request in time";
        assert_eq!(first.unwrap_err(), gone(SecretKind::Bearer, late));
        assert_eq!(second.unwrap_err(), gone(SecretKind::IdentityKey, late));
        assert!(forgotten, "no request is left waiting");
        drop(vault_ch);
    }

    /// The send queue is bounded: past it a decrypt fails at once, and a
    /// writer that is gone fails the decrypt too, never hangs.
    #[tokio::test]
    async fn a_full_or_stopped_send_queue_fails_the_decrypt_at_once() {
        let (client_ch, vault_ch) = IpcChannel::pair().unwrap();
        let pipe = Arc::new(AsyncIpcChannel::new(client_ch).unwrap());
        let with = |writer| {
            VaultDecryptClient::with_writer(Arc::clone(&pipe), writer)
                .with_deadline(Duration::from_millis(50))
        };
        let (full_tx, _full_rx) = std::sync::mpsc::sync_channel(0);
        let client = with(full_tx);
        assert_eq!(
            client
                .decrypt(SecretKind::Bearer, "v1:AAAA")
                .await
                .map(|_| ())
                .unwrap_err(),
            gone(SecretKind::Bearer, "vault send queue full")
        );
        let (gone_tx, gone_rx) = std::sync::mpsc::sync_channel(1);
        drop(gone_rx);
        let client = with(gone_tx);
        assert_eq!(
            client
                .decrypt(SecretKind::Bearer, "v1:AAAA")
                .await
                .map(|_| ())
                .unwrap_err(),
            gone(SecretKind::Bearer, "vault send error: writer stopped")
        );
        // A writer that takes the request and drops it unanswered.
        let (drop_tx, drop_rx) = std::sync::mpsc::sync_channel(1);
        let client = with(drop_tx);
        let dropper = std::thread::spawn(move || drop(drop_rx.recv()));
        assert_eq!(
            client
                .decrypt(SecretKind::Bearer, "v1:AAAA")
                .await
                .map(|_| ())
                .unwrap_err(),
            gone(SecretKind::Bearer, "vault send error: writer stopped")
        );
        dropper.join().unwrap();
        assert!(
            client
                .pending_requests
                .lock()
                .await
                .as_ref()
                .is_some_and(HashMap::is_empty)
        );
        assert_eq!(VAULT_SEND_QUEUE, 64);
        drop(vault_ch);
    }

    /// Battle: the vault's answer lands after the deadline answered the
    /// open. The late answer finds no request waiting and is dropped; the
    /// next decrypt gets its own answer, never the stale one.
    #[tokio::test]
    async fn battle_an_answer_after_the_deadline_never_reaches_a_later_open() {
        let (client_ch, vault_ch) = IpcChannel::pair().unwrap();
        let client = VaultDecryptClient::new(client_ch)
            .unwrap()
            .with_deadline(std::time::Duration::from_millis(50));
        tokio::spawn(Arc::clone(&client).process_incoming());
        let (timed_out_tx, timed_out_rx) = std::sync::mpsc::channel::<()>();
        let vault = std::thread::spawn(move || {
            let answer = |m: Message, pt: &str| {
                if let Message::VaultDecrypt { request_id, .. } = m {
                    let _ = vault_ch.send(&Message::VaultDecryptResponse {
                        request_id,
                        plaintext: Some(SensitiveString::new(
                            shared::mcp_secret::label(SecretKind::Bearer, ASSET_A, pt)
                                .unwrap()
                                .to_string(),
                        )),
                        error: None,
                    });
                }
            };
            let first = vault_ch.recv().unwrap();
            // Answer only once the open has given up on it.
            timed_out_rx.recv().unwrap();
            answer(first, "stale-secret");
            answer(vault_ch.recv().unwrap(), "fresh-secret");
            vault_ch
        });
        let limit = crate::test_support::WAIT_LIMIT;
        let sealed = sealed_for(ASSET_A);
        let first = tokio::time::timeout(
            limit,
            materialise_upstream_bearer(Some(&client), sealed.clone(), ASSET_A),
        )
        .await
        .unwrap();
        assert_eq!(
            first.unwrap_err(),
            gone(SecretKind::Bearer, "vault did not answer in time")
        );
        timed_out_tx.send(()).unwrap();
        let client = client.with_deadline(limit);
        let second = tokio::time::timeout(
            limit,
            materialise_upstream_bearer(Some(&client), sealed, ASSET_A),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(second.as_deref().map(|b| b.as_str()), Some("fresh-secret"));
        let _vault_ch = tokio::task::spawn_blocking(move || vault.join().unwrap())
            .await
            .unwrap();
    }

    /// A message on the vault pipe that is no decrypt answer is skipped:
    /// the client keeps reading and the open gets the answer behind it.
    #[tokio::test]
    async fn a_stray_message_on_the_vault_pipe_is_skipped() {
        let (client_ch, vault_ch) = IpcChannel::pair().unwrap();
        let limit = crate::test_support::WAIT_LIMIT;
        let client = VaultDecryptClient::new(client_ch)
            .unwrap()
            .with_deadline(limit);
        tokio::spawn(Arc::clone(&client).process_incoming());
        let vault = std::thread::spawn(move || {
            let Message::VaultDecrypt { request_id, .. } = vault_ch.recv().unwrap() else {
                panic!("a decrypt request");
            };
            vault_ch
                .send(&Message::Control(shared::messages::ControlMessage::Ping {
                    seq: 7,
                }))
                .unwrap();
            vault_ch
                .send(&Message::VaultDecryptResponse {
                    request_id,
                    plaintext: Some(SensitiveString::new(
                        shared::mcp_secret::label(SecretKind::Bearer, ASSET_A, "the-bearer")
                            .unwrap()
                            .to_string(),
                    )),
                    error: None,
                })
                .unwrap();
            vault_ch
        });
        let got = tokio::time::timeout(
            limit,
            materialise_upstream_bearer(Some(&client), sealed_for(ASSET_A), ASSET_A),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(got.as_deref().map(|b| b.as_str()), Some("the-bearer"));
        let _vault_ch = tokio::task::spawn_blocking(move || vault.join().unwrap())
            .await
            .unwrap();
    }

    /// Invariant: the vault's answer is only awaited under the deadline,
    /// and only the vault's seal words make a forgery (source scan).
    #[test]
    fn every_vault_answer_is_awaited_under_the_deadline() {
        let src = include_str!("vault.rs");
        let prod = &src[..src.find("#[cfg(test)]\nmod tests").unwrap()];
        assert!(prod.contains("tokio::time::timeout_at(deadline_at, rx)"));
        assert!(prod.contains("tokio::time::timeout_at(deadline_at, written)"));
        // The pipe is written on the writer thread only, never on a
        // runtime thread.
        assert_eq!(prod.matches(".send(&msg)").count(), 1);
        assert!(prod.contains("pipe.send(&msg)"));
        assert!(!prod.contains("rx.await") && !prod.contains("rx\n            .await"));
        // The forgery reason is given in the arm the seal words guard, and
        // nowhere else.
        assert_eq!(prod.matches("reason: VAULT_REFUSED_SEAL").count(), 1);
        assert_eq!(prod.matches("is_seal_refusal(&e)").count(), 1);
        let arm = prod.find("if is_seal_refusal(&e) =>").unwrap();
        let reason = prod.find("reason: VAULT_REFUSED_SEAL").unwrap();
        assert!(arm < reason && reason - arm < 400);
        assert_eq!(VAULT_SEAL_ERROR, "crypto error: decryption failed");
    }

    proptest::proptest! {
        /// Property: whatever the vault answers, only an error starting
        /// with its seal words is a forgery; a forgery's sentence never
        /// carries the vault's words, any other error's always does, and
        /// an answer with a plaintext and no error opens.
        #[test]
        fn only_the_seal_words_make_a_forgery(
            prefix in proptest::sample::select(vec![
                "", "crypto error: decryption failed", "crypto error: ", "unauthorized: ", "unknown key version ",
            ]),
            tail in "[ -~]{0,40}",
            plaintext in proptest::option::of("[a-z]{1,8}"),
            with_error in proptest::bool::ANY,
        ) {
            let error = format!("{prefix}{tail}");
            let outcome = DecryptOutcome {
                plaintext: plaintext.clone().map(SensitiveString::new),
                error: with_error.then(|| error.clone()),
            };
            let got = read_answer(SecretKind::IdentityKey, outcome);
            match (with_error, plaintext) {
                (false, Some(p)) => {
                    let opened = got.unwrap();
                    proptest::prop_assert_eq!(opened.expose_secret(), p.as_str());
                }
                (false, None) => proptest::prop_assert_eq!(
                    got.map(|_| ()).unwrap_err(),
                    SecretError::Failed("unexpected vault decrypt response".into())
                ),
                (true, _) => {
                    let err = got.map(|_| ()).unwrap_err();
                    let forgery = error.starts_with(VAULT_SEAL_ERROR);
                    match &err {
                        SecretError::Refused(r) => {
                            proptest::prop_assert!(forgery);
                            proptest::prop_assert_eq!(r.reason, VAULT_REFUSED_SEAL);
                            proptest::prop_assert_eq!(r.message.as_str(), SECRET_SEAL_REFUSED);
                        }
                        SecretError::VaultError(r) => {
                            proptest::prop_assert!(!forgery);
                            proptest::prop_assert_eq!(r.reason, VAULT_ERROR);
                            proptest::prop_assert_eq!(&r.message, &format!("vault decrypt error: {error}"));
                        }
                        other => proptest::prop_assert!(false, "{other:?}"),
                    }
                }
            }
        }
    }

    /// Invariant: the seal words are the vault's own (its source is read,
    /// never changed here): a reworded vault error would silently turn a
    /// forgery into a `vault_error`, so it fails here first.
    #[test]
    fn the_seal_words_are_the_vaults_own() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../vauban-vault/src");
        let read = |f: &str| std::fs::read_to_string(root.join(f)).unwrap();
        let (keyring, crypto) = (read("keyring.rs"), read("crypto.rs"));
        assert!(keyring.contains("#[error(\"crypto error: {0}\")]"));
        assert!(crypto.contains("#[error(\"decryption failed (wrong key or tampered data)\")]"));
    }

    /// Invariant: what the vault opens is seen by `open` alone, which gives
    /// it back only behind the label check; no other file of the proxy asks
    /// the vault for anything (source scan of the production part).
    #[test]
    fn nothing_the_vault_opens_comes_out_without_the_label_check() {
        let src = include_str!("vault.rs");
        let prod = &src[..src.find("#[cfg(test)]\nmod tests").unwrap()];
        assert_eq!(prod.matches("Message::VaultDecrypt {").count(), 1);
        assert_eq!(prod.matches(".decrypt(").count(), 1, "only `open` decrypts");
        let open = &prod[prod.find("async fn open(").unwrap()..];
        let open = &open[..open.find("\n    }\n").unwrap()];
        let asked = open
            .find("self.decrypt(secret, ciphertext).await?")
            .unwrap();
        let checked = open
            .find("let own = labelled(secret, opened.expose_secret(), asset_id)?;")
            .unwrap();
        let out = open
            .find("Ok(zeroize::Zeroizing::new(own.to_string()))")
            .unwrap();
        assert!(asked < checked && checked < out);
        assert_eq!(prod.matches("expose_secret()").count(), 1);
        // The label is read in this crate for that check only.
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_str().unwrap().to_string();
            if name == "vault.rs" || name == "test_support.rs" || name.ends_with("_tests.rs") {
                continue;
            }
            let body = std::fs::read_to_string(&path).unwrap();
            for word in ["Message::VaultDecrypt", "unlabel(", "vault::labelled("] {
                assert!(!body.contains(word), "{name}: {word}");
            }
        }
    }
}
