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
use std::time::Duration;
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

/// Reason code of a secret whose plaintext header names this asset but
/// that the vault refuses to open (the sealed part was not sealed with
/// it: a forged header over another ciphertext fails the AES-GCM tag).
/// A forgery: a critical WORM line.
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

/// What an open reads when the vault refuses a secret's seal. The vault's
/// own words go to the log only.
pub const SECRET_SEAL_REFUSED: &str = "the vault cannot open the secret with this asset's key \
(forged or damaged secret, refused): enter the secret again";

/// What an open reads first when the vault cannot answer; the detail
/// (which way the pipe failed) follows.
pub const VAULT_UNAVAILABLE_SENTENCE: &str = shared::mcp_policy::OPEN_VAULT_UNAVAILABLE;

/// How the vault words a seal its key does not open: the AES-GCM tag
/// failed (a header rewritten over another ciphertext, a secret of the
/// other MCP domain), or the binding header names no asset or another
/// one (`vauban-vault/src/keyring.rs`, `decrypt_bound`; pinned against the
/// vault's source by a test here).
const VAULT_SEAL_ERRORS: [&str; 2] = [
    "crypto error: decryption failed",
    "binding refused: ciphertext is ",
];

/// The vault's `error` says the seal does not open (a forgery), not that
/// the vault could not try.
fn is_seal_refusal(error: &str) -> bool {
    VAULT_SEAL_ERRORS.iter().any(|p| error.starts_with(p))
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
    /// `missing`, `plaintext`, `not_sealed_for_asset`,
    /// `sealed_for_another_asset` (key-free header check),
    /// [`VAULT_REFUSED_SEAL`], [`VAULT_ERROR`] or [`VAULT_UNAVAILABLE`]
    /// (the vault's answer, or its silence).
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
    /// Refused by the header check or by the vault's seal check
    /// ([`VAULT_REFUSED_SEAL`]): a forged or stale secret, audited by the
    /// caller as a privilege escalation attempt.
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

/// What the vault's answer to one decrypt of `secret` means. The header
/// said this asset; when the vault, holding the key, says the seal does
/// not open, the caller audits a forgery (the vault's words stay out of
/// the sentence). Any other error of the vault is no forgery.
fn read_answer(secret: SecretKind, outcome: DecryptOutcome) -> Result<SecretString, SecretError> {
    match outcome {
        DecryptOutcome {
            plaintext: Some(pt),
            error: None,
        } => Ok(SecretString::from(pt.into_inner())),
        DecryptOutcome { error: Some(e), .. } if is_seal_refusal(&e) => {
            let kind = secret.as_str();
            warn!(kind, vault_error = %e, "vault refused a seal");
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

    /// Open a secret sealed for `asset_id` in one of the MCP domains. The
    /// only decrypt this client sends: it never names a shared domain.
    async fn decrypt_bound(
        &self,
        secret: SecretKind,
        asset_id: &str,
        ciphertext: &str,
    ) -> Result<SecretString, SecretError> {
        let domain = secret.domain();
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

        let msg = Message::VaultDecryptBound {
            request_id,
            domain: domain.to_string(),
            asset_id: asset_id.to_string(),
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
            warn!(request_id, domain, error = %e, "vault decrypt not sent");
            return Err(unavailable(&e));
        }
        debug!(request_id, domain, "VaultDecryptBound request sent");

        let outcome = match tokio::time::timeout_at(deadline_at, rx).await {
            Ok(Ok(outcome)) => outcome,
            Ok(Err(_)) => return Err(unavailable("vault response channel dropped")),
            Err(_elapsed) => {
                self.forget(request_id).await;
                warn!(request_id, domain, "vault did not answer a decrypt in time");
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
/// - Non-empty → must be vault ciphertext sealed for `asset_id` in
///   `mcp_credentials`; anything else is refused before the vault is asked
///   (fail-closed), then the vault checks the seal: its refusal is a
///   [`SecretError::Refused`] with [`VAULT_REFUSED_SEAL`].
pub async fn materialise_upstream_bearer(
    vault: Option<&Arc<VaultDecryptClient>>,
    credential_blob: Vec<u8>,
    asset_id: &str,
) -> Result<Option<UpstreamBearer>, SecretError> {
    let Some(ct) = sealed_for_asset(SecretKind::Bearer, &credential_blob, asset_id)? else {
        return Ok(None);
    };
    let vault = vault.ok_or_else(no_vault)?;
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
/// an asset, a key the vault refuses to open, or a vault that cannot
/// answer is refused.
pub async fn materialise_identity_seed(
    vault: Option<&Arc<VaultDecryptClient>>,
    key_blob: Vec<u8>,
    asset_id: &str,
) -> Result<zeroize::Zeroizing<String>, SecretError> {
    let ct = identity_key_for_asset(&key_blob, asset_id)?;
    let vault = vault.ok_or_else(no_vault)?;
    let seed = vault
        .decrypt_bound(SecretKind::IdentityKey, asset_id, &ct)
        .await?;
    Ok(zeroize::Zeroizing::new(seed.expose_secret().to_string()))
}

fn no_vault() -> SecretError {
    SecretError::Failed("vault client not available".into())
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
                    .unwrap_err()
                    .to_string(),
                why
            );
            assert_eq!(
                materialise_identity_seed(None, blob, ASSET_A)
                    .await
                    .unwrap_err()
                    .to_string(),
                why
            );
        }
        // An asset id the open could not bind refuses its own secret too.
        assert_eq!(
            materialise_upstream_bearer(None, other, "asset-b")
                .await
                .unwrap_err()
                .to_string(),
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
                    .unwrap_err()
                    .to_string(),
                why
            );
        }
    }

    #[tokio::test]
    async fn envelope_without_vault_refused() {
        let err = materialise_upstream_bearer(None, test_sealed_for(ASSET_A), ASSET_A)
            .await
            .expect_err("must need vault");
        assert_eq!(
            err,
            SecretError::Failed("vault client not available".into())
        );
    }

    /// The only decrypt the proxy sends: the bound verb, an MCP domain, the
    /// asset of the open. Never the shared credentials domain. The vault
    /// thread only records and answers; every check runs in the test body
    /// (an assert in the thread would stop the vault and hang the test).
    #[tokio::test]
    async fn decrypt_round_trip_names_the_mcp_domain_and_the_asset() {
        let (client_ch, vault_ch) = IpcChannel::pair().unwrap();
        let client = VaultDecryptClient::new(client_ch).unwrap();
        tokio::spawn(Arc::clone(&client).process_incoming());
        let sealed = test_sealed_for(ASSET_A);
        let expect_ct = String::from_utf8(sealed.clone()).unwrap();

        let vault_handle = tokio::task::spawn_blocking(move || {
            let answers = [
                Ok("upstream-bearer"),
                Ok("identity-seed"),
                Err("binding refused: ciphertext is sealed for another asset"),
            ];
            let mut seen = Vec::new();
            for answer in answers {
                let Ok(req) = vault_ch.recv() else { break };
                if let Message::VaultDecryptBound { request_id, .. } = &req {
                    let (plaintext, error) = match answer {
                        Ok(p) => (Some(SensitiveString::new(p.to_string())), None),
                        Err(e) => (None, Some(e.to_string())),
                    };
                    let _ = vault_ch.send(&Message::VaultDecryptResponse {
                        request_id: *request_id,
                        plaintext,
                        error,
                    });
                }
                seen.push(req);
            }
            seen
        });

        let run = async {
            let got = materialise_upstream_bearer(Some(&client), sealed.clone(), ASSET_A)
                .await
                .expect("decrypt ok");
            assert_eq!(got.as_deref().map(|b| b.as_str()), Some("upstream-bearer"));
            let seed = materialise_identity_seed(Some(&client), sealed.clone(), ASSET_A)
                .await
                .expect("decrypt ok");
            assert_eq!(seed.as_str(), "identity-seed");
            // The vault refuses: an audited refusal naming the vault's reason.
            assert_eq!(
                materialise_upstream_bearer(Some(&client), sealed, ASSET_A)
                    .await
                    .unwrap_err(),
                SecretError::Refused(SecretRefused {
                    secret: SecretKind::Bearer,
                    reason: "vault_refused_seal",
                    message: SECRET_SEAL_REFUSED.into(),
                })
            );
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), run)
            .await
            .expect("the vault answered every request");
        let seen = vault_handle.await.unwrap();
        let named: Vec<(String, String, String)> = seen
            .into_iter()
            .map(|m| match m {
                Message::VaultDecryptBound {
                    domain,
                    asset_id,
                    ciphertext,
                    ..
                } => (domain, asset_id, ciphertext),
                other => panic!("expected VaultDecryptBound, got {other:?}"),
            })
            .collect();
        let want = |d: &str| (d.to_string(), ASSET_A.to_string(), expect_ct.clone());
        assert_eq!(
            named,
            [
                want("mcp_credentials"),
                want("mcp_identity"),
                want("mcp_credentials")
            ]
        );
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
            let Ok(Message::VaultDecryptBound { request_id, .. }) = vault_ch.recv() else {
                return vault_ch;
            };
            let late = (1..=5).map(|id| (id, "another-server"));
            for (request_id, secret) in late.chain([(request_id, "own")]) {
                let _ = vault_ch.send(&Message::VaultDecryptResponse {
                    request_id,
                    plaintext: Some(SensitiveString::new(secret.to_string())),
                    error: None,
                });
            }
            vault_ch
        });
        let got = materialise_upstream_bearer(Some(&client), test_sealed_for(ASSET_A), ASSET_A)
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
        let sealed = test_sealed_for(ASSET_A);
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
        let sealed = test_sealed_for(ASSET_A);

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
            if let Ok(Message::VaultDecryptBound { request_id, .. }) = vault_ch.recv() {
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

    /// A test vault answering every bound decrypt with `error`.
    fn erring_vault(error: &'static str) -> Arc<VaultDecryptClient> {
        let (client_ch, vault_ch) = IpcChannel::pair().unwrap();
        let client = VaultDecryptClient::new(client_ch).unwrap();
        tokio::spawn(Arc::clone(&client).process_incoming());
        std::thread::spawn(move || {
            while let Ok(Message::VaultDecryptBound { request_id, .. }) = vault_ch.recv() {
                let _ = vault_ch.send(&Message::VaultDecryptResponse {
                    request_id,
                    plaintext: None,
                    error: Some(error.to_string()),
                });
            }
        });
        client
    }

    /// Only the vault's words for a seal its key does not open (the
    /// AES-GCM tag, a binding header of no asset or another asset) are a
    /// refused seal, audited as a forgery. Any other error (an unknown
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
            (
                "binding refused: ciphertext is sealed for another asset",
                true,
            ),
            (
                "binding refused: ciphertext is not sealed for an asset",
                true,
            ),
            ("unknown domain: 'mcp_credentials'", false),
            ("unauthorized: vault capability denied", false),
            ("unknown key version 9 for domain 'mcp_identity'", false),
            ("invalid ciphertext format: invalid base64: x", false),
            ("crypto error: invalid ciphertext (too short)", false),
            ("binding refused: asset id is not a canonical UUID", false),
            ("", false),
        ] {
            let vault = erring_vault(error);
            let got = tokio::time::timeout(
                limit,
                materialise_upstream_bearer(Some(&vault), test_sealed_for(ASSET_A), ASSET_A),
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
            materialise_identity_seed(Some(&client), test_sealed_for(ASSET_A), ASSET_A),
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
                let first = client
                    .decrypt_bound(SecretKind::Bearer, ASSET_A, &big)
                    .await;
                let second = client
                    .decrypt_bound(SecretKind::IdentityKey, ASSET_A, "v1:AAAA")
                    .await;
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
                .decrypt_bound(SecretKind::Bearer, ASSET_A, "v1:AAAA")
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
                .decrypt_bound(SecretKind::Bearer, ASSET_A, "v1:AAAA")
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
                .decrypt_bound(SecretKind::Bearer, ASSET_A, "v1:AAAA")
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
                if let Message::VaultDecryptBound { request_id, .. } = m {
                    let _ = vault_ch.send(&Message::VaultDecryptResponse {
                        request_id,
                        plaintext: Some(SensitiveString::new(pt.to_string())),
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
        let sealed = test_sealed_for(ASSET_A);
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
            let Message::VaultDecryptBound { request_id, .. } = vault_ch.recv().unwrap() else {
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
                    plaintext: Some(SensitiveString::new("the-bearer".to_string())),
                    error: None,
                })
                .unwrap();
            vault_ch
        });
        let got = tokio::time::timeout(
            limit,
            materialise_upstream_bearer(Some(&client), test_sealed_for(ASSET_A), ASSET_A),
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
        assert_eq!(
            VAULT_SEAL_ERRORS,
            [
                "crypto error: decryption failed",
                "binding refused: ciphertext is "
            ]
        );
    }

    proptest::proptest! {
        /// Property: whatever the vault answers, only an error starting
        /// with its seal words is a forgery; a forgery's sentence never
        /// carries the vault's words, any other error's always does, and
        /// an answer with a plaintext and no error opens.
        #[test]
        fn only_the_seal_words_make_a_forgery(
            prefix in proptest::sample::select(vec![
                "", "crypto error: decryption failed", "binding refused: ciphertext is ",
                "crypto error: ", "binding refused: ", "unauthorized: ", "unknown key version ",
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
                    let forgery = VAULT_SEAL_ERRORS.iter().any(|w| error.starts_with(w));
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
        assert!(keyring.contains("#[error(\"binding refused: {0}\")]"));
        for refused in [
            "\"ciphertext is not sealed for an asset\"",
            "\"ciphertext is sealed for another asset\"",
        ] {
            assert!(keyring.contains(refused), "{refused}");
        }
        assert!(keyring.contains("\"asset id is not a canonical UUID\""));
        assert!(!is_seal_refusal(
            "binding refused: asset id is not a canonical UUID"
        ));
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
