//! Production backend of the SFTP listener.
//!
//! Wires [`vauban_proxy_ssh::sftp::server::Backend`] to the rest of the
//! appliance:
//!
//! | Need | Asked of |
//! |---|---|
//! | resolve a mandate, recheck the rule | vauban-access, over the `AccessGuard` pipe |
//! | socket to the target | the supervisor (`TcpConnectRequest`, token checked there) |
//! | journal file | the supervisor (recording lease) |
//! | credential of the target | vauban-vault, decrypt-only |
//! | session reports | vauban-web |
//! | seal of the journal | vauban-audit |
//!
//! Nothing here connects a socket or opens a path.

use std::net::IpAddr;
use std::os::fd::OwnedFd;
use std::sync::Arc;

use shared::access_guard::{AccessGuard, PROTOCOL_SFTP};
use shared::asset_secret::SecretUse;
use shared::messages::{Message, SftpMandateResolution};
use tokio::sync::{mpsc, oneshot};
use tracing::warn;
use vauban_proxy_ssh::session::{
    AuthenticatedConnect, DirectFallback, SshCredential, connect_authenticated,
};
use vauban_proxy_ssh::sftp::broker::BrokerClient;
use vauban_proxy_ssh::sftp::journal::Sink;
use vauban_proxy_ssh::sftp::server::{Backend, NotAuthenticated, TargetHandle};

use crate::session_manager::{RecordingLeaseClient, RecordingLeaseReq};
use crate::vault::VaultDecryptClient;

/// The backend of the running proxy.
pub struct SupervisorBackend {
    pub access: Arc<AccessGuard>,
    pub broker: Arc<BrokerClient>,
    pub leases: RecordingLeaseClient,
    pub vault: Option<Arc<VaultDecryptClient>>,
    pub web_tx: mpsc::Sender<Message>,
    pub audit_tx: Option<mpsc::Sender<Message>>,
}

impl SupervisorBackend {
    /// The credential of the target, decrypted by the vault moments
    /// before it is used. Dropped (and zeroized) with the returned
    /// value, after the authentication.
    async fn credential(
        &self,
        resolution: &SftpMandateResolution,
    ) -> Result<SshCredential, String> {
        let vault = self
            .vault
            .as_ref()
            .ok_or_else(|| "vault client not available".to_string())?;
        let asset = resolution.asset_uuid.as_str();
        if resolution.auth_type == "ssh_key" {
            let key = resolution
                .private_key_ciphertext
                .as_deref()
                .ok_or_else(|| "missing private key ciphertext".to_string())?;
            let key_pem = vault.open(SecretUse::SshPrivateKey, asset, key).await?;
            let passphrase = match resolution.passphrase_ciphertext.as_deref() {
                Some(ct) => Some(vault.open(SecretUse::SshPassphrase, asset, ct).await?),
                None => None,
            };
            Ok(SshCredential::PrivateKey {
                key_pem,
                passphrase,
            })
        } else {
            let password = resolution
                .password_ciphertext
                .as_deref()
                .ok_or_else(|| "missing password ciphertext".to_string())?;
            Ok(SshCredential::Password(
                vault.open(SecretUse::SshPassword, asset, password).await?,
            ))
        }
    }
}

#[async_trait::async_trait]
impl Backend for SupervisorBackend {
    async fn resolve(&self, secret_hash: [u8; 32], peer: IpAddr) -> Option<SftpMandateResolution> {
        self.access
            .resolve_sftp_mandate(secret_hash, &peer.to_string())
            .await
    }

    async fn broker_connect(&self, resolution: &SftpMandateResolution) -> Result<OwnedFd, String> {
        self.broker.connect(resolution).await
    }

    async fn lease_journal(
        &self,
        session_id: &str,
        relative_path: &str,
    ) -> Result<Box<dyn Sink>, String> {
        let (reply, leased) = oneshot::channel();
        self.leases
            .tx
            .send(RecordingLeaseReq {
                session_id: session_id.to_string(),
                relative_path: relative_path.to_string(),
                reply,
            })
            .await
            .map_err(|_| "recording lease channel closed".to_string())?;
        let file = leased
            .await
            .map_err(|_| "recording lease dropped".to_string())??;
        Ok(Box::new(file))
    }

    async fn authenticate(
        &self,
        resolution: &SftpMandateResolution,
        socket: OwnedFd,
    ) -> Result<TargetHandle, NotAuthenticated> {
        // After the socket arrived, not before: the clear credential
        // lives for the time of the authentication.
        let credential = self.credential(resolution).await?;
        connect_authenticated(AuthenticatedConnect {
            session_id: &resolution.session_id,
            host: &resolution.asset_host,
            port: resolution.asset_port,
            username: &resolution.username,
            credential: &credential,
            expected_host_key: resolution.expected_host_key.clone(),
            preconnected_fd: Some(socket),
            // Never a local connect on this path.
            direct_fallback: DirectFallback::Refused,
        })
        .await
        .map_err(NotAuthenticated::from)
    }

    async fn still_authorized(&self, user_uuid: &str, asset_uuid: &str) -> bool {
        self.access
            .authorize_protocol(user_uuid, asset_uuid, PROTOCOL_SFTP)
            .await
            .is_granted()
    }

    fn report(&self, message: Message) {
        // Reports are few and must not be lost: wait for room.
        let tx = self.web_tx.clone();
        tokio::spawn(async move {
            if tx.send(message).await.is_err() {
                warn!("sftp: report to vauban-web not sent (channel closed)");
            }
        });
    }

    fn recording_end(&self, message: Message) {
        let Some(tx) = self.audit_tx.clone() else {
            warn!("sftp: no audit channel; a journal has no meta.json, or a refusal no line");
            return;
        };
        tokio::spawn(async move {
            if tx.send(message).await.is_err() {
                warn!("sftp: seal or refusal not sent to vauban-audit (channel closed)");
            }
        });
    }
}
