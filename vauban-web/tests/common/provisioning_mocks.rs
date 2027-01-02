//! Stand-ins for vauban-vault, vauban-proxy-ssh and vauban-proxy-rdp,
//! for the tests that store credentials and pin identities.
//!
//! Only the provisioning test app has them ([`super::TestApp::spawn_provisioning`]).
//! The other apps keep `vault_client: None`: tests of theirs check what
//! happens without a vault.
//!
//! Each stand-in is on the other end of the real IPC pipe: the clients
//! under test are the production ones.

use std::collections::HashMap;
use std::os::unix::io::RawFd;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard};

use base64::Engine as _;
use shared::ipc::IpcChannel;
use shared::messages::{AuditEventType, Message, RdpOpenFailure, SensitiveString, SshOpenFailure};

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

static VAULT_DOWN: AtomicBool = AtomicBool::new(false);
static VAULT_SERIAL: AtomicU64 = AtomicU64::new(1);

/// What each host presents: `host -> (key or SPKI, fingerprint)`.
static PRESENTED: LazyLock<Mutex<HashMap<String, (String, String)>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// What the two proxies received.
static PROXY_LOG: Mutex<Vec<Message>> = Mutex::new(Vec::new());

/// An SSH user name whose key the mock target refuses.
pub const REFUSED_SSH_USER: &str = "refused";

/// A host whose name starts like this is slow to present its identity.
pub const SLOW_HOST_PREFIX: &str = "slow-";

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

/// The vault answers every request with an error while this is held.
pub struct VaultOutage(());

impl VaultOutage {
    pub fn start() -> Self {
        VAULT_DOWN.store(true, Ordering::SeqCst);
        Self(())
    }
}

impl Drop for VaultOutage {
    fn drop(&mut self) {
        VAULT_DOWN.store(false, Ordering::SeqCst);
    }
}

/// The secret of an asset in `envelope`, without the label that says whose it
/// is and what it is for. `None` when it has none.
pub fn open_secret(envelope: &str) -> Option<String> {
    let text = open_envelope(envelope)?;
    let labelled = text.strip_prefix(shared::asset_secret::LABEL_MAGIC)?;
    labelled.splitn(4, ':').nth(3).map(str::to_string)
}

/// The envelope the mock vault would open, or `None` if it did not
/// make it.
pub fn open_envelope(envelope: &str) -> Option<String> {
    let sealed = B64.decode(envelope.strip_prefix("v1:")?).ok()?;
    let clear: Vec<u8> = sealed.iter().map(|b| b ^ 0x5a).collect();
    let text = String::from_utf8(clear).ok()?;
    let mut parts = text.splitn(3, '|');
    let (Some("mock"), Some(_serial), Some(plaintext)) = (parts.next(), parts.next(), parts.next())
    else {
        return None;
    };
    Some(plaintext.to_string())
}

/// Two seals of one value differ, as with a random nonce.
fn seal(plaintext: &str) -> String {
    let serial = VAULT_SERIAL.fetch_add(1, Ordering::SeqCst);
    let clear = format!("mock|{serial}|{plaintext}");
    let sealed: Vec<u8> = clear.bytes().map(|b| b ^ 0x5a).collect();
    format!("v1:{}", B64.encode(sealed))
}

/// Create a client on a runtime of its own and run its pump there, on a
/// thread. A client registers its pipe with the runtime it is created
/// on: on the runtime of the first test, it would hear nothing once
/// that test ends.
fn client_with_pump<C, F>(
    name: &str,
    web: IpcChannel,
    create: impl FnOnce(RawFd, RawFd) -> std::io::Result<Arc<C>>,
    run: impl FnOnce(Arc<C>) -> F,
) -> Arc<C>
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("mock pump runtime");
    let client = {
        let _on_this_runtime = runtime.enter();
        create(web.read_fd(), web.write_fd()).expect("mock IPC client")
    };
    std::mem::forget(web);
    let pumped = run(Arc::clone(&client));
    std::thread::Builder::new()
        .name(name.to_string())
        .spawn(move || runtime.block_on(pumped))
        .expect("spawn mock pump thread");
    client
}

/// Answer the messages of one client, on a thread.
fn serve(
    name: &str,
    channel: IpcChannel,
    mut answer: impl FnMut(Message) -> Option<Message> + Send + 'static,
) {
    let channel = Arc::new(channel);
    let sending = Arc::new(Mutex::new(()));
    std::thread::Builder::new()
        .name(name.to_string())
        .spawn(move || {
            while let Ok(message) = channel.recv() {
                let slow = matches!(&message,
                    Message::SshFetchHostKey { asset_host, .. }
                    | Message::RdpFetchServerCert { asset_host, .. }
                        if asset_host.starts_with(SLOW_HOST_PREFIX));
                let Some(reply) = answer(message) else {
                    continue;
                };
                if slow {
                    // The others are answered meanwhile.
                    let (channel, sending) = (Arc::clone(&channel), Arc::clone(&sending));
                    std::thread::spawn(move || {
                        std::thread::sleep(std::time::Duration::from_millis(500));
                        let _one_at_a_time = lock(&sending);
                        let _ = channel.send(&reply);
                    });
                    continue;
                }
                let _one_at_a_time = lock(&sending);
                if channel.send(&reply).is_err() {
                    break;
                }
            }
        })
        .expect("spawn mock service thread");
}

/// What the audit service received: the event, its author, its details.
static AUDIT_LOG: Mutex<Vec<(AuditEventType, Option<String>, serde_json::Value)>> =
    Mutex::new(Vec::new());

/// The events of `event_type` written by `user`, in order. Ordinary
/// events are sent without waiting: `count` says how many to wait for.
pub async fn audit_events(
    event_type: AuditEventType,
    user: &str,
    count: usize,
) -> Vec<serde_json::Value> {
    let mut found = Vec::new();
    for _ in 0..200 {
        found = lock(&AUDIT_LOG)
            .iter()
            .filter(|(t, u, _)| *t == event_type && u.as_deref() == Some(user))
            .map(|(_, _, details)| details.clone())
            .collect();
        if found.len() >= count {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    found
}

pub fn spawn_audit() -> Arc<vauban_web::ipc::AuditClient> {
    let (web, audit) = IpcChannel::pair().expect("audit mock ipc pair");
    let client = client_with_pump(
        "mock-audit-pump",
        web,
        vauban_web::ipc::AuditClient::new,
        |client| async move {
            let _ = client.process_incoming().await;
        },
    );
    serve("mock-audit", audit, |message| match message {
        Message::AuditEvent {
            timestamp,
            event_type,
            user_id,
            details,
            ..
        } => {
            let details = serde_json::from_str(&details).unwrap_or(serde_json::Value::Null);
            lock(&AUDIT_LOG).push((event_type, user_id, details));
            Some(Message::AuditAck { timestamp })
        }
        _ => None,
    });
    client
}

pub fn spawn_vault() -> Arc<vauban_web::ipc::VaultCryptoClient> {
    let (web, vault) = IpcChannel::pair().expect("vault mock ipc pair");
    let client = client_with_pump(
        "mock-vault-pump",
        web,
        vauban_web::ipc::VaultCryptoClient::new,
        |client| async move {
            let _ = client.process_incoming().await;
        },
    );
    serve("mock-vault", vault, |message| {
        let down = VAULT_DOWN.load(Ordering::SeqCst);
        match message {
            Message::VaultEncrypt {
                request_id,
                plaintext,
                ..
            } => Some(Message::VaultEncryptResponse {
                request_id,
                ciphertext: (!down).then(|| seal(plaintext.as_str())),
                error: down.then(|| "mock outage".to_string()),
            }),
            Message::VaultDecrypt {
                request_id,
                ciphertext,
                ..
            } => {
                let clear = open_envelope(&ciphertext).filter(|_| !down);
                Some(Message::VaultDecryptResponse {
                    request_id,
                    error: clear.is_none().then(|| "mock refusal".to_string()),
                    plaintext: clear.map(SensitiveString::new),
                })
            }
            _ => None,
        }
    });
    client
}

/// A synthetic identity: a key (or SPKI) and its fingerprint, both
/// shaped as the real ones and distinct for each `seed`.
pub fn identity(seed: &str) -> (String, String) {
    use sha3::{Digest, Sha3_256};
    let digest = Sha3_256::digest(seed.as_bytes());
    (
        format!(
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI{}",
            hex::encode(digest)
        ),
        format!("SHA256:{}", B64.encode(digest).trim_end_matches('=')),
    )
}

/// What `host` presents from now on. Returns the fingerprint.
pub fn present(host: &str, seed: &str) -> String {
    let presented = identity(seed);
    let fingerprint = presented.1.clone();
    lock(&PRESENTED).insert(host.to_string(), presented);
    fingerprint
}

/// How many messages about `host` the proxies received.
pub fn proxy_contacts(host: &str) -> usize {
    lock(&PROXY_LOG)
        .iter()
        .filter(|message| {
            matches!(message,
                Message::SshFetchHostKey { asset_host, .. }
                | Message::SshTestKeyAuth { asset_host, .. }
                | Message::RdpFetchServerCert { asset_host, .. } if asset_host == host)
        })
        .count()
}

pub fn spawn_proxy_ssh() -> Arc<vauban_web::ipc::ProxySshClient> {
    let (web, proxy) = IpcChannel::pair().expect("ssh mock ipc pair");
    let client = client_with_pump(
        "mock-ssh-target-pump",
        web,
        vauban_web::ipc::ProxySshClient::new,
        |client| async move {
            let _ = client.process_incoming().await;
        },
    );
    serve("mock-ssh-target", proxy, |message| {
        lock(&PROXY_LOG).push(message.clone());
        match message {
            Message::SshFetchHostKey {
                request_id,
                asset_host,
                ..
            } => {
                let presented = lock(&PRESENTED).get(&asset_host).cloned();
                Some(Message::SshHostKeyResult {
                    request_id,
                    success: presented.is_some(),
                    error: presented
                        .is_none()
                        .then(|| SshOpenFailure::ConnectionFailed.as_str().to_string()),
                    host_key: presented.as_ref().map(|p| p.0.clone()),
                    key_fingerprint: presented.map(|p| p.1),
                })
            }
            Message::SshTestKeyAuth {
                request_id,
                asset_host,
                username,
                private_key_ciphertext,
                expected_host_key,
                ..
            } => {
                let presented = lock(&PRESENTED).get(&asset_host).cloned();
                let failure = match presented {
                    None => Some(SshOpenFailure::ConnectionFailed),
                    Some((key, _)) if Some(&key) != expected_host_key.as_ref() => {
                        Some(SshOpenFailure::HostKeyMismatch)
                    }
                    Some(_) if open_envelope(&private_key_ciphertext).is_none() => {
                        Some(SshOpenFailure::CredentialsUnavailable)
                    }
                    Some(_) if username == REFUSED_SSH_USER => {
                        Some(SshOpenFailure::AuthenticationFailed)
                    }
                    Some(_) => None,
                };
                Some(Message::SshTestKeyAuthResult {
                    request_id,
                    success: failure.is_none(),
                    error: failure.map(|f| f.as_str().to_string()),
                })
            }
            _ => None,
        }
    });
    client
}

pub fn spawn_proxy_rdp() -> Arc<vauban_web::ipc::ProxyRdpClient> {
    let (web, proxy) = IpcChannel::pair().expect("rdp mock ipc pair");
    let client = client_with_pump(
        "mock-rdp-target-pump",
        web,
        vauban_web::ipc::ProxyRdpClient::new,
        |client| async move {
            let _ = client.process_incoming().await;
        },
    );
    serve("mock-rdp-target", proxy, |message| {
        lock(&PROXY_LOG).push(message.clone());
        match message {
            Message::RdpFetchServerCert {
                request_id,
                asset_host,
                ..
            } => {
                let presented = lock(&PRESENTED).get(&asset_host).cloned();
                Some(Message::RdpServerCertResult {
                    request_id,
                    success: presented.is_some(),
                    error: presented
                        .is_none()
                        .then(|| RdpOpenFailure::ConnectionFailed.as_str().to_string()),
                    server_spki: presented
                        .as_ref()
                        .and_then(|p| p.0.split(' ').nth(1).map(str::to_string)),
                    cert_fingerprint: presented.map(|p| p.1),
                })
            }
            _ => None,
        }
    });
    client
}

/// The asset API, called with one key.
#[derive(Clone)]
pub struct AssetApi {
    app: &'static super::TestApp,
    pub key: String,
    pub key_uuid: uuid::Uuid,
    /// `users.uuid` of the owner, as the audit log names it.
    pub owner: String,
}

impl AssetApi {
    /// A new key of `owner_id` with these scopes.
    pub async fn with_key(
        app: &'static super::TestApp,
        conn: &mut diesel_async::AsyncPgConnection,
        owner: &crate::fixtures::TestUser,
        scope: vauban_web::models::api_key::ApiKeyScope,
    ) -> Self {
        let (key_uuid, key) =
            crate::fixtures::create_real_api_key(conn, owner.user.id, &[scope], None).await;
        Self {
            app,
            key,
            key_uuid,
            owner: owner.user.uuid.to_string(),
        }
    }

    pub async fn call(
        &self,
        method: axum::http::Method,
        path: &str,
        body: Option<serde_json::Value>,
    ) -> (u16, serde_json::Value) {
        let mut request = self
            .app
            .server
            .method(method, &format!("/api/v1/assets/manage{path}"))
            .add_header(
                axum::http::header::AUTHORIZATION,
                self.app.api_key_header(&self.key),
            );
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.await;
        let text = response.text();
        (
            response.status_code().as_u16(),
            serde_json::from_str(&text).unwrap_or(serde_json::Value::String(text)),
        )
    }

    pub async fn create(&self, body: serde_json::Value) -> (u16, serde_json::Value) {
        self.call(axum::http::Method::POST, "", Some(body)).await
    }

    /// Create an asset that must be accepted: its UUID.
    pub async fn created(&self, body: serde_json::Value) -> String {
        let (status, answer) = self.create(body).await;
        assert_eq!(status, 200, "{answer}");
        answer["uuid"].as_str().expect("uuid").to_string()
    }

    pub async fn get(&self, path: &str) -> (u16, serde_json::Value) {
        self.call(axum::http::Method::GET, path, None).await
    }

    pub async fn put(&self, id: &str, body: serde_json::Value) -> (u16, serde_json::Value) {
        self.call(axum::http::Method::PUT, &format!("/{id}"), Some(body))
            .await
    }

    pub async fn post(&self, path: &str) -> (u16, serde_json::Value) {
        self.call(axum::http::Method::POST, path, None).await
    }
}
