//! IPC client for the SQL proxy (`vauban-proxy-db`).
//!
//! The web tier tells the proxy the address a new mandate was issued
//! to, that a mandate is revoked, and that a SQL connection must
//! close. None of these carries a secret or a hash.
//!
//! It also relays the test of a route an administrator asks from the
//! page of an asset: the authorization vauban-access wrote for it
//! goes to the proxy as it came, and a code comes back.
//!
//! The service is unavailable until it says it is ready. Before that,
//! nothing is announced: a mandate whose address the listener does not
//! know opens nothing, and the caller revokes it rather than show its
//! secret.

use crate::error::{AppError, AppResult};
use crate::ipc::correlated::{CorrelatedIpcCore, CorrelatedIpcErrorExt};
use shared::messages::{DbChannelResolution, Message};
use std::collections::HashMap;
use std::io;
use std::os::unix::io::RawFd;
use std::sync::Arc;
use std::sync::Mutex as StdMutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::sync::oneshot;

/// How long the outcome of a route test is waited for. The proxy
/// bounds the test itself at 30 seconds.
pub const PROBE_WAIT: Duration = Duration::from_secs(40);

/// The web end of the pipe to the SQL proxy.
pub struct ProxyDbClient {
    core: CorrelatedIpcCore,
    /// Whether the proxy said its listener is up and synchronized.
    /// False at creation.
    ready: AtomicBool,
    /// Route tests whose outcome is awaited.
    pending_probes: StdMutex<HashMap<u64, oneshot::Sender<Option<String>>>>,
}

impl ProxyDbClient {
    /// Build from the pipe ends the supervisor hands over. The service
    /// starts unavailable.
    pub fn new(read_fd: RawFd, write_fd: RawFd) -> io::Result<Arc<Self>> {
        Ok(Arc::new(Self {
            core: CorrelatedIpcCore::from_fds(read_fd, write_fd)?,
            ready: AtomicBool::new(false),
            pending_probes: StdMutex::new(HashMap::new()),
        }))
    }

    /// Read the pipe until it closes. One reader for the pipe: this
    /// task.
    ///
    /// What the proxy says about its own state is applied here.
    /// Everything else it reports (a transport opened, a transport
    /// ended) is handed to `on_event`, which has the application state
    /// this client does not hold. When the pipe ends, for whatever
    /// reason, the service is unavailable again.
    pub async fn process_incoming<F, Fut>(&self, on_event: F) -> AppResult<()>
    where
        F: Fn(Message) -> Fut,
        Fut: std::future::Future<Output = ()>,
    {
        let result = self
            .core
            .process_loop(|message| async {
                if let Some(other) = self.apply(message) {
                    on_event(other).await;
                }
            })
            .await
            .map_err(|e| e.into_app_ipc());
        self.set_ready(false);
        result
    }

    /// Apply what the proxy says that this client holds the state of:
    /// its readiness, and the outcome of a route test someone waits
    /// for. Anything else is given back.
    fn apply(&self, message: Message) -> Option<Message> {
        match message {
            Message::DbProxyReady { ready } => {
                tracing::info!(ready, "SQL proxy reported its state");
                self.set_ready(ready);
                None
            }
            Message::DbProbeResult { request_id, code } => {
                crate::ipc::correlated::deliver_or_warn(
                    &self.pending_probes,
                    request_id,
                    code,
                    "proxy_db",
                );
                None
            }
            other => Some(other),
        }
    }

    /// Read the pipe with a blocking receive, on a thread of its own.
    /// For a pump that must outlive the runtime that created the
    /// client; what the proxy reports beyond its own state is dropped.
    pub fn process_incoming_blocking_on(&self, rt: &tokio::runtime::Runtime) -> AppResult<()> {
        self.core
            .process_blocking_on(rt, |message| {
                let _ = self.apply(message);
                async {}
            })
            .map_err(|e| e.into_app_ipc())
    }

    /// Record what the proxy says about itself. Called when it reports
    /// that its listener is up, and again with `false` when the pipe
    /// to it ends.
    pub fn set_ready(&self, ready: bool) {
        self.ready.store(ready, Ordering::SeqCst);
    }

    /// Whether a mandate issued now could be used.
    pub fn is_ready(&self) -> bool {
        self.ready.load(Ordering::SeqCst)
    }

    /// Tell the proxy the address a new mandate was issued to: until
    /// the opening window ends, that address may reach the listener.
    ///
    /// Refused while the proxy is not ready.
    pub fn announce_mandate(
        &self,
        mandate_uuid: &str,
        ip: &str,
        window_ends_at: i64,
    ) -> AppResult<()> {
        if !self.is_ready() {
            return Err(AppError::Ipc("the SQL proxy is not ready".to_string()));
        }
        self.core
            .send_fire_and_forget(&Message::DbMandateAnnounce {
                mandate_uuid: mandate_uuid.to_string(),
                ip: ip.to_string(),
                window_ends_at,
            })
            .map_err(|e| e.into_app_ipc())
    }

    /// A mandate is revoked: the proxy forgets its address and closes
    /// every transport it opened, with their SQL connections.
    ///
    /// Sent whatever the proxy said about its state: a revocation that
    /// reaches a proxy still starting is not lost, and one that does
    /// not is caught by the list the proxy reads at boot.
    pub fn revoke_mandate(&self, mandate_uuid: &str) -> AppResult<()> {
        self.core
            .send_fire_and_forget(&Message::DbMandateRevoke {
                mandate_uuid: mandate_uuid.to_string(),
            })
            .map_err(|e| e.into_app_ipc())
    }

    /// Test the route of an asset: the proxy opens it as a SQL
    /// connection would, signs in and closes. `resolution` is the
    /// authorization vauban-access wrote for this test.
    ///
    /// `Ok(None)` when the role signed in; `Ok(Some(code))` with the
    /// stable code of what refused. Refused while the proxy is not
    /// ready.
    pub async fn probe(&self, resolution: DbChannelResolution) -> AppResult<Option<String>> {
        if !self.is_ready() {
            return Err(AppError::Ipc("the SQL proxy is not ready".to_string()));
        }
        let request_id = self.core.alloc_id();
        let message = Message::DbProbe {
            request_id,
            resolution: Box::new(resolution),
        };
        self.core
            .request(&self.pending_probes, request_id, &message, Some(PROBE_WAIT))
            .await
            .map_err(|e| e.into_app_ipc())
    }

    /// Close one SQL connection. The tunnel that carries it stays
    /// open. Sent whatever the proxy said about its state.
    pub fn close_session(&self, session_id: &str) -> AppResult<()> {
        self.core
            .send_fire_and_forget(&Message::DbSessionClose {
                session_id: session_id.to_string(),
            })
            .map_err(|e| e.into_app_ipc())
    }
}

/// Whether the SQL service can take a new mandate: the proxy exists
/// and said it is ready.
pub fn is_available(proxy: Option<&Arc<ProxyDbClient>>) -> bool {
    proxy.is_some_and(|p| p.is_ready())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;
    use shared::ipc::IpcChannel;

    fn pair() -> (Arc<ProxyDbClient>, IpcChannel) {
        let (web_side, proxy_side) = IpcChannel::pair().expect("ipc pair");
        let (read_fd, write_fd) = (web_side.read_fd(), web_side.write_fd());
        std::mem::forget(web_side);
        (
            ProxyDbClient::new(read_fd, write_fd).expect("client"),
            proxy_side,
        )
    }

    #[tokio::test]
    async fn service_is_unavailable_until_the_proxy_says_ready() {
        assert!(!is_available(None));
        let (client, _proxy) = pair();
        assert!(!client.is_ready());
        assert!(!is_available(Some(&client)));
        client.set_ready(true);
        assert!(is_available(Some(&client)));
        client.set_ready(false);
        assert!(!is_available(Some(&client)));
    }

    /// The proxy says "ready", then reports transports, then goes
    /// away: the state follows, the reports reach the handler, and the
    /// end of the pipe makes the service unavailable.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_pump_applies_readiness_and_forwards_the_reports() {
        use shared::messages::DbCloseCause;
        use std::sync::Mutex;

        let (client, proxy) = pair();
        let seen: Arc<Mutex<Vec<Message>>> = Arc::new(Mutex::new(Vec::new()));
        let pump = {
            let client = Arc::clone(&client);
            let seen = Arc::clone(&seen);
            tokio::spawn(async move {
                client
                    .process_incoming(|message| {
                        let seen = Arc::clone(&seen);
                        async move {
                            seen.lock().unwrap().push(message);
                        }
                    })
                    .await
            })
        };
        let wait = |want: bool| {
            let client = Arc::clone(&client);
            async move {
                for _ in 0..200 {
                    if client.is_ready() == want {
                        return;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
                panic!("ready never became {want}");
            }
        };

        assert!(!client.is_ready());
        proxy.send(&Message::DbProxyReady { ready: true }).unwrap();
        wait(true).await;
        proxy
            .send(&Message::DbTransportOpened {
                transport_id: "t-1".into(),
                mandate_uuid: "m-1".into(),
            })
            .unwrap();
        proxy
            .send(&Message::DbTransportClosed {
                transport_id: "t-1".into(),
                mandate_uuid: "m-1".into(),
                cause: DbCloseCause::Idle,
            })
            .unwrap();
        // The proxy stops taking connections.
        proxy.send(&Message::DbProxyReady { ready: false }).unwrap();
        wait(false).await;
        proxy.send(&Message::DbProxyReady { ready: true }).unwrap();
        wait(true).await;

        // The pipe ends: unavailable, whatever was said last.
        drop(proxy);
        assert!(pump.await.unwrap().is_err());
        assert!(!client.is_ready());

        let seen = seen.lock().unwrap();
        assert!(matches!(
            seen.as_slice(),
            [
                Message::DbTransportOpened { .. },
                Message::DbTransportClosed {
                    cause: DbCloseCause::Idle,
                    ..
                }
            ]
        ));
    }

    #[tokio::test]
    async fn nothing_is_announced_while_the_proxy_is_not_ready() {
        let (client, proxy) = pair();
        assert!(
            client
                .announce_mandate("m-1", "192.0.2.10", 1_800_000_000)
                .is_err()
        );
        client.set_ready(true);
        client
            .announce_mandate("m-2", "192.0.2.10", 1_800_000_000)
            .expect("announce");
        // The first thing the proxy reads is the second announcement:
        // the refused one was never written.
        match proxy.recv().expect("recv") {
            Message::DbMandateAnnounce {
                mandate_uuid,
                ip,
                window_ends_at,
            } => {
                assert_eq!(mandate_uuid, "m-2");
                assert_eq!(ip, "192.0.2.10");
                assert_eq!(window_ends_at, 1_800_000_000);
            }
            other => panic!("unexpected message: {other:?}"),
        }
    }

    #[tokio::test]
    async fn a_revocation_and_a_close_are_sent_whatever_the_state() {
        let (client, proxy) = pair();
        client.revoke_mandate("m-3").expect("revoke");
        assert!(matches!(
            proxy.recv().expect("recv"),
            Message::DbMandateRevoke { mandate_uuid } if mandate_uuid == "m-3"
        ));
        client.close_session("s-1").expect("close");
        assert!(matches!(
            proxy.recv().expect("recv"),
            Message::DbSessionClose { session_id } if session_id == "s-1"
        ));
    }
}
