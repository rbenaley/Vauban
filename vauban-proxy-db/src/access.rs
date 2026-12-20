//! Requests of the SQL proxy to vauban-access.
//!
//! Four verbs, the only ones vauban-access accepts from this pipe
//! besides the recheck: read the addresses of the live mandates,
//! resolve the secret a client presented into a transport, authorize
//! one SQL connection on a transport, and record that a transport
//! ended.
//!
//! Every answer is matched to its request by an identifier. An answer
//! that comes late, twice, or for a request nobody waits for is
//! dropped. A request that gets no answer in time reads as a refusal:
//! the listener fails closed.

use std::collections::HashMap;
use std::net::IpAddr;
use std::os::fd::RawFd;
use std::sync::Mutex;
use std::time::Duration;

use shared::correlated_ipc::{CorrelatedIpcCore, CorrelatedIpcError};
use shared::messages::{
    AccessRequest, AccessResponse, DbChannelResolution, DbCloseCause, DbMandateAddress,
    DbTransportResolution, Message,
};
use tokio::sync::oneshot;
use tracing::{debug, warn};

/// How long an answer of vauban-access is waited for. A client is
/// waiting behind a resolution, inside the authentication deadline of
/// the listener.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// The pipe to vauban-access.
pub struct AccessClient {
    core: CorrelatedIpcCore,
    pending: Mutex<HashMap<u64, oneshot::Sender<AccessResponse>>>,
    timeout: Duration,
}

impl AccessClient {
    /// Build from the pipe ends the supervisor hands over. Must be
    /// called before the sandbox is entered: the read end is switched
    /// to non-blocking here.
    pub fn from_fds(read_fd: RawFd, write_fd: RawFd) -> std::io::Result<Self> {
        Ok(Self {
            core: CorrelatedIpcCore::from_fds(read_fd, write_fd)?,
            pending: Mutex::new(HashMap::new()),
            timeout: REQUEST_TIMEOUT,
        })
    }

    /// As [`AccessClient::from_fds`], with another deadline (tests).
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Requests waiting for an answer.
    pub fn pending(&self) -> usize {
        self.pending.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// Read the pipe until it closes, handing each answer to the
    /// request that waits for it. One reader for the pipe: this task.
    pub async fn run(&self) -> Result<(), CorrelatedIpcError> {
        self.core
            .process_loop(|message| async move {
                match message {
                    Message::AccessResponse {
                        request_id,
                        response,
                    } => {
                        if !CorrelatedIpcCore::deliver(&self.pending, request_id, response) {
                            // Late, duplicated, or never asked: dropped.
                            debug!(request_id, "access answer without a waiter; dropped");
                        }
                    }
                    _ => warn!("unexpected message from vauban-access; dropped"),
                }
            })
            .await
    }

    async fn request(&self, request: AccessRequest) -> Result<AccessResponse, CorrelatedIpcError> {
        let request_id = self.core.alloc_id();
        self.core
            .request(
                &self.pending,
                request_id,
                &Message::AccessRequest {
                    request_id,
                    request,
                },
                Some(self.timeout),
            )
            .await
    }

    /// The addresses of the mandates whose opening window is running.
    /// `None` when vauban-access did not answer: the caller must not
    /// take an empty list for the truth.
    pub async fn list_addresses(&self) -> Option<Vec<DbMandateAddress>> {
        match self.request(AccessRequest::ListDbMandateAddresses).await {
            Ok(AccessResponse::DbMandateAddresses { entries }) => Some(entries),
            Ok(_) => {
                warn!("unexpected answer to ListDbMandateAddresses");
                None
            }
            Err(e) => {
                warn!(error = %e, "ListDbMandateAddresses failed");
                None
            }
        }
    }

    /// Turn the hash a client presented into a transport. `None` for
    /// every refusal and for every failure: the listener is not told
    /// why, and does not tell.
    pub async fn resolve_transport(
        &self,
        secret_hash: [u8; 32],
        peer: IpAddr,
    ) -> Option<DbTransportResolution> {
        match self
            .request(AccessRequest::ResolveDbTransport {
                secret_hash,
                peer_ip: shared::db_mandate::canonical_ip(peer).to_string(),
            })
            .await
        {
            Ok(AccessResponse::DbTransportResolved(resolution)) => Some(*resolution),
            Ok(_) => None,
            Err(e) => {
                warn!(error = %e, "ResolveDbTransport failed");
                None
            }
        }
    }

    /// Authorize one SQL connection on a transport. `None` for every
    /// refusal and for every failure. An answer whose fields disagree
    /// with its route is a refusal: nothing is completed from a
    /// default.
    pub async fn authorize_channel(&self, transport_id: &str) -> Option<DbChannelResolution> {
        match self
            .request(AccessRequest::AuthorizeDbChannel {
                transport_id: transport_id.to_string(),
            })
            .await
        {
            Ok(AccessResponse::DbChannelAuthorized(resolution)) if resolution.is_consistent() => {
                Some(*resolution)
            }
            Ok(AccessResponse::DbChannelAuthorized(_)) => {
                warn!("channel authorization inconsistent with its route; refused");
                None
            }
            Ok(_) => None,
            Err(e) => {
                warn!(error = %e, "AuthorizeDbChannel failed");
                None
            }
        }
    }

    /// Authorize the socket of a cancel request about the live
    /// connection `session_id`. `None` for every refusal and for every
    /// failure. The answer must be for that very session and agree
    /// with its route, or it is a refusal.
    pub async fn authorize_cancel(
        &self,
        transport_id: &str,
        session_id: &str,
    ) -> Option<DbChannelResolution> {
        match self
            .request(AccessRequest::AuthorizeDbCancel {
                transport_id: transport_id.to_string(),
                session_id: session_id.to_string(),
            })
            .await
        {
            Ok(AccessResponse::DbChannelAuthorized(resolution))
                if resolution.is_consistent() && resolution.session_id == session_id =>
            {
                Some(*resolution)
            }
            Ok(AccessResponse::DbChannelAuthorized(_)) => {
                warn!("cancel authorization for another session or route; refused");
                None
            }
            Ok(_) => None,
            Err(e) => {
                warn!(error = %e, "AuthorizeDbCancel failed");
                None
            }
        }
    }

    /// Say that this instance has just started and holds nothing:
    /// vauban-access closes every transport still open, which only a
    /// previous instance can have held. `None` when no answer came:
    /// the caller must not go on as if the table were clean.
    pub async fn close_orphan_transports(&self) -> Option<u32> {
        match self.request(AccessRequest::CloseOrphanDbTransports).await {
            Ok(AccessResponse::DbOrphanTransportsClosed { closed }) => Some(closed),
            Ok(_) => {
                warn!("unexpected answer to CloseOrphanDbTransports");
                None
            }
            Err(e) => {
                warn!(error = %e, "CloseOrphanDbTransports failed");
                None
            }
        }
    }

    /// Record that a transport ended. `true` when vauban-access wrote
    /// the closure now; `false` when it was closed already, unknown,
    /// or when no answer came.
    pub async fn close_transport(&self, transport_id: &str, cause: DbCloseCause) -> bool {
        match self
            .request(AccessRequest::CloseDbTransport {
                transport_id: transport_id.to_string(),
                cause,
            })
            .await
        {
            Ok(AccessResponse::DbTransportClosed { closed }) => closed,
            Ok(_) => false,
            Err(e) => {
                warn!(error = %e, transport_id, "CloseDbTransport failed");
                false
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use shared::ipc::IpcChannel;
    use shared::messages::DbRouteMode;
    use std::sync::Arc;

    /// The proxy end as an [`AccessClient`], and the other end as the
    /// raw channel a test drives in place of vauban-access.
    fn pair() -> (Arc<AccessClient>, IpcChannel) {
        let (proxy_side, access_side) = IpcChannel::pair().expect("ipc pair");
        let (read_fd, write_fd) = (proxy_side.read_fd(), proxy_side.write_fd());
        std::mem::forget(proxy_side);
        let client = Arc::new(
            AccessClient::from_fds(read_fd, write_fd)
                .expect("client")
                .with_timeout(Duration::from_millis(400)),
        );
        let reader = Arc::clone(&client);
        tokio::spawn(async move {
            let _ = reader.run().await;
        });
        (client, access_side)
    }

    /// Read one request on the access side, off the async runtime.
    async fn next_request(access: Arc<IpcChannel>) -> (u64, AccessRequest) {
        tokio::task::spawn_blocking(move || match access.recv().expect("request") {
            Message::AccessRequest {
                request_id,
                request,
            } => (request_id, request),
            other => panic!("unexpected {other:?}"),
        })
        .await
        .unwrap()
    }

    fn transport(id: &str) -> DbTransportResolution {
        DbTransportResolution {
            mandate_uuid: "m-1".into(),
            transport_id: id.into(),
            user_uuid: "u-1".into(),
            asset_uuid: "a-1".into(),
            protocol: "postgres".into(),
            transport_deadline: None,
        }
    }

    fn channel(consistent: bool) -> DbChannelResolution {
        DbChannelResolution {
            mandate_uuid: "m-1".into(),
            transport_id: "t-1".into(),
            session_id: "s-1".into(),
            user_uuid: "u-1".into(),
            asset_uuid: "a-1".into(),
            protocol: "postgres".into(),
            route_mode: DbRouteMode::DirectTls,
            route_revision: 1,
            broker_host: "db01.contoso.com".into(),
            broker_port: 5432,
            sql_host: "db01.contoso.com".into(),
            // A direct route whose two endpoints differ is not one.
            sql_port: if consistent { 5432 } else { 5433 },
            tls_server_name: Some("db01.contoso.com".into()),
            tls_ca_pem: None,
            tls_cert_pin: None,
            sql_role: "app".into(),
            sql_database: None,
            sql_password_ciphertext: Some("v1:c".into()),
            gateway: None,
            session_token: vec![1, 2, 3],
            session_deadline: None,
        }
    }

    /// One real round trip per verb, through the pipe.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn each_verb_makes_a_round_trip_and_names_no_more_than_it_needs() {
        let (client, access) = pair();
        let access = Arc::new(access);

        // Address list.
        let ask = {
            let client = Arc::clone(&client);
            tokio::spawn(async move { client.list_addresses().await })
        };
        let (id, request) = next_request(Arc::clone(&access)).await;
        assert!(matches!(request, AccessRequest::ListDbMandateAddresses));
        access
            .send(&Message::AccessResponse {
                request_id: id,
                response: AccessResponse::DbMandateAddresses {
                    entries: vec![DbMandateAddress {
                        mandate_uuid: "m-1".into(),
                        ip: "192.0.2.10".into(),
                        window_ends_at: 1_800_000_000,
                    }],
                },
            })
            .unwrap();
        assert_eq!(ask.await.unwrap().expect("list").len(), 1);

        // Resolution: the hash and the canonical peer address.
        let ask = {
            let client = Arc::clone(&client);
            tokio::spawn(async move {
                client
                    .resolve_transport([7; 32], "::ffff:192.0.2.10".parse().unwrap())
                    .await
            })
        };
        let (id, request) = next_request(Arc::clone(&access)).await;
        match request {
            AccessRequest::ResolveDbTransport {
                secret_hash,
                peer_ip,
            } => {
                assert_eq!(secret_hash, [7; 32]);
                assert_eq!(peer_ip, "192.0.2.10", "the mapped form is not sent");
            }
            other => panic!("unexpected {other:?}"),
        }
        access
            .send(&Message::AccessResponse {
                request_id: id,
                response: AccessResponse::DbTransportResolved(Box::new(transport("t-1"))),
            })
            .unwrap();
        assert_eq!(ask.await.unwrap().expect("transport").transport_id, "t-1");

        // Channel: the transport and nothing else.
        let ask = {
            let client = Arc::clone(&client);
            tokio::spawn(async move { client.authorize_channel("t-1").await })
        };
        let (id, request) = next_request(Arc::clone(&access)).await;
        assert!(
            matches!(request, AccessRequest::AuthorizeDbChannel { ref transport_id } if transport_id == "t-1")
        );
        access
            .send(&Message::AccessResponse {
                request_id: id,
                response: AccessResponse::DbChannelAuthorized(Box::new(channel(true))),
            })
            .unwrap();
        assert_eq!(ask.await.unwrap().expect("channel").session_id, "s-1");

        // Closure.
        let ask = {
            let client = Arc::clone(&client);
            tokio::spawn(async move { client.close_transport("t-1", DbCloseCause::Idle).await })
        };
        let (id, request) = next_request(Arc::clone(&access)).await;
        assert!(matches!(
            request,
            AccessRequest::CloseDbTransport {
                ref transport_id,
                cause: DbCloseCause::Idle
            } if transport_id == "t-1"
        ));
        access
            .send(&Message::AccessResponse {
                request_id: id,
                response: AccessResponse::DbTransportClosed { closed: true },
            })
            .unwrap();
        assert!(ask.await.unwrap());
        assert_eq!(client.pending(), 0);
    }

    /// Two requests in flight, answered in the other order: each
    /// caller gets its own answer.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn answers_out_of_order_reach_their_own_request() {
        let (client, access) = pair();
        let access = Arc::new(access);
        let first = {
            let client = Arc::clone(&client);
            tokio::spawn(async move {
                client
                    .resolve_transport([1; 32], "192.0.2.10".parse().unwrap())
                    .await
            })
        };
        let (first_id, _) = next_request(Arc::clone(&access)).await;
        let second = {
            let client = Arc::clone(&client);
            tokio::spawn(async move {
                client
                    .resolve_transport([2; 32], "192.0.2.10".parse().unwrap())
                    .await
            })
        };
        let (second_id, _) = next_request(Arc::clone(&access)).await;
        assert_ne!(first_id, second_id);
        for (id, transport_id) in [(second_id, "t-second"), (first_id, "t-first")] {
            access
                .send(&Message::AccessResponse {
                    request_id: id,
                    response: AccessResponse::DbTransportResolved(Box::new(transport(
                        transport_id,
                    ))),
                })
                .unwrap();
        }
        assert_eq!(first.await.unwrap().unwrap().transport_id, "t-first");
        assert_eq!(second.await.unwrap().unwrap().transport_id, "t-second");
    }

    /// A refusal, an answer of another kind, a channel inconsistent
    /// with its route, and silence all read the same: refused.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn attack_every_answer_but_the_expected_one_is_a_refusal() {
        let (client, access) = pair();
        let access = Arc::new(access);
        for response in [
            AccessResponse::DbTransportRefused,
            AccessResponse::DbChannelRefused,
            AccessResponse::Error("no".into()),
            AccessResponse::DbMandateRevoked { revoked: true },
        ] {
            let ask = {
                let client = Arc::clone(&client);
                tokio::spawn(async move {
                    client
                        .resolve_transport([3; 32], "192.0.2.10".parse().unwrap())
                        .await
                })
            };
            let (id, _) = next_request(Arc::clone(&access)).await;
            access
                .send(&Message::AccessResponse {
                    request_id: id,
                    response,
                })
                .unwrap();
            assert!(ask.await.unwrap().is_none());
        }

        // A channel whose fields disagree with its route.
        let ask = {
            let client = Arc::clone(&client);
            tokio::spawn(async move { client.authorize_channel("t-1").await })
        };
        let (id, _) = next_request(Arc::clone(&access)).await;
        access
            .send(&Message::AccessResponse {
                request_id: id,
                response: AccessResponse::DbChannelAuthorized(Box::new(channel(false))),
            })
            .unwrap();
        assert!(ask.await.unwrap().is_none());

        // Silence: refused at the deadline, and nothing is left waiting.
        let ask = {
            let client = Arc::clone(&client);
            tokio::spawn(async move { client.authorize_channel("t-2").await })
        };
        let (late_id, _) = next_request(Arc::clone(&access)).await;
        assert!(ask.await.unwrap().is_none());
        assert_eq!(client.pending(), 0);

        // The answer that comes after the deadline, an answer sent
        // twice and one nobody asked for are dropped; the pipe goes on.
        for id in [late_id, late_id, 999_999] {
            access
                .send(&Message::AccessResponse {
                    request_id: id,
                    response: AccessResponse::DbChannelAuthorized(Box::new(channel(true))),
                })
                .unwrap();
        }
        // One more round trip shows the pipe still works.
        let ask = {
            let client = Arc::clone(&client);
            tokio::spawn(async move { client.list_addresses().await })
        };
        let (id, _) = next_request(Arc::clone(&access)).await;
        access
            .send(&Message::AccessResponse {
                request_id: id,
                response: AccessResponse::DbMandateAddresses { entries: vec![] },
            })
            .unwrap();
        assert_eq!(ask.await.unwrap(), Some(Vec::new()));
        assert_eq!(client.pending(), 0);
    }

    /// An empty list and no answer are told apart: the listener must
    /// not take silence for "no mandate".
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_list_that_did_not_come_is_not_an_empty_list() {
        let (client, access) = pair();
        let access = Arc::new(access);
        let ask = {
            let client = Arc::clone(&client);
            tokio::spawn(async move { client.list_addresses().await })
        };
        let _ = next_request(Arc::clone(&access)).await;
        assert_eq!(ask.await.unwrap(), None);
    }
}
