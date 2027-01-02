//! The socket to the target, asked of the supervisor.
//!
//! The proxy runs in a sandbox: it cannot connect a socket. For an SFTP
//! connection it sends a `TcpConnectRequest` for itself, with the
//! session token vauban-access minted at the resolution. The supervisor
//! checks the token, connects, and passes the socket back.
//!
//! The main loop is the only reader of the supervisor pipe. It hands
//! the outcome of a request to whoever waits for it here, by session
//! identifier. There is no fallback: without a socket from the
//! supervisor the opening fails.

use std::collections::HashMap;
use std::os::fd::OwnedFd;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use shared::messages::{Message, Service, SftpMandateResolution};
use tokio::sync::{mpsc, oneshot};

/// How long the supervisor may take to hand the socket over. Its own
/// connect timeout is ten seconds.
pub const BROKER_TIMEOUT: Duration = Duration::from_secs(15);

/// Requests waiting at once. A request beyond it is refused.
pub const MAX_WAITING: usize = 256;

type Outcome = Result<OwnedFd, String>;

/// Sends connect requests to the supervisor and matches their answers.
pub struct BrokerClient {
    /// Messages for the supervisor pipe; the main loop writes them.
    to_supervisor: mpsc::UnboundedSender<Message>,
    waiting: Mutex<HashMap<String, oneshot::Sender<Outcome>>>,
    next_request_id: AtomicU64,
    timeout: Duration,
}

impl BrokerClient {
    pub fn new(to_supervisor: mpsc::UnboundedSender<Message>) -> Self {
        Self::with_timeout(to_supervisor, BROKER_TIMEOUT)
    }

    pub fn with_timeout(to_supervisor: mpsc::UnboundedSender<Message>, timeout: Duration) -> Self {
        Self {
            to_supervisor,
            waiting: Mutex::new(HashMap::new()),
            next_request_id: AtomicU64::new(shared::ipc::random_first_id()),
            timeout,
        }
    }

    fn waiting(&self) -> std::sync::MutexGuard<'_, HashMap<String, oneshot::Sender<Outcome>>> {
        self.waiting.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Ask the supervisor for the socket to the target of `resolution`
    /// and wait for it.
    pub async fn connect(&self, resolution: &SftpMandateResolution) -> Outcome {
        let session_id = resolution.session_id.clone();
        let (reply, outcome) = oneshot::channel();
        {
            let mut waiting = self.waiting();
            if waiting.len() >= MAX_WAITING {
                return Err("too many connect requests waiting".to_string());
            }
            if waiting.contains_key(&session_id) {
                return Err("a connect request is already waiting for this session".to_string());
            }
            waiting.insert(session_id.clone(), reply);
        }
        let request = Message::TcpConnectRequest {
            request_id: self.next_request_id.fetch_add(1, Ordering::SeqCst),
            session_id: session_id.clone(),
            host: resolution.asset_host.clone(),
            port: resolution.asset_port,
            // The proxy asks for itself: the supervisor hands the socket
            // to the service the token was minted for.
            target_service: Service::ProxySsh,
            session_token: resolution.session_token.clone(),
        };
        if self.to_supervisor.send(request).is_err() {
            self.waiting().remove(&session_id);
            return Err("supervisor channel closed".to_string());
        }
        match tokio::time::timeout(self.timeout, outcome).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Err("connect request dropped".to_string()),
            Err(_) => {
                self.waiting().remove(&session_id);
                Err("timeout waiting for the brokered socket".to_string())
            }
        }
    }

    /// True when a request of this session waits for its answer.
    pub fn is_waiting(&self, session_id: &str) -> bool {
        self.waiting().contains_key(session_id)
    }

    /// Hand the answer of the supervisor to the waiting request. `Err`
    /// gives the outcome back when nobody waits for it (the main loop
    /// then treats it as it does for a terminal).
    pub fn deliver(&self, session_id: &str, outcome: Outcome) -> Result<(), Outcome> {
        match self.waiting().remove(session_id) {
            Some(reply) => {
                // A waiter that timed out in between drops the socket.
                let _ = reply.send(outcome);
                Ok(())
            }
            None => Err(outcome),
        }
    }

    /// Requests waiting.
    pub fn waiting_count(&self) -> usize {
        self.waiting().len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn resolution(session: &str) -> SftpMandateResolution {
        SftpMandateResolution {
            mandate_uuid: "m".into(),
            session_id: session.into(),
            user_uuid: "u".into(),
            asset_uuid: "a".into(),
            asset_host: "192.0.2.20".into(),
            asset_port: 22,
            username: "deploy".into(),
            auth_type: "password".into(),
            password_ciphertext: None,
            private_key_ciphertext: None,
            passphrase_ciphertext: None,
            expected_host_key: None,
            session_token: vec![9, 9, 9],
            connection_deadline: None,
        }
    }

    fn a_socket() -> OwnedFd {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        OwnedFd::from(listener)
    }

    fn client(timeout: Duration) -> (Arc<BrokerClient>, mpsc::UnboundedReceiver<Message>) {
        let (tx, rx) = mpsc::unbounded_channel();
        (Arc::new(BrokerClient::with_timeout(tx, timeout)), rx)
    }

    #[tokio::test]
    async fn request_names_the_proxy_itself_and_carries_the_token() {
        let (broker, mut rx) = client(Duration::from_secs(5));
        let waiter = {
            let broker = Arc::clone(&broker);
            tokio::spawn(async move { broker.connect(&resolution("s1")).await })
        };
        let Some(Message::TcpConnectRequest {
            session_id,
            host,
            port,
            target_service,
            session_token,
            ..
        }) = rx.recv().await
        else {
            panic!("expected a TcpConnectRequest");
        };
        assert_eq!(session_id, "s1");
        assert_eq!((host.as_str(), port), ("192.0.2.20", 22));
        assert_eq!(target_service, Service::ProxySsh);
        assert_eq!(session_token, [9, 9, 9]);
        assert!(broker.is_waiting("s1"));

        assert!(broker.deliver("s1", Ok(a_socket())).is_ok());
        assert!(waiter.await.unwrap().is_ok());
        assert_eq!(broker.waiting_count(), 0);
    }

    #[tokio::test]
    async fn refusal_of_the_supervisor_fails_the_request_at_once() {
        let (broker, mut rx) = client(Duration::from_secs(30));
        let waiter = {
            let broker = Arc::clone(&broker);
            tokio::spawn(async move { broker.connect(&resolution("s1")).await })
        };
        rx.recv().await.unwrap();
        assert!(broker.deliver("s1", Err("Access denied".into())).is_ok());
        assert_eq!(waiter.await.unwrap().unwrap_err(), "Access denied");
    }

    #[tokio::test]
    async fn no_answer_is_a_failure_not_a_local_connect() {
        let (broker, mut rx) = client(Duration::from_millis(50));
        let outcome = broker.connect(&resolution("s1")).await;
        assert_eq!(
            outcome.unwrap_err(),
            "timeout waiting for the brokered socket"
        );
        assert_eq!(broker.waiting_count(), 0, "the waiter is forgotten");
        assert!(rx.recv().await.is_some(), "the request was sent");
        // And this file has no way to connect by itself.
        let src = include_str!("broker.rs");
        let prod = src.split("#[cfg(test)]").next().unwrap();
        for forbidden in ["TcpStream", "connect(addr", "socket("] {
            assert!(!prod.contains(forbidden), "`{forbidden}` in broker.rs");
        }
    }

    #[tokio::test]
    async fn an_answer_nobody_waits_for_is_given_back() {
        let (broker, _rx) = client(Duration::from_secs(5));
        // A terminal session: its socket is not for this client.
        let given_back = broker.deliver("terminal-session", Ok(a_socket()));
        assert!(matches!(given_back, Err(Ok(_))));
    }

    #[tokio::test]
    async fn answers_reach_their_own_session() {
        let (broker, mut rx) = client(Duration::from_secs(5));
        let mut waiters = Vec::new();
        for n in 0..8 {
            let broker = Arc::clone(&broker);
            waiters.push(tokio::spawn(async move {
                broker.connect(&resolution(&format!("s{n}"))).await
            }));
        }
        for _ in 0..8 {
            rx.recv().await.unwrap();
        }
        // Answered in reverse; the odd ones refused.
        for n in (0..8).rev() {
            let outcome = if n % 2 == 0 {
                Ok(a_socket())
            } else {
                Err(format!("no {n}"))
            };
            assert!(broker.deliver(&format!("s{n}"), outcome).is_ok());
        }
        for (n, waiter) in waiters.into_iter().enumerate() {
            let outcome = waiter.await.unwrap();
            if n % 2 == 0 {
                assert!(outcome.is_ok(), "s{n}");
            } else {
                assert_eq!(outcome.unwrap_err(), format!("no {n}"));
            }
        }
    }

    #[tokio::test]
    async fn a_second_request_for_a_waiting_session_is_refused() {
        let (broker, mut rx) = client(Duration::from_secs(5));
        let first = {
            let broker = Arc::clone(&broker);
            tokio::spawn(async move { broker.connect(&resolution("s1")).await })
        };
        rx.recv().await.unwrap();
        assert!(broker.connect(&resolution("s1")).await.is_err());
        assert!(broker.is_waiting("s1"), "the first request still waits");
        broker.deliver("s1", Ok(a_socket())).unwrap();
        assert!(first.await.unwrap().is_ok());
    }

    #[tokio::test]
    async fn closed_supervisor_channel_fails_the_request() {
        let (tx, rx) = mpsc::unbounded_channel();
        drop(rx);
        let broker = BrokerClient::new(tx);
        assert_eq!(
            broker.connect(&resolution("s1")).await.unwrap_err(),
            "supervisor channel closed"
        );
        assert_eq!(broker.waiting_count(), 0);
    }
}
