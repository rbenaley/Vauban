//! What the sshd of the SQL listener accepts and refuses, with a real
//! SSH client on a real socket and a double in place of vauban-access
//! and vauban-web.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use russh::Disconnect;
use russh::keys::{Algorithm, PrivateKey, PrivateKeyWithHashAlg};
use shared::db_mandate::{format_secret, hash_secret};
use shared::messages::{DbCloseCause, DbMandateAddress, DbTransportResolution, Message};
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tokio::sync::Notify;
use vauban_proxy_db::listener::{Backend, Listener, SSH_SERVER_ID, Settings};

fn fresh_key() -> PrivateKey {
    PrivateKey::random(
        &mut russh::keys::ssh_key::rand_core::UnwrapErr(getrandom::SysRng),
        Algorithm::Ed25519,
    )
    .expect("Ed25519 key generation")
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

static SEQ: AtomicUsize = AtomicUsize::new(0);

/// A fresh, well-formed mandate secret.
fn new_secret() -> String {
    let n = SEQ.fetch_add(1, Ordering::SeqCst) as u64;
    let mut random = [0u8; 32];
    random[..8].copy_from_slice(&n.to_be_bytes());
    random[8..16].copy_from_slice(&(unix_now() as u64).to_be_bytes());
    getrandom::fill(&mut random[16..]).unwrap();
    format_secret(&random)
}

/// What vauban-access would answer for one secret.
#[derive(Clone)]
struct Issued {
    mandate_uuid: String,
    deadline: Option<i64>,
}

/// Stands for vauban-access and vauban-web. Records what it is asked.
#[derive(Default)]
struct Double {
    issued: Mutex<HashMap<[u8; 32], Issued>>,
    /// (hash, peer) of every resolution asked.
    resolutions: Mutex<Vec<([u8; 32], IpAddr)>>,
    /// (transport, cause) of every closure recorded.
    closures: Mutex<Vec<(String, DbCloseCause)>>,
    reports: Mutex<Vec<Message>>,
    /// What the audit log was told.
    audited: Mutex<Vec<Message>>,
    /// Channel authorizations asked.
    authorizations: AtomicUsize,
    next_transport: AtomicUsize,
    /// When set, a resolution waits here before it answers.
    hold: Mutex<Option<Arc<Notify>>>,
    /// Signalled when a resolution starts waiting.
    held: Notify,
}

impl Double {
    /// Issue a mandate: returns its secret.
    fn issue(&self, mandate_uuid: &str) -> String {
        self.issue_with_deadline(mandate_uuid, None)
    }

    fn issue_with_deadline(&self, mandate_uuid: &str, deadline: Option<i64>) -> String {
        let secret = new_secret();
        let hash = hash_secret(&secret).unwrap().to_bytes();
        self.issued.lock().unwrap().insert(
            hash,
            Issued {
                mandate_uuid: mandate_uuid.to_string(),
                deadline,
            },
        );
        secret
    }

    fn resolutions(&self) -> Vec<([u8; 32], IpAddr)> {
        self.resolutions.lock().unwrap().clone()
    }

    /// The reason of each refusal in the audit log, with its address.
    fn refused(&self) -> Vec<(String, Option<IpAddr>)> {
        let audited = self.audited.lock().unwrap();
        let reason = |m: &Message| match m {
            Message::AuditEvent {
                event_type: shared::messages::AuditEventType::MandateRefused,
                source_ip,
                details,
                timestamp,
                ..
            } => {
                assert!(*timestamp > 1_700_000_000_000, "in milliseconds");
                let said: serde_json::Value = serde_json::from_str(details).unwrap();
                assert_eq!(
                    (&said["listener"], &said["count"]),
                    (&"sql".into(), &1.into())
                );
                (said["reason"].as_str().unwrap().to_string(), *source_ip)
            }
            other => panic!("{other:?}"),
        };
        audited.iter().map(reason).collect()
    }

    fn closures(&self) -> Vec<(String, DbCloseCause)> {
        self.closures.lock().unwrap().clone()
    }

    fn reports(&self) -> Vec<Message> {
        self.reports.lock().unwrap().clone()
    }

    /// Wait until `n` closures were recorded.
    async fn wait_closures(&self, n: usize) -> Vec<(String, DbCloseCause)> {
        for _ in 0..400 {
            let seen = self.closures();
            if seen.len() >= n {
                return seen;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("expected {n} closures, got {:?}", self.closures());
    }
}

#[async_trait::async_trait]
impl Backend for Double {
    async fn resolve_transport(
        &self,
        secret_hash: [u8; 32],
        peer: IpAddr,
    ) -> Option<DbTransportResolution> {
        self.resolutions.lock().unwrap().push((secret_hash, peer));
        let hold = self.hold.lock().unwrap().clone();
        if let Some(hold) = hold {
            let released = hold.notified();
            self.held.notify_one();
            released.await;
        }
        let issued = self.issued.lock().unwrap().get(&secret_hash).cloned()?;
        let n = self.next_transport.fetch_add(1, Ordering::SeqCst);
        Some(DbTransportResolution {
            mandate_uuid: issued.mandate_uuid,
            transport_id: format!("t-{n}"),
            user_uuid: "u-1".into(),
            asset_uuid: "a-1".into(),
            protocol: "postgres".into(),
            transport_deadline: issued.deadline,
        })
    }

    async fn authorize_channel(
        &self,
        _transport_id: &str,
    ) -> Option<shared::messages::DbChannelResolution> {
        self.authorizations.fetch_add(1, Ordering::SeqCst);
        None
    }

    async fn authorize_cancel(
        &self,
        _transport_id: &str,
        _session_id: &str,
    ) -> Option<shared::messages::DbChannelResolution> {
        None
    }

    async fn lease_journal(
        &self,
        _session_id: &str,
        _relative_path: &str,
    ) -> Option<Box<dyn vauban_proxy_db::journal::Sink>> {
        None
    }

    fn seal(&self, message: Message) {
        self.audited.lock().unwrap().push(message);
    }

    async fn close_transport(&self, transport_id: &str, cause: DbCloseCause) {
        self.closures
            .lock()
            .unwrap()
            .push((transport_id.to_string(), cause));
    }

    fn report(&self, message: Message) {
        self.reports.lock().unwrap().push(message);
    }
}

#[derive(Default)]
struct ClientHandler;

impl russh::client::Handler for ClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _server_public_key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

type Client = russh::client::Handle<ClientHandler>;

struct Bench {
    listener: Arc<Listener>,
    backend: Arc<Double>,
    addr: SocketAddr,
}

impl Bench {
    /// A listener on the loopback, with a mandate `m0` announced for
    /// the loopback address so that the tests can connect.
    async fn start() -> Self {
        Self::start_with(
            Settings {
                max_transports_per_mandate: 2,
                transport_idle: Duration::from_secs(600),
            },
            true,
        )
        .await
    }

    async fn start_with(settings: Settings, announced: bool) -> Self {
        let backend = Arc::new(Double::default());
        let listener = Listener::new(backend.clone(), fresh_key(), settings);
        let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        tokio::spawn(Arc::clone(&listener).serve(socket));
        let bench = Self {
            listener,
            backend,
            addr,
        };
        if announced {
            bench.announce("m0");
        }
        bench
    }

    fn announce(&self, mandate_uuid: &str) {
        assert!(
            self.listener
                .announce(mandate_uuid, "127.0.0.1", unix_now() + 600)
        );
    }

    async fn connect(&self) -> Client {
        let config = Arc::new(russh::client::Config::default());
        russh::client::connect(config, self.addr, ClientHandler)
            .await
            .expect("ssh connection to the listener")
    }

    /// Connect and authenticate with a mandate secret.
    async fn login(&self, secret: &str) -> Client {
        let mut client = self.connect().await;
        let outcome = client
            .authenticate_password("vauban", secret)
            .await
            .expect("authentication exchange");
        assert!(outcome.success(), "the mandate secret must be accepted");
        client
    }

    /// Whether `secret` authenticates on a new connection.
    async fn accepts(&self, user: &str, secret: &str) -> bool {
        let mut client = self.connect().await;
        matches!(client.authenticate_password(user, secret).await, Ok(r) if r.success())
    }

    async fn wait_transports(&self, n: usize) {
        for _ in 0..400 {
            if self.listener.transports() == n {
                return;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!(
            "expected {n} transports, the listener holds {}",
            self.listener.transports()
        );
    }
}

/// Bytes of banner a new TCP connection reads. Zero when the listener
/// resets it: depending on timing the reset shows at `connect` or at
/// the first read.
async fn banner_len(addr: SocketAddr) -> usize {
    let Ok(mut socket) = TcpStream::connect(addr).await else {
        return 0;
    };
    let mut buf = [0u8; 64];
    match tokio::time::timeout(Duration::from_secs(5), socket.read(&mut buf)).await {
        Ok(Ok(n)) => n,
        _ => 0,
    }
}

// ---------------------------------------------------------------------
// Address filter
// ---------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attack_unknown_address_gets_no_banner() {
    let bench = Bench::start_with(
        Settings {
            max_transports_per_mandate: 2,
            transport_idle: Duration::from_secs(600),
        },
        false,
    )
    .await;
    assert_eq!(
        banner_len(bench.addr).await,
        0,
        "no banner for an unknown address"
    );
    for _ in 0..200 {
        if bench.listener.resets() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(bench.listener.resets(), 1);
    assert_eq!(bench.listener.admitted(), 0);
    assert!(
        bench.backend.resolutions().is_empty(),
        "nothing behind was asked"
    );
    // The client is told nothing, and the operator can read it.
    let from = Some(bench.addr.ip());
    assert_eq!(bench.backend.refused(), [("unknown_address".into(), from)]);
    // Once for all those of a minute.
    assert_eq!(banner_len(bench.addr).await, 0);
    assert_eq!(bench.backend.refused().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn address_is_answered_once_its_mandate_is_announced_and_until_it_is_revoked() {
    let bench = Bench::start_with(
        Settings {
            max_transports_per_mandate: 2,
            transport_idle: Duration::from_secs(600),
        },
        false,
    )
    .await;
    assert_eq!(banner_len(bench.addr).await, 0);
    bench.announce("m1");
    assert!(banner_len(bench.addr).await > 0);
    bench.listener.revoke_mandate("m1");
    assert_eq!(banner_len(bench.addr).await, 0);
}

/// The book the proxy reads from vauban-access when it starts opens
/// the listener to the listed addresses, and to no other.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn address_list_read_at_boot_opens_the_listener() {
    let bench = Bench::start_with(
        Settings {
            max_transports_per_mandate: 2,
            transport_idle: Duration::from_secs(600),
        },
        false,
    )
    .await;
    bench.listener.load_addresses(&[DbMandateAddress {
        mandate_uuid: "m1".into(),
        ip: "192.0.2.10".into(),
        window_ends_at: unix_now() + 600,
    }]);
    assert_eq!(
        banner_len(bench.addr).await,
        0,
        "the loopback is not listed"
    );
    bench.listener.load_addresses(&[DbMandateAddress {
        mandate_uuid: "m2".into(),
        ip: "127.0.0.1".into(),
        window_ends_at: unix_now() + 600,
    }]);
    assert!(banner_len(bench.addr).await > 0);
    // A list that replaces it closes it again.
    bench.listener.load_addresses(&[]);
    assert_eq!(banner_len(bench.addr).await, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attack_banner_discloses_no_library_or_version() {
    let bench = Bench::start().await;
    let mut socket = TcpStream::connect(bench.addr).await.expect("tcp connect");
    let mut buf = vec![0u8; 256];
    let n = tokio::time::timeout(Duration::from_secs(5), socket.read(&mut buf))
        .await
        .expect("banner in time")
        .expect("read");
    let received = String::from_utf8_lossy(&buf[..n]).to_string();
    let line = received.lines().next().unwrap_or_default();
    assert_eq!(line, "SSH-2.0-Vauban");
    assert_eq!(SSH_SERVER_ID, "SSH-2.0-Vauban");
    let lower = received.to_lowercase();
    for word in ["russh", "openssh", "rust", "sql", "0.", "1."] {
        assert!(
            !lower.contains(word),
            "banner discloses `{word}`: {received:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attack_fifth_unauthenticated_connection_of_an_address_is_reset() {
    let bench = Bench::start().await;
    let mut held = Vec::new();
    for _ in 0..4 {
        let mut socket = TcpStream::connect(bench.addr).await.unwrap();
        let mut buf = [0u8; 32];
        assert!(socket.read(&mut buf).await.unwrap() > 0);
        held.push(socket);
    }
    assert_eq!(bench.listener.admitted(), 4);
    assert_eq!(banner_len(bench.addr).await, 0, "the fifth gets no banner");
    assert_eq!(bench.listener.resets(), 1);
    assert_eq!(bench.backend.refused()[0].0, "too_many_connections");
    // A place freed is a place again.
    drop(held.pop());
    for _ in 0..200 {
        if bench.listener.admitted() == 3 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(bench.listener.admitted(), 3);
    assert!(banner_len(bench.addr).await > 0);
}

// ---------------------------------------------------------------------
// Authentication
// ---------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mandate_secret_opens_a_transport() {
    let bench = Bench::start().await;
    let secret = bench.backend.issue("m1");
    let _client = bench.login(&secret).await;
    assert_eq!(bench.listener.transports(), 1);

    // vauban-access was asked once, with the hash and the address of
    // the peer. Nothing of the secret went further.
    let asked = bench.backend.resolutions();
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0].0, hash_secret(&secret).unwrap().to_bytes());
    assert_eq!(asked[0].1, "127.0.0.1".parse::<IpAddr>().unwrap());

    // vauban-web was told a transport opened, with its mandate.
    let reports = bench.backend.reports();
    assert!(matches!(
        reports.as_slice(),
        [Message::DbTransportOpened { transport_id, mandate_uuid }]
            if transport_id == "t-0" && mandate_uuid == "m1"
    ));
    assert!(!format!("{reports:?}").contains(&secret));
    assert!(bench.backend.closures().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attack_unknown_secret_wrong_user_and_foreign_secret_are_rejected() {
    let bench = Bench::start().await;
    let secret = bench.backend.issue("m1");

    // A well-formed secret nobody issued: asked, refused.
    assert!(!bench.accepts("vauban", &new_secret()).await);
    assert_eq!(bench.backend.resolutions().len(), 1);

    // Another user name, with a good secret: refused without a word
    // to vauban-access.
    for user in ["root", "postgres", "vauban ", "Vauban", ""] {
        assert!(!bench.accepts(user, &secret).await, "{user:?}");
    }
    assert_eq!(bench.backend.resolutions().len(), 1);

    // What is not a SQL mandate secret has no hash: an SFTP secret, a
    // truncated one, a password. Refused here too.
    let sftp = secret.replacen("vbd_", "vbs_", 1);
    for candidate in [sftp.as_str(), &secret[..40], "hunter2", ""] {
        assert!(!bench.accepts("vauban", candidate).await, "{candidate:?}");
    }
    assert_eq!(bench.backend.resolutions().len(), 1);
    assert_eq!(bench.listener.transports(), 0);
    assert!(bench.backend.closures().is_empty());
    // Ten refusals, one line for now, and not a word of what was presented.
    let from = Some(bench.addr.ip());
    assert_eq!(bench.backend.refused(), [("secret_refused".into(), from)]);
    let said = format!("{:?}", bench.backend.audited.lock().unwrap());
    assert!(!said.contains("hunter2") && !said.contains("vbd_"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attack_publickey_none_and_keyboard_interactive_are_rejected() {
    let bench = Bench::start().await;
    let _secret = bench.backend.issue("m1");

    let mut client = bench.connect().await;
    let key = PrivateKeyWithHashAlg::new(Arc::new(fresh_key()), None);
    let outcome = client.authenticate_publickey("vauban", key).await;
    assert!(!matches!(outcome, Ok(r) if r.success()));

    let mut client = bench.connect().await;
    let outcome = client.authenticate_none("vauban").await;
    assert!(!matches!(outcome, Ok(r) if r.success()));

    let mut client = bench.connect().await;
    let outcome = client
        .authenticate_keyboard_interactive_start("vauban", None::<String>)
        .await;
    assert!(!matches!(
        outcome,
        Ok(russh::client::KeyboardInteractiveAuthResponse::Success)
    ));
    assert!(bench.backend.resolutions().is_empty());
}

/// OpenSSH and the SSH libraries of SQL clients ask "none" first, to
/// learn which methods the server offers, then send the password. The
/// probe is refused and must not use up the one password attempt.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn none_probe_then_the_secret_is_accepted() {
    let bench = Bench::start().await;
    let secret = bench.backend.issue("m1");
    let mut client = bench.connect().await;
    let probe = client.authenticate_none("vauban").await;
    assert!(!matches!(probe, Ok(r) if r.success()));
    let outcome = client
        .authenticate_password("vauban", secret.as_str())
        .await
        .expect("the connection survives the probe");
    assert!(outcome.success(), "the secret is accepted after the probe");
    assert_eq!(bench.listener.transports(), 1);
}

/// The probe does not buy a second password: after a wrong secret the
/// right one is not looked up on the same connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attack_none_probe_does_not_grant_a_second_password_attempt() {
    let bench = Bench::start().await;
    let secret = bench.backend.issue("m1");
    let mut client = bench.connect().await;
    let _ = client.authenticate_none("vauban").await;
    let wrong = client
        .authenticate_password("vauban", new_secret().as_str())
        .await;
    assert!(!matches!(wrong, Ok(r) if r.success()));
    let second = client
        .authenticate_password("vauban", secret.as_str())
        .await;
    assert!(!matches!(second, Ok(r) if r.success()));
    assert_eq!(
        bench.backend.resolutions().len(),
        1,
        "the second password was not looked up"
    );
    assert_eq!(bench.listener.transports(), 0);
}

// ---------------------------------------------------------------------
// Channels
// ---------------------------------------------------------------------

/// No channel is served yet. A shell, a subsystem and a forwarding to
/// any destination are refused, and the transport stays up. The
/// destination a client names reaches nothing behind the listener.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attack_every_channel_is_refused_and_names_no_destination() {
    let bench = Bench::start().await;
    let secret = bench.backend.issue("m1");
    let client = bench.login(&secret).await;

    assert!(client.channel_open_session().await.is_err());
    for (host, port) in [
        ("127.0.0.1", 5432),
        ("127.0.0.1", 3306),
        ("db01.contoso.com", 5432),
        ("192.0.2.50", 22),
        ("localhost", 2223),
    ] {
        assert!(
            client
                .channel_open_direct_tcpip(host, port, "127.0.0.1", 40_000)
                .await
                .is_err(),
            "{host}:{port}"
        );
    }
    assert!(
        client
            .channel_open_direct_streamlocal("/var/run/postgresql/.s.PGSQL.5432")
            .await
            .is_err()
    );
    // The transport is still there, and nothing was asked for it
    // beyond its own resolution: a listener without adapters asks
    // vauban-access for no channel, so no session row is created.
    assert_eq!(bench.listener.transports(), 1);
    assert_eq!(bench.backend.resolutions().len(), 1);
    assert_eq!(bench.backend.authorizations.load(Ordering::SeqCst), 0);
    assert!(bench.backend.closures().is_empty());
}

// ---------------------------------------------------------------------
// Life and end of a transport
// ---------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_that_leaves_ends_its_transport_and_both_sides_are_told() {
    let bench = Bench::start().await;
    let secret = bench.backend.issue("m1");
    let client = bench.login(&secret).await;
    client
        .disconnect(Disconnect::ByApplication, "", "en")
        .await
        .unwrap();
    let closures = bench.backend.wait_closures(1).await;
    assert_eq!(closures, [("t-0".to_string(), DbCloseCause::ClientClosed)]);
    bench.wait_transports(0).await;
    let reports = bench.backend.reports();
    assert!(matches!(
        reports.last(),
        Some(Message::DbTransportClosed { transport_id, mandate_uuid, cause })
            if transport_id == "t-0" && mandate_uuid == "m1" && *cause == DbCloseCause::ClientClosed
    ));
    // And its place in the counters is given back.
    for _ in 0..200 {
        if bench.listener.admitted() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(bench.listener.admitted(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revoking_a_mandate_closes_its_transports_and_leaves_the_others() {
    let bench = Bench::start().await;
    let revoked = bench.backend.issue("m1");
    let kept = bench.backend.issue("m2");
    let _a = bench.login(&revoked).await;
    let _b = bench.login(&revoked).await;
    let _c = bench.login(&kept).await;
    assert_eq!(bench.listener.transports(), 3);

    assert_eq!(bench.listener.revoke_mandate("m1"), 2);
    let closures = bench.backend.wait_closures(2).await;
    assert!(
        closures
            .iter()
            .all(|(_, cause)| *cause == DbCloseCause::MandateRevoked)
    );
    bench.wait_transports(1).await;

    // Its secret opens nothing more, even though vauban-access (the
    // double) would still answer for it: the proxy remembers.
    assert!(!bench.accepts("vauban", &revoked).await);
    let closures = bench.backend.wait_closures(3).await;
    assert_eq!(closures[2].1, DbCloseCause::MandateRevoked);
    assert_eq!(bench.listener.transports(), 1);
}

/// The revocation arrives while vauban-access is answering the
/// resolution: nothing to close yet, and the transport must not
/// appear afterwards. Its row, which vauban-access wrote, is closed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attack_revocation_during_the_opening_leaves_no_transport() {
    let bench = Bench::start().await;
    let secret = bench.backend.issue("m1");
    let hold = Arc::new(Notify::new());
    *bench.backend.hold.lock().unwrap() = Some(Arc::clone(&hold));

    let opening = {
        let addr = bench.addr;
        let secret = secret.clone();
        tokio::spawn(async move {
            let config = Arc::new(russh::client::Config::default());
            let mut client = russh::client::connect(config, addr, ClientHandler)
                .await
                .unwrap();
            matches!(
                client.authenticate_password("vauban", secret.as_str()).await,
                Ok(r) if r.success()
            )
        })
    };
    // The resolution is in flight.
    bench.backend.held.notified().await;
    assert_eq!(
        bench.listener.revoke_mandate("m1"),
        0,
        "nothing to close yet"
    );
    hold.notify_one();

    assert!(!opening.await.unwrap(), "the client is not accepted");
    let closures = bench.backend.wait_closures(1).await;
    assert_eq!(
        closures,
        [("t-0".to_string(), DbCloseCause::MandateRevoked)]
    );
    assert_eq!(bench.listener.transports(), 0);
    // No "opened" was ever reported for it.
    assert!(
        !bench
            .backend
            .reports()
            .iter()
            .any(|m| matches!(m, Message::DbTransportOpened { .. }))
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attack_transport_beyond_the_quota_of_a_mandate_is_rejected_and_its_row_closed() {
    let bench = Bench::start().await;
    let secret = bench.backend.issue("m1");
    let _a = bench.login(&secret).await;
    let _b = bench.login(&secret).await;
    assert!(!bench.accepts("vauban", &secret).await, "the quota is two");
    assert_eq!(bench.listener.transports(), 2);
    // vauban-access had written a row for the third: it is closed.
    let closures = bench.backend.wait_closures(1).await;
    assert_eq!(closures, [("t-2".to_string(), DbCloseCause::BoundExceeded)]);
    // Another mandate is not affected.
    let other = bench.backend.issue("m2");
    assert!(bench.accepts("vauban", &other).await);
}

/// The deadline of a transport is fixed when it opens. It closes the
/// transport when it passes, and a deadline already past opens none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_transport_ends_at_its_deadline() {
    let bench = Bench::start().await;
    let secret = bench
        .backend
        .issue_with_deadline("m1", Some(unix_now() + 2));
    let _client = bench.login(&secret).await;
    assert_eq!(bench.listener.transports(), 1);
    let closures = bench.backend.wait_closures(1).await;
    assert_eq!(closures, [("t-0".to_string(), DbCloseCause::Deadline)]);
    bench.wait_transports(0).await;

    let past = bench
        .backend
        .issue_with_deadline("m2", Some(unix_now() - 1));
    assert!(!bench.accepts("vauban", &past).await);
    let closures = bench.backend.wait_closures(2).await;
    assert_eq!(closures[1].1, DbCloseCause::Deadline);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_transport_that_carries_nothing_is_closed_after_the_idle_time() {
    let bench = Bench::start_with(
        Settings {
            max_transports_per_mandate: 2,
            transport_idle: Duration::from_secs(1),
        },
        true,
    )
    .await;
    let secret = bench.backend.issue("m1");
    let _client = bench.login(&secret).await;
    let closures = bench.backend.wait_closures(1).await;
    assert_eq!(closures, [("t-0".to_string(), DbCloseCause::Idle)]);
    bench.wait_transports(0).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_closes_every_transport_and_takes_no_new_connection() {
    let bench = Bench::start().await;
    let a = bench.backend.issue("m1");
    let b = bench.backend.issue("m2");
    let _ca = bench.login(&a).await;
    let _cb = bench.login(&b).await;
    assert_eq!(bench.listener.shutdown(), 2);
    let closures = bench.backend.wait_closures(2).await;
    assert!(
        closures
            .iter()
            .all(|(_, cause)| *cause == DbCloseCause::ProxyShutdown)
    );
    bench.wait_transports(0).await;
    // The addresses are still in the book; the listener is closing.
    assert_eq!(banner_len(bench.addr).await, 0);
}

// ---------------------------------------------------------------------
// Messages of vauban-web
// ---------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn announcements_and_revocations_of_vauban_web_are_applied() {
    let bench = Bench::start_with(
        Settings {
            max_transports_per_mandate: 2,
            transport_idle: Duration::from_secs(600),
        },
        false,
    )
    .await;
    assert!(
        bench
            .listener
            .handle_web_message(&Message::DbMandateAnnounce {
                mandate_uuid: "m1".into(),
                ip: "127.0.0.1".into(),
                window_ends_at: unix_now() + 600,
            })
    );
    assert!(banner_len(bench.addr).await > 0);
    // An announcement that cannot be kept changes nothing and is
    // still a message of the listener.
    assert!(
        bench
            .listener
            .handle_web_message(&Message::DbMandateAnnounce {
                mandate_uuid: "m2".into(),
                ip: "not-an-address".into(),
                window_ends_at: unix_now() + 600,
            })
    );
    assert!(
        bench
            .listener
            .handle_web_message(&Message::DbMandateAnnounce {
                mandate_uuid: "m3".into(),
                ip: "127.0.0.1".into(),
                window_ends_at: unix_now() - 1,
            })
    );

    let secret = bench.backend.issue("m1");
    let _client = bench.login(&secret).await;
    assert!(
        bench
            .listener
            .handle_web_message(&Message::DbMandateRevoke {
                mandate_uuid: "m1".into(),
            })
    );
    let closures = bench.backend.wait_closures(1).await;
    assert_eq!(closures[0].1, DbCloseCause::MandateRevoked);
    assert_eq!(banner_len(bench.addr).await, 0);

    assert!(bench.listener.handle_web_message(&Message::DbSessionClose {
        session_id: "s-1".into(),
    }));
    // A message of another listener is not one of this one.
    assert!(
        !bench
            .listener
            .handle_web_message(&Message::SftpMandateRevoke {
                mandate_uuid: "m1".into(),
            })
    );
    assert!(
        !bench
            .listener
            .handle_web_message(&Message::DbProxyReady { ready: true })
    );
}

// ---------------------------------------------------------------------
// The real client
// ---------------------------------------------------------------------

/// `true` when an OpenSSH client is installed. The two tests below run
/// wherever it is; where it is not they stop at once.
fn openssh_present() -> bool {
    std::process::Command::new("ssh")
        .arg("-V")
        .output()
        .is_ok_and(|o| o.status.success())
}

/// A script that prints the secret it finds in its environment, for
/// `SSH_ASKPASS`. The secret is in no file and on no command line.
fn askpass_script() -> (std::path::PathBuf, std::path::PathBuf) {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!(
        "vauban-db-askpass-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("askpass.sh");
    std::fs::write(&path, "#!/bin/sh\nprintf '%s\\n' \"$VAUBAN_TEST_SECRET\"\n").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    (dir, path)
}

fn openssh(port: u16, secret: &str, askpass: &std::path::Path) -> std::process::Command {
    let mut ssh = std::process::Command::new("ssh");
    ssh.args(["-v", "-N", "-F", "/dev/null", "-p", &port.to_string()]);
    for option in [
        "StrictHostKeyChecking=no",
        "UserKnownHostsFile=/dev/null",
        "PreferredAuthentications=password",
        "NumberOfPasswordPrompts=1",
        "ConnectTimeout=5",
        "ExitOnForwardFailure=yes",
    ] {
        ssh.args(["-o", option]);
    }
    ssh.env("SSH_ASKPASS", askpass)
        .env("SSH_ASKPASS_REQUIRE", "force")
        .env("VAUBAN_TEST_SECRET", secret)
        .env_remove("DISPLAY")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    ssh
}

/// What an SQL client does first: `ssh -N -L`, the secret at the
/// prompt. OpenSSH sends the `none` probe before the password; the
/// listener must accept the secret all the same, and hold the tunnel.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn openssh_opens_a_tunnel_with_the_mandate_secret() {
    if !openssh_present() {
        // No OpenSSH client on this machine: nothing to run.
        return;
    }
    let bench = Bench::start().await;
    let secret = bench.backend.issue("m1");
    let (dir, askpass) = askpass_script();
    // A local port for the forwarding, free at this instant.
    let local_port = {
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        probe.local_addr().unwrap().port()
    };
    let mut command = openssh(bench.addr.port(), &secret, &askpass);
    command.args(["-L", &format!("{local_port}:127.0.0.1:5432")]);
    command.arg("vauban@127.0.0.1");
    let mut child = command.spawn().expect("run ssh");

    // The tunnel is up: one transport, opened with the mandate.
    bench.wait_transports(1).await;
    assert_eq!(bench.backend.resolutions().len(), 1);
    assert_eq!(
        bench.backend.resolutions()[0].0,
        hash_secret(&secret).unwrap().to_bytes()
    );

    // A SQL client connects to the local end. The listener refuses the
    // channel (nothing serves it yet): the local connection is closed
    // without a byte, and the tunnel stays up.
    let mut local = None;
    for _ in 0..100 {
        if let Ok(stream) = TcpStream::connect(("127.0.0.1", local_port)).await {
            local = Some(stream);
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let mut local = local.expect("the forwarding listens locally");
    let mut buf = [0u8; 16];
    let read = tokio::time::timeout(Duration::from_secs(5), local.read(&mut buf))
        .await
        .expect("the refused channel closes the local connection");
    assert!(
        matches!(read, Ok(0) | Err(_)),
        "no byte comes back: {read:?}"
    );
    assert_eq!(bench.listener.transports(), 1, "the tunnel is still up");

    // The client leaves: the transport ends and its end is recorded.
    child.kill().unwrap();
    let output = tokio::task::spawn_blocking(move || child.wait_with_output())
        .await
        .unwrap()
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    let log = String::from_utf8_lossy(&output.stderr);
    assert!(log.contains("remote software version Vauban"), "{log}");
    assert!(!log.contains("Too many authentication"), "{log}");
    assert!(log.contains("Authenticated to 127.0.0.1"), "{log}");
    assert!(
        !log.contains(&secret),
        "the secret is not in the client log"
    );
    let closures = bench.backend.wait_closures(1).await;
    assert_eq!(closures, [("t-0".to_string(), DbCloseCause::ClientClosed)]);
    bench.wait_transports(0).await;
}

/// The same client with a secret nobody issued gets nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attack_openssh_with_an_unknown_secret_is_rejected() {
    if !openssh_present() {
        // No OpenSSH client on this machine: nothing to run.
        return;
    }
    let bench = Bench::start().await;
    let _issued = bench.backend.issue("m1");
    let (dir, askpass) = askpass_script();
    let mut command = openssh(bench.addr.port(), &new_secret(), &askpass);
    command.arg("vauban@127.0.0.1");
    let output = tokio::task::spawn_blocking(move || command.output())
        .await
        .unwrap()
        .expect("run ssh");
    let _ = std::fs::remove_dir_all(&dir);
    assert!(!output.status.success());
    let log = String::from_utf8_lossy(&output.stderr);
    assert!(log.contains("Permission denied"), "{log}");
    assert_eq!(bench.listener.transports(), 0);
    assert!(bench.backend.closures().is_empty());
}
