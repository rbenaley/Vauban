//! One SQL connection on a tunnel: the channel a client asks for, the
//! authorization of vauban-access, the route, the adapter, and the
//! end. A real SSH client on a real socket; doubles stand for
//! vauban-access, vauban-web, the supervisor broker and the engine.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use russh::keys::{Algorithm, PrivateKey};
use secrecy::SecretString;
use shared::asset_secret::SecretUse;
use shared::db_mandate::{Engine as SqlEngine, format_secret, hash_secret};
use shared::messages::{
    DbChannelResolution, DbCloseCause, DbRouteMode, DbSessionEnd, DbTransportResolution, Message,
};
use shared::session_token::TokenRoute;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use vauban_proxy_db::broker::BrokerError;
use vauban_proxy_db::engine::{Engine, Engines, FirstWord, SessionOutcome, Technical, Who};
use vauban_proxy_db::journal::Recorder;
use vauban_proxy_db::journal::testing::MemorySink;
use vauban_proxy_db::listener::{Backend, Listener, Settings};
use vauban_proxy_db::route::{BoxedStream, Dialer, Routes, Secrets, TokenGate, Upstream};
use vauban_proxy_db::vault::VaultError;

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn fresh_key() -> PrivateKey {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).unwrap();
    PrivateKey::from(russh::keys::ssh_key::private::Ed25519Keypair::from_seed(
        &seed,
    ))
}

fn new_secret() -> String {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).unwrap();
    format_secret(&bytes)
}

/// How the double answers a channel authorization.
#[derive(Clone)]
struct Answer {
    authorize: bool,
    protocol: &'static str,
    deadline: Option<i64>,
    /// Answer for another transport than the one asked.
    foreign_transport: bool,
}

impl Default for Answer {
    fn default() -> Self {
        Self {
            authorize: true,
            protocol: "postgres",
            deadline: None,
            foreign_transport: false,
        }
    }
}

/// Stands for vauban-access and vauban-web.
struct Double {
    secret_hash: [u8; 32],
    answer: Mutex<Answer>,
    authorizations: Mutex<Vec<String>>,
    closures: Mutex<Vec<(String, DbCloseCause)>>,
    reports: Mutex<Vec<Message>>,
    next: AtomicUsize,
    /// (session, relative path, content) of every journal leased.
    journals: Mutex<Vec<(String, String, MemorySink)>>,
    /// Seals sent to vauban-audit.
    seals: Mutex<Vec<Message>>,
    refuse_journal: AtomicBool,
    /// (transport, session) of every cancel authorization asked.
    cancels: Mutex<Vec<(String, String)>>,
    refuse_cancel: AtomicBool,
}

impl Double {
    fn reports(&self) -> Vec<Message> {
        self.reports.lock().unwrap().clone()
    }

    fn session_ends(&self) -> Vec<(String, DbSessionEnd, u64, u64)> {
        self.reports()
            .into_iter()
            .filter_map(|m| match m {
                Message::DbSessionClosed {
                    session_id,
                    end,
                    bytes_to_engine,
                    bytes_to_client,
                    ..
                } => Some((session_id, end, bytes_to_engine, bytes_to_client)),
                _ => None,
            })
            .collect()
    }

    fn sessions_opened(&self) -> Vec<String> {
        self.reports()
            .into_iter()
            .filter_map(|m| match m {
                Message::DbSessionOpened { session_id, .. } => Some(session_id),
                _ => None,
            })
            .collect()
    }

    async fn wait_session_ends(&self, n: usize) -> Vec<(String, DbSessionEnd, u64, u64)> {
        for _ in 0..400 {
            let ends = self.session_ends();
            if ends.len() >= n {
                return ends;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("expected {n} session ends, got {:?}", self.reports());
    }
}

#[async_trait::async_trait]
impl Backend for Double {
    async fn resolve_transport(
        &self,
        secret_hash: [u8; 32],
        _peer: IpAddr,
    ) -> Option<DbTransportResolution> {
        (secret_hash == self.secret_hash).then(|| DbTransportResolution {
            mandate_uuid: "m-1".into(),
            transport_id: format!("t-{}", self.next.fetch_add(1, Ordering::SeqCst)),
            user_uuid: "u-1".into(),
            asset_uuid: "a-sql".into(),
            protocol: "postgres".into(),
            transport_deadline: None,
        })
    }

    async fn authorize_channel(&self, transport_id: &str) -> Option<DbChannelResolution> {
        self.authorizations
            .lock()
            .unwrap()
            .push(transport_id.to_string());
        let answer = self.answer.lock().unwrap().clone();
        if !answer.authorize {
            return None;
        }
        let n = self.next.fetch_add(1, Ordering::SeqCst);
        Some(DbChannelResolution {
            mandate_uuid: "m-1".into(),
            transport_id: if answer.foreign_transport {
                "t-of-someone-else".into()
            } else {
                transport_id.to_string()
            },
            session_id: format!("s-{n}"),
            user_uuid: "u-1".into(),
            asset_uuid: "a-sql".into(),
            protocol: answer.protocol.into(),
            route_mode: DbRouteMode::DirectTls,
            route_revision: 1,
            broker_host: "db01.contoso.com".into(),
            broker_port: 5432,
            sql_host: "db01.contoso.com".into(),
            sql_port: 5432,
            tls_server_name: Some("db01.contoso.com".into()),
            tls_ca_pem: None,
            tls_cert_pin: None,
            sql_role: "app_ro".into(),
            sql_database: None,
            sql_password_ciphertext: None,
            gateway: None,
            session_token: vec![1],
            session_deadline: answer.deadline,
        })
    }

    async fn authorize_cancel(
        &self,
        transport_id: &str,
        session_id: &str,
    ) -> Option<DbChannelResolution> {
        self.cancels
            .lock()
            .unwrap()
            .push((transport_id.to_string(), session_id.to_string()));
        if self.refuse_cancel.load(Ordering::SeqCst) {
            return None;
        }
        let mut resolution = self.authorize_channel(transport_id).await?;
        self.authorizations.lock().unwrap().pop();
        resolution.session_id = session_id.to_string();
        Some(resolution)
    }

    async fn lease_journal(
        &self,
        session_id: &str,
        relative_path: &str,
    ) -> Option<Box<dyn vauban_proxy_db::journal::Sink>> {
        if self.refuse_journal.load(Ordering::SeqCst) {
            return None;
        }
        let sink = MemorySink::default();
        self.journals.lock().unwrap().push((
            session_id.to_string(),
            relative_path.to_string(),
            sink.clone(),
        ));
        Some(Box::new(sink))
    }

    fn seal(&self, message: Message) {
        self.seals.lock().unwrap().push(message);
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

struct Gate;

impl TokenGate for Gate {
    fn verify(&self, _resolution: &DbChannelResolution, _route: TokenRoute) -> bool {
        true
    }
}

/// Stands for the supervisor broker: each socket it hands over is one
/// end of a pipe whose other end echoes, like an engine would answer.
#[derive(Default)]
struct Dial {
    refuse: AtomicBool,
    asked: Mutex<Vec<(String, u16)>>,
}

#[async_trait::async_trait]
impl Dialer for Dial {
    async fn connect(
        &self,
        _session_id: &str,
        host: &str,
        port: u16,
        _session_token: Vec<u8>,
    ) -> Result<BoxedStream, BrokerError> {
        self.asked.lock().unwrap().push((host.to_string(), port));
        if self.refuse.load(Ordering::SeqCst) {
            return Err(BrokerError::Refused);
        }
        let (near, mut far) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            loop {
                match far.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if far.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });
        Ok(Box::new(near))
    }
}

struct NoSecrets;

#[async_trait::async_trait]
impl Secrets for NoSecrets {
    async fn decrypt(&self, _: SecretUse, _: &str, _: &str) -> Result<SecretString, VaultError> {
        Err(VaultError::Unavailable)
    }
}

/// A test adapter: it carries bytes between the two streams and
/// counts them. It stands for an engine adapter; it is not one.
struct Relay;

#[async_trait::async_trait]
impl Engine for Relay {
    async fn serve(
        &self,
        mut client: BoxedStream,
        mut upstream: Upstream,
        recorder: Recorder,
    ) -> SessionOutcome {
        let engine = upstream.stream_mut();
        let mut seq = 0u64;
        let (mut to_engine, mut to_client) = (0u64, 0u64);
        let mut from_client = [0u8; 1024];
        let mut from_engine = [0u8; 1024];
        let end = loop {
            tokio::select! {
                read = client.read(&mut from_client) => match read {
                    Ok(0) | Err(_) => break DbSessionEnd::ClientClosed,
                    Ok(n) => {
                        // One line per thing the client sent, as an
                        // adapter writes one per statement.
                        seq += 1;
                        recorder.append(&serde_json::json!({"seq": seq, "kind": "query", "status": "ok"}));
                        if engine.write_all(&from_client[..n]).await.is_err() {
                            break DbSessionEnd::EngineClosed;
                        }
                        to_engine += n as u64;
                    }
                },
                read = engine.read(&mut from_engine) => match read {
                    Ok(0) | Err(_) => break DbSessionEnd::EngineClosed,
                    Ok(n) => {
                        if client.write_all(&from_engine[..n]).await.is_err() {
                            break DbSessionEnd::ClientClosed;
                        }
                        to_client += n as u64;
                    }
                },
            }
        };
        SessionOutcome {
            end,
            bytes_to_engine: to_engine,
            bytes_to_client: to_client,
        }
    }
}

struct ClientHandler;

impl russh::client::Handler for ClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(matches!(
            key,
            russh::keys::PublicKeyOrCertificate::PublicKey { key, .. }
                if key.algorithm() == Algorithm::Ed25519
        ))
    }
}

type Client = russh::client::Handle<ClientHandler>;

struct Bench {
    listener: Arc<Listener>,
    backend: Arc<Double>,
    dial: Arc<Dial>,
    addr: SocketAddr,
    secret: String,
}

impl Bench {
    async fn start() -> Self {
        Self::start_with(
            Engines::new().with(SqlEngine::Postgres, Arc::new(Relay)),
            Duration::from_secs(600),
        )
        .await
    }

    async fn start_with(engines: Engines, transport_idle: Duration) -> Self {
        let secret = new_secret();
        let backend = Arc::new(Double {
            secret_hash: hash_secret(&secret).unwrap().to_bytes(),
            answer: Mutex::new(Answer::default()),
            authorizations: Mutex::new(Vec::new()),
            closures: Mutex::new(Vec::new()),
            reports: Mutex::new(Vec::new()),
            next: AtomicUsize::new(0),
            journals: Mutex::new(Vec::new()),
            seals: Mutex::new(Vec::new()),
            refuse_journal: AtomicBool::new(false),
            cancels: Mutex::new(Vec::new()),
            refuse_cancel: AtomicBool::new(false),
        });
        let dial = Arc::new(Dial::default());
        let routes = Arc::new(Routes::new(
            Arc::new(Gate),
            dial.clone(),
            Arc::new(NoSecrets),
            None,
        ));
        let listener = Listener::with_sql(
            backend.clone(),
            fresh_key(),
            Settings {
                max_transports_per_mandate: 2,
                transport_idle,
            },
            routes,
            engines,
        );
        let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        tokio::spawn(Arc::clone(&listener).serve(socket));
        assert!(listener.announce("m-1", "127.0.0.1", unix_now() + 600));
        Self {
            listener,
            backend,
            dial,
            addr,
            secret,
        }
    }

    async fn login(&self) -> Client {
        let config = Arc::new(russh::client::Config::default());
        let mut client = russh::client::connect(config, self.addr, ClientHandler)
            .await
            .expect("ssh connection");
        let outcome = client
            .authenticate_password("vauban", &self.secret)
            .await
            .expect("authentication exchange");
        assert!(outcome.success());
        client
    }

    fn answer(&self, change: impl FnOnce(&mut Answer)) {
        change(&mut self.backend.answer.lock().unwrap());
    }

    async fn wait_sessions(&self, n: usize) {
        for _ in 0..400 {
            if self.listener.sql_sessions() == n {
                return;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("expected {n} live SQL connections");
    }
}

/// A channel that is not served: it is accepted, since the client
/// must be able to speak before anything is decided, then closed
/// without a byte.
async fn not_served(client: &Client, port: u32, originator_port: u32) {
    let channel = client
        .channel_open_direct_tcpip("127.0.0.1", port, "127.0.0.1", originator_port)
        .await
        .expect("the channel is accepted before it is decided");
    let mut stream = channel.into_stream();
    let mut byte = [0u8; 1];
    let read = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut byte))
        .await
        .expect("a channel that is not served is closed");
    assert!(
        matches!(read, Ok(0) | Err(_)),
        "no byte comes back: {read:?}"
    );
}

/// Send `text` on the channel and read it back from the far end.
async fn echo(stream: &mut (impl AsyncReadExt + AsyncWriteExt + Unpin), text: &[u8]) {
    stream.write_all(text).await.unwrap();
    let mut back = vec![0u8; text.len()];
    tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut back))
        .await
        .expect("answer in time")
        .unwrap();
    assert_eq!(back, text);
}

/// The whole path of one connection. The client names a destination
/// of its own: it is not read. The socket asked for is the one of the
/// asset vauban-access named.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_channel_is_authorized_routed_served_and_reported() {
    let bench = Bench::start().await;
    let client = bench.login().await;

    let channel = client
        .channel_open_direct_tcpip("evil.example.com", 6379, "127.0.0.1", 40_000)
        .await
        .expect("channel");
    let mut stream = channel.into_stream();
    echo(&mut stream, b"select 1").await;

    assert_eq!(
        *bench.dial.asked.lock().unwrap(),
        vec![("db01.contoso.com".to_string(), 5432)],
        "the destination is the asset's, never the client's"
    );
    assert_eq!(*bench.backend.authorizations.lock().unwrap(), vec!["t-0"]);
    bench.wait_sessions(1).await;
    let opened = bench.backend.sessions_opened();
    assert_eq!(opened.len(), 1);
    assert!(bench.backend.reports().iter().any(|m| matches!(
        m,
        Message::DbSessionOpened { transport_id, mandate_uuid, .. }
            if transport_id == "t-0" && mandate_uuid == "m-1"
    )));

    // The client closes its connection: reported once, with what it
    // carried each way; the tunnel stays.
    drop(stream);
    let ends = bench.backend.wait_session_ends(1).await;
    assert_eq!(
        ends,
        vec![(opened[0].clone(), DbSessionEnd::ClientClosed, 8, 8)]
    );
    bench.wait_sessions(0).await;
    assert_eq!(bench.listener.transports(), 1);
    assert!(bench.backend.closures.lock().unwrap().is_empty());

    // A second connection on the same tunnel is authorized again.
    let channel = client
        .channel_open_direct_tcpip("127.0.0.1", 5432, "127.0.0.1", 40_001)
        .await
        .expect("second channel");
    let mut stream = channel.into_stream();
    echo(&mut stream, b"select 2").await;
    assert_eq!(bench.backend.authorizations.lock().unwrap().len(), 2);
}

/// vauban-access refuses: the channel is refused, nothing is opened
/// and nothing is reported, since no session row exists.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_authorization_refuses_the_channel() {
    let bench = Bench::start().await;
    bench.answer(|a| a.authorize = false);
    let client = bench.login().await;
    not_served(&client, 5432, 40_000).await;
    assert!(bench.dial.asked.lock().unwrap().is_empty());
    assert!(bench.backend.session_ends().is_empty());
    assert!(bench.backend.sessions_opened().is_empty());
    assert_eq!(bench.listener.transports(), 1);
}

/// The route is not established: the channel is refused and the row
/// vauban-access created is closed as a failure, never shown opened.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_route_that_fails_refuses_the_channel_and_closes_its_row() {
    let bench = Bench::start().await;
    bench.dial.refuse.store(true, Ordering::SeqCst);
    let client = bench.login().await;
    not_served(&client, 5432, 40_000).await;
    let ends = bench.backend.wait_session_ends(1).await;
    assert_eq!(ends[0].1, DbSessionEnd::RouteRefused);
    assert!(DbSessionEnd::RouteRefused.is_failure());
    assert!(bench.backend.sessions_opened().is_empty());
    bench.wait_sessions(0).await;
}

/// An authorization for another engine than the one the tunnel was
/// opened for, and one for another transport: neither is an answer to
/// this request. Not served, and the row is closed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attack_unserved_protocol_and_foreign_authorization_are_refused() {
    let bench = Bench::start().await;
    let client = bench.login().await;

    bench.answer(|a| a.protocol = "mysql");
    not_served(&client, 3306, 40_000).await;
    let ends = bench.backend.wait_session_ends(1).await;
    assert_eq!(ends[0].1, DbSessionEnd::Internal);

    bench.answer(|a| {
        a.protocol = "postgres";
        a.foreign_transport = true;
    });
    not_served(&client, 5432, 40_001).await;
    let ends = bench.backend.wait_session_ends(2).await;
    assert_eq!(ends[1].1, DbSessionEnd::Internal);

    assert!(bench.dial.asked.lock().unwrap().is_empty(), "no socket");
    assert!(bench.backend.sessions_opened().is_empty());
}

/// Without an adapter nothing is asked of vauban-access: no session
/// row is created to be refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attack_no_adapter_registered_asks_for_no_authorization() {
    let bench = Bench::start_with(Engines::new(), Duration::from_secs(600)).await;
    let client = bench.login().await;
    assert!(
        client
            .channel_open_direct_tcpip("127.0.0.1", 5432, "127.0.0.1", 40_000)
            .await
            .is_err()
    );
    assert!(bench.backend.authorizations.lock().unwrap().is_empty());
    assert!(bench.backend.reports().iter().all(|m| !matches!(
        m,
        Message::DbSessionOpened { .. } | Message::DbSessionClosed { .. }
    )));
}

/// Every other kind of channel is still refused on a listener that
/// serves SQL connections.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attack_other_channel_kinds_stay_refused() {
    let bench = Bench::start().await;
    let client = bench.login().await;
    assert!(client.channel_open_session().await.is_err());
    assert!(
        client
            .channel_open_direct_streamlocal("/var/run/postgresql/.s.PGSQL.5432")
            .await
            .is_err()
    );
    assert!(bench.backend.authorizations.lock().unwrap().is_empty());
}

/// vauban-web ends one connection: that one stops, the other one of
/// the same tunnel goes on, and the tunnel stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vauban_web_ends_one_connection_and_the_tunnel_stays() {
    let bench = Bench::start().await;
    let client = bench.login().await;
    let mut first = client
        .channel_open_direct_tcpip("127.0.0.1", 5432, "127.0.0.1", 40_000)
        .await
        .unwrap()
        .into_stream();
    let mut second = client
        .channel_open_direct_tcpip("127.0.0.1", 5432, "127.0.0.1", 40_001)
        .await
        .unwrap()
        .into_stream();
    echo(&mut first, b"one").await;
    echo(&mut second, b"two").await;
    bench.wait_sessions(2).await;
    let opened = bench.backend.sessions_opened();

    assert!(bench.listener.handle_web_message(&Message::DbSessionClose {
        session_id: opened[0].clone(),
    }));
    let ends = bench.backend.wait_session_ends(1).await;
    assert_eq!(
        (ends[0].0.clone(), ends[0].1),
        (opened[0].clone(), DbSessionEnd::Terminated)
    );
    // The stopped one reads its end; the other still answers.
    let mut byte = [0u8; 1];
    let read = tokio::time::timeout(Duration::from_secs(10), first.read(&mut byte))
        .await
        .expect("the stopped connection is closed");
    assert!(matches!(read, Ok(0) | Err(_)));
    echo(&mut second, b"still here").await;
    bench.wait_sessions(1).await;
    assert_eq!(bench.listener.transports(), 1);

    // An unknown or already ended connection: accepted, and nothing.
    assert!(bench.listener.handle_web_message(&Message::DbSessionClose {
        session_id: opened[0].clone(),
    }));
    assert!(!bench.listener.close_session("s-unknown"));
    assert_eq!(bench.backend.session_ends().len(), 1);
}

/// The tunnel ends (its mandate is revoked): its connections end
/// with it, each reported, then the transport.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_end_of_a_transport_ends_its_connections() {
    let bench = Bench::start().await;
    let client = bench.login().await;
    let mut stream = client
        .channel_open_direct_tcpip("127.0.0.1", 5432, "127.0.0.1", 40_000)
        .await
        .unwrap()
        .into_stream();
    echo(&mut stream, b"one").await;
    bench.wait_sessions(1).await;

    assert_eq!(bench.listener.revoke_mandate("m-1"), 1);
    let ends = bench.backend.wait_session_ends(1).await;
    assert_eq!(ends[0].1, DbSessionEnd::TransportClosed);
    for _ in 0..400 {
        if !bench.backend.closures.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(
        *bench.backend.closures.lock().unwrap(),
        vec![("t-0".to_string(), DbCloseCause::MandateRevoked)]
    );
    bench.wait_sessions(0).await;
}

/// A connection ends at its own deadline; the tunnel stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connection_ends_at_its_deadline() {
    let bench = Bench::start().await;
    bench.answer(|a| a.deadline = Some(unix_now() + 2));
    let client = bench.login().await;
    let mut stream = client
        .channel_open_direct_tcpip("127.0.0.1", 5432, "127.0.0.1", 40_000)
        .await
        .unwrap()
        .into_stream();
    echo(&mut stream, b"one").await;
    let ends = bench.backend.wait_session_ends(1).await;
    assert_eq!(ends[0].1, DbSessionEnd::Deadline);
    assert_eq!(bench.listener.transports(), 1);

    // A deadline already past: no route is opened.
    bench.answer(|a| a.deadline = Some(unix_now() - 1));
    let asked = bench.dial.asked.lock().unwrap().len();
    not_served(&client, 5432, 40_001).await;
    let ends = bench.backend.wait_session_ends(2).await;
    assert_eq!(ends[1].1, DbSessionEnd::Deadline);
    assert_eq!(bench.dial.asked.lock().unwrap().len(), asked);
}

/// The idle time of a tunnel runs only while it carries nothing: a
/// tunnel with a connection outlives it, and is closed once the idle
/// time has passed after the connection ended.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tunnel_is_idle_only_without_a_connection() {
    let bench = Bench::start_with(
        Engines::new().with(SqlEngine::Postgres, Arc::new(Relay)),
        Duration::from_secs(1),
    )
    .await;
    let client = bench.login().await;
    let mut stream = client
        .channel_open_direct_tcpip("127.0.0.1", 5432, "127.0.0.1", 40_000)
        .await
        .unwrap()
        .into_stream();
    echo(&mut stream, b"one").await;

    tokio::time::sleep(Duration::from_millis(2_500)).await;
    assert_eq!(
        bench.listener.transports(),
        1,
        "a tunnel that carries a connection is not idle"
    );
    echo(&mut stream, b"two").await;

    drop(stream);
    bench.backend.wait_session_ends(1).await;
    for _ in 0..400 {
        if !bench.backend.closures.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(
        *bench.backend.closures.lock().unwrap(),
        vec![("t-0".to_string(), DbCloseCause::Idle)]
    );
}

// ---------------------------------------------------------------------
// The journal of a connection
// ---------------------------------------------------------------------

/// A connection is served with its journal: leased under the name of
/// its engine in the directory of the session, started before the
/// client is answered, named to vauban-web before the connection is
/// reported open, and sealed at the end with the hash of what was
/// written.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connection_is_journaled_from_before_it_opens_to_its_seal() {
    let bench = Bench::start().await;
    let client = bench.login().await;
    let mut stream = client
        .channel_open_direct_tcpip("127.0.0.1", 5432, "127.0.0.1", 40_000)
        .await
        .unwrap()
        .into_stream();
    echo(&mut stream, b"select 1").await;
    bench.wait_sessions(1).await;

    let (session, path, sink) = bench.backend.journals.lock().unwrap()[0].clone();
    let parts: Vec<&str> = path.split('/').collect();
    assert_eq!(parts.len(), 4, "{path}");
    assert!(parts[0].len() == 4 && parts[1].len() == 2, "{path}");
    assert_eq!(parts[2], session);
    assert_eq!(parts[3], "session.postgres.jsonl");
    let head = &sink.lines()[0];
    assert_eq!(head["format"], "postgres-jsonl-v1");
    assert_eq!(head["session_id"], session.as_str());
    assert_eq!(head["user_id"], "u-1");
    assert_eq!(head["role"], "app_ro");

    // vauban-web is told where the journal is before it is told the
    // connection is open.
    let reports = bench.backend.reports();
    let recorded = reports
        .iter()
        .position(|m| {
            matches!(m, Message::DbSessionRecorded { session_id, recording_dir }
            if *session_id == session && *recording_dir == parts[..3].join("/"))
        })
        .expect("DbSessionRecorded");
    let opened = reports
        .iter()
        .position(|m| matches!(m, Message::DbSessionOpened { .. }))
        .expect("DbSessionOpened");
    assert!(recorded < opened);
    assert!(
        bench.backend.seals.lock().unwrap().is_empty(),
        "not sealed while it lives"
    );

    drop(stream);
    bench.backend.wait_session_ends(1).await;
    let seals = bench.backend.seals.lock().unwrap().clone();
    assert_eq!(seals.len(), 1);
    let Message::DbRecordingEnd {
        session_id,
        protocol,
        blake3_hex,
        total_bytes,
        total_events,
        partial,
        meta_json_relative_path,
        ..
    } = &seals[0]
    else {
        panic!("seal expected, got {:?}", seals[0]);
    };
    assert_eq!(
        (session_id.as_str(), protocol.as_str()),
        (session.as_str(), "postgres")
    );
    assert!(!partial);
    assert_eq!(
        *meta_json_relative_path,
        format!("{}/meta.json", parts[..3].join("/"))
    );
    let bytes = sink.bytes.lock().unwrap().clone();
    assert_eq!(*blake3_hex, blake3::hash(&bytes).to_hex().to_string());
    assert_eq!(*total_bytes, bytes.len() as u64);
    let lines = sink.lines();
    assert_eq!(*total_events, lines.len() as u64);
    // Header, what the adapter wrote, the end.
    assert_eq!(lines.len(), 3);
    assert_eq!(lines[2]["kind"], "end");
    assert_eq!(lines[2]["cause"], "client_closed");
    assert_eq!(lines[2]["bytes_to_engine"], 8);
    // The seal precedes the report of the end.
    let reports = bench.backend.reports();
    assert!(
        reports
            .iter()
            .any(|m| matches!(m, Message::DbSessionClosed { .. }))
    );
}

/// No journal, no connection: the channel is refused, the row is
/// closed as a failure and nothing is reported open.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attack_connection_without_a_journal_is_not_served() {
    let bench = Bench::start().await;
    bench.backend.refuse_journal.store(true, Ordering::SeqCst);
    let client = bench.login().await;
    not_served(&client, 5432, 40_000).await;
    let ends = bench.backend.wait_session_ends(1).await;
    assert_eq!(ends[0].1, DbSessionEnd::JournalLost);
    assert!(bench.backend.sessions_opened().is_empty());
    assert!(
        bench.backend.seals.lock().unwrap().is_empty(),
        "nothing to seal"
    );
    assert!(
        bench
            .backend
            .reports()
            .iter()
            .all(|m| !matches!(m, Message::DbSessionRecorded { .. }))
    );
    bench.wait_sessions(0).await;
    assert_eq!(bench.listener.transports(), 1, "the tunnel stays");
}

/// The journal can no longer be written while the connection lives:
/// the connection is ended, and the seal says the journal is partial.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attack_journal_lost_in_flight_ends_the_connection() {
    let bench = Bench::start().await;
    let client = bench.login().await;
    let mut stream = client
        .channel_open_direct_tcpip("127.0.0.1", 5432, "127.0.0.1", 40_000)
        .await
        .unwrap()
        .into_stream();
    echo(&mut stream, b"one").await;
    bench.wait_sessions(1).await;

    // The disk goes away. The next statement is written to a journal
    // that cannot take it; the sync that follows, within a second,
    // sees it.
    let sink = bench.backend.journals.lock().unwrap()[0].2.clone();
    sink.fail_writes.store(true, Ordering::SeqCst);
    stream.write_all(b"two").await.unwrap();

    let ends = bench.backend.wait_session_ends(1).await;
    assert_eq!(ends[0].1, DbSessionEnd::JournalLost);
    // What was already on its way may still arrive; then the stream
    // ends.
    let closed = tokio::time::timeout(Duration::from_secs(10), async {
        let mut buf = [0u8; 64];
        loop {
            if matches!(stream.read(&mut buf).await, Ok(0) | Err(_)) {
                break;
            }
        }
    })
    .await;
    assert!(closed.is_ok(), "the connection is closed");
    let seals = bench.backend.seals.lock().unwrap().clone();
    assert!(
        matches!(&seals[0], Message::DbRecordingEnd { partial: true, .. }),
        "{seals:?}"
    );
    // And vauban-web is told that this recording is incomplete.
    let session = bench.backend.sessions_opened()[0].clone();
    assert!(bench.backend.reports().iter().any(
        |m| matches!(m, Message::RecordingLossObserved { session_id } if *session_id == session)
    ));
    assert_eq!(bench.listener.transports(), 1);
}

// ---------------------------------------------------------------------
// A request about a live connection
// ---------------------------------------------------------------------

/// A test adapter whose client speaks first, like PostgreSQL's: a
/// channel that starts with `!` is a request about the connection
/// named in `target`; anything else is an ordinary connection.
#[derive(Default)]
struct Stoppable {
    target: Mutex<Option<String>>,
    carried_out: AtomicUsize,
}

#[async_trait::async_trait]
impl Engine for Stoppable {
    async fn first_word(&self, client: &mut BoxedStream, _who: Who<'_>) -> FirstWord {
        let mut byte = [0u8; 1];
        match client.read(&mut byte).await {
            Ok(1) if byte[0] == b'!' => match self.target.lock().unwrap().clone() {
                Some(session_id) => FirstWord::Technical(Technical {
                    session_id,
                    kind: "cancel",
                    ticket: Box::new(()),
                }),
                None => FirstWord::Refused,
            },
            Ok(1) => FirstWord::Session {
                replay: byte.to_vec(),
            },
            _ => FirstWord::Refused,
        }
    }

    async fn technical(&self, _upstream: Upstream, _request: Technical) -> bool {
        self.carried_out.fetch_add(1, Ordering::SeqCst);
        true
    }

    async fn serve(
        &self,
        client: BoxedStream,
        upstream: Upstream,
        recorder: Recorder,
    ) -> SessionOutcome {
        Relay.serve(client, upstream, recorder).await
    }
}

async fn stoppable() -> (Bench, Arc<Stoppable>) {
    let engine = Arc::new(Stoppable::default());
    let bench = Bench::start_with(
        Engines::new().with(SqlEngine::Postgres, engine.clone()),
        Duration::from_secs(600),
    )
    .await;
    (bench, engine)
}

/// Open a channel, send `!`, and wait for it to be closed.
async fn send_request(client: &Client, originator_port: u32) {
    let mut stream = client
        .channel_open_direct_tcpip("127.0.0.1", 5432, "127.0.0.1", originator_port)
        .await
        .unwrap()
        .into_stream();
    stream.write_all(b"!").await.unwrap();
    let mut byte = [0u8; 1];
    let read = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut byte))
        .await
        .expect("a request is answered by the end of its channel");
    assert!(matches!(read, Ok(0) | Err(_)));
}

/// A client stops a statement of its connection. The request is not a
/// connection: no session row, no journal of its own, nothing
/// reported to vauban-web. It is authorized for the connection it is
/// about, carried out on a socket of its own, and written in the
/// journal of that connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cancel_is_attached_to_the_connection_it_is_about() {
    let (bench, engine) = stoppable().await;
    let client = bench.login().await;
    let mut stream = client
        .channel_open_direct_tcpip("127.0.0.1", 5432, "127.0.0.1", 40_000)
        .await
        .unwrap()
        .into_stream();
    // What was read to tell the channel apart reaches the adapter.
    echo(&mut stream, b"select pg_sleep(30)").await;
    bench.wait_sessions(1).await;
    let session = bench.backend.sessions_opened()[0].clone();
    *engine.target.lock().unwrap() = Some(session.clone());

    send_request(&client, 40_001).await;

    assert_eq!(
        *bench.backend.cancels.lock().unwrap(),
        vec![("t-0".to_string(), session.clone())]
    );
    assert_eq!(engine.carried_out.load(Ordering::SeqCst), 1);
    // A socket of its own was asked for, to the asset.
    assert_eq!(bench.dial.asked.lock().unwrap().len(), 2);
    // Still one connection, one row, one journal, no seal.
    assert_eq!(bench.backend.authorizations.lock().unwrap().len(), 1);
    assert_eq!(bench.backend.sessions_opened().len(), 1);
    assert!(bench.backend.session_ends().is_empty());
    assert_eq!(bench.backend.journals.lock().unwrap().len(), 1);
    assert!(bench.backend.seals.lock().unwrap().is_empty());
    assert_eq!(bench.listener.sql_sessions(), 1);

    // Written in the journal of the connection it is about.
    let sink = bench.backend.journals.lock().unwrap()[0].2.clone();
    let mut cancel = None;
    for _ in 0..200 {
        cancel = sink.lines().into_iter().find(|l| l["kind"] == "cancel");
        if cancel.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let cancel = cancel.expect("a cancel line in the journal of the connection");
    assert_eq!(cancel["synthetic"], true);
    assert_eq!(cancel["status"], "sent");
    assert!(cancel["ts"].is_string());

    // The connection goes on.
    echo(&mut stream, b"select 1").await;
}

/// vauban-access refuses the request: nothing is sent to the engine,
/// no socket is asked for, and the journal says the request was
/// refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attack_cancel_that_access_refuses_reaches_no_engine() {
    let (bench, engine) = stoppable().await;
    let client = bench.login().await;
    let mut stream = client
        .channel_open_direct_tcpip("127.0.0.1", 5432, "127.0.0.1", 40_000)
        .await
        .unwrap()
        .into_stream();
    echo(&mut stream, b"one").await;
    bench.wait_sessions(1).await;
    *engine.target.lock().unwrap() = Some(bench.backend.sessions_opened()[0].clone());
    bench.backend.refuse_cancel.store(true, Ordering::SeqCst);

    send_request(&client, 40_001).await;

    assert_eq!(bench.backend.cancels.lock().unwrap().len(), 1);
    assert_eq!(engine.carried_out.load(Ordering::SeqCst), 0);
    assert_eq!(
        bench.dial.asked.lock().unwrap().len(),
        1,
        "no socket for it"
    );
    let sink = bench.backend.journals.lock().unwrap()[0].2.clone();
    let mut refused = false;
    for _ in 0..200 {
        refused = sink
            .lines()
            .iter()
            .any(|l| l["kind"] == "cancel" && l["status"] == "refused");
        if refused {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(refused, "{}", sink.text());
    echo(&mut stream, b"two").await;
}

/// A request about a connection that is not live here, or that the
/// adapter does not recognise: nothing is asked of vauban-access.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attack_cancel_about_no_live_connection_asks_for_nothing() {
    let (bench, engine) = stoppable().await;
    let client = bench.login().await;

    // The adapter knows no connection for it.
    send_request(&client, 40_000).await;
    // The adapter names a connection that does not live here.
    *engine.target.lock().unwrap() = Some("s-of-nobody".to_string());
    send_request(&client, 40_001).await;

    assert!(bench.backend.cancels.lock().unwrap().is_empty());
    assert!(bench.backend.authorizations.lock().unwrap().is_empty());
    assert!(bench.dial.asked.lock().unwrap().is_empty());
    assert_eq!(engine.carried_out.load(Ordering::SeqCst), 0);
    assert!(bench.backend.reports().iter().all(|m| !matches!(
        m,
        Message::DbSessionOpened { .. }
            | Message::DbSessionClosed { .. }
            | Message::DbSessionRecorded { .. }
    )));
    assert_eq!(bench.listener.transports(), 1);
}

/// A client that opens channels and says nothing holds a bounded
/// number of them, and no authorization.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attack_silent_channels_are_bounded_and_authorize_nothing() {
    use vauban_proxy_db::listener::MAX_CHANNELS_HELD;
    let (bench, _engine) = stoppable().await;
    let client = bench.login().await;
    let mut held = Vec::new();
    for i in 0..MAX_CHANNELS_HELD {
        held.push(
            client
                .channel_open_direct_tcpip("127.0.0.1", 5432, "127.0.0.1", 41_000 + i as u32)
                .await
                .expect("within the bound"),
        );
    }
    assert!(
        client
            .channel_open_direct_tcpip("127.0.0.1", 5432, "127.0.0.1", 42_000)
            .await
            .is_err(),
        "one more than the bound is refused"
    );
    assert!(bench.backend.authorizations.lock().unwrap().is_empty());
    // Releasing one makes room for one.
    held.pop().unwrap().close().await.unwrap();
    let mut opened = false;
    for _ in 0..200 {
        if client
            .channel_open_direct_tcpip("127.0.0.1", 5432, "127.0.0.1", 42_001)
            .await
            .is_ok()
        {
            opened = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(opened);
}
