//! The whole chain a developer uses: an OpenSSH tunnel opened with a
//! mandate secret, `psql` on its local end, the listener, the
//! PostgreSQL adapter, a real PostgreSQL server under TLS.
//!
//! Doubles stand for vauban-access, vauban-web and the supervisor
//! broker. On a host without OpenSSH or PostgreSQL the test returns
//! without running.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod pg;

use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pg::{Asset, Cluster, DATABASE, Dial, Events, Gate, ROLE, SERVER_NAME, Vault, psql};
use russh::keys::PrivateKey;
use shared::db_mandate::{Engine as SqlEngine, format_secret, hash_secret};
use shared::messages::{
    DbChannelResolution, DbCloseCause, DbRouteMode, DbSessionEnd, DbTransportResolution, Message,
};
use vauban_proxy_db::engine::Engines;
use vauban_proxy_db::journal::testing::MemorySink;
use vauban_proxy_db::listener::{Backend, Listener, Settings};
use vauban_proxy_db::postgres::PostgresEngine;
use vauban_proxy_db::postgres::tracker::Kind;
use vauban_proxy_db::route::Routes;

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

/// Stands for vauban-access and vauban-web.
struct Double {
    secret_hash: [u8; 32],
    asset: Asset,
    sessions: AtomicUsize,
    reports: Mutex<Vec<Message>>,
    journals: Mutex<Vec<(String, MemorySink)>>,
    seals: Mutex<Vec<Message>>,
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
            transport_id: "t-1".into(),
            user_uuid: "u-alice".into(),
            asset_uuid: "a-sql".into(),
            protocol: "postgres".into(),
            transport_deadline: None,
        })
    }

    async fn authorize_channel(&self, _transport_id: &str) -> Option<DbChannelResolution> {
        let n = self.sessions.fetch_add(1, Ordering::SeqCst);
        Some(self.asset.resolution(n, "u-alice"))
    }

    async fn authorize_cancel(
        &self,
        _transport_id: &str,
        session_id: &str,
    ) -> Option<DbChannelResolution> {
        let mut resolution = self.asset.resolution(0, "u-alice");
        resolution.session_id = session_id.to_string();
        Some(resolution)
    }

    async fn lease_journal(
        &self,
        session_id: &str,
        _relative_path: &str,
    ) -> Option<Box<dyn vauban_proxy_db::journal::Sink>> {
        let sink = MemorySink::default();
        self.journals
            .lock()
            .unwrap()
            .push((session_id.to_string(), sink.clone()));
        Some(Box::new(sink))
    }

    fn seal(&self, message: Message) {
        self.seals.lock().unwrap().push(message);
    }

    async fn close_transport(&self, _transport_id: &str, _cause: DbCloseCause) {}

    fn report(&self, message: Message) {
        self.reports.lock().unwrap().push(message);
    }
}

fn openssh_present() -> bool {
    std::process::Command::new("ssh")
        .arg("-V")
        .output()
        .is_ok_and(|o| o.status.success())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_openssh_tunnel_then_psql_reaches_postgresql() {
    if !openssh_present() {
        return;
    }
    let Some(cluster) = Cluster::start().map(Arc::new) else {
        return;
    };

    // The mandate, and the appliance around the listener.
    let mut secret_bytes = [0u8; 32];
    getrandom::fill(&mut secret_bytes).unwrap();
    let secret = format_secret(&secret_bytes);
    let backend = Arc::new(Double {
        secret_hash: hash_secret(&secret).unwrap().to_bytes(),
        asset: Asset::of(&cluster, DbRouteMode::DirectTls, None),
        sessions: AtomicUsize::new(0),
        reports: Mutex::new(Vec::new()),
        journals: Mutex::new(Vec::new()),
        seals: Mutex::new(Vec::new()),
    });
    let dial = Arc::new(Dial::default());
    let events = Arc::new(Events::default());
    let routes = Arc::new(Routes::new(
        Arc::new(Gate),
        dial.clone(),
        Arc::new(Vault::default()),
        None,
    ));
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).unwrap();
    let listener = Listener::with_sql(
        backend.clone(),
        PrivateKey::from(russh::keys::ssh_key::private::Ed25519Keypair::from_seed(
            &seed,
        )),
        Settings {
            max_transports_per_mandate: 2,
            transport_idle: Duration::from_secs(600),
        },
        routes,
        Engines::new().with(
            SqlEngine::Postgres,
            Arc::new(PostgresEngine::new(events.clone())),
        ),
    );
    let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ssh_port = socket.local_addr().unwrap().port();
    tokio::spawn(Arc::clone(&listener).serve(socket));
    assert!(listener.announce("m-1", "127.0.0.1", unix_now() + 600));

    // The tunnel, as the mandate page tells the user to open it. The
    // destination after the local port is whatever the client's tool
    // writes there: it is not read.
    let dir = std::env::temp_dir().join(format!("vauban-db-tunnel-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let askpass = dir.join("askpass.sh");
    std::fs::write(
        &askpass,
        "#!/bin/sh\nprintf '%s\\n' \"$VAUBAN_TEST_SECRET\"\n",
    )
    .unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&askpass, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let local_port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut ssh = std::process::Command::new("ssh");
    ssh.args(["-N", "-F", "/dev/null", "-p", &ssh_port.to_string()]);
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
    ssh.args(["-L", &format!("{local_port}:198.51.100.7:1")])
        .arg("vauban@127.0.0.1")
        .env("SSH_ASKPASS", &askpass)
        .env("SSH_ASKPASS_REQUIRE", "force")
        .env("VAUBAN_TEST_SECRET", &secret)
        .env_remove("DISPLAY")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    let mut child = ssh.spawn().expect("run ssh");
    for _ in 0..200 {
        if listener.transports() == 1
            && tokio::net::TcpStream::connect(("127.0.0.1", local_port))
                .await
                .is_ok()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(listener.transports(), 1, "the tunnel is up");

    // The SQL tab: local end of the tunnel, role of the asset, no
    // password, no TLS of its own. Two consoles, one after the other.
    let door: std::net::SocketAddr = format!("127.0.0.1:{local_port}").parse().unwrap();
    let conninfo = format!("user={ROLE} dbname={DATABASE} sslmode=disable");
    let (ok, out, err) = psql(
        &cluster,
        door,
        &conninfo,
        "SELECT current_user, current_database(), ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid();",
    )
    .await;
    assert!(ok, "{err}");
    assert_eq!(out.trim(), format!("{ROLE}|{DATABASE}|t"), "{err}");
    let (ok, out, err) = psql(&cluster, door, &conninfo, "SELECT 40 + 2;").await;
    assert!(ok, "{err}");
    assert_eq!(out.trim(), "42");

    // Each console was an authorized channel (the probe that waited
    // for the tunnel was one too), routed to the asset and never to
    // what the tunnel named.
    assert!(backend.sessions.load(Ordering::SeqCst) >= 2);
    assert!(
        dial.asked
            .lock()
            .unwrap()
            .iter()
            .all(|(host, port)| host == SERVER_NAME && *port == cluster.port)
    );
    // Reported to vauban-web: opened, then closed by the client, with
    // what each carried.
    for _ in 0..200 {
        if listener.sql_sessions() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let reports = backend.reports.lock().unwrap().clone();
    let closed: Vec<_> = reports
        .iter()
        .filter_map(|m| match m {
            Message::DbSessionClosed {
                end,
                bytes_to_engine,
                bytes_to_client,
                ..
            } => Some((*end, *bytes_to_engine, *bytes_to_client)),
            _ => None,
        })
        .collect();
    let served: Vec<_> = closed.iter().filter(|c| c.1 > 0).collect();
    assert_eq!(served.len(), 2, "{reports:?}");
    assert!(
        served
            .iter()
            .all(|c| c.0 == DbSessionEnd::ClientClosed && c.2 > 0)
    );
    assert_eq!(
        events
            .0
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.kind == Kind::Query)
            .count(),
        2
    );
    // Each served connection has its journal, sealed, with the
    // statement it ran and not its constants.
    let journals = backend.journals.lock().unwrap().clone();
    let served: Vec<_> = journals
        .iter()
        .filter(|(_, sink)| sink.lines().iter().any(|l| l["kind"] == "query"))
        .collect();
    assert_eq!(served.len(), 2);
    let all: String = served.iter().map(|(_, sink)| sink.text()).collect();
    assert!(all.contains("SELECT ? + ?;"), "{all}");
    assert!(!all.contains("40 + 2"), "{all}");
    let seals = backend.seals.lock().unwrap().clone();
    assert_eq!(seals.len(), journals.len(), "every journal is sealed");
    for (session, sink) in &journals {
        let bytes = sink.bytes.lock().unwrap().clone();
        assert!(seals.iter().any(
            |m| matches!(m, Message::DbRecordingEnd { session_id, blake3_hex, partial: false, .. }
            if session_id == session && *blake3_hex == blake3::hash(&bytes).to_hex().to_string())
        ));
    }
    // The stop button: a statement that runs, then Ctrl-C in psql,
    // which sends its cancel request through the tunnel on a channel
    // of its own. The statement is cancelled; the request created no
    // session and no journal, and is written in the journal of the
    // connection it stopped.
    let journals_before = backend.journals.lock().unwrap().len();
    let channels_before = backend.sessions.load(Ordering::SeqCst);
    let mut running = cluster.spawn_psql(door, &conninfo, "SELECT pg_sleep(30);");
    for _ in 0..200 {
        if listener.sql_sessions() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(listener.sql_sessions(), 1);
    tokio::time::sleep(Duration::from_millis(500)).await;
    // SAFETY: the process is the child started above.
    assert_eq!(unsafe { libc::kill(running.id() as i32, libc::SIGINT) }, 0);
    let started = std::time::Instant::now();
    let output = tokio::task::spawn_blocking(move || {
        let _ = running.wait();
        running.wait_with_output()
    })
    .await
    .unwrap()
    .unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(20),
        "not the 30 seconds of the sleep"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("canceling statement due to user request"),
        "{stderr}"
    );
    for _ in 0..200 {
        if listener.sql_sessions() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(
        backend.sessions.load(Ordering::SeqCst),
        channels_before + 1,
        "one connection was authorized: the cancel is not one"
    );
    let journals = backend.journals.lock().unwrap().clone();
    assert_eq!(journals.len(), journals_before + 1, "no journal of its own");
    let lines = journals.last().unwrap().1.lines();
    let cancel = lines
        .iter()
        .find(|l| l["kind"] == "cancel")
        .unwrap_or_else(|| panic!("a cancel line: {lines:#?}"));
    assert_eq!(cancel["status"], "sent");
    assert_eq!(cancel["synthetic"], true);
    let cancelled = lines
        .iter()
        .find(|l| l["status"] == "error")
        .unwrap_or_else(|| panic!("the cancelled statement: {lines:#?}"));
    assert_eq!(cancelled["code"], "57014");
    assert_eq!(cancelled["sql"], "SELECT pg_sleep(?);");

    // The tunnel outlived its connections.
    assert_eq!(listener.transports(), 1);

    child.kill().unwrap();
    let _ = tokio::task::spawn_blocking(move || child.wait()).await;
    let _ = std::fs::remove_dir_all(&dir);
}
