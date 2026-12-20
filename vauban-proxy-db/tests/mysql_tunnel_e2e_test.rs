//! The whole chain a developer uses, for MySQL and MariaDB: an
//! OpenSSH tunnel opened with a mandate secret, the native client on
//! its local end, the listener, the adapter, a real server under TLS.
//!
//! In this protocol the server speaks first: the channel is accepted,
//! authorized and routed before the client has said anything.
//!
//! Doubles stand for vauban-access, vauban-web and the supervisor
//! broker. On a host without OpenSSH or without an engine the test of
//! that engine returns without running.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod my;
mod pg;

use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use my::{Asset, Cluster, DATABASE, Flavor, ROLE, SERVER_NAME, client};
use pg::{Dial, Events, Gate, Vault};
use russh::keys::PrivateKey;
use shared::db_mandate::{Engine as SqlEngine, format_secret, hash_secret};
use shared::messages::{
    DbChannelResolution, DbCloseCause, DbRouteMode, DbSessionEnd, DbTransportResolution, Message,
};
use vauban_proxy_db::engine::Engines;
use vauban_proxy_db::journal::testing::MemorySink;
use vauban_proxy_db::listener::{Backend, Listener, Settings};
use vauban_proxy_db::mysql::MysqlEngine;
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
            protocol: "mysql".into(),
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
        _session_id: &str,
    ) -> Option<DbChannelResolution> {
        None
    }

    async fn lease_journal(
        &self,
        session_id: &str,
        relative_path: &str,
    ) -> Option<Box<dyn vauban_proxy_db::journal::Sink>> {
        assert!(
            relative_path.ends_with("/session.mysql.jsonl"),
            "{relative_path}"
        );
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
async fn e2e_openssh_tunnel_then_the_native_client_reaches_mysql_and_mariadb() {
    if !openssh_present() {
        return;
    }
    for flavor in Flavor::ALL {
        let Some(cluster) = Cluster::start(flavor).map(Arc::new) else {
            continue;
        };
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
                SqlEngine::Mysql,
                Arc::new(MysqlEngine::new(Arc::new(Events::default()))),
            ),
        );
        let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ssh_port = socket.local_addr().unwrap().port();
        tokio::spawn(Arc::clone(&listener).serve(socket));
        assert!(listener.announce("m-1", "127.0.0.1", unix_now() + 600));

        let dir = std::env::temp_dir().join(format!(
            "vauban-db-my-tunnel-{}-{flavor:?}",
            std::process::id()
        ));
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
        ssh.args(["-L", &format!("{local_port}:127.0.0.1:3306")])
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
            if listener.transports() == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(listener.transports(), 1, "{flavor:?}: the tunnel is up");
        tokio::time::sleep(Duration::from_millis(300)).await;

        // The SQL tab: local end of the tunnel, role of the asset, no
        // password, no TLS of its own.
        let door: std::net::SocketAddr = format!("127.0.0.1:{local_port}").parse().unwrap();
        let (ok, out, err) = client(
            &cluster,
            door,
            ROLE,
            &[DATABASE],
            "SELECT CURRENT_USER() LIKE 'app@%', DATABASE(), 40 + 2;\n",
        )
        .await;
        assert!(ok, "{flavor:?}: {err}");
        assert_eq!(
            out.trim(),
            format!("1\t{DATABASE}\t42"),
            "{flavor:?}: {err}"
        );

        // Routed to the asset, journaled under the name of the engine,
        // sealed, and reported to vauban-web from start to end.
        assert!(
            dial.asked
                .lock()
                .unwrap()
                .iter()
                .all(|(host, port)| host == SERVER_NAME && *port == cluster.port)
        );
        for _ in 0..200 {
            if listener.sql_sessions() == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let journals = backend.journals.lock().unwrap().clone();
        let served: Vec<_> = journals
            .iter()
            .filter(|(_, sink)| sink.text().contains("SELECT CURRENT_USER()"))
            .collect();
        assert_eq!(served.len(), 1, "{flavor:?}");
        let (session, sink) = served[0];
        let text = sink.text();
        assert!(text.contains("\"format\":\"mysql-jsonl-v1\""), "{text}");
        assert!(text.contains("LIKE '?', DATABASE(), ? + ?"), "{text}");
        assert!(!text.contains("40 + 2"), "{text}");
        let bytes = sink.bytes.lock().unwrap().clone();
        assert!(backend.seals.lock().unwrap().iter().any(
            |m| matches!(m, Message::DbRecordingEnd { session_id, protocol, blake3_hex, partial: false, .. }
                if session_id == session
                    && protocol == "mysql"
                    && *blake3_hex == blake3::hash(&bytes).to_hex().to_string())
        ));
        let reports = backend.reports.lock().unwrap().clone();
        assert!(reports.iter().any(
            |m| matches!(m, Message::DbSessionOpened { session_id, .. } if session_id == session)
        ));
        assert!(reports.iter().any(|m| matches!(
            m,
            Message::DbSessionClosed { session_id, end: DbSessionEnd::ClientClosed, .. }
                if session_id == session
        )));
        assert_eq!(
            listener.transports(),
            1,
            "{flavor:?}: the tunnel outlived it"
        );

        child.kill().unwrap();
        let _ = tokio::task::spawn_blocking(move || child.wait()).await;
        let _ = std::fs::remove_dir_all(&dir);
    }
}
