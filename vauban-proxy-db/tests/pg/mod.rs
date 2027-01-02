//! A real PostgreSQL server, a real `psql`, and the adapter between
//! them. Shared by the end-to-end tests of the PostgreSQL adapter.
#![allow(dead_code)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use russh::keys::PrivateKey;
use russh::server::{self, Auth, ChannelOpenHandle, Msg, Session};
use russh::{Channel, MethodKind, MethodSet};
use secrecy::SecretString;
use shared::asset_secret::SecretUse;
use shared::messages::{DbChannelResolution, DbGatewayAccess, DbRouteMode};
use shared::session_token::TokenRoute;
use tokio::net::{TcpListener, TcpStream};
use vauban_proxy_db::broker::BrokerError;
use vauban_proxy_db::engine::{Engine, FirstWord, SessionOutcome, Who, replayed};
use vauban_proxy_db::journal::Recorder;
use vauban_proxy_db::journal::testing::MemorySink;
use vauban_proxy_db::postgres::PostgresEngine;
use vauban_proxy_db::postgres::tracker::{Event, Sink};
use vauban_proxy_db::route::{BoxedStream, Dialer, Routes, Secrets, TokenGate};
use vauban_proxy_db::vault::VaultError;

pub const ROLE: &str = "app_ro";
pub const ROLE_PASSWORD: &str = "role-password";
pub const MD5_ROLE: &str = "app_md5";
pub const MD5_PASSWORD: &str = "md5-password";
pub const DATABASE: &str = "appdb";
pub const SERVER_NAME: &str = "db01.contoso.com";

static SEQ: AtomicUsize = AtomicUsize::new(0);

/// The directory of a PostgreSQL program, when the host has one.
fn bindir() -> Option<PathBuf> {
    let from_config = Command::new("pg_config")
        .arg("--bindir")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| PathBuf::from(String::from_utf8_lossy(&o.stdout).trim()));
    from_config
        .into_iter()
        .chain(
            std::env::var_os("PATH")
                .map(|p| std::env::split_paths(&p).collect::<Vec<_>>())
                .unwrap_or_default(),
        )
        .find(|dir| {
            ["initdb", "pg_ctl", "psql"]
                .iter()
                .all(|bin| dir.join(bin).is_file())
        })
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// A PostgreSQL server of its own, in a temporary directory: TLS with
/// a certificate for [`SERVER_NAME`] under a private CA, SCRAM for
/// [`ROLE`], MD5 for [`MD5_ROLE`]. Stopped and removed when dropped.
pub struct Cluster {
    bindir: PathBuf,
    dir: PathBuf,
    pub port: u16,
    /// The private CA, PEM.
    pub ca_pem: String,
    /// SHA-256 of the server certificate, hexadecimal.
    pub cert_pin: String,
}

impl Cluster {
    /// `None` when the host has no PostgreSQL: the caller skips.
    pub fn start() -> Option<Self> {
        let bindir = bindir()?;
        // A short path: a unix socket path is bounded.
        let dir = PathBuf::from(format!(
            "/tmp/vb-pg-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let data = dir.join("data");
        let port = free_port();

        // The private CA and the certificate of the server.
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "Contoso SQL CA");
        let ca_pem = ca_params.self_signed(&ca_key).unwrap().pem();
        let leaf_key = KeyPair::generate().unwrap();
        let leaf = CertificateParams::new(vec![SERVER_NAME.to_string()])
            .unwrap()
            .signed_by(&leaf_key, &Issuer::from_params(&ca_params, &ca_key))
            .unwrap();
        let cert_pin = {
            use sha2::{Digest, Sha256};
            Sha256::digest(leaf.der().as_ref())
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect()
        };

        let pwfile = dir.join("pw");
        std::fs::write(&pwfile, "admin-password\n").unwrap();
        // Whatever the language of the machine: macOS refuses to start without
        // one.
        let init = Command::new(bindir.join("initdb"))
            .env("LC_ALL", "C")
            .args(["-U", "postgres", "-E", "UTF8", "--no-sync"])
            .args(["--auth-local=trust", "--auth-host=scram-sha-256"])
            .arg(format!("--pwfile={}", pwfile.display()))
            .arg("-D")
            .arg(&data)
            .output()
            .unwrap();
        assert!(
            init.status.success(),
            "initdb: {}",
            String::from_utf8_lossy(&init.stderr)
        );

        std::fs::write(data.join("server.crt"), leaf.pem()).unwrap();
        let key_path = data.join("server.key");
        std::fs::write(&key_path, leaf_key.serialize_pem()).unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let mut conf = std::fs::read_to_string(data.join("postgresql.conf")).unwrap();
        conf.push_str(&format!(
            "\nport = {port}\nlisten_addresses = '127.0.0.1'\n\
             unix_socket_directories = '{}'\nssl = on\n\
             ssl_cert_file = 'server.crt'\nssl_key_file = 'server.key'\n\
             fsync = off\nlog_connections = on\nlog_statement = 'none'\n\
             max_connections = 40\n",
            dir.display()
        ));
        std::fs::write(data.join("postgresql.conf"), conf).unwrap();
        std::fs::write(
            data.join("pg_hba.conf"),
            format!(
                "local all all trust\n\
                 hostssl all {MD5_ROLE} 127.0.0.1/32 md5\n\
                 hostssl all all 127.0.0.1/32 scram-sha-256\n\
                 hostnossl all all 127.0.0.1/32 scram-sha-256\n"
            ),
        )
        .unwrap();

        let cluster = Self {
            bindir,
            dir,
            port,
            ca_pem,
            cert_pin,
        };
        let start = Command::new(cluster.bindir.join("pg_ctl"))
            .env("LC_ALL", "C")
            .arg("-D")
            .arg(&data)
            .arg("-l")
            .arg(cluster.dir.join("log"))
            .args(["-w", "-t", "60", "start"])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .output()
            .unwrap();
        assert!(
            start.status.success(),
            "pg_ctl start: {}\n{}",
            String::from_utf8_lossy(&start.stderr),
            cluster.log()
        );
        cluster.admin(&format!(
            "CREATE ROLE {ROLE} LOGIN PASSWORD '{ROLE_PASSWORD}'"
        ));
        cluster.admin(&format!(
            "SET password_encryption = 'md5'; \
             CREATE ROLE {MD5_ROLE} LOGIN PASSWORD '{MD5_PASSWORD}'"
        ));
        cluster.admin(&format!("CREATE DATABASE {DATABASE} OWNER {ROLE}"));
        cluster.admin(&format!("GRANT ALL ON DATABASE {DATABASE} TO {MD5_ROLE}"));
        Some(cluster)
    }

    /// Run SQL as the superuser, over the local socket.
    pub fn admin(&self, sql: &str) -> String {
        let out = Command::new(self.bindir.join("psql"))
            .env_clear()
            .args(["-X", "-At", "-v", "ON_ERROR_STOP=1", "-U", "postgres"])
            .arg("-h")
            .arg(&self.dir)
            .arg("-p")
            .arg(self.port.to_string())
            .args(["-d", "postgres", "-c", sql])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "admin sql failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    /// What the server logged.
    pub fn log(&self) -> String {
        std::fs::read_to_string(self.dir.join("log")).unwrap_or_default()
    }

    /// Run `psql` against `addr` (a door of the proxy) with `input`
    /// on its standard input. Returns (success, stdout, stderr).
    pub fn psql(&self, addr: SocketAddr, conninfo: &str, input: &str) -> (bool, String, String) {
        use std::io::Write;
        let mut child = Command::new(self.bindir.join("psql"))
            .env_clear()
            .env("PGCONNECT_TIMEOUT", "20")
            .args(["-X", "-At", "-v", "ON_ERROR_STOP=0", "-w"])
            .arg(format!(
                "host={} port={} {conninfo}",
                addr.ip(),
                addr.port()
            ))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).to_string(),
            String::from_utf8_lossy(&out.stderr).to_string(),
        )
    }
}

impl Cluster {
    /// Start `psql` running one statement, without waiting for it: the
    /// caller interrupts it, as a user presses Ctrl-C.
    pub fn spawn_psql(&self, addr: SocketAddr, conninfo: &str, sql: &str) -> std::process::Child {
        Command::new(self.bindir.join("psql"))
            .env_clear()
            .env("PGCONNECT_TIMEOUT", "20")
            .args(["-X", "-At", "-w"])
            .arg(format!(
                "host={} port={} {conninfo}",
                addr.ip(),
                addr.port()
            ))
            .args(["-c", sql])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    }
}

impl Drop for Cluster {
    fn drop(&mut self) {
        let _ = Command::new(self.bindir.join("pg_ctl"))
            .arg("-D")
            .arg(self.dir.join("data"))
            .args(["-m", "immediate", "-w", "stop"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

// ---------------------------------------------------------------------
// Doubles of the appliance around the adapter
// ---------------------------------------------------------------------

pub struct Gate;

impl TokenGate for Gate {
    fn verify(&self, _resolution: &DbChannelResolution, _route: TokenRoute) -> bool {
        true
    }
}

/// Stands for the supervisor broker: connects for real, on the
/// loopback, to the port asked. The host name is the asset's and
/// resolves nowhere: every server of these tests is local.
#[derive(Default)]
pub struct Dial {
    pub asked: Mutex<Vec<(String, u16)>>,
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
        let socket = TcpStream::connect(("127.0.0.1", port))
            .await
            .map_err(|_| BrokerError::Refused)?;
        let _ = socket.set_nodelay(true);
        Ok(Box::new(socket))
    }
}

/// `v1:<clear>` decrypts to `<clear>`.
#[derive(Default)]
pub struct Vault {
    pub asked: Mutex<Vec<String>>,
}

#[async_trait::async_trait]
impl Secrets for Vault {
    async fn decrypt(
        &self,
        _: SecretUse,
        _: &str,
        ciphertext: &str,
    ) -> Result<SecretString, VaultError> {
        self.asked.lock().unwrap().push(ciphertext.to_string());
        ciphertext
            .strip_prefix("v1:")
            .map(|clear| SecretString::from(clear.to_string()))
            .ok_or(VaultError::NotAnEnvelope)
    }
}

/// Keeps the events of the tracker.
#[derive(Default)]
pub struct Events(pub Mutex<Vec<Event>>);

impl Sink for Events {
    fn record(&self, event: Event) {
        self.0.lock().unwrap().push(event);
    }
}

// ---------------------------------------------------------------------
// An SSH gateway that forwards for real
// ---------------------------------------------------------------------

#[derive(Default)]
pub struct GatewaySeen {
    pub destinations: Mutex<Vec<(String, u32)>>,
}

#[derive(Clone)]
struct ForwardingGateway {
    seen: Arc<GatewaySeen>,
}

impl server::Handler for ForwardingGateway {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        if user == "tunnel" && password == "gw-password" {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host_to_connect: &str,
        port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.seen
            .destinations
            .lock()
            .unwrap()
            .push((host_to_connect.to_string(), port_to_connect));
        // Every server of these tests is on the loopback, whatever
        // name the route gives it.
        let target = TcpStream::connect(("127.0.0.1", port_to_connect as u16)).await;
        let Ok(mut target) = target else {
            reply.reject(russh::ChannelOpenFailure::ConnectFailed).await;
            return Ok(());
        };
        reply.accept().await;
        tokio::spawn(async move {
            let mut stream = channel.into_stream();
            let _ = tokio::io::copy_bidirectional(&mut stream, &mut target).await;
        });
        Ok(())
    }
}

/// A gateway listening on the loopback: its port, its pinned host
/// key, and what it was asked.
pub struct Gateway {
    pub port: u16,
    pub host_key: String,
    pub seen: Arc<GatewaySeen>,
}

impl Gateway {
    pub async fn start() -> Self {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).unwrap();
        let key = PrivateKey::from(russh::keys::ssh_key::private::Ed25519Keypair::from_seed(
            &seed,
        ));
        let host_key = key.public_key().to_openssh().unwrap();
        let seen = Arc::new(GatewaySeen::default());
        let config = Arc::new(server::Config {
            methods: MethodSet::from(&[MethodKind::Password][..]),
            auth_rejection_time: Duration::from_millis(10),
            auth_rejection_time_initial: Some(Duration::from_millis(0)),
            keys: vec![key],
            ..Default::default()
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let handler = ForwardingGateway {
            seen: Arc::clone(&seen),
        };
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                let (config, handler) = (Arc::clone(&config), handler.clone());
                tokio::spawn(async move {
                    if let Ok(running) = server::run_stream(config, socket, handler).await {
                        let _ = running.await;
                    }
                });
            }
        });
        Self {
            port,
            host_key,
            seen,
        }
    }
}

// ---------------------------------------------------------------------
// The proxy, as a client sees it
// ---------------------------------------------------------------------

/// What vauban-access would answer for a connection through a door.
#[derive(Clone)]
pub struct Asset {
    pub mode: DbRouteMode,
    pub role: String,
    pub password: Option<String>,
    pub database: Option<String>,
    pub tls_server_name: String,
    pub tls_ca_pem: Option<String>,
    pub tls_cert_pin: Option<String>,
    pub sql_port: u16,
    /// Port and pinned key of the gateway, for the routed modes.
    pub gateway: Option<(u16, String)>,
}

impl Asset {
    /// The asset of a cluster, reached by `mode`.
    pub fn of(cluster: &Cluster, mode: DbRouteMode, gateway: Option<&Gateway>) -> Self {
        Self {
            mode,
            role: ROLE.into(),
            password: Some(ROLE_PASSWORD.into()),
            database: Some(DATABASE.into()),
            tls_server_name: SERVER_NAME.into(),
            tls_ca_pem: Some(cluster.ca_pem.clone()),
            tls_cert_pin: None,
            sql_port: cluster.port,
            gateway: gateway.map(|g| (g.port, g.host_key.clone())),
        }
    }

    pub fn resolution(&self, session: usize, user_uuid: &str) -> DbChannelResolution {
        let routed = self.mode.uses_gateway();
        let tls = self.mode.uses_sql_tls();
        let (gw_port, gw_key) = self.gateway.clone().unwrap_or((0, String::new()));
        let sql_host = match self.mode {
            DbRouteMode::SshLoopback => "127.0.0.1".to_string(),
            _ => SERVER_NAME.to_string(),
        };
        DbChannelResolution {
            mandate_uuid: "m-1".into(),
            transport_id: "t-1".into(),
            session_id: format!("s-{session}"),
            user_uuid: user_uuid.into(),
            asset_uuid: "a-sql".into(),
            protocol: "postgres".into(),
            route_mode: self.mode,
            route_revision: 1,
            broker_host: if routed {
                "gw.contoso.com".into()
            } else {
                sql_host.clone()
            },
            broker_port: if routed { gw_port } else { self.sql_port },
            sql_host,
            sql_port: self.sql_port,
            tls_server_name: tls.then(|| self.tls_server_name.clone()),
            tls_ca_pem: if tls { self.tls_ca_pem.clone() } else { None },
            tls_cert_pin: if tls { self.tls_cert_pin.clone() } else { None },
            sql_role: self.role.clone(),
            sql_database: self.database.clone(),
            sql_password_ciphertext: self.password.as_ref().map(|p| format!("v1:{p}")),
            gateway: routed.then(|| DbGatewayAccess {
                asset_uuid: "a-gw".into(),
                username: "tunnel".into(),
                auth_type: "password".into(),
                password_ciphertext: Some("v1:gw-password".into()),
                private_key_ciphertext: None,
                passphrase_ciphertext: None,
                expected_host_key: gw_key,
            }),
            session_token: vec![1],
            session_deadline: None,
        }
    }
}

/// The adapter behind local doors. A door stands for the end of a
/// tunnel: every connection to it is one SQL connection of its user.
pub struct Proxy {
    engine: Arc<PostgresEngine>,
    routes: Arc<Routes>,
    asset: Asset,
    pub events: Arc<Events>,
    pub dial: Arc<Dial>,
    pub vault: Arc<Vault>,
    pub outcomes: Arc<Mutex<Vec<SessionOutcome>>>,
    /// The journal of every connection served, in order.
    pub journals: Arc<Mutex<Vec<MemorySink>>>,
    /// Routes that were refused before the adapter ran.
    pub route_failures: Arc<AtomicUsize>,
    /// Requests about a live connection that were carried out.
    pub technical: Arc<AtomicUsize>,
    /// Connections the adapter refused at their first packet.
    pub refused_first: Arc<AtomicUsize>,
    sessions: Arc<AtomicUsize>,
    doors: Mutex<HashMap<String, SocketAddr>>,
}

impl Proxy {
    /// Test the route of the asset as an administrator would from
    /// its page: open it, sign in, close.
    pub async fn probe(&self) -> Result<(), &'static str> {
        let upstream = self
            .routes
            .open(self.asset.resolution(9_000, "u-admin"))
            .await
            .map_err(|e| e.code())?;
        self.engine.probe(upstream).await
    }

    pub fn new(asset: Asset) -> Arc<Self> {
        let events = Arc::new(Events::default());
        let dial = Arc::new(Dial::default());
        let vault = Arc::new(Vault::default());
        let routes = Arc::new(Routes::new(
            Arc::new(Gate),
            dial.clone(),
            vault.clone(),
            None,
        ));
        Arc::new(Self {
            engine: Arc::new(PostgresEngine::new(events.clone())),
            routes,
            asset,
            events,
            dial,
            vault,
            outcomes: Arc::new(Mutex::new(Vec::new())),
            journals: Arc::new(Mutex::new(Vec::new())),
            route_failures: Arc::new(AtomicUsize::new(0)),
            technical: Arc::new(AtomicUsize::new(0)),
            refused_first: Arc::new(AtomicUsize::new(0)),
            sessions: Arc::new(AtomicUsize::new(0)),
            doors: Mutex::new(HashMap::new()),
        })
    }

    /// The door of `user_uuid`: where its SQL client connects.
    pub async fn door(self: &Arc<Self>, user_uuid: &str) -> SocketAddr {
        if let Some(addr) = self.doors.lock().unwrap().get(user_uuid) {
            return *addr;
        }
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        self.doors
            .lock()
            .unwrap()
            .insert(user_uuid.to_string(), addr);
        let (proxy, user) = (Arc::clone(self), user_uuid.to_string());
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                let _ = socket.set_nodelay(true);
                let (proxy, user) = (Arc::clone(&proxy), user.clone());
                tokio::spawn(async move {
                    // As the listener does: the adapter says what the
                    // connection is before anything is authorized.
                    let mut client: BoxedStream = Box::new(socket);
                    let who = Who {
                        user_uuid: &user,
                        asset_uuid: "a-sql",
                    };
                    let replay = match proxy.engine.first_word(&mut client, who).await {
                        FirstWord::Session { replay } => replay,
                        FirstWord::Technical(request) => {
                            // Authorized for the connection it is about;
                            // no session of its own.
                            let mut resolution = proxy.asset.resolution(0, &user);
                            resolution.session_id = request.session_id.clone();
                            if let Ok(upstream) = proxy.routes.open(resolution).await {
                                proxy.engine.technical(upstream, request).await;
                            }
                            proxy.technical.fetch_add(1, Ordering::SeqCst);
                            return;
                        }
                        FirstWord::Refused => {
                            proxy.refused_first.fetch_add(1, Ordering::SeqCst);
                            return;
                        }
                    };
                    let session = proxy.sessions.fetch_add(1, Ordering::SeqCst);
                    let resolution = proxy.asset.resolution(session, &user);
                    match proxy.routes.open(resolution).await {
                        Ok(upstream) => {
                            // The journal of the connection, in memory.
                            let sink = MemorySink::default();
                            let header = vauban_proxy_db::journal::header(
                                shared::db_mandate::Engine::Postgres,
                                upstream.resolution(),
                                std::time::SystemTime::now(),
                            );
                            let recorder =
                                Recorder::start(Box::new(sink.clone()), &header).unwrap();
                            proxy.journals.lock().unwrap().push(sink);
                            let outcome = proxy
                                .engine
                                .serve(replayed(replay, client), upstream, recorder.clone())
                                .await;
                            recorder.finish(
                                outcome.end,
                                outcome.bytes_to_engine,
                                outcome.bytes_to_client,
                            );
                            proxy.outcomes.lock().unwrap().push(outcome);
                        }
                        Err(_) => {
                            proxy.route_failures.fetch_add(1, Ordering::SeqCst);
                        }
                    }
                });
            }
        });
        addr
    }

    pub fn live_connections(&self) -> usize {
        self.engine.live_connections()
    }

    pub fn take_events(&self) -> Vec<Event> {
        std::mem::take(&mut self.events.0.lock().unwrap())
    }

    /// Wait until `n` connections have ended, and return how.
    pub async fn wait_outcomes(&self, n: usize) -> Vec<SessionOutcome> {
        for _ in 0..600 {
            let seen = self.outcomes.lock().unwrap().clone();
            if seen.len() >= n {
                return seen;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!(
            "expected {n} ended connections, got {:?}",
            self.outcomes.lock().unwrap()
        );
    }
}

/// What a journal may say of rows sent by `COPY ... FROM STDIN`: `psql` before
/// version 18 sends the `\\.` that ends them too.
pub fn as_copied(rows: &[u8]) -> [Vec<u8>; 2] {
    [rows.to_vec(), [rows, b"\\.\n"].concat()]
}

/// Run a blocking `psql` without holding a runtime worker.
pub async fn psql(
    cluster: &Arc<Cluster>,
    addr: SocketAddr,
    conninfo: &str,
    input: &str,
) -> (bool, String, String) {
    let (cluster, conninfo, input) = (Arc::clone(cluster), conninfo.to_string(), input.to_string());
    tokio::task::spawn_blocking(move || cluster.psql(addr, &conninfo, &input))
        .await
        .unwrap()
}

pub fn exists(path: &Path) -> bool {
    path.exists()
}
