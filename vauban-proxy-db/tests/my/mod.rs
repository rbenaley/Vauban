//! A real MySQL or MariaDB server, its native client, and the adapter
//! between them. Shared by the end-to-end tests of the MySQL adapter.
#![allow(dead_code)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use shared::messages::{DbChannelResolution, DbGatewayAccess, DbRouteMode};
use tokio::net::TcpListener;
use vauban_proxy_db::engine::{Engine, FirstWord, SessionOutcome, Who, replayed};
use vauban_proxy_db::journal::Recorder;
use vauban_proxy_db::journal::testing::MemorySink;
use vauban_proxy_db::mysql::MysqlEngine;
use vauban_proxy_db::postgres::tracker::Event;
use vauban_proxy_db::route::{BoxedStream, Routes};

use crate::pg::{Dial, Events, Gate, Gateway, Vault};

pub const ROLE: &str = "app";
pub const ROLE_PASSWORD: &str = "role-password";
pub const DATABASE: &str = "appdb";
pub const SERVER_NAME: &str = "db01.contoso.com";

static SEQ: AtomicUsize = AtomicUsize::new(0);

/// One template is made at a time: the tools that do it are not written to
/// run side by side.
static INIT: Mutex<()> = Mutex::new(());

/// Which engine a cluster runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flavor {
    Mysql,
    Mariadb,
}

impl Flavor {
    pub const ALL: [Flavor; 2] = [Flavor::Mysql, Flavor::Mariadb];

    fn env(self) -> &'static str {
        match self {
            Flavor::Mysql => "VAUBAN_TEST_MYSQL_BINDIR",
            Flavor::Mariadb => "VAUBAN_TEST_MARIADB_BINDIR",
        }
    }

    fn server(self) -> &'static str {
        match self {
            Flavor::Mysql => "mysqld",
            Flavor::Mariadb => "mariadbd",
        }
    }

    fn client(self) -> &'static str {
        match self {
            Flavor::Mysql => "mysql",
            Flavor::Mariadb => "mariadb",
        }
    }

    /// Where the packaged programs usually are, after the directory
    /// an environment variable names.
    fn candidates(self) -> Vec<PathBuf> {
        let mut dirs: Vec<PathBuf> = std::env::var_os(self.env())
            .map(PathBuf::from)
            .into_iter()
            .collect();
        let known: &[&str] = match self {
            Flavor::Mysql => &[
                "/opt/local/lib/mysql8/bin",
                "/usr/local/mysql/bin",
                "/usr/local/libexec",
            ],
            Flavor::Mariadb => &[
                "/opt/local/lib/mariadb-11.4/bin",
                "/opt/local/lib/mariadb-11.8/bin",
                "/opt/local/lib/mariadb-10.11/bin",
                "/usr/local/libexec",
            ],
        };
        dirs.extend(known.iter().map(PathBuf::from));
        dirs
    }

    fn bindir(self) -> Option<PathBuf> {
        self.candidates().into_iter().find(|dir| {
            dir.join(self.server()).is_file()
                && dir.join(self.client()).is_file()
                // A `mysqld` that is MariaDB is not MySQL.
                && (self == Flavor::Mariadb || !dir.join("mariadbd").is_file())
        })
    }

    /// The data directory every server of this engine starts from a copy of:
    /// making one takes seconds, copying it does not. Made once for each
    /// version, kept in the `tmp` of the target directory, and never started.
    fn template(self, bindir: &Path) -> PathBuf {
        let _one_at_a_time = INIT.lock().unwrap_or_else(|e| e.into_inner());
        let version = Command::new(bindir.join(self.server()))
            .args(["--no-defaults", "--version"])
            .output()
            .unwrap();
        // The program's path and its version, as one file name.
        let version: String = String::from_utf8_lossy(&version.stdout)
            .trim()
            .chars()
            .map(|c| match c {
                c if c.is_ascii_alphanumeric() || c == '.' => c,
                _ => '-',
            })
            .take(200)
            .collect();
        let root = Path::new(env!("CARGO_TARGET_TMPDIR"));
        let kept = root.join(format!("sql-{self:?}-{version}"));
        if kept.is_dir() {
            return kept;
        }

        // Made aside, then renamed: a run that is stopped leaves no half of
        // a template under the name the next one looks for.
        let making = root.join(format!("sql-{self:?}-making-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&making);
        let (data, tmp) = (making.join("data"), making.join("tmp"));
        // A temporary directory of its own: the engines put work files
        // there, under names that are not unique across processes.
        std::fs::create_dir_all(&tmp).unwrap();
        let init = match self {
            Flavor::Mysql => Command::new(bindir.join("mysqld"))
                .args(["--no-defaults", "--initialize-insecure"])
                .arg(format!("--datadir={}", data.display()))
                .arg(format!("--tmpdir={}", tmp.display()))
                .env("TMPDIR", &tmp)
                .output(),
            Flavor::Mariadb => Command::new(bindir.join("mariadb-install-db"))
                .args(["--no-defaults", "--auth-root-authentication-method=normal"])
                .arg(format!("--datadir={}", data.display()))
                .arg(format!("--tmpdir={}", tmp.display()))
                .env("TMPDIR", &tmp)
                .output(),
        }
        .unwrap();
        let renamed = init.status.success() && std::fs::rename(&data, &kept).is_ok();
        let _ = std::fs::remove_dir_all(&making);
        // Another run may have put its own there first.
        assert!(
            renamed || kept.is_dir(),
            "{self:?} init: {}",
            String::from_utf8_lossy(&init.stderr)
        );
        kept
    }
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// A server of its own, in a temporary directory: TLS with a
/// certificate for [`SERVER_NAME`] under a private CA, a role with a
/// password and a database. Stopped and removed when dropped.
pub struct Cluster {
    pub flavor: Flavor,
    bindir: PathBuf,
    dir: PathBuf,
    server: Child,
    pub port: u16,
    pub ca_pem: String,
}

impl Cluster {
    /// `None` when the host has no such engine: the caller skips.
    pub fn start(flavor: Flavor) -> Option<Self> {
        let bindir = flavor.bindir()?;
        let template = flavor.template(&bindir);
        let dir = PathBuf::from(format!(
            "/tmp/vb-my-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let data = dir.join("data");
        let port = free_port();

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
        std::fs::write(dir.join("ca.crt"), &ca_pem).unwrap();
        std::fs::write(dir.join("server.crt"), leaf.pem()).unwrap();
        std::fs::write(dir.join("server.key"), leaf_key.serialize_pem()).unwrap();

        // A temporary directory of its own: the engines put work
        // files there, under names that are not unique across
        // processes.
        let tmp = dir.join("tmp");
        std::fs::create_dir_all(&tmp).unwrap();
        let copied = Command::new("cp")
            .arg("-R")
            .arg(&template)
            .arg(&data)
            .output()
            .unwrap();
        if !copied.status.success() {
            // Nothing is left behind by a start that failed.
            let _ = std::fs::remove_dir_all(&dir);
            panic!(
                "{flavor:?} copy: {}",
                String::from_utf8_lossy(&copied.stderr)
            );
        }

        let mut command = Command::new(bindir.join(flavor.server()));
        command
            .arg("--no-defaults")
            .arg(format!("--datadir={}", data.display()))
            .arg(format!("--port={port}"))
            .arg("--bind-address=127.0.0.1")
            .arg(format!("--socket={}", dir.join("s").display()))
            .arg(format!("--pid-file={}", dir.join("pid").display()))
            .arg(format!("--log-error={}", dir.join("log").display()))
            .arg(format!("--ssl-ca={}", dir.join("ca.crt").display()))
            .arg(format!("--ssl-cert={}", dir.join("server.crt").display()))
            .arg(format!("--ssl-key={}", dir.join("server.key").display()))
            .arg("--max-allowed-packet=64M")
            .arg(format!("--tmpdir={}", tmp.display()))
            .env("TMPDIR", &tmp)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if flavor == Flavor::Mysql {
            command.arg("--mysqlx=OFF");
        }
        let server = command.spawn().unwrap();
        let cluster = Self {
            flavor,
            bindir,
            dir,
            server,
            port,
            ca_pem,
        };
        // Ready when the local socket answers.
        let mut ready = false;
        for _ in 0..240 {
            if cluster.try_admin("SELECT 1").is_some() {
                ready = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        assert!(ready, "{flavor:?} did not start:\n{}", cluster.log());
        for host in ["%", "localhost", "127.0.0.1"] {
            cluster.admin(&format!(
                "CREATE USER '{ROLE}'@'{host}' IDENTIFIED BY '{ROLE_PASSWORD}'"
            ));
        }
        cluster.admin(&format!("CREATE DATABASE {DATABASE}"));
        for host in ["%", "localhost", "127.0.0.1"] {
            cluster.admin(&format!(
                "GRANT ALL PRIVILEGES ON {DATABASE}.* TO '{ROLE}'@'{host}'"
            ));
        }
        Some(cluster)
    }

    fn try_admin(&self, sql: &str) -> Option<String> {
        let out = Command::new(self.bindir.join(self.flavor.client()))
            .env_clear()
            .args(["--no-defaults", "-uroot", "-N", "-B"])
            .arg(format!("--socket={}", self.dir.join("s").display()))
            .args(["-e", sql])
            .output()
            .ok()?;
        out.status
            .success()
            .then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
    }

    /// Run SQL as the administrator, over the local socket.
    pub fn admin(&self, sql: &str) -> String {
        self.try_admin(sql)
            .unwrap_or_else(|| panic!("admin sql failed: {sql}\n{}", self.log()))
    }

    pub fn log(&self) -> String {
        std::fs::read_to_string(self.dir.join("log")).unwrap_or_default()
    }

    fn client_command(&self, addr: SocketAddr, user: &str, extra: &[&str]) -> Command {
        let mut command = Command::new(self.bindir.join(self.flavor.client()));
        command
            .env_clear()
            .args(["--no-defaults", "--protocol=TCP", "-N", "-B", "--force"])
            .arg(format!("--host={}", addr.ip()))
            .arg(format!("--port={}", addr.port()))
            .arg(format!("--user={user}"))
            .arg("--max-allowed-packet=64M")
            .arg("--connect-timeout=20");
        // The SQL tab of a tunnel: no TLS of its own.
        match self.flavor {
            Flavor::Mysql => command.arg("--ssl-mode=DISABLED"),
            Flavor::Mariadb => command.arg("--skip-ssl"),
        };
        command.args(extra);
        command
    }

    /// Run the native client against `addr` (a door of the proxy) with
    /// `input` on its standard input. Returns (success, stdout, stderr).
    pub fn client(
        &self,
        addr: SocketAddr,
        user: &str,
        extra: &[&str],
        input: &str,
    ) -> (bool, String, String) {
        use std::io::Write;
        let mut child = self
            .client_command(addr, user, extra)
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

impl Drop for Cluster {
    fn drop(&mut self) {
        // SAFETY: the process is the server this value started.
        unsafe { libc::kill(self.server.id() as i32, libc::SIGTERM) };
        for _ in 0..100 {
            if matches!(self.server.try_wait(), Ok(Some(_))) {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let _ = self.server.kill();
        let _ = self.server.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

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
    pub gateway: Option<(u16, String)>,
}

impl Asset {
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
            protocol: "mysql".into(),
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
    engine: Arc<MysqlEngine>,
    routes: Arc<Routes>,
    asset: Asset,
    pub events: Arc<Events>,
    pub dial: Arc<Dial>,
    pub vault: Arc<Vault>,
    pub outcomes: Arc<Mutex<Vec<SessionOutcome>>>,
    pub journals: Arc<Mutex<Vec<MemorySink>>>,
    pub route_failures: Arc<AtomicUsize>,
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
            engine: Arc::new(MysqlEngine::new(events.clone())),
            routes,
            asset,
            events,
            dial,
            vault,
            outcomes: Arc::new(Mutex::new(Vec::new())),
            journals: Arc::new(Mutex::new(Vec::new())),
            route_failures: Arc::new(AtomicUsize::new(0)),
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
                    // As the listener does.
                    let mut client: BoxedStream = Box::new(socket);
                    let who = Who {
                        user_uuid: &user,
                        asset_uuid: "a-sql",
                    };
                    let FirstWord::Session { replay } =
                        proxy.engine.first_word(&mut client, who).await
                    else {
                        return;
                    };
                    let session = proxy.sessions.fetch_add(1, Ordering::SeqCst);
                    let resolution = proxy.asset.resolution(session, &user);
                    match proxy.routes.open(resolution).await {
                        Ok(upstream) => {
                            let sink = MemorySink::default();
                            let header = vauban_proxy_db::journal::header(
                                shared::db_mandate::Engine::Mysql,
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

/// Run the blocking native client without holding a runtime worker.
pub async fn client(
    cluster: &Arc<Cluster>,
    addr: SocketAddr,
    user: &str,
    extra: &[&'static str],
    input: &str,
) -> (bool, String, String) {
    let (cluster, user, input, extra) = (
        Arc::clone(cluster),
        user.to_string(),
        input.to_string(),
        extra.to_vec(),
    );
    tokio::task::spawn_blocking(move || cluster.client(addr, &user, &extra, &input))
        .await
        .unwrap()
}
