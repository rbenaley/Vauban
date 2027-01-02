/// VAUBAN Web - Test infrastructure.
///
/// Common utilities for integration tests.
// Re-export test macros for all test files
pub use vauban_web::{assert_err, assert_none, assert_ok, assert_some, unwrap_ok, unwrap_some};

pub mod provisioning_mocks;

use axum::{Router, extract::Path, http::HeaderValue, response::Redirect};
use axum_test::TestServer;
use diesel::{ExpressionMethods, QueryDsl};
use diesel_async::AsyncPgConnection;
use diesel_async::RunQueryDsl as _;
use diesel_async::pooled_connection::AsyncDieselConnectionManager;
use diesel_async::pooled_connection::deadpool::Pool;
use secrecy::ExposeSecret;
use tokio::sync::OnceCell;

use vauban_web::{
    AppState,
    cache::CacheConnection,
    config::{Config, Environment},
    db::DbPool,
    models::user::AuthSource,
    services::auth::AuthService,
    services::broadcast::BroadcastService,
    services::rate_limit::RateLimiter,
};

/// A public key as the asset page shows it (ADR 015), for a row that holds
/// a sealed identity key: without one web takes the pair for a former one.
pub fn identity_public_key() -> String {
    use base64::Engine as _;
    let pair = shared::composite_sig::CompositeSigningKey::from_seed(&[9; 64]);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(pair.public_key().to_bytes())
}

/// For a layer tested alone: the request comes from an administrator, as the
/// authentication and permission layers would say.
pub async fn as_an_administrator(
    mut req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    req.extensions_mut()
        .insert(vauban_web::middleware::auth::AuthUser {
            // Of nobody: the cuts of the other tests are not noted with it.
            uuid: "administrator-of-a-layer-test".into(),
            username: "admin".into(),
            mfa_verified: true,
            is_superuser: true,
            is_staff: true,
        });
    req.extensions_mut()
        .insert(vauban_web::auth::PermissionContext {
            assets_manage: true,
            access_rules_read: true,
            groups_read: true,
            ..Default::default()
        });
    next.run(req).await
}

/// Mapping compiled by [`TestApp::spawn_ldap_aggregation`].
pub const TEST_AGGREGATION_MAPPING: &[u8] = b"\
resolve user-attr memberOf\n\
static cn=vauban-admins,ou=groups,dc=example,dc=com Administrators\n\
match cn={name},ou=groups,dc=example,dc=com {name}\n";

/// Directory key that [`TEST_AGGREGATION_MAPPING`] `match` captures as `name`.
pub fn test_aggregation_group_key(name: &str) -> String {
    format!("cn={name},ou=groups,dc=example,dc=com")
}

/// Static-rule key that maps to the reserved target `Administrators`.
pub const TEST_ADMINS_DIRECTORY_KEY: &str = "cn=vauban-admins,ou=groups,dc=example,dc=com";

/// Shared fingerprint map backing the [`StaticHostIdentityVerifier`]:
/// `(ip, port) -> fingerprint presented when challenged`. Tests seed it
/// through [`TestApp::pin_host_fingerprint`].
pub type FingerprintMap =
    std::sync::Arc<std::sync::Mutex<std::collections::HashMap<(std::net::IpAddr, u16), String>>>;

/// Deterministic [`HostIdentityVerifier`] stub for the Vault Secrets
/// provenance E2E tests: "challenging `ip:port`" simply reads the
/// fingerprint from a map seeded by the test. A missing entry is an
/// error (like an unreachable host — fail-closed). Every challenge
/// increments a counter so the 60 s verification cache can be pinned
/// (second call = no new challenge).
pub struct StaticHostIdentityVerifier {
    pub fingerprints: FingerprintMap,
    pub challenges: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl vauban_web::services::vault_provenance::HostIdentityVerifier for StaticHostIdentityVerifier {
    fn observe_fingerprint<'a>(
        &'a self,
        _state: &'a AppState,
        probe: vauban_web::services::vault_provenance::HostIdentityProbe<'a>,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = vauban_web::error::AppResult<String>> + Send + 'a>,
    > {
        self.challenges
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let observed = self
            .fingerprints
            .lock()
            .expect("fingerprint map lock")
            .get(&(probe.ip, probe.port))
            .cloned();
        Box::pin(async move {
            observed.ok_or_else(|| {
                vauban_web::error::AppError::Ipc(
                    "static verifier: no fingerprint pinned for target".to_string(),
                )
            })
        })
    }
}

/// Long-lived mock `proxy-iacs` for integration tests.
///
/// Answers `IacsTunnelOpen` with success, `IacsTunnelSnapshotRequest`
/// with an empty entry list, and ignores terminate/health noise.
/// Required since connect-iacs is fail-closed when
/// `AppState.proxy_iacs` is `None`.
///
/// The client's response pump MUST run on a dedicated OS thread with
/// its own Tokio runtime -- NOT `tokio::spawn` on the per-test
/// runtime. `TestApp` is a process-wide `OnceCell`; a pump tied to
/// the first `#[tokio::test]` runtime dies when that test ends and
/// leaves every later connect-iacs call hanging / 500.
///
/// The pump uses `process_incoming_blocking_on` (poll-based `recv`)
/// rather than the AsyncFd `process_incoming` loop so dense E2E
/// suites cannot lose an `IacsTunnelOpened` to an edge-trigger race.
pub fn spawn_mock_proxy_iacs_always_open()
-> std::sync::Arc<vauban_web::ipc::proxy_iacs::ProxyIacsClient> {
    use shared::messages::Message;

    let (web_side, proxy_side) = shared::ipc::IpcChannel::pair().expect("iacs mock ipc pair");
    let read_fd = web_side.read_fd();
    let write_fd = web_side.write_fd();
    std::mem::forget(web_side);
    let client = vauban_web::ipc::proxy_iacs::ProxyIacsClient::new(read_fd, write_fd)
        .expect("mock ProxyIacsClient");

    let client_for_pump = std::sync::Arc::clone(&client);
    std::thread::Builder::new()
        .name("mock-proxy-iacs-pump".into())
        .spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("mock-proxy-iacs pump runtime");
            let _ = client_for_pump.process_incoming_blocking_on(&rt);
        })
        .expect("spawn mock-proxy-iacs pump thread");

    std::thread::Builder::new()
        .name("mock-proxy-iacs".into())
        .spawn(move || {
            loop {
                match proxy_side.recv() {
                    Ok(Message::IacsTunnelOpen {
                        request_id,
                        session_id,
                        ..
                    }) => {
                        if let Err(e) = proxy_side.send(&Message::IacsTunnelOpened {
                            request_id,
                            session_id,
                            success: true,
                            error: None,
                        }) {
                            eprintln!("mock-proxy-iacs: open ack failed: {e}");
                            break;
                        }
                    }
                    Ok(Message::IacsTunnelSnapshotRequest { request_id }) => {
                        if let Err(e) = proxy_side.send(&Message::IacsTunnelSnapshotResponse {
                            request_id,
                            entries: vec![],
                        }) {
                            eprintln!("mock-proxy-iacs: snapshot ack failed: {e}");
                            break;
                        }
                    }
                    Ok(Message::IacsTunnelTerminate { .. })
                    | Ok(Message::IacsProxyHealth { .. }) => {}
                    Ok(_) => {}
                    Err(e) => {
                        eprintln!("mock-proxy-iacs: recv ended: {e}");
                        break;
                    }
                }
            }
        })
        .expect("spawn mock-proxy-iacs thread");

    client
}

/// What vauban-web sent to the mock SSH proxy of the SFTP test app.
pub static SFTP_PROXY_LOG: std::sync::Mutex<Vec<shared::messages::Message>> =
    std::sync::Mutex::new(Vec::new());

/// The messages the SFTP test app sent to its proxy so far.
pub fn sftp_proxy_log() -> Vec<shared::messages::Message> {
    SFTP_PROXY_LOG
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

/// Wait until the mock proxy has received a message `matches` accepts.
pub async fn wait_sftp_proxy_message(
    matches: impl Fn(&shared::messages::Message) -> bool,
) -> shared::messages::Message {
    for _ in 0..200 {
        if let Some(found) = sftp_proxy_log().into_iter().find(|m| matches(m)) {
            return found;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!("the mock SSH proxy did not receive the expected message");
}

/// A `ProxySshClient` whose other end records what it receives. Stands
/// for vauban-proxy-ssh in the SFTP test app: the web tier announces
/// mandate addresses to it and pushes revocations and closes.
pub fn spawn_mock_proxy_ssh_recording() -> std::sync::Arc<vauban_web::ipc::ProxySshClient> {
    let (web_side, proxy_side) = shared::ipc::IpcChannel::pair().expect("ssh mock ipc pair");
    let read_fd = web_side.read_fd();
    let write_fd = web_side.write_fd();
    std::mem::forget(web_side);
    let client =
        vauban_web::ipc::ProxySshClient::new(read_fd, write_fd).expect("mock ProxySshClient");
    std::thread::Builder::new()
        .name("mock-proxy-ssh".into())
        .spawn(move || {
            while let Ok(message) = proxy_side.recv() {
                SFTP_PROXY_LOG
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(message);
            }
        })
        .expect("spawn mock-proxy-ssh thread");
    client
}

/// The SQL role whose route test the mock SQL proxy answers with a
/// refusal of the engine.
pub const DB_PROBE_REFUSED_ROLE: &str = "refused_role";

/// The SQL role whose route test the mock SQL proxy answers as the real
/// one does when it already runs as many tests as it can.
pub const DB_PROBE_BUSY_ROLE: &str = "busy_role";

/// What vauban-web sent to the mock SQL proxy of the database test app.
pub static DB_PROXY_LOG: std::sync::Mutex<Vec<shared::messages::Message>> =
    std::sync::Mutex::new(Vec::new());

/// The messages the database test app sent to its proxy so far.
pub fn db_proxy_log() -> Vec<shared::messages::Message> {
    DB_PROXY_LOG
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

/// Wait until the mock SQL proxy has received a message `matches`
/// accepts.
pub async fn wait_db_proxy_message(
    matches: impl Fn(&shared::messages::Message) -> bool,
) -> shared::messages::Message {
    for _ in 0..200 {
        if let Some(found) = db_proxy_log().into_iter().find(|m| matches(m)) {
            return found;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!("the mock SQL proxy did not receive the expected message");
}

/// A `ProxyDbClient` whose other end records what it receives. Stands
/// for vauban-proxy-db in the database test app, and says it is ready:
/// a test that wants the service unavailable calls `set_ready(false)`
/// and puts it back.
pub fn spawn_mock_proxy_db_recording() -> std::sync::Arc<vauban_web::ipc::ProxyDbClient> {
    let (web_side, proxy_side) = shared::ipc::IpcChannel::pair().expect("db mock ipc pair");
    let read_fd = web_side.read_fd();
    let write_fd = web_side.write_fd();
    std::mem::forget(web_side);
    let client =
        vauban_web::ipc::ProxyDbClient::new(read_fd, write_fd).expect("mock ProxyDbClient");
    client.set_ready(true);
    // The answers of the mock are read on a thread of its own, as for
    // the IACS mock: the test app outlives the runtime of one test.
    let client_for_pump = std::sync::Arc::clone(&client);
    std::thread::Builder::new()
        .name("mock-proxy-db-pump".into())
        .spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("mock-proxy-db pump runtime");
            let _ = client_for_pump.process_incoming_blocking_on(&rt);
        })
        .expect("spawn mock-proxy-db pump thread");
    std::thread::Builder::new()
        .name("mock-proxy-db".into())
        .spawn(move || {
            while let Ok(message) = proxy_side.recv() {
                // A route test is answered: refused for the role a
                // test names so, signed in for any other.
                if let shared::messages::Message::DbProbe {
                    request_id,
                    resolution,
                } = &message
                {
                    let code = match resolution.sql_role.as_str() {
                        DB_PROBE_REFUSED_ROLE => Some("my_engine_refused".to_string()),
                        DB_PROBE_BUSY_ROLE => Some("probe_busy".to_string()),
                        _ => None,
                    };
                    let _ = proxy_side.send(&shared::messages::Message::DbProbeResult {
                        request_id: *request_id,
                        code,
                    });
                }
                DB_PROXY_LOG
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(message);
            }
        })
        .expect("spawn mock-proxy-db thread");
    client
}

/// Test application wrapper.
/// Events a fake audit service received: type and details.
pub type AuditLog =
    std::sync::Arc<std::sync::Mutex<Vec<(shared::messages::AuditEventType, String)>>>;

/// Plug a fake audit service into `state`: every event is recorded, and a
/// critical one is acknowledged when `accept`, refused otherwise.
pub fn fake_audit(state: &mut AppState, accept: bool) -> AuditLog {
    fake_audit_with(state, move |_, _| accept)
}

/// `(outcome, reason, still_pending)` a [`FakeMcpProxy`] answers a decision
/// (`approve` | `deny`) with; `None` = no answer.
pub type HitlAnswer = fn(&str) -> Option<(&'static str, &'static str, bool)>;

/// The proxy that applies every decision as asked.
pub fn as_decided(decision: &str) -> Option<(&'static str, &'static str, bool)> {
    use shared::mcp_hitl_outcome as said;
    let done = if decision == "approve" {
        said::APPROVED
    } else {
        said::DENIED
    };
    Some((done, "", false))
}

/// The proxy's end of web's pipe: keeps what web sends and answers the HITL
/// decisions, as the real one does. Dropped, its pipe is closed.
pub struct FakeMcpProxy {
    pipe: std::sync::Arc<shared::ipc::IpcChannel>,
    received: std::sync::Arc<std::sync::Mutex<Vec<shared::messages::Message>>>,
    answer: std::sync::Arc<std::sync::Mutex<HitlAnswer>>,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    reader: Option<std::thread::JoinHandle<()>>,
}

impl FakeMcpProxy {
    pub fn new(pipe: shared::ipc::IpcChannel) -> Self {
        use shared::messages::Message;
        let pipe = std::sync::Arc::new(pipe);
        let received = std::sync::Arc::<std::sync::Mutex<Vec<Message>>>::default();
        let answer = std::sync::Arc::new(std::sync::Mutex::new(as_decided as HitlAnswer));
        let stop = std::sync::Arc::<std::sync::atomic::AtomicBool>::default();
        let (own, kept) = (pipe.clone(), received.clone());
        let (say, over) = (answer.clone(), stop.clone());
        let reader = std::thread::spawn(move || {
            while !std::sync::atomic::AtomicBool::load(&over, std::sync::atomic::Ordering::SeqCst) {
                let Ok(msg) = own.try_recv() else {
                    std::thread::sleep(std::time::Duration::from_millis(2));
                    continue;
                };
                kept.lock().unwrap().push(msg.clone());
                if let Message::McpHitlDecision {
                    request_id,
                    session_id,
                    pending_id,
                    decision,
                    ..
                } = msg
                {
                    let said = (*say.lock().unwrap())(&decision);
                    if let Some((outcome, reason, still_pending)) = said {
                        let _ = own.send(&Message::McpHitlOutcome {
                            request_id,
                            session_id,
                            pending_id,
                            outcome: outcome.into(),
                            reason: reason.into(),
                            still_pending,
                        });
                    }
                }
            }
        });
        Self {
            pipe,
            received,
            answer,
            stop,
            reader: Some(reader),
        }
    }

    pub fn send(&self, msg: &shared::messages::Message) -> shared::ipc::Result<()> {
        self.pipe.send(msg)
    }

    pub fn answer_with(&self, answer: HitlAnswer) {
        *self.answer.lock().unwrap() = answer;
    }

    /// What web sent since the last call.
    pub fn take_received(&self) -> Vec<shared::messages::Message> {
        std::mem::take(&mut *self.received.lock().unwrap())
    }
}

impl Drop for FakeMcpProxy {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
    }
}

/// [`fake_audit`] whose answer depends on the event: `decide(type,
/// details)` acknowledges (`true`) or refuses it.
pub fn fake_audit_deciding(
    state: &mut AppState,
    decide: impl Fn(&shared::messages::AuditEventType, &str) -> bool + Send + 'static,
) -> AuditLog {
    fake_audit_with(state, decide)
}

fn fake_audit_with(
    state: &mut AppState,
    decide: impl Fn(&shared::messages::AuditEventType, &str) -> bool + Send + 'static,
) -> AuditLog {
    use shared::messages::Message;
    let (web_side, audit_side) = shared::ipc::IpcChannel::pair().unwrap();
    let client =
        vauban_web::ipc::AuditClient::new(web_side.read_fd(), web_side.write_fd()).unwrap();
    std::mem::forget(web_side);
    let pump = std::sync::Arc::clone(&client);
    tokio::spawn(async move { pump.process_incoming().await });
    state.audit_client = Some(client);
    let log: AuditLog = std::sync::Arc::default();
    let seen = std::sync::Arc::clone(&log);
    std::thread::spawn(move || {
        while let Ok(msg) = audit_side.recv() {
            let reply = match msg {
                Message::AuditEvent {
                    timestamp,
                    event_type,
                    details,
                    ..
                } => {
                    let accept = decide(&event_type, &details);
                    seen.lock().unwrap().push((event_type, details));
                    if accept {
                        Message::AuditAck { timestamp }
                    } else {
                        Message::AuditNack {
                            timestamp,
                            error: "refused by the test".into(),
                        }
                    }
                }
                _ => continue,
            };
            if audit_side.send(&reply).is_err() {
                break;
            }
        }
    });
    log
}

/// Divide by ten what Vauban waits for after a failure: the tests that break
/// something would otherwise spend their time there. A test that plays with
/// such a wait takes it from [`vauban_web::waits::wait`] too.
pub fn shorten_waits() {
    vauban_web::waits::shorten_for_tests(10);
}

/// Point `config` at `VAUBAN_TEST_DATABASE_URL` when it is set: two runs on
/// one database erase each other's rows. The tests empty the database they
/// use, so only one named `vauban_test*` is taken; `DATABASE_URL`, which a
/// shell may set to a real one, is not read.
pub fn use_given_database(config: &mut Config) {
    let Ok(url) = std::env::var("VAUBAN_TEST_DATABASE_URL") else {
        return;
    };
    let name = url.rsplit('/').next().unwrap_or_default();
    assert!(
        name.starts_with("vauban_test"),
        "VAUBAN_TEST_DATABASE_URL must name a vauban_test* database, not `{name}`"
    );
    config.database.url = url.into();
}

/// An asset's `connection_config` as stored now.
pub async fn config_of(
    app: &TestApp,
    asset: &vauban_web::models::asset::Asset,
) -> serde_json::Value {
    use diesel::{ExpressionMethods, QueryDsl};
    use diesel_async::RunQueryDsl;
    use vauban_web::schema::assets;
    let mut conn = app.get_conn().await;
    assets::table
        .filter(assets::id.eq(asset.id))
        .select(assets::connection_config)
        .first(&mut conn)
        .await
        .unwrap()
}

/// The flash messages a redirect carries (the cookie is base64 JSON,
/// then a signature).
pub fn flash_of(r: &axum_test::TestResponse) -> String {
    use base64::Engine;
    r.headers()
        .get_all(axum::http::header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .filter_map(|c| c.strip_prefix("__vauban_flash="))
        .filter_map(|c| c.split(['.', ';']).next())
        .filter_map(|b| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(b)
                .or_else(|_| base64::engine::general_purpose::STANDARD.decode(b))
                .ok()
        })
        .map(|raw| String::from_utf8_lossy(&raw).into_owned())
        .collect::<Vec<_>>()
        .join(" ")
}

/// A row held `FOR NO KEY UPDATE` by another connection, to make a write
/// lose its race on purpose (an `UPDATE` waits on it; an insert whose
/// foreign key points at the row does not): take the row, start the write under test, wait
/// until it waits on the lock ([`RowHold::wait_for_waiter`]), change the
/// row on [`RowHold::conn`], then [`RowHold::commit`]. The write then finds
/// the row changed, in that order every run.
pub struct RowHold {
    conn: vauban_web::db::DbConnection,
    watch: vauban_web::db::DbConnection,
}

/// One statement [`RowHold::cancel_waiter`] found waiting on the lock.
#[derive(diesel::QueryableByName, PartialEq)]
struct Statement {
    #[diesel(sql_type = diesel::sql_types::Integer)]
    pid: i32,
    #[diesel(sql_type = diesel::sql_types::Nullable<diesel::sql_types::Text>)]
    since: Option<String>,
    #[diesel(sql_type = diesel::sql_types::Bool)]
    sent: bool,
}

impl RowHold {
    /// Lock row `id` of `table` (a fixed table name from the test).
    pub async fn take(app: &TestApp, table: &str, id: impl Into<i64>) -> Self {
        use diesel_async::RunQueryDsl;
        let mut conn = app.get_conn().await;
        diesel::sql_query("BEGIN").execute(&mut conn).await.unwrap();
        diesel::sql_query(format!(
            "SELECT id FROM {table} WHERE id = $1 FOR NO KEY UPDATE"
        ))
        .bind::<diesel::sql_types::BigInt, _>(id.into())
        .execute(&mut conn)
        .await
        .unwrap();
        let watch = app.get_conn().await;
        Self { conn, watch }
    }

    /// Lock row `id` of `table` against its foreign keys too: a statement
    /// that names the row runs, then waits for the check of its key.
    pub async fn take_key(app: &TestApp, table: &str, id: i32) -> Self {
        use diesel_async::RunQueryDsl;
        let mut hold = Self::take(app, table, id).await;
        diesel::sql_query(format!("SELECT id FROM {table} WHERE id = $1 FOR UPDATE"))
            .bind::<diesel::sql_types::Integer, _>(id)
            .execute(&mut hold.conn)
            .await
            .unwrap();
        hold
    }

    /// Lock the rows `select` finds (a fixed text of the test, ended by `id`).
    pub async fn lock_rows(&mut self, select: &str, id: i32) {
        use diesel_async::RunQueryDsl;
        diesel::sql_query(format!("{select}{id} FOR UPDATE"))
            .execute(&mut self.conn)
            .await
            .unwrap();
    }

    /// Lock the whole `table` (a fixed table name from the test) `ACCESS
    /// EXCLUSIVE`: every statement on it, reads included, waits until
    /// [`RowHold::commit`]. Pair with [`RowHold::cancel_waiter`] to make
    /// one query of a request fail with a database error.
    pub async fn lock_table(app: &TestApp, table: &str) -> Self {
        use diesel_async::RunQueryDsl;
        let mut conn = app.get_conn().await;
        diesel::sql_query("BEGIN").execute(&mut conn).await.unwrap();
        diesel::sql_query(format!("LOCK TABLE {table} IN ACCESS EXCLUSIVE MODE"))
            .execute(&mut conn)
            .await
            .unwrap();
        let watch = app.get_conn().await;
        Self { conn, watch }
    }

    /// Wait until a statement starting with `prefix` waits on the lock,
    /// then cancel it (`pg_cancel_backend`): the code under test gets a
    /// database error from that statement, and its connection stays usable.
    pub async fn cancel_waiter(&mut self, prefix: &str) {
        use diesel_async::RunQueryDsl;
        self.wait_for_waiter(prefix).await;
        let pattern = format!("{prefix}%");
        // A cancel is a signal: until the statement has left the lock, the
        // next call would find it again and cancel it instead of its own.
        let waiting = "FROM pg_stat_activity WHERE datname = current_database() \
             AND wait_event_type = 'Lock' AND query ILIKE $1";
        let hit: Vec<Statement> = diesel::sql_query(format!(
            "SELECT pid, xact_start::text AS since, pg_cancel_backend(pid) AS sent {waiting}"
        ))
        .bind::<diesel::sql_types::Text, _>(&pattern)
        .load(&mut self.watch)
        .await
        .unwrap();
        assert!(hit.iter().all(|s| s.sent));
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            let still: Vec<Statement> = diesel::sql_query(format!(
                "SELECT pid, xact_start::text AS since, true AS sent {waiting}"
            ))
            .bind::<diesel::sql_types::Text, _>(&pattern)
            .load(&mut self.watch)
            .await
            .unwrap();
            if !still.iter().any(|s| hit.contains(s)) {
                return;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "`{prefix}` was not cancelled"
            );
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    }

    /// Release the row to the statement waiting on it, and hold it again
    /// right behind that statement: the next holder queues on the row
    /// before it is released, so the code under test cannot write in
    /// between. Returns the next hold.
    pub async fn pass_on(self, app: &TestApp, table: &str, id: i32) -> Self {
        let mut prev = self;
        let release = async move {
            prev.wait_for_waiter(&format!("SELECT id FROM {table}"))
                .await;
            prev.commit().await;
        };
        let (next, ()) = tokio::join!(Self::take(app, table, id), release);
        next
    }

    /// Wait until a statement starting with `prefix` (`UPDATE "assets"`)
    /// waits on a lock; panics after 5 s.
    pub async fn wait_for_waiter(&mut self, prefix: &str) {
        self.wait_for_waiters(prefix, 1).await;
    }

    /// Wait until `n` statements starting with `prefix` wait on a lock.
    pub async fn wait_for_waiters(&mut self, prefix: &str, n: i64) {
        use diesel_async::RunQueryDsl;
        #[derive(diesel::QueryableByName)]
        struct Waiting {
            #[diesel(sql_type = diesel::sql_types::BigInt)]
            n: i64,
        }
        for _ in 0..500 {
            let w: Waiting = diesel::sql_query(
                "SELECT count(*) AS n FROM pg_stat_activity \
                 WHERE datname = current_database() AND wait_event_type = 'Lock' \
                 AND query ILIKE $1",
            )
            .bind::<diesel::sql_types::Text, _>(format!("{prefix}%"))
            .get_result(&mut self.watch)
            .await
            .unwrap();
            if w.n >= n {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        #[derive(diesel::QueryableByName)]
        struct Activity {
            #[diesel(sql_type = diesel::sql_types::Text)]
            q: String,
        }
        let seen: Vec<Activity> = diesel::sql_query(
            "SELECT coalesce(wait_event_type, '-') || ' ' || coalesce(state, '-') || ' ' \
             || left(query, 120) AS q FROM pg_stat_activity \
             WHERE datname = current_database() AND pid <> pg_backend_pid()",
        )
        .load(&mut self.watch)
        .await
        .unwrap_or_default();
        let seen: Vec<String> = seen.into_iter().map(|a| a.q).collect();
        panic!("{n} statement(s) `{prefix}` never waited on the held row; seen: {seen:#?}");
    }

    /// Wait until a statement starting with `prefix` waits on a lock and
    /// return when it started (`query_start`): two waits of one statement
    /// give the same value, two statements of one connection do not.
    pub async fn waiter_started(&mut self, prefix: &str) -> String {
        use diesel::OptionalExtension;
        use diesel_async::RunQueryDsl;
        #[derive(diesel::QueryableByName)]
        struct Started {
            #[diesel(sql_type = diesel::sql_types::Text)]
            at: String,
        }
        for _ in 0..500 {
            let row: Option<Started> = diesel::sql_query(
                "SELECT max(query_start)::text AS at FROM pg_stat_activity \
                 WHERE datname = current_database() AND wait_event_type = 'Lock' \
                 AND query ILIKE $1 HAVING count(*) > 0",
            )
            .bind::<diesel::sql_types::Text, _>(format!("{prefix}%"))
            .get_result(&mut self.watch)
            .await
            .optional()
            .unwrap();
            if let Some(row) = row {
                return row.at;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        // Panics with what was seen instead.
        self.wait_for_waiter(prefix).await;
        unreachable!("a waiter appeared only after the deadline")
    }

    /// The connection holding the row, to change it before the commit.
    pub fn conn(&mut self) -> &mut vauban_web::db::DbConnection {
        &mut self.conn
    }

    /// Commit the change: the waiting write goes on and finds it.
    pub async fn commit(mut self) {
        use diesel_async::RunQueryDsl;
        diesel::sql_query("COMMIT")
            .execute(&mut self.conn)
            .await
            .unwrap();
    }
}

/// Make the next `n` compare-and-swap writes of asset `id` lose: each
/// `UPDATE "assets"` waits on the held row while another writer changes
/// its `connection_config`, then finds the row changed. `hold` is taken
/// before the code under test starts.
///
/// A write that lost can queue on the row once more while it rechecks
/// the new version (it re-locks it): that is the same statement (same
/// `query_start`), already lost whatever happens next, so the row is only
/// passed on, and not counted again.
pub async fn lose_asset_writes(mut hold: RowHold, app: &TestApp, id: i32, n: usize) {
    use diesel_async::RunQueryDsl;
    let mut last: Option<String> = None;
    let mut lost = 0;
    loop {
        let started = hold.waiter_started("UPDATE \"assets\"").await;
        if last.as_deref() != Some(started.as_str()) {
            diesel::sql_query(
                "UPDATE assets SET connection_config = connection_config \
                 || jsonb_build_object('concurrent_write', $2) WHERE id = $1",
            )
            .bind::<diesel::sql_types::Integer, _>(id)
            .bind::<diesel::sql_types::Integer, _>(lost as i32)
            .execute(hold.conn())
            .await
            .unwrap();
            last = Some(started);
            lost += 1;
            if lost == n {
                hold.commit().await;
                return;
            }
        }
        hold = hold.pass_on(app, "assets", id).await;
    }
}

pub struct TestApp {
    pub server: TestServer,
    pub db_pool: DbPool,
    pub auth_service: AuthService,
    pub config: Config,
    pub broadcast: BroadcastService,
    pub user_connections: vauban_web::services::connections::UserConnectionRegistry,
    pub ws_counter: vauban_web::services::connections::WsConnectionCounter,
    /// Backing map of the app's [`StaticHostIdentityVerifier`]. Seed it
    /// with [`TestApp::pin_host_fingerprint`] before calling the vault
    /// M2M API.
    pub host_fingerprints: FingerprintMap,
    /// Number of active host-identity challenges performed by the stub
    /// verifier (cache-behaviour assertions).
    pub identity_challenges: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    /// Cloned AppState exposed for tests that need to call functions
    /// taking `&AppState` (e.g. `services::recording_hydrator::enqueue_hydration`).
    /// `supervisor` is `None` here -- exactly the development-mode shape
    /// `enqueue_hydration` must short-circuit on (issue #29 v1.4).
    pub app_state: AppState,
    /// Handle to the in-process vauban-access service backing the test
    /// AppState's `access_client`. Kept alive for the lifetime of the app
    /// so the background threads (and their Casbin enforcer) stay up.
    pub _access_service: &'static ipc_test_service::InProcessAccessService,
}

/// Global test app instance (lazy initialization).
static TEST_APP: OnceCell<TestApp> = OnceCell::const_new();

/// Turn on the directory for an LDAP-specific [`TestApp`]. The auth stub
/// alone does not do this.
fn enable_test_ldap(config: &mut Config) {
    config.auth.ldaps.enabled = true;
    config.auth.ldaps.order = vec!["local".to_string(), "ldap".to_string()];
}

impl TestApp {
    /// Create a new test application.
    pub async fn spawn() -> &'static TestApp {
        TEST_APP
            .get_or_init(|| async { Self::create().await })
            .await
    }

    /// Shared Auth IPC stub for every [`TestApp`] that hashes or verifies
    /// passwords. One process-wide pipe keeps the bind-attempt counter and
    /// the stub threads singular per test binary. LDAP stays disabled
    /// unless the caller turns it on.
    async fn shared_ldap_auth_client() -> std::sync::Arc<vauban_web::ipc::AuthIpcClient> {
        static AUTH_SERVICE: OnceCell<auth_ipc_test_service::InProcessAuthService> =
            OnceCell::const_new();
        let auth_service = AUTH_SERVICE
            .get_or_init(|| async { auth_ipc_test_service::spawn() })
            .await;
        std::sync::Arc::clone(&auth_service.auth_client)
    }

    /// Test application variant wired for LDAP login tests: `[auth.ldaps]` is
    /// enabled (order `["local", "ldap"]`) and `auth_ipc_client` points at the
    /// in-process [`auth_ipc_test_service`] stub directory. Cached in its own
    /// singleton so the stub's threads (and the IPC pipes) stay alive for the
    /// whole test binary -- never leaked per test.
    pub async fn spawn_ldap() -> &'static TestApp {
        static LDAP_APP: OnceCell<TestApp> = OnceCell::const_new();
        LDAP_APP
            .get_or_init(|| async {
                let auth_client = Self::shared_ldap_auth_client().await;
                Self::create_inner_with(Some(auth_client), enable_test_ldap).await
            })
            .await
    }

    /// LDAP-enabled test app with a raised
    /// `[auth.ldaps].login_password_min_length` (20) so integration tests can
    /// prove mid-length passwords never reach the directory stub.
    pub async fn spawn_ldap_raised_password_min() -> &'static TestApp {
        static LDAP_RAISED_APP: OnceCell<TestApp> = OnceCell::const_new();
        LDAP_RAISED_APP
            .get_or_init(|| async {
                let auth_client = Self::shared_ldap_auth_client().await;
                Self::create_inner_with(Some(auth_client), |config| {
                    enable_test_ldap(config);
                    config.auth.ldaps.login_password_min_length = 20;
                })
                .await
            })
            .await
    }

    /// Test application variant wired for the global client IP ACL E2E
    /// tests: `allowed_client_networks` is set and `trusted_proxies`
    /// contains loopback, so tests can simulate arbitrary client IPs via
    /// an `X-Forwarded-For` header (the in-process TestServer has no
    /// ConnectInfo; the ip_acl middleware falls back to loopback as the
    /// TCP peer, which IS a trusted proxy here).
    pub async fn spawn_ip_acl() -> &'static TestApp {
        static IP_ACL_APP: OnceCell<TestApp> = OnceCell::const_new();
        IP_ACL_APP
            .get_or_init(|| async {
                let auth_client = Self::shared_ldap_auth_client().await;
                Self::create_inner_with(Some(auth_client), |config| {
                    config.security.trusted_proxies =
                        vec!["127.0.0.1".to_string(), "::1".to_string()];
                    config.security.allowed_client_networks =
                        vec!["10.0.0.0/8".to_string(), "203.0.113.3/32".to_string()];
                })
                .await
            })
            .await
    }

    /// Variant with `[ssh.sftp] enabled = true` and a recording mock in
    /// place of vauban-proxy-ssh. Its own singleton: the default app
    /// keeps the listener off, as the shipped configuration does.
    pub async fn spawn_sftp() -> &'static TestApp {
        static SFTP_APP: OnceCell<TestApp> = OnceCell::const_new();
        SFTP_APP
            .get_or_init(|| async {
                let auth_client = Self::shared_ldap_auth_client().await;
                Self::create_inner_with(Some(auth_client), |config| {
                    config.ssh.sftp.enabled = true;
                    config.ssh.sftp.bind_addr = "192.0.2.10:2222".to_string();
                    config.ssh.sftp.advertised_host = "bastion.contoso.com".to_string();
                    // Its own pool, next to the default app's: kept small
                    // so the two together stay under the server's limit.
                    // The SFTP tests are serial and need few connections.
                    config.database.max_connections = 8;
                })
                .await
            })
            .await
    }

    /// Variant with `[ssh.database] enabled = true`: the SQL asset
    /// types are offered and SQL assets can be created. Its own
    /// singleton: the default app keeps the listener off, as the
    /// shipped configuration does.
    pub async fn spawn_database() -> &'static TestApp {
        static DATABASE_APP: OnceCell<TestApp> = OnceCell::const_new();
        DATABASE_APP
            .get_or_init(|| async {
                let auth_client = Self::shared_ldap_auth_client().await;
                Self::create_inner_with(Some(auth_client), |config| {
                    config.ssh.database.enabled = true;
                    config.ssh.database.bind_addr = "192.0.2.10:2223".to_string();
                    config.ssh.database.advertised_host = "bastion.contoso.com".to_string();
                    // Its own pool, next to the others': kept small.
                    config.database.max_connections = 8;
                })
                .await
            })
            .await
    }

    /// Variant for storing credentials and pinning identities: a mock
    /// vault, a mock SSH and a mock RDP proxy, the SQL listener with its
    /// own mock, and several groups per asset.
    pub async fn spawn_provisioning() -> &'static TestApp {
        static PROVISIONING_APP: OnceCell<TestApp> = OnceCell::const_new();
        PROVISIONING_APP
            .get_or_init(|| async {
                let auth_client = Self::shared_ldap_auth_client().await;
                Self::create_inner_with_mapping(
                    Some(auth_client),
                    |config| {
                        config.ssh.database.enabled = true;
                        config.ssh.database.bind_addr = "192.0.2.10:2223".to_string();
                        config.ssh.database.advertised_host = "bastion.contoso.com".to_string();
                        config.assets.allow_multiple_groups_per_asset = true;
                        // Its own pool, next to the others': kept small.
                        config.database.max_connections = 16;
                    },
                    None,
                    true,
                )
                .await
            })
            .await
    }

    /// Variant with `[rdp] ntlm_policy = "deny"`: RDP sessions in a mode
    /// that is not a Kerberos mode are refused, and the asset forms
    /// disable the NTLM option. Its own singleton, so the default app
    /// keeps the default policy.
    pub async fn spawn_ntlm_denied() -> &'static TestApp {
        static NTLM_DENIED_APP: OnceCell<TestApp> = OnceCell::const_new();
        NTLM_DENIED_APP
            .get_or_init(|| async {
                let auth_client = Self::shared_ldap_auth_client().await;
                Self::create_inner_with(Some(auth_client), |config| {
                    config.rdp.ntlm_policy = shared::messages::NtlmPolicy::Deny;
                })
                .await
            })
            .await
    }

    /// Variant with the ACL enabled but NO trusted proxy: an
    /// `X-Forwarded-For` header must be ignored, so every request is
    /// attributed to the loopback TCP peer, which the matcher always
    /// permits (anti-lockout). Used to pin both the spoofing resistance
    /// and the loopback bypass.
    pub async fn spawn_ip_acl_untrusted_xff() -> &'static TestApp {
        static IP_ACL_UNTRUSTED_APP: OnceCell<TestApp> = OnceCell::const_new();
        IP_ACL_UNTRUSTED_APP
            .get_or_init(|| async {
                let auth_client = Self::shared_ldap_auth_client().await;
                Self::create_inner_with(Some(auth_client), |config| {
                    config.security.trusted_proxies = vec![];
                    config.security.allowed_client_networks = vec!["10.0.0.0/8".to_string()];
                })
                .await
            })
            .await
    }

    /// Variant dedicated to the Vault Secrets provenance suites:
    /// `trusted_proxies` contains loopback (no client ACL), so tests can
    /// simulate the M2M caller's source IP with an `X-Forwarded-For`
    /// header, and the `StaticHostIdentityVerifier` answers the active
    /// host-identity challenges from the per-app fingerprint map.
    pub async fn spawn_vault_provenance() -> &'static TestApp {
        static VAULT_PROVENANCE_APP: OnceCell<TestApp> = OnceCell::const_new();
        VAULT_PROVENANCE_APP
            .get_or_init(|| async {
                let auth_client = Self::shared_ldap_auth_client().await;
                Self::create_inner_with(Some(auth_client), |config| {
                    config.security.trusted_proxies =
                        vec!["127.0.0.1".to_string(), "::1".to_string()];
                })
                .await
            })
            .await
    }

    /// Get the path to the workspace root config/ directory.
    fn config_dir() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("Failed to get workspace root")
            .join("config")
    }

    /// Create the default test app: auth IPC stub attached, LDAP disabled.
    async fn create() -> Self {
        let auth_client = Self::shared_ldap_auth_client().await;
        Self::create_inner(Some(auth_client)).await
    }

    /// App whose `auth_ipc_client` is `None`. Login of an existing local
    /// user must fail closed instead of hashing in-process.
    pub async fn spawn_without_auth_ipc() -> &'static TestApp {
        static NO_AUTH_APP: OnceCell<TestApp> = OnceCell::const_new();
        NO_AUTH_APP
            .get_or_init(|| async { Self::create_inner(None).await })
            .await
    }

    /// Create test app with an optional Auth IPC client. LDAP stays off
    /// unless the caller passes [`enable_test_ldap`].
    async fn create_inner(
        auth_ipc_client: Option<std::sync::Arc<vauban_web::ipc::AuthIpcClient>>,
    ) -> Self {
        Self::create_inner_with(auth_ipc_client, |_| {}).await
    }

    /// LDAP-enabled app with aggregation compiled from a test mapping
    /// (threshold 3). Shares the Auth IPC stub with [`Self::spawn_ldap`].
    pub async fn spawn_ldap_aggregation() -> &'static TestApp {
        static LDAP_AGG_APP: OnceCell<TestApp> = OnceCell::const_new();
        LDAP_AGG_APP
            .get_or_init(|| async {
                let auth_client = Self::shared_ldap_auth_client().await;
                let mapping = std::sync::Arc::new(
                    vauban_web::services::ldap_aggregation::LdapMappingRuntime::from_provision(
                        true,
                        TEST_AGGREGATION_MAPPING,
                        3,
                    )
                    .expect("test aggregation mapping"),
                );
                Self::create_inner_with_mapping(
                    Some(auth_client),
                    enable_test_ldap,
                    Some(mapping),
                    false,
                )
                .await
            })
            .await
    }

    /// Same as [`Self::create_inner`] with a config mutator applied right
    /// after loading `testing.toml`, BEFORE any state is derived from the
    /// config (client ACL, auth service, ...).
    async fn create_inner_with(
        auth_ipc_client: Option<std::sync::Arc<vauban_web::ipc::AuthIpcClient>>,
        mutate_config: impl FnOnce(&mut Config),
    ) -> Self {
        Self::create_inner_with_mapping(auth_ipc_client, mutate_config, None, false).await
    }

    /// Same as [`Self::create_inner_with`] plus an optional compiled mapping.
    async fn create_inner_with_mapping(
        auth_ipc_client: Option<std::sync::Arc<vauban_web::ipc::AuthIpcClient>>,
        mutate_config: impl FnOnce(&mut Config),
        ldap_mapping: Option<
            std::sync::Arc<vauban_web::services::ldap_aggregation::LdapMappingRuntime>,
        >,
        provisioning: bool,
    ) -> Self {
        shorten_waits();
        // Load test configuration from workspace root config/testing.toml
        let mut config = unwrap_ok!(Config::load_with_environment(
            Self::config_dir(),
            Environment::Testing
        ));
        use_given_database(&mut config);

        // `DATABASE_URL` wins over `config/testing.toml`, as it does in
        // the suites of vauban-access and vauban-supervisor. Runs on
        // databases of their own can then go side by side.
        if let Ok(url) = std::env::var("DATABASE_URL")
            && !url.is_empty()
        {
            config.database.url = secrecy::SecretString::from(url);
        }

        // Per-variant config overrides (IP ACL, trusted proxies, LDAP, ...).
        // Presence of the auth stub does not enable LDAP: every TestApp
        // that hashes passwords attaches the stub, and only the LDAP
        // variants turn the directory on.
        mutate_config(&mut config);

        // Create async database pool
        let manager = AsyncDieselConnectionManager::<AsyncPgConnection>::new(
            config.database.url.expose_secret(),
        );
        let db_pool = unwrap_ok!(
            Pool::builder(manager)
                .max_size(config.database.max_connections as usize)
                .build()
        );

        // Create auth service
        let auth_service = unwrap_ok!(AuthService::new(config.clone()));

        // Create cache (mock for tests since cache.enabled = false in testing.toml)
        let cache = CacheConnection::Mock(std::sync::Arc::new(vauban_web::cache::MockCache::new()));

        // Create broadcast service
        let broadcast = BroadcastService::new();

        // Create user connection registry + WS counter
        let user_connections = vauban_web::services::connections::UserConnectionRegistry::new();
        let ws_counter = vauban_web::services::connections::WsConnectionCounter::new(
            config.websocket.max_connections_per_user,
        );

        // Create rate limiter (in-memory). The per-call limit is supplied by
        // each handler, so the limiter itself is just the in-memory backend.
        let rate_limiter = RateLimiter::in_memory();

        // Initialize vauban-web's virtual-group OnceLock so the
        // web-side resolver in `services::access` knows the virtual
        // "All assets" id. Without this call,
        // `list_accessible_asset_ids` and `can_access_asset` would
        // never recognize the special-case row in tests.
        {
            let mut conn = unwrap_ok!(db_pool.get().await);
            if let Err(e) = vauban_web::services::virtual_group::init_or_die(&mut conn).await {
                eprintln!("test app: failed to init vauban-web virtual_group OnceLock: {e:?}");
            }
        }

        // Spawn the in-process vauban-access service (real Casbin enforcer
        // + real IPC pipes). vauban-web requires a live `access_client` now
        // that the standalone fallback has been removed.
        let access_service: &'static ipc_test_service::InProcessAccessService = {
            static ACCESS_SERVICE: OnceCell<ipc_test_service::InProcessAccessService> =
                OnceCell::const_new();
            ACCESS_SERVICE
                .get_or_init(|| async {
                    ipc_test_service::spawn(config.database.url.expose_secret())
                })
                .await
        };
        // The `ipc_test_service::spawn` helper already owns a dedicated
        // thread that drives `AccessIpcClient::process_incoming`, so here we
        // only need to clone the `Arc` and hand it to the app state.
        let access_client = std::sync::Arc::clone(&access_service.access_client);

        // Deterministic host-identity verifier for the Vault Secrets
        // provenance gate; the map/counter handles are kept on TestApp.
        let host_fingerprints: FingerprintMap =
            std::sync::Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()));
        let identity_challenges = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));

        let iacs_recording_telemetry =
            vauban_web::services::system_health::IacsRecordingTelemetry::default();

        // The in-process IACS sshd fallback is gone: connect-iacs is
        // fail-closed without `proxy_iacs`. Install a long-lived mock that
        // ACKs `IacsTunnelOpen` / empty Snapshot so E2E connect/status/
        // countdown tests exercise the real handler path.
        let proxy_iacs = Some(spawn_mock_proxy_iacs_always_open());

        // No SQL proxy in tests, except in the database variant, where
        // a recording mock stands for it and says it is ready.
        let proxy_db = config
            .ssh
            .database
            .enabled
            .then(spawn_mock_proxy_db_recording);

        // Create app state
        let state = AppState {
            config: config.clone(),
            db_pool: db_pool.clone(),
            cache,
            auth_service: auth_service.clone(),
            broadcast: broadcast.clone(),
            user_connections: user_connections.clone(),
            ws_counter: ws_counter.clone(),
            rate_limiter,
            // No SSH proxy in tests, except in the SFTP variant, where
            // a recording mock stands for it.
            ssh_proxy: if provisioning {
                Some(provisioning_mocks::spawn_proxy_ssh())
            } else {
                config.ssh.sftp.enabled.then(spawn_mock_proxy_ssh_recording)
            },
            // No RDP proxy either, except in the provisioning variant.
            rdp_proxy: provisioning.then(provisioning_mocks::spawn_proxy_rdp),
            proxy_iacs,
            proxy_mcp: None,
            proxy_db: proxy_db.clone(),
            supervisor: None, // No supervisor in tests
            // No vault, except in the provisioning variant: several
            // tests check what happens without one.
            vault_client: provisioning.then(provisioning_mocks::spawn_vault),
            // No audit sink either (emissions are no-ops), except there.
            audit_client: provisioning.then(provisioning_mocks::spawn_audit),
            access_client,   // Real Casbin-backed IPC client
            auth_ipc_client, // Optional in-process Auth IPC (LDAP tests only)
            mailer: vauban_web::services::mailer::Mailer::new(
                std::sync::Arc::new(tokio::sync::Notify::new()),
                false, // disabled in tests; Mailer::queue is a no-op
                5,
            ),
            http_rate: std::sync::Arc::new(
                vauban_web::services::system_health::HttpRateTracker::new(),
            ),
            live_session_history: std::sync::Arc::new(
                vauban_web::services::system_health::LiveSessionHistory::default(),
            ),
            iacs_recording_telemetry: iacs_recording_telemetry.clone(),
            system_health_cache:
                std::sync::Arc::new(
                    vauban_web::services::system_health::SystemHealthCache::new(
                        db_pool.clone(),
                        std::sync::Arc::new(
                            vauban_web::services::broker_latency::BrokerLatencyTracker::default(),
                        ),
                        std::sync::Arc::new(
                            vauban_web::services::system_health::HttpRateTracker::new(),
                        ),
                        Some(iacs_recording_telemetry),
                    )
                    .with_sql_listener(config.ssh.database.enabled, proxy_db),
                ),
            pending_mfa: vauban_web::services::pending_mfa::PendingMfaStore::new(),
            live_observation: vauban_web::services::live_observation::LiveObservationHub::new(
                &config.live_observation,
            ),
            client_acl: std::sync::Arc::new(unwrap_ok!(shared::client_acl::ClientAcl::parse(
                &config.security.allowed_client_networks
            ))),
            // Production mints this hash through auth IPC. Tests stay on the
            // cheap testing.toml parameters; the stub verifies the PHC as stored.
            login_timing_sacrifice_hash: std::sync::Arc::new(unwrap_ok!(
                auth_service.hash_password(&uuid::Uuid::new_v4().to_string())
            )),
            host_identity_verifier: std::sync::Arc::new(StaticHostIdentityVerifier {
                fingerprints: std::sync::Arc::clone(&host_fingerprints),
                challenges: std::sync::Arc::clone(&identity_challenges),
            }),
            vault_provenance: vauban_web::services::vault_provenance::ProvenanceCache::new(),
            ldap_mapping,
        };

        // Build router
        let app_state = state.clone();
        let app = build_test_router(state);

        // Create test server
        let server = unwrap_ok!(TestServer::new(app));

        Self {
            server,
            db_pool,
            auth_service,
            config,
            broadcast,
            user_connections,
            ws_counter,
            host_fingerprints,
            identity_challenges,
            app_state,
            _access_service: access_service,
        }
    }

    /// Pin the fingerprint the stub verifier presents when the vault
    /// provenance gate challenges `ip:port`.
    pub fn pin_host_fingerprint(&self, ip: std::net::IpAddr, port: u16, fingerprint: &str) {
        self.host_fingerprints
            .lock()
            .expect("fingerprint map lock")
            .insert((ip, port), fingerprint.to_string());
    }

    /// Generate authorization header with JWT token.
    pub fn auth_header(&self, token: &str) -> HeaderValue {
        unwrap_ok!(HeaderValue::from_str(&format!("Bearer {}", token)))
    }

    /// Generate an `Authorization` header carrying a raw API key.
    ///
    /// VAU-007: the `/api/v1/*` zone is API-key-only. The middleware
    /// accepts `Authorization: Bearer vbn_...` (the `vbn_` prefix is what
    /// distinguishes a key from a JWT), so the integration suites send the
    /// key through the same `header::AUTHORIZATION` slot they used for the
    /// JWT, swapping `auth_header(&user.token)` for
    /// `api_key_header(&user.api_key)`.
    pub fn api_key_header(&self, raw_key: &str) -> HeaderValue {
        unwrap_ok!(HeaderValue::from_str(&format!("Bearer {}", raw_key)))
    }

    /// Generate a valid JWT for a test user and create a session in database.
    /// This is required because the middleware now validates sessions exist in DB.
    pub async fn generate_test_token(
        &self,
        user_uuid: &str,
        username: &str,
        is_superuser: bool,
        is_staff: bool,
    ) -> String {
        use chrono::{Duration, Utc};
        use diesel::OptionalExtension;
        use sha3::{Digest, Sha3_256};
        use vauban_web::models::NewAuthSession;
        use vauban_web::schema::{auth_sessions, users};

        let session_uuid = uuid::Uuid::new_v4();
        let token = unwrap_ok!(self.auth_service.generate_access_token(
            user_uuid,
            username,
            true,
            is_superuser,
            is_staff,
            Some(session_uuid),
        ));

        // Create session in database for this token
        let mut conn = self.get_conn().await;

        // Try to find user by UUID or username, or create one
        let user_id: i32 = if let Ok(uuid_val) = uuid::Uuid::parse_str(user_uuid) {
            let existing: Option<i32> = users::table
                .filter(users::uuid.eq(uuid_val))
                .select(users::id)
                .first(&mut conn)
                .await
                .optional()
                .unwrap_or(None);

            match existing {
                Some(id) => {
                    // Privilege-revocation invariant: the auth middleware
                    // denies any session whose JWT role claims diverge from
                    // the `users` row. A test token is a *snapshot of the
                    // row at mint time*, so align the row with the claims
                    // the caller asked for. Tests that exercise divergence
                    // flip the row AFTER minting (see
                    // `security::privilege_revocation_test`).
                    let _ = diesel::update(users::table.filter(users::id.eq(id)))
                        .set((
                            users::is_staff.eq(is_staff),
                            users::is_superuser.eq(is_superuser),
                        ))
                        .execute(&mut conn)
                        .await;
                    id
                }
                None => {
                    // User doesn't exist, create minimal user
                    diesel::insert_into(users::table)
                        .values((
                            users::uuid.eq(uuid_val),
                            users::username.eq(username),
                            users::email.eq(format!("{}@test.local", username)),
                            users::password_hash.eq("test_hash"),
                            users::is_active.eq(true),
                            users::is_staff.eq(is_staff),
                            users::is_superuser.eq(is_superuser),
                            users::auth_source.eq(AuthSource::Local),
                            users::preferences.eq(serde_json::json!({})),
                        ))
                        .returning(users::id)
                        .get_result(&mut conn)
                        .await
                        .unwrap_or(1)
                }
            }
        } else {
            // No valid UUID, use placeholder ID
            1
        };

        // Hash the token using SHA3-256
        let mut hasher = Sha3_256::new();
        hasher.update(token.as_bytes());
        let token_hash = format!("{:x}", hasher.finalize());

        let ip: ipnetwork::IpNetwork = unwrap_ok!("127.0.0.1".parse());
        // Issue #8: per-token `device_info` so two `generate_test_token`
        // calls for the same user (different `mfa_verified`/`is_superuser`
        // combinations) can coexist without tripping the
        // `uniq_auth_sessions_per_device` UNIQUE index.
        let new_session = NewAuthSession {
            uuid: session_uuid,
            user_id,
            token_hash: token_hash.clone(),
            ip_address: ip,
            user_agent: Some("Test Client".to_string()),
            device_info: format!("Test/{}", &token_hash[..8]),
            expires_at: Utc::now() + Duration::hours(24),
            is_current: true,
        };

        // Insert session (ignore errors if duplicate)
        diesel::insert_into(auth_sessions::table)
            .values(&new_session)
            .execute(&mut conn)
            .await
            .ok();

        token
    }

    /// Generate a signed CSRF token for tests.
    pub fn generate_csrf_token(&self) -> String {
        vauban_web::middleware::csrf::generate_csrf_token(
            self.config.secret_key.expose_secret().as_bytes(),
        )
    }

    /// Access IPC client backed by the singleton in-process vauban-access
    /// service. Prefer this over [`ipc_test_service::spawn`] in IPC tests:
    /// each `spawn` leaks pipes, threads, and Casbin file handles across the
    /// full integration-test binary.
    pub async fn access_ipc_client(&self) -> std::sync::Arc<vauban_web::ipc::AccessIpcClient> {
        std::sync::Arc::clone(&self.app_state.access_client)
    }

    /// Get a database connection.
    pub async fn get_conn(&self) -> vauban_web::db::DbConnection {
        unwrap_ok!(self.db_pool.get().await)
    }
}

/// Serve static files from the compiled-in asset registry (test version).
///
/// Mirrors the production `serve_static` handler in main.rs.
async fn serve_static_test(
    axum::extract::Path(path): axum::extract::Path<String>,
) -> Result<axum::response::Response, axum::http::StatusCode> {
    use axum::body::Body;
    use axum::http::{Response, header};

    if path.contains("..") || path.contains('\0') {
        return Err(axum::http::StatusCode::FORBIDDEN);
    }

    let asset =
        vauban_web::static_assets::lookup(&path).ok_or(axum::http::StatusCode::NOT_FOUND)?;

    Response::builder()
        .status(axum::http::StatusCode::OK)
        .header(header::CONTENT_TYPE, asset.content_type)
        .header(header::CACHE_CONTROL, "public, max-age=3600")
        .body(Body::from(asset.content))
        .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)
}

/// Build the test router with all routes.
pub fn build_test_router(state: AppState) -> Router {
    use axum::routing::{get, post};
    use vauban_web::handlers;
    use vauban_web::middleware;

    // Session ownership middleware for WS routes
    let session_guard =
        axum::middleware::from_fn_with_state(state.clone(), handlers::websocket::ws_session_guard);

    // Owner-only guard for the interactive data plane (mirrors
    // `vauban-web/src/main.rs`): `/ws/terminal` and `/ws/rdp`.
    let session_owner_guard = axum::middleware::from_fn_with_state(
        state.clone(),
        handlers::websocket::ws_session_owner_guard,
    );

    // Per-user WS connection limit middleware
    let ws_limit_layer = axum::middleware::from_fn_with_state(
        state.clone(),
        handlers::websocket::ws_connection_limit,
    );

    // SECURITY: mirror the production routing of `/ws/sessions/list`
    // and `/ws/sessions/active` (see `vauban-web/src/main.rs`):
    // both are gated by `admin:view` BEFORE the WS upgrade extractor
    // so unauthorised users get a 403 instead of a 400 (extractor
    // rejection on missing upgrade headers).
    let ws_admin_view_layer = axum::middleware::from_fn(handlers::websocket::ws_admin_view_guard);

    // Outer gate of the live observation socket.
    let ws_live_observe_layer = axum::middleware::from_fn_with_state(
        state.clone(),
        handlers::websocket::ws_live_observe_guard,
    );

    // WebSocket routes with connection limit middleware
    let ws_routes = Router::new()
        .route("/ws/dashboard", get(handlers::websocket::dashboard_ws))
        .route(
            "/ws/dashboard/personal",
            get(handlers::websocket::dashboard_personal_ws),
        )
        .route(
            "/ws/session/{id}",
            get(handlers::websocket::session_ws).layer(session_guard),
        )
        .route(
            "/ws/notifications",
            get(handlers::websocket::notifications_ws),
        )
        .route(
            "/ws/sessions/active",
            get(handlers::websocket::active_sessions_ws).layer(ws_admin_view_layer.clone()),
        )
        .route(
            "/ws/sessions/list",
            get(handlers::websocket::session_list_ws).layer(ws_admin_view_layer),
        )
        // Live observation: passive view of one SSH / RDP session. The
        // guard checks the feature switch and the rights before the
        // upgrade; the handler adds the single-use ticket and the
        // session-access seam (`Observe`).
        .route(
            "/ws/sessions/{uuid}/live",
            get(handlers::websocket::live_observation_ws).layer(ws_live_observe_layer),
        )
        // Interactive data plane, owner only. Inside the WS group as in
        // production: the handlers need the connection-limit guard.
        .route(
            "/ws/terminal/{session_id}",
            get(handlers::websocket::terminal_ws).layer(session_owner_guard.clone()),
        )
        .route(
            "/ws/rdp/{session_id}",
            get(handlers::websocket::rdp_ws).layer(session_owner_guard),
        )
        .layer(ws_limit_layer);

    // ----------------------------------------------------------------
    // API sub-router (`/api/v1/*`): the M2M JSON zone, mirrored from
    // production main.rs. INV-HDR-5: this branch is merged WITHOUT the
    // CORS layer (CORS is browser-only; only the web/WS branch below
    // carries it), exactly like the production router.
    // ----------------------------------------------------------------
    let api_routes = Router::new()
        // Auth routes
        .route("/api/v1/auth/login", post(handlers::auth::login))
        .route("/api/v1/auth/logout", post(handlers::auth::logout))
        // Accounts routes
        .route("/api/v1/accounts", get(handlers::api::list_users))
        .route("/api/v1/accounts", post(handlers::api::create_user))
        // DELETE stub returns 501 Not Implemented (not 200 OK)
        .route(
            "/api/v1/accounts/{uuid}",
            get(handlers::api::get_user)
                .put(handlers::api::update_user)
                .delete(|| async {
                    vauban_web::error::AppError::NotImplemented("Not implemented".to_string())
                }),
        )
        // Assets routes -- USER ZONE only.
        // Issue #27: every write / detail / SSH host-key endpoint moved
        // under `/api/v1/assets/manage/*` (mounted further down with
        // the require_assets_manage middleware). The DELETE stub at
        // the legacy path mirrors production: an unsupported verb
        // returns 501 Not Implemented instead of falling through to a
        // generic 404.
        .route("/api/v1/assets", get(handlers::api::list_assets))
        .route(
            "/api/v1/assets/{uuid}",
            axum::routing::delete(|| async {
                vauban_web::error::AppError::NotImplemented("Not implemented".to_string())
            }),
        )
        // Asset groups POST -- this endpoint does not exist in
        // production (asset groups are managed via the web routes
        // under /assets/groups/*). Kept as a test-only fixture for
        // pre-existing tests in `tests/api/asset_groups_test.rs`.
        .route(
            "/api/v1/assets/groups/{uuid}",
            post(handlers::web::update_asset_group),
        )
        // Access Rules API
        .route(
            "/api/v1/access-rules",
            get(handlers::api::list_access_rules).post(handlers::api::create_access_rule),
        )
        .route(
            "/api/v1/access-rules/{uuid}",
            get(handlers::api::get_access_rule)
                .put(handlers::api::update_access_rule)
                .delete(handlers::api::delete_access_rule),
        )
        // Sessions routes
        .route("/api/v1/sessions", get(handlers::api::list_sessions))
        .route("/api/v1/sessions", post(handlers::api::create_session))
        .route(
            "/api/v1/mcp/sessions",
            post(handlers::api::mcp_sessions::open_mcp_session),
        )
        // DELETE stub returns 501 Not Implemented (not 200 OK)
        .route(
            "/api/v1/sessions/{uuid}",
            get(handlers::api::get_session).delete(|| async {
                vauban_web::error::AppError::NotImplemented("Not implemented".to_string())
            }),
        )
        .route(
            "/api/v1/sessions/{uuid}/terminate",
            post(handlers::api::terminate_session),
        )
        // ----------------------------------------------------------------
        // Issue #27: API admin nest, same defence-in-depth as the web nest.
        // ----------------------------------------------------------------
        .nest(
            "/api/v1/assets/manage",
            Router::new()
                .route("/", post(handlers::api::create_asset))
                .route("/groups", get(handlers::api::list_asset_groups))
                .route(
                    "/groups/{uuid}/assets",
                    get(handlers::api::list_group_assets),
                )
                .route(
                    "/{uuid}",
                    get(handlers::api::get_asset).put(handlers::api::update_asset),
                )
                .route(
                    "/{uuid}/ssh-host-key",
                    get(handlers::api::get_ssh_host_key_status)
                        .post(handlers::api::fetch_ssh_host_key_api),
                )
                // VAU-001: RDP server-certificate status + fetch/pin, in
                // the nest as in production. It used to be mounted
                // outside it, at a path production does not have, so no
                // test reached the handler on its real route.
                .route(
                    "/{uuid}/rdp-server-cert",
                    get(handlers::api::get_rdp_server_cert_status)
                        .post(handlers::api::fetch_rdp_server_cert_api),
                )
                .route(
                    "/{uuid}/test-connection",
                    post(handlers::api::test_connection),
                )
                .route_layer(axum::middleware::from_fn(
                    middleware::require_assets_manage::require_assets_manage,
                )),
        )
        // ----------------------------------------------------------------
        // Vault Secrets M2M API (read-only, `secrets` scope enforced by
        // `api_scope_enforcement`). Mirrors production main.rs.
        // ----------------------------------------------------------------
        .route(
            "/api/v1/vault/secrets",
            get(handlers::api::list_vault_secrets),
        )
        .route(
            "/api/v1/vault/secrets/{uuid}",
            get(handlers::api::get_vault_secret),
        )
        .route(
            "/api/v1/vault/secrets/{uuid}/value",
            get(handlers::api::get_vault_secret_value),
        )
        // Groups API (read-only)
        .route(
            "/api/v1/groups/{uuid}/members",
            get(handlers::api::list_group_members),
        )
        // VAU-007: mirror production -- the API key scope enforcement
        // lives on the API branch (inside every global layer, so it
        // runs AFTER auth_middleware populated `ApiKeyAuth` and its
        // 403 still traverses the security-headers middleware).
        .layer(axum::middleware::from_fn(
            middleware::api_key::api_scope_enforcement,
        ));

    // ----------------------------------------------------------------
    // Web + WS branch. INV-HDR-5: this branch (and only this branch)
    // is wrapped by the CORS layer at the bottom of the chain, mirror
    // of production `web_routes.layer(cors).merge(api_routes)`.
    // ----------------------------------------------------------------
    let web_routes = Router::new()
        // Login page (for redirect tests)
        .route("/login", get(handlers::web::login_page))
        // WebSocket routes
        .merge(ws_routes)
        // Auth routes
        .route("/auth/login", post(handlers::auth::login_web))
        .route("/auth/logout", post(handlers::auth::logout_web))
        // MFA routes (web only, no API endpoint)
        .route(
            "/mfa/setup",
            get(handlers::auth::mfa_setup_page).post(handlers::auth::mfa_setup_submit),
        )
        .route("/mfa/setup/init", post(handlers::auth::mfa_setup_init))
        .route(
            "/mfa/verify",
            get(handlers::auth::mfa_verify_page).post(handlers::auth::mfa_verify_submit),
        )
        // Web pages (HTML) - for testing raw SQL queries
        .route("/sessions", get(handlers::web::session_list))
        .route("/sessions/recordings", get(handlers::web::recording_list))
        // Issue #29 / UX-28: recording-centric detail page (UUID-keyed)
        // and download endpoint. Registered BEFORE `/sessions/{id}` to
        // ensure `/sessions/recordings/...` always wins routing.
        .route(
            "/sessions/recordings/{uuid}",
            get(handlers::web::recording_detail),
        )
        .route(
            "/sessions/recordings/{uuid}/download",
            get(handlers::web::download_recording),
        )
        .route(
            "/recordings/{session_uuid}",
            get(handlers::web::serve_recording),
        )
        .route(
            "/recordings/{session_uuid}/manifest.mpd",
            get(handlers::web::serve_manifest),
        )
        .route(
            "/recordings/{session_uuid}/{segment}",
            get(handlers::web::serve_segment),
        )
        .route(
            "/recordings/{session_uuid}/session.cast",
            get(handlers::web::serve_ssh_recording),
        )
        // Journal of an SFTP session, as a table. `admin_view`, 404
        // otherwise.
        .route(
            "/sessions/recordings/{uuid}/journal",
            get(handlers::web::sftp_journal),
        )
        // Journal of a SQL connection, as a table. `admin_view`, 404
        // otherwise.
        .route(
            "/sessions/recordings/{uuid}/sql-journal",
            get(handlers::web::db_journal),
        )
        // IACS Inspect Capture: mounted so the suite can pin the
        // zero-channel 404 contract of `resolve_inspect_target`.
        .route(
            "/sessions/recordings/{uuid}/inspect",
            get(handlers::web::inspect_capture),
        )
        .route("/sessions/{id}", get(handlers::web::session_detail))
        .route(
            "/sessions/recordings/{id}/play",
            get(handlers::web::recording_play),
        )
        .route("/audit/approvals", get(handlers::web::approval_audit_list))
        .nest(
            "/sessions/mcp",
            Router::new()
                .route("/", get(handlers::web::mcp_hitl_list))
                .route(
                    "/access",
                    get(handlers::web::mcp_access_list)
                        .post(handlers::web::create_mcp_access_rule_web),
                )
                .route("/access/new", get(handlers::web::mcp_access_create_form))
                .route("/access/matrix", get(handlers::web::mcp_access_matrix))
                .route("/access/{uuid}", get(handlers::web::mcp_access_detail))
                .route(
                    "/access/{uuid}/edit",
                    get(handlers::web::mcp_access_edit_form)
                        .post(handlers::web::update_mcp_access_rule_web),
                )
                .route(
                    "/access/{uuid}/delete",
                    post(handlers::web::delete_mcp_access_rule_web),
                )
                .route("/contestations", get(handlers::web::contestation_list))
                .route(
                    "/contestations/{uuid}",
                    get(handlers::web::contestation_detail),
                )
                .route(
                    "/contestations/{uuid}/claim",
                    post(handlers::web::contestation_claim_web),
                )
                .route(
                    "/contestations/{uuid}/take-over",
                    post(handlers::web::contestation_take_over_web),
                )
                .route(
                    "/contestations/{uuid}/uphold",
                    post(handlers::web::contestation_uphold_web),
                )
                .route(
                    "/contestations/{uuid}/overturn",
                    post(handlers::web::contestation_overturn_web),
                )
                .route(
                    "/{session_id}/{pending_id}/approve",
                    post(handlers::web::mcp_hitl_approve_web),
                )
                .route(
                    "/{session_id}/{pending_id}/deny",
                    post(handlers::web::mcp_hitl_deny_web),
                )
                .route_layer(axum::middleware::from_fn(
                    middleware::require_permission::require_mcp_zone,
                )),
        )
        .route(
            "/sessions/mcp-hitl/{session_id}/{pending_id}/approve",
            post(handlers::web::mcp_hitl_approve_web),
        )
        .route(
            "/sessions/mcp-hitl/{session_id}/{pending_id}/deny",
            post(handlers::web::mcp_hitl_deny_web),
        )
        .route("/sessions/approvals", get(handlers::web::approval_list))
        .route(
            "/sessions/approvals/{uuid}",
            get(handlers::web::approval_detail),
        )
        .route(
            "/sessions/approvals/{uuid}/approve",
            post(handlers::web::approve_access_request),
        )
        .route(
            "/sessions/approvals/{uuid}/reject",
            post(handlers::web::reject_access_request),
        )
        .route(
            "/sessions/approvals/{uuid}/revoke",
            post(handlers::web::revoke_access_request),
        )
        .route(
            "/sessions/approvals/{uuid}/duration",
            post(handlers::web::update_access_duration),
        )
        .route(
            "/sessions/contestations/{uuid}",
            get(handlers::web::contestation_detail_user_zone),
        )
        .route(
            "/sessions/{uuid}/contest",
            post(handlers::web::contestation_open_web),
        )
        .route("/sessions/my-requests", get(handlers::web::my_requests))
        .route(
            "/sessions/my-requests/{uuid}/cancel",
            post(handlers::web::cancel_access_request),
        )
        // Issue #34: the inlined Request Access modal on /assets POSTs
        // here. Mount it in the test router so the modal-driven flow is
        // covered by `tests/web/asset_user_zone_no_leak_test.rs`.
        .route(
            "/sessions/request",
            post(handlers::web::submit_access_request),
        )
        .route("/sessions/active", get(handlers::web::active_sessions))
        .route(
            "/sessions/{uuid}/terminate",
            post(handlers::web::terminate_session_web),
        )
        // Live view of a session in progress: reason form, then the
        // viewer page with its single-use ticket. Both gates are
        // re-checked inside the handlers.
        .route(
            "/sessions/{uuid}/live",
            get(handlers::web::session_live_page).layer(axum::middleware::from_fn(
                middleware::require_permission::require_sessions_observe,
            )),
        )
        .route(
            "/sessions/{uuid}/live/start",
            post(handlers::web::session_live_start).layer(axum::middleware::from_fn(
                middleware::require_permission::require_sessions_observe,
            )),
        )
        // ----------------------------------------------------------------
        // Issue #27: USER zone -- `/assets` (list filtered by access
        // rules) + `/assets/{uuid}` (connect / request-access page).
        // Every other verb on `/assets/*` lives in the admin nest
        // below and is gated by `require_assets_manage`. v1.0 has not
        // shipped, so there are NO legacy admin routes mounted here:
        // tests targeting CRUD MUST use `/assets/manage/*`.
        // ----------------------------------------------------------------
        .route("/assets", get(handlers::web::asset_list))
        // Issue #34: the user-zone detail page has been removed
        // (information leak). The legacy URL serves a constant 410.
        .route("/assets/{uuid}", get(handlers::web::gone_asset_user_view))
        // ----------------------------------------------------------------
        // Issue #27: admin asset CRUD nest, mirrored from main.rs so
        // gate-matrix and anti-enumeration tests exercise the same
        // route_layer middleware as production.
        // ----------------------------------------------------------------
        .nest(
            "/assets/manage",
            Router::new()
                .route("/", get(handlers::web::manage_asset_list))
                .route(
                    "/new",
                    get(handlers::web::asset_create_form).post(handlers::web::create_asset_web),
                )
                .route("/deleted", get(handlers::web::asset_deleted_list))
                .route("/search", get(handlers::web::asset_search))
                // Asset groups (BAC hardening): mirrored from main.rs,
                // literal `/groups*` BEFORE the parameterized `{uuid}`.
                .route("/groups/new", get(handlers::web::asset_group_create_form))
                .route(
                    "/groups",
                    get(handlers::web::asset_group_list)
                        .post(handlers::web::create_asset_group_web),
                )
                .route("/groups/{uuid}", get(handlers::web::asset_group_detail))
                .route(
                    "/groups/{uuid}/edit",
                    get(handlers::web::asset_group_edit).post(handlers::web::update_asset_group),
                )
                .route(
                    "/groups/{uuid}/delete",
                    post(handlers::web::delete_asset_group_web),
                )
                .route(
                    "/groups/{uuid}/add-asset",
                    get(handlers::web::asset_group_add_asset_form)
                        .post(handlers::web::asset_group_add_asset),
                )
                .route(
                    "/groups/{uuid}/remove-asset",
                    post(handlers::web::asset_group_remove_asset),
                )
                .route("/{uuid}", get(handlers::web::asset_detail))
                .route(
                    "/{uuid}/edit",
                    get(handlers::web::asset_edit).post(handlers::web::update_asset_web),
                )
                .route("/{uuid}/delete", post(handlers::web::delete_asset_web))
                .route(
                    "/{uuid}/fetch-host-key",
                    post(handlers::web::fetch_ssh_host_key),
                )
                .route(
                    "/{uuid}/fetch-rdp-cert",
                    post(handlers::web::fetch_rdp_server_cert),
                )
                .route(
                    "/{uuid}/push-public-key",
                    post(handlers::web::push_ssh_public_key),
                )
                .route(
                    "/{uuid}/test-key-auth",
                    post(handlers::web::test_ssh_key_auth),
                )
                .route("/{uuid}/test-db-route", post(handlers::web::test_db_route))
                .route(
                    "/{uuid}/discover-mcp-tools",
                    post(handlers::web::discover_mcp_tools_web),
                )
                .route(
                    "/{uuid}/approve-mcp-tools",
                    post(handlers::web::approve_mcp_tools_web),
                )
                .route(
                    "/{uuid}/disapprove-mcp-tool",
                    post(handlers::web::disapprove_mcp_tool_web),
                )
                .route_layer(axum::middleware::from_fn(
                    middleware::require_assets_manage::require_assets_manage,
                )),
        )
        // ----------------------------------------------------------------
        // Vault Secrets admin nest. Mirrors production: route_layer
        // `require_vault_secrets_manage` fences the whole sub-tree
        // BEFORE any handler/DB lookup; each handler re-checks the flag.
        // ----------------------------------------------------------------
        .nest(
            "/vault/secrets",
            Router::new()
                .route(
                    "/",
                    get(handlers::web::vault_secrets_list)
                        .post(handlers::web::create_vault_secret_web),
                )
                .route("/new", get(handlers::web::vault_secret_create_form))
                .route(
                    "/groups",
                    get(handlers::web::secret_group_list)
                        .post(handlers::web::create_secret_group_web),
                )
                .route("/groups/new", get(handlers::web::secret_group_create_form))
                .route("/groups/{uuid}", get(handlers::web::secret_group_detail))
                .route(
                    "/groups/{uuid}/edit",
                    get(handlers::web::secret_group_edit)
                        .post(handlers::web::update_secret_group_web),
                )
                .route(
                    "/groups/{uuid}/delete",
                    post(handlers::web::delete_secret_group_web),
                )
                .route(
                    "/groups/{uuid}/secrets/add",
                    post(handlers::web::secret_group_add_secret),
                )
                .route(
                    "/groups/{uuid}/secrets/{secret_uuid}/remove",
                    post(handlers::web::secret_group_remove_secret),
                )
                .route(
                    "/access",
                    get(handlers::web::secret_access_rules_list)
                        .post(handlers::web::create_secret_access_rule_web),
                )
                .route(
                    "/access/new",
                    get(handlers::web::secret_access_rule_create_form),
                )
                .route(
                    "/access/{uuid}",
                    get(handlers::web::secret_access_rule_detail),
                )
                .route(
                    "/access/{uuid}/edit",
                    get(handlers::web::secret_access_rule_edit)
                        .post(handlers::web::update_secret_access_rule_web),
                )
                .route(
                    "/access/{uuid}/delete",
                    post(handlers::web::delete_secret_access_rule_web),
                )
                .route("/{uuid}", get(handlers::web::vault_secret_detail))
                .route(
                    "/{uuid}/edit",
                    get(handlers::web::vault_secret_edit)
                        .post(handlers::web::update_vault_secret_web),
                )
                .route(
                    "/{uuid}/delete",
                    post(handlers::web::delete_vault_secret_web),
                )
                .route_layer(axum::middleware::from_fn(
                    middleware::require_vault_secrets_manage::require_vault_secrets_manage,
                )),
        )
        // ----------------------------------------------------------------
        // BAC hardening: access rules, PAM groups and user management
        // nests, mirrored from main.rs. Each sub-tree is fenced by its
        // `require_*` route_layer (minimum permission of the sub-tree)
        // BEFORE any handler / DB lookup runs.
        // ----------------------------------------------------------------
        .nest(
            "/assets/access",
            Router::new()
                .route("/new", get(handlers::web::access_rule_create_form))
                .route(
                    "/",
                    get(handlers::web::access_rules_list)
                        .post(handlers::web::create_access_rule_web),
                )
                .route("/{uuid}", get(handlers::web::access_rule_detail))
                .route(
                    "/{uuid}/edit",
                    get(handlers::web::access_rule_edit)
                        .post(handlers::web::update_access_rule_web),
                )
                .route(
                    "/{uuid}/delete",
                    post(handlers::web::delete_access_rule_web),
                )
                .route_layer(axum::middleware::from_fn(
                    middleware::require_permission::require_access_rules_read,
                )),
        )
        .nest(
            "/accounts/groups",
            Router::new()
                .route(
                    "/",
                    get(handlers::web::group_list).post(handlers::web::create_vauban_group_web),
                )
                .route("/new", get(handlers::web::vauban_group_create_form))
                .route("/{uuid}/edit", get(handlers::web::vauban_group_edit_form))
                .route(
                    "/{uuid}/members/add",
                    get(handlers::web::group_add_member_form),
                )
                .route(
                    "/{uuid}/members/search",
                    get(handlers::web::group_member_search),
                )
                .route("/{uuid}/members", post(handlers::web::add_group_member_web))
                .route(
                    "/{uuid}/members/{user_uuid}/remove",
                    post(handlers::web::remove_group_member_web),
                )
                .route(
                    "/{uuid}/delete",
                    post(handlers::web::delete_vauban_group_web),
                )
                .route(
                    "/{uuid}",
                    get(handlers::web::group_detail).post(handlers::web::update_vauban_group_web),
                )
                .route_layer(axum::middleware::from_fn(
                    middleware::require_permission::require_groups_read,
                )),
        )
        .nest(
            "/accounts/users",
            Router::new()
                .route("/new", get(handlers::web::user_create_form))
                .route(
                    "/",
                    get(handlers::web::user_list).post(handlers::web::create_user_web),
                )
                .route("/{uuid}/edit", get(handlers::web::user_edit_form))
                .route("/{uuid}/delete", post(handlers::web::delete_user_web))
                .route("/{uuid}/unlock", post(handlers::web::unlock_user_web))
                .route(
                    "/directory",
                    get(handlers::web::directory_holds::directory_holds_page),
                )
                .route(
                    "/directory/accounts/{hold}/allow",
                    post(handlers::web::directory_holds::allow_directory_account),
                )
                .route(
                    "/directory/groups/{user}/{group}/allow",
                    post(handlers::web::directory_holds::allow_directory_group),
                )
                .route(
                    "/{uuid}",
                    get(handlers::web::user_detail).post(handlers::web::update_user_web),
                )
                .route_layer(axum::middleware::from_fn(
                    middleware::require_permission::require_users_read,
                )),
        )
        // Account pages (profile, login sessions and API keys)
        .route("/accounts/profile", get(handlers::web::profile))
        .route("/accounts/mfa", get(handlers::web::mfa_setup))
        // Self-service password rotation modal handler (mirror production
        // main.rs). POST-only on purpose: the form is rendered inline on
        // /accounts/profile via Alpine.js modal.
        .route(
            "/accounts/profile/password",
            post(handlers::web::change_own_password_web),
        )
        // Issue #8: renamed routes (mirror production main.rs).
        .route(
            "/accounts/login-sessions",
            get(handlers::web::user_sessions),
        )
        .route(
            "/accounts/login-sessions/{uuid}/revoke",
            post(handlers::web::revoke_session),
        )
        .route(
            "/accounts/all-login-sessions",
            get(handlers::web::admin_user_sessions),
        )
        .route(
            "/accounts/all-login-sessions/{uuid}/revoke",
            post(handlers::web::admin_revoke_session),
        )
        // Legacy 301 redirects (Issue #8 backward compatibility).
        .route(
            "/accounts/sessions",
            get(|| async { Redirect::permanent("/accounts/login-sessions") }),
        )
        .route(
            "/accounts/sessions/{uuid}/revoke",
            post(|Path(uuid): Path<String>| async move {
                Redirect::permanent(&format!("/accounts/login-sessions/{uuid}/revoke"))
            }),
        )
        .route(
            "/admin/sessions",
            get(|| async { Redirect::permanent("/accounts/all-login-sessions") }),
        )
        .route(
            "/admin/sessions/{uuid}/revoke",
            post(|Path(uuid): Path<String>| async move {
                Redirect::permanent(&format!("/accounts/all-login-sessions/{uuid}/revoke"))
            }),
        )
        .route(
            "/accounts/db-mandates",
            get(handlers::web::db_mandates_page),
        )
        .route(
            "/accounts/db-mandates/rows",
            get(handlers::web::db_mandate_rows),
        )
        .route(
            "/accounts/db-mandates/{uuid}/revoke",
            post(handlers::web::revoke_db_mandate),
        )
        .route(
            "/accounts/sftp-mandates",
            get(handlers::web::sftp_mandates_page),
        )
        .route(
            "/accounts/sftp-mandates/rows",
            get(handlers::web::sftp_mandate_rows),
        )
        .route(
            "/accounts/sftp-mandates/{uuid}/revoke",
            post(handlers::web::revoke_sftp_mandate),
        )
        .route("/accounts/apikeys", get(handlers::web::api_keys))
        .route(
            "/accounts/apikeys/create",
            get(handlers::web::create_api_key_form).post(handlers::web::create_api_key),
        )
        .route(
            "/accounts/apikeys/{uuid}/revoke",
            post(handlers::web::revoke_api_key),
        )
        // SSH/RDP connection endpoints
        .route("/assets/{uuid}/connect", post(handlers::web::connect_ssh))
        .route(
            "/assets/{uuid}/connect-rdp",
            post(handlers::web::connect_rdp),
        )
        .route(
            "/assets/{uuid}/connect-mcp",
            post(handlers::web::connect_mcp),
        )
        // IACS tunnel session endpoints (L2/L4): mirror the prod
        // Router so the integration suite covers the same surface.
        .route(
            "/assets/{uuid}/connect-iacs",
            post(handlers::web::connect_iacs),
        )
        .route(
            "/sessions/{uuid}/iacs/status",
            get(handlers::web::iacs_tunnel_status_page),
        )
        .route("/sessions/rdp/{session_id}", get(handlers::web::rdp_page))
        // SSH host key management
        .route(
            "/assets/{uuid}/fetch-host-key",
            post(handlers::web::fetch_ssh_host_key),
        )
        .route(
            "/assets/{uuid}/verify-host-key",
            get(handlers::web::verify_ssh_host_key),
        )
        // VAU-001: RDP server-certificate management (mirror of SSH
        // host-key). The production router splits these between the user
        // zone (`verify-rdp-cert`) and the admin zone (`fetch-rdp-cert`,
        // API status/fetch); the flat test router exercises the same
        // handlers so the E2E suite covers the pinning surface.
        .route(
            "/assets/{uuid}/fetch-rdp-cert",
            post(handlers::web::fetch_rdp_server_cert),
        )
        .route(
            "/assets/{uuid}/verify-rdp-cert",
            get(handlers::web::verify_rdp_server_cert),
        )
        .route(
            "/sessions/terminal/{session_id}",
            get(handlers::web::terminal_page),
        )
        .route(
            "/assets/{uuid}/sftp-mandate",
            post(handlers::web::issue_sftp_mandate_for_asset),
        )
        .route(
            "/assets/{uuid}/db-mandate",
            post(handlers::web::issue_db_mandate_for_asset),
        )
        .route(
            "/sessions/terminal/{session_id}/sftp-mandate",
            post(handlers::web::issue_sftp_mandate_from_terminal),
        )
        // ----------------------------------------------------------------
        // IACS / EWS user-zone routes (palier 6). Mirrors production
        // main.rs so the integration tests exercise the same handler
        // chain (auth + permission_context + iacs_request gate).
        // ----------------------------------------------------------------
        .route(
            "/iacs/onboard",
            get(handlers::web::iacs::iacs_onboard_form)
                .post(handlers::web::iacs::iacs_submit_onboarding),
        )
        .route(
            "/iacs/onboard/{uuid}/edit-form",
            get(handlers::web::iacs::iacs_edit_form),
        )
        .route(
            "/iacs/onboard/{uuid}/edit",
            post(handlers::web::iacs::iacs_edit_request),
        )
        .route(
            "/iacs/onboard/{uuid}/cancel",
            post(handlers::web::iacs::iacs_cancel_request),
        )
        .route(
            "/iacs/{uuid}/offboard-self",
            post(handlers::web::iacs::iacs_offboard_self),
        )
        // ----------------------------------------------------------------
        // IACS admin nest (palier 7). Mirrors production: each handler
        // re-checks `iacs_manage` AND the route layer fails closed
        // BEFORE the handler runs (anti-enumeration parity).
        // ----------------------------------------------------------------
        .nest(
            "/iacs/admin",
            Router::new()
                .route("/", get(handlers::web::iacs::iacs_admin_list))
                .route(
                    "/request/{uuid}",
                    get(handlers::web::iacs::iacs_admin_request_detail),
                )
                .route(
                    "/request/{uuid}/approve",
                    post(handlers::web::iacs::iacs_admin_approve),
                )
                .route(
                    "/request/{uuid}/reject",
                    post(handlers::web::iacs::iacs_admin_reject),
                )
                .route(
                    "/ews/{uuid}",
                    get(handlers::web::iacs::iacs_admin_ews_detail),
                )
                .route(
                    "/ews/{uuid}/disable",
                    post(handlers::web::iacs::iacs_admin_disable),
                )
                .route(
                    "/ews/{uuid}/enable",
                    post(handlers::web::iacs::iacs_admin_enable),
                )
                .route(
                    "/ews/{uuid}/offboard",
                    post(handlers::web::iacs::iacs_admin_offboard),
                )
                .route_layer(axum::middleware::from_fn(
                    middleware::require_iacs_manage::require_iacs_manage,
                )),
        )
        // Static file serving
        .route("/static/{*path}", get(serve_static_test))
        // Health check
        .route("/health", get(|| async { "OK" }))
        // HTMX no-op route, reused as the SSH/RDP auth keepalive
        // heartbeat target so the cookie-rotation + last_activity
        // refresh path can be exercised end-to-end.
        .route("/htmx/empty", get(handlers::web::htmx_empty))
        // Dashboard home
        .route("/", get(handlers::web::dashboard_home))
        .route("/dashboard", get(handlers::web::dashboard_home))
        // Admin dashboard (handler-gated on perms.admin_view; the
        // bac_gate_matrix_test drives the 403 / anonymous contracts)
        .route("/admin", get(handlers::web::dashboard_admin))
        // INV-HDR-5: CORS on the web/WS branch ONLY, fed from the same
        // config allowlist as production (VAU-010). Applied here (before
        // the merge below) so the API branch is never wrapped.
        .layer(middleware::cors::build_cors_layer(
            &state.config.server.parsed_public_origins(),
        ));

    web_routes
        .merge(api_routes)
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            middleware::run_to_end::run_to_end,
        ))
        // Fallback handler for unmatched routes
        .fallback(handlers::web::fallback_handler)
        // Audit middleware (injects RequestId extension required by
        // approve/reject handlers)
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            middleware::audit::audit_middleware,
        ))
        // Security headers middleware
        .layer(axum::middleware::from_fn(
            middleware::security::security_headers_middleware,
        ))
        // CSRF cookie middleware
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            middleware::csrf::csrf_cookie_middleware,
        ))
        // Add flash middleware
        .layer(axum::middleware::from_fn_with_state(
            middleware::flash::FlashSecretKey(
                state.config.secret_key.expose_secret().as_bytes().to_vec(),
            ),
            middleware::flash::flash_middleware,
        ))
        // Add Casbin PermissionContext middleware BEFORE auth in the `.layer()`
        // chain so that after Router's reverse-order wrapping it ends up INSIDE
        // the auth layer (i.e. runs AFTER auth populates `AuthUser`). This
        // mirrors the ServiceBuilder-based layering in main.rs where auth is
        // added first (outermost) and perms second (innermost).
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            middleware::permissions::permission_context_middleware,
        ))
        // Add auth middleware (runs right after the IP ACL below and
        // populates AuthUser before the PermissionContext middleware).
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            middleware::auth::auth_middleware,
        ))
        // Global client IP ACL, outermost so it runs BEFORE auth exactly
        // like in main.rs `common_layers`: a denied IP is stripped of its
        // credentials (anonymous downgrade) or short-circuited on the
        // login endpoints before any credential is evaluated.
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            middleware::ip_acl::ip_acl_middleware,
        ))
        .layer(axum::middleware::from_fn(
            middleware::error_page::error_page_middleware,
        ))
        .merge(vauban_web::handlers::mcp_relay::mcp_bare_router(&state))
        .with_state(state)
}

/// Test database utilities.
pub mod test_db {
    use super::*;
    use diesel_async::AsyncPgConnection;

    /// Clean up test data (run before/after tests).
    pub async fn cleanup(conn: &mut AsyncPgConnection) {
        // The users go below, which Vauban never does: a note naming one of
        // them would stay on the cuts of the next test, whose authors could
        // then not be read.
        vauban_web::services::session_termination::forget_unread_authors_for_tests();
        // Delete in reverse order of foreign key dependencies
        diesel::sql_query("DELETE FROM access_contestations")
            .execute(conn)
            .await
            .ok();
        diesel::sql_query("DELETE FROM mcp_mandates")
            .execute(conn)
            .await
            .ok();
        diesel::sql_query("DELETE FROM session_recordings")
            .execute(conn)
            .await
            .ok();
        diesel::sql_query("DELETE FROM proxy_sessions")
            .execute(conn)
            .await
            .ok();
        // SQL listener: transports, then mandates. Both would go with
        // their user or their asset; they are removed here by name so
        // that a failure says which table it was.
        for table in ["db_transports", "db_mandates"] {
            if let Err(e) = diesel::sql_query(format!("DELETE FROM {table}"))
                .execute(conn)
                .await
            {
                panic!("test cleanup: DELETE FROM {table} failed: {e}");
            }
        }
        // Contestations reference users and vauban_groups with RESTRICT.
        diesel::sql_query("DELETE FROM access_contestations")
            .execute(conn)
            .await
            .ok();
        diesel::sql_query("DELETE FROM approval_requests")
            .execute(conn)
            .await
            .ok();
        diesel::sql_query("DELETE FROM access_rules")
            .execute(conn)
            .await
            .ok();
        // Vault secrets sub-system: junction first, then rules, then the
        // entities. The virtual "All secrets" group (kind='all') is a
        // seeded singleton protected by triggers -- never delete it.
        diesel::sql_query("DELETE FROM secret_secret_groups")
            .execute(conn)
            .await
            .ok();
        diesel::sql_query("DELETE FROM secret_access_rules")
            .execute(conn)
            .await
            .ok();
        diesel::sql_query("DELETE FROM vault_secrets")
            .execute(conn)
            .await
            .ok();
        diesel::sql_query("DELETE FROM secret_groups WHERE kind <> 'all'")
            .execute(conn)
            .await
            .ok();
        // Every asset, not only `test-%`: no migration seeds an asset, and
        // a name filter left behind every row a test had named otherwise.
        // Those rows piled up run after run until a page of the asset
        // list no longer showed the row a test had just created. The two
        // tables that reference `assets` cascade.
        diesel::sql_query("DELETE FROM assets")
            .execute(conn)
            .await
            .ok();
        // Every asset group a test created, not only `test-%`. The two
        // virtual groups ("All assets", kind `all`, and its industrial
        // twin, kind `all_iacs`) are seeded by migrations and protected
        // by triggers: they stay. Everything else has the kind `static`.
        // The name filter left more than a thousand groups after a few
        // runs.
        diesel::sql_query("DELETE FROM asset_groups WHERE kind = 'static'")
            .execute(conn)
            .await
            .ok();
        // Every user group: no migration seeds one. The memberships go
        // first. The two tables that reference a group without a cascade
        // (`access_contestations`, `proxy_sessions`) were emptied above.
        //
        // This used to target `user_groups WHERE name LIKE ...`:
        // `user_groups` is the membership table and has no `name`, so the
        // statement failed, the `.ok()` hid it, and no group was ever
        // removed.
        diesel::sql_query("DELETE FROM user_groups")
            .execute(conn)
            .await
            .ok();
        if let Err(e) = diesel::sql_query("DELETE FROM vauban_groups")
            .execute(conn)
            .await
        {
            panic!("test cleanup could not delete the user groups: {e}");
        }
        // The mail outbox: one row per notification a test triggered,
        // never read again. It was the bulk of the test database, close
        // to a million rows before it was purged.
        if let Err(e) = diesel::sql_query("DELETE FROM email_outbox")
            .execute(conn)
            .await
        {
            panic!("test cleanup could not empty the mail outbox: {e}");
        }
        // Every user, not only `test_%`: no migration seeds a user, and
        // the name filter left behind every user a test had named
        // otherwise (`admin_xss_...`, `e2e_...`, `revprop_...`), one to
        // two thousand per run. They piled up until a search capped at
        // 50 rows no longer returned the user a test had just created.
        //
        // Two tables reference `users` with RESTRICT and must go first:
        // `ews` (which itself references `ews_onboarding_requests`),
        // then the onboarding requests. Every other reference cascades
        // or is set to NULL.
        diesel::sql_query("DELETE FROM ews")
            .execute(conn)
            .await
            .ok();
        diesel::sql_query("DELETE FROM ews_onboarding_requests")
            .execute(conn)
            .await
            .ok();
        // Not `.ok()`: a failure here is the bug this block fixes
        // coming back, and it must not be silent.
        if let Err(e) = diesel::sql_query("DELETE FROM users").execute(conn).await {
            panic!("test cleanup could not delete the users: {e}");
        }
    }
}

/// In-process access service for IPC integration tests.
///
/// Spawns a background thread running the vauban-access handler logic,
/// connected via a pipe pair. Returns the `AccessIpcClient` and a handle
/// to the background service thread.
///
/// The service uses a **real Casbin enforcer** loaded from the workspace
/// `config/model.conf` and `config/default_policy.csv`, mirroring the
/// production policy. This means tests exercise the same authorization
/// logic as production, with no hardcoded "allow all" shortcut.
pub mod ipc_test_service {
    use std::os::unix::io::IntoRawFd;
    use std::sync::Arc;
    use std::thread::JoinHandle;

    use casbin::prelude::*;
    use shared::ipc::{IpcChannel, IpcError};
    use shared::messages::{AccessRequest, AccessResponse, Message, RbacResult};
    use shared::session_token::{SessionTokenParams, TokenIssuerKey};
    use vauban_web::ipc::AccessIpcClient;

    pub struct InProcessAccessService {
        pub access_client: Arc<AccessIpcClient>,
        _service_thread: JoinHandle<()>,
        _reader_thread: JoinHandle<()>,
    }

    pub fn spawn(database_url: &str) -> InProcessAccessService {
        spawn_without(database_url, &[])
    }

    /// The same service on the shipped policy minus the lines `revoked`
    /// (role, resource, action): what a site gets with a policy of its own.
    pub fn spawn_without(
        database_url: &str,
        revoked: &'static [(&'static str, &'static str, &'static str)],
    ) -> InProcessAccessService {
        let (p2c_read, p2c_write) = nix::unistd::pipe().expect("pipe p2c");
        let (c2p_read, c2p_write) = nix::unistd::pipe().expect("pipe c2p");

        let web_read_fd = c2p_read.into_raw_fd();
        let web_write_fd = p2c_write.into_raw_fd();
        let svc_read_fd = p2c_read.into_raw_fd();
        let svc_write_fd = c2p_write.into_raw_fd();

        let svc_channel = unsafe { IpcChannel::from_raw_fds(svc_read_fd, svc_write_fd) };

        let db_url = database_url.to_string();
        let service_thread = std::thread::spawn(move || {
            run_access_service_loop(svc_channel, &db_url, revoked);
        });

        let (client_tx, client_rx) = std::sync::mpsc::channel::<Arc<AccessIpcClient>>();

        let reader_thread = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("reader tokio runtime");

            rt.block_on(async move {
                let client =
                    AccessIpcClient::new(web_read_fd, web_write_fd).expect("AccessIpcClient::new");
                client_tx.send(Arc::clone(&client)).expect("send client");
                let _ = client.process_incoming().await;
            });
        });

        let access_client = client_rx.recv().expect("receive client Arc");

        InProcessAccessService {
            access_client,
            _service_thread: service_thread,
            _reader_thread: reader_thread,
        }
    }

    fn load_test_enforcer(rt: &tokio::runtime::Runtime) -> Enforcer {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("workspace root")
            .join("config")
            .join("access");
        let model_path = root.join("model.conf");
        let policy_path = root.join("default_policy.csv");
        assert!(
            model_path.exists(),
            "model.conf not found at {}",
            model_path.display()
        );
        assert!(
            policy_path.exists(),
            "default_policy.csv not found at {}",
            policy_path.display()
        );

        let model = rt
            .block_on(DefaultModel::from_file(
                model_path.to_str().unwrap().to_string(),
            ))
            .expect("load Casbin model");
        let adapter = FileAdapter::new(policy_path.to_str().unwrap().to_string());
        rt.block_on(Enforcer::new(model, adapter))
            .expect("build Casbin enforcer")
    }

    fn run_access_service_loop(
        channel: IpcChannel,
        database_url: &str,
        revoked: &[(&str, &str, &str)],
    ) {
        use diesel_async::AsyncPgConnection;
        use diesel_async::pooled_connection::AsyncDieselConnectionManager;
        use diesel_async::pooled_connection::deadpool::Pool;

        // Multi-thread runtime: deadpool + block_on on current_thread can deadlock
        // when connection setup needs other tasks to run on the same runtime.
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("tokio runtime for access service");

        let pool = {
            let manager = AsyncDieselConnectionManager::<AsyncPgConnection>::new(database_url);
            Pool::builder(manager).max_size(2).build().expect("DB pool")
        };

        let mut enforcer = load_test_enforcer(&rt);
        enforcer.enable_auto_save(false);
        for (role, resource, action) in revoked {
            let line = vec![role.to_string(), resource.to_string(), action.to_string()];
            assert!(
                rt.block_on(enforcer.remove_policy(line)).expect("remove"),
                "the shipped policy has no line {role}, {resource}, {action}"
            );
        }

        // Test-only issuer key (production loads it from the
        // supervisor, in vauban-access alone). Required so
        // IssueSessionToken can sign for IACS connect-iacs.
        let session_token_key = TokenIssuerKey::generate().expect("random");

        // Initialize vauban-access's virtual-group OnceLock from the test
        // database. The handlers that special-case the "All assets"
        // virtual group rely on this resolved id, so without this call
        // policy-resolution tests would silently fall back to the
        // UNINITIALIZED_VIRTUAL_ID sentinel and miss every virtual rule.
        if let Err(e) = rt.block_on(vauban_access::virtual_group::init_or_die(&pool)) {
            eprintln!("test access service: failed to init virtual_group OnceLock: {e:?}");
        }

        // Same boot-time resolution for the "All secrets" virtual secret
        // group: the secret-access evaluation verbs inject its id, so it
        // must be resolved before any request is served.
        if let Err(e) = rt.block_on(vauban_access::virtual_secret_group::init_or_die(&pool)) {
            eprintln!("test access service: failed to init virtual_secret_group OnceLock: {e:?}");
        }

        loop {
            match channel.recv() {
                Ok(Message::AccessRequest {
                    request_id,
                    request:
                        AccessRequest::IssueSessionToken {
                            user_uuid,
                            asset_uuid,
                            protocol,
                            host,
                            port,
                            target_service,
                            session_id,
                        },
                }) => {
                    // Mirror vauban-access main.rs: mint needs the key and
                    // must NOT fall through to handle_access_request
                    // (that arm is fail-closed SessionTokenDenied).
                    let params = SessionTokenParams {
                        session_id,
                        user_uuid,
                        asset_uuid,
                        protocol,
                        host,
                        port,
                        target_service,
                    };
                    let response =
                        rt.block_on(vauban_access::handlers::handle_issue_session_token(
                            &pool,
                            &session_token_key,
                            params,
                        ));
                    let msg = Message::AccessResponse {
                        request_id,
                        response,
                    };
                    if channel.send(&msg).is_err() {
                        break;
                    }
                }
                Ok(Message::AccessRequest {
                    request_id,
                    request:
                        AccessRequest::IssueDbProbe {
                            user_uuid,
                            asset_uuid,
                        },
                }) => {
                    // Mirror vauban-access main.rs: the test of a SQL
                    // route needs the issuer key and the policy.
                    let response = rt.block_on(vauban_access::db_mandate::handle_issue_probe(
                        &pool,
                        Some(&enforcer),
                        &session_token_key,
                        &user_uuid,
                        &asset_uuid,
                    ));
                    let msg = Message::AccessResponse {
                        request_id,
                        response,
                    };
                    if channel.send(&msg).is_err() {
                        break;
                    }
                }
                Ok(Message::AccessRequest {
                    request_id,
                    request,
                }) => {
                    let response = rt.block_on(vauban_access::handlers::handle_access_request(
                        &pool, request,
                    ));
                    let msg = Message::AccessResponse {
                        request_id,
                        response,
                    };
                    match channel.send(&msg) {
                        Ok(()) => {}
                        Err(IpcError::MessageTooLarge { .. }) => {
                            let fallback = Message::AccessResponse {
                                request_id,
                                response: AccessResponse::Error(
                                    "IPC response exceeds maximum message size".to_string(),
                                ),
                            };
                            if channel.send(&fallback).is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                Ok(Message::RbacCheck {
                    request_id,
                    subject,
                    object,
                    action,
                }) => {
                    let allowed = enforcer
                        .enforce(vec![subject.clone(), object.clone(), action.clone()])
                        .unwrap_or(false);
                    let result = RbacResult {
                        allowed,
                        reason: if allowed {
                            None
                        } else {
                            Some("Policy denied".to_string())
                        },
                    };
                    let msg = Message::RbacResponse { request_id, result };
                    if channel.send(&msg).is_err() {
                        break;
                    }
                }
                Ok(Message::Control(shared::messages::ControlMessage::Shutdown)) => break,
                Err(shared::ipc::IpcError::ConnectionClosed) => break,
                Err(_) => continue,
                _ => {}
            }
        }
    }
}

/// In-process vauban-auth stub for the LDAP login integration tests.
///
/// Mirrors [`ipc_test_service`] but answers [`Message::AuthLdapBind`] requests.
/// It deliberately stubs the *directory* (a fixed credential map plus a couple
/// of failure-injection usernames) rather than spinning a real LDAPS server:
/// the genuine TLS + FD-passing + BER bind path is exhaustively covered by
/// `vauban-auth/tests/ldap_bind_e2e_test.rs`. These web tests instead exercise
/// the web<->auth IPC round-trip and, above all, the login *routing* logic
/// (auth_source dispatch, anti-enumeration collapse, lockout exclusion, JIT
/// provisioning, MFA enforcement).
pub mod auth_ipc_test_service {
    use std::os::unix::io::IntoRawFd;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::thread::JoinHandle;

    use argon2::Argon2;
    use argon2::password_hash::{
        PasswordHash, PasswordHasher, PasswordVerifier, SaltString, rand_core::OsRng,
    };
    use shared::ipc::IpcChannel;
    use shared::messages::{LdapBindAndSearchOutcome, LdapBindOutcome, Message};
    use vauban_web::ipc::AuthIpcClient;

    /// Counts `AuthLdapBind` messages received by the stub. Used by login-floor
    /// tests to prove the web layer never contacted the directory when typed
    /// credentials are below `[auth.ldaps].login_*_min_length`.
    static LDAP_BIND_ATTEMPTS: AtomicU64 = AtomicU64::new(0);

    /// Snapshot of how many LDAP bind IPC requests the stub has seen.
    pub fn ldap_bind_attempt_count() -> u64 {
        LDAP_BIND_ATTEMPTS.load(Ordering::SeqCst)
    }

    /// Reset the bind counter (call at the start of each floor-gated test).
    pub fn reset_ldap_bind_attempt_count() {
        LDAP_BIND_ATTEMPTS.store(0, Ordering::SeqCst);
    }

    /// Argon2id parameters from `config/testing.toml` (1024 KiB / 1 / 1).
    /// `Argon2::default()` is 19 MiB and would stall every handler that
    /// hashes through this stub.
    fn testing_argon2() -> Argon2<'static> {
        let params = argon2::Params::new(1024, 1, 1, Some(32)).expect("testing argon2 params");
        Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
    }

    fn verify_argon2(password: &str, hash: &str) -> bool {
        match PasswordHash::new(hash) {
            Ok(parsed) => testing_argon2()
                .verify_password(password.as_bytes(), &parsed)
                .is_ok(),
            Err(_) => false,
        }
    }

    fn hash_argon2(password: &str) -> Result<String, String> {
        let salt = SaltString::generate(&mut OsRng);
        testing_argon2()
            .hash_password(password.as_bytes(), &salt)
            .map(|h| h.to_string())
            .map_err(|e| e.to_string())
    }

    /// Username/password the stub directory accepts (LDAP bind succeeds).
    pub const LDAP_GOOD_PASSWORD: &str = "Directory-Pass-1!";
    /// Username whose bind always reports the directory as unreachable, used to
    /// prove that local accounts keep working when the DS is down.
    pub const LDAP_DOWN_USERNAME: &str = "test_ldap_dsdown";

    /// Search outcome the stub returns after a successful bind.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum StubSearchMode {
        /// Case A: return the configured group keys.
        Complete,
        /// Case B.
        IncompleteNotFound,
        /// Case C.
        IncompleteUnreachable,
    }

    static STUB_SEARCH_MODE: std::sync::Mutex<StubSearchMode> =
        std::sync::Mutex::new(StubSearchMode::Complete);
    static STUB_GROUP_KEYS: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

    /// Configure the bind-and-search stub (serial tests must reset after).
    pub fn set_stub_search(mode: StubSearchMode, keys: Vec<String>) {
        *STUB_SEARCH_MODE.lock().expect("stub search mode") = mode;
        *STUB_GROUP_KEYS.lock().expect("stub group keys") = keys;
    }

    /// Restore complete + empty keys.
    pub fn reset_stub_search() {
        set_stub_search(StubSearchMode::Complete, Vec::new());
    }

    pub struct InProcessAuthService {
        pub auth_client: Arc<AuthIpcClient>,
        _service_thread: JoinHandle<()>,
        _reader_thread: JoinHandle<()>,
    }

    /// Resolve a stubbed directory outcome for a bind attempt. Any username
    /// equal to [`LDAP_DOWN_USERNAME`] is `Unreachable`; otherwise the
    /// canonical password [`LDAP_GOOD_PASSWORD`] succeeds and everything else
    /// is rejected.
    fn stub_outcome(username: &str, password: &str) -> LdapBindOutcome {
        if username == LDAP_DOWN_USERNAME {
            LdapBindOutcome::Unreachable
        } else if password == LDAP_GOOD_PASSWORD {
            LdapBindOutcome::Success
        } else {
            LdapBindOutcome::InvalidCredentials
        }
    }

    static STUB_DIRECTORY_IDS: std::sync::Mutex<Vec<(String, String)>> =
        std::sync::Mutex::new(Vec::new());

    /// From now on the directory says `id` is who logs in as `username`.
    pub fn set_stub_directory_id(username: &str, id: &str) {
        let mut ids = STUB_DIRECTORY_IDS.lock().expect("stub ids");
        ids.retain(|(name, _)| name != username);
        ids.push((username.to_string(), id.to_string()));
    }

    fn stub_directory_id(username: &str) -> Option<String> {
        let ids = STUB_DIRECTORY_IDS.lock().expect("stub ids");
        ids.iter()
            .find(|(name, _)| name == username)
            .map(|(_, id)| id.clone())
    }

    pub fn spawn() -> InProcessAuthService {
        let (p2c_read, p2c_write) = nix::unistd::pipe().expect("pipe p2c");
        let (c2p_read, c2p_write) = nix::unistd::pipe().expect("pipe c2p");

        let web_read_fd = c2p_read.into_raw_fd();
        let web_write_fd = p2c_write.into_raw_fd();
        let svc_read_fd = p2c_read.into_raw_fd();
        let svc_write_fd = c2p_write.into_raw_fd();

        let svc_channel = unsafe { IpcChannel::from_raw_fds(svc_read_fd, svc_write_fd) };

        let service_thread = std::thread::spawn(move || {
            loop {
                match svc_channel.recv() {
                    Ok(Message::AuthLdapBind {
                        request_id,
                        username,
                        password,
                    }) => {
                        LDAP_BIND_ATTEMPTS.fetch_add(1, Ordering::SeqCst);
                        let outcome = stub_outcome(&username, password.as_str());
                        let msg = Message::AuthLdapBindResponse {
                            request_id,
                            outcome,
                            directory_id: stub_directory_id(&username),
                        };
                        if svc_channel.send(&msg).is_err() {
                            break;
                        }
                    }
                    Ok(Message::AuthLdapBindAndSearch {
                        request_id,
                        username,
                        password,
                    }) => {
                        LDAP_BIND_ATTEMPTS.fetch_add(1, Ordering::SeqCst);
                        let bind = stub_outcome(&username, password.as_str());
                        let (outcome, group_keys) = match bind {
                            LdapBindOutcome::InvalidCredentials => {
                                (LdapBindAndSearchOutcome::BindInvalidCredentials, Vec::new())
                            }
                            LdapBindOutcome::Unreachable => {
                                (LdapBindAndSearchOutcome::BindUnreachable, Vec::new())
                            }
                            LdapBindOutcome::TlsError => {
                                (LdapBindAndSearchOutcome::BindTlsError, Vec::new())
                            }
                            LdapBindOutcome::Success => {
                                let mode = *STUB_SEARCH_MODE.lock().expect("stub search mode");
                                match mode {
                                    StubSearchMode::Complete => (
                                        LdapBindAndSearchOutcome::Complete,
                                        STUB_GROUP_KEYS.lock().expect("stub keys").clone(),
                                    ),
                                    StubSearchMode::IncompleteNotFound => {
                                        (LdapBindAndSearchOutcome::IncompleteNotFound, Vec::new())
                                    }
                                    StubSearchMode::IncompleteUnreachable => (
                                        LdapBindAndSearchOutcome::IncompleteUnreachable,
                                        Vec::new(),
                                    ),
                                }
                            }
                        };
                        let msg = Message::AuthLdapBindAndSearchResponse {
                            request_id,
                            outcome,
                            group_keys,
                            directory_id: stub_directory_id(&username),
                        };
                        if svc_channel.send(&msg).is_err() {
                            break;
                        }
                    }
                    // Local Argon2 verification still flows through the auth
                    // service in production, so the stub must answer it too --
                    // otherwise local logins would hang awaiting a response.
                    Ok(Message::AuthVerifyPassword {
                        request_id,
                        password_hash,
                        password,
                    }) => {
                        let valid = verify_argon2(password.as_str(), &password_hash);
                        let msg = Message::AuthVerifyPasswordResponse { request_id, valid };
                        if svc_channel.send(&msg).is_err() {
                            break;
                        }
                    }
                    Ok(Message::AuthHashPassword {
                        request_id,
                        password,
                    }) => {
                        let (hash, error) = match hash_argon2(password.as_str()) {
                            Ok(h) => (Some(h), None),
                            Err(e) => (None, Some(e)),
                        };
                        let msg = Message::AuthHashPasswordResponse {
                            request_id,
                            hash,
                            error,
                        };
                        if svc_channel.send(&msg).is_err() {
                            break;
                        }
                    }
                    Ok(Message::Control(shared::messages::ControlMessage::Shutdown)) => break,
                    Err(shared::ipc::IpcError::ConnectionClosed) => break,
                    Err(_) => continue,
                    _ => {}
                }
            }
        });

        let (client_tx, client_rx) = std::sync::mpsc::channel::<Arc<AuthIpcClient>>();
        let reader_thread = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("reader tokio runtime");
            rt.block_on(async move {
                let client =
                    AuthIpcClient::new(web_read_fd, web_write_fd).expect("AuthIpcClient::new");
                client_tx.send(Arc::clone(&client)).expect("send client");
                let _ = client.process_incoming().await;
            });
        });

        let auth_client = client_rx.recv().expect("receive auth client Arc");
        InProcessAuthService {
            auth_client,
            _service_thread: service_thread,
            _reader_thread: reader_thread,
        }
    }
}

/// Response assertion helpers.
pub mod assertions {
    use axum_test::TestResponse;
    use serde_json::Value;

    /// Assert response status code.
    pub fn assert_status(response: &TestResponse, expected: u16) {
        assert_eq!(
            response.status_code().as_u16(),
            expected,
            "Expected status {}, got {}",
            expected,
            response.status_code()
        );
    }

    /// Assert response is JSON and contains a field.
    pub fn assert_json_has_field(response: &TestResponse, field: &str) {
        let json: Value = response.json();
        assert!(
            json.get(field).is_some(),
            "Expected JSON to have field '{}', got: {}",
            field,
            json
        );
    }

    /// Assert response JSON field equals value.
    pub fn assert_json_field_eq(response: &TestResponse, field: &str, expected: &str) {
        let json: Value = response.json();
        let actual = json.get(field).and_then(|v| v.as_str());
        assert_eq!(
            actual,
            Some(expected),
            "Expected field '{}' to be '{}', got: {:?}",
            field,
            expected,
            actual
        );
    }
}
