//! Test rig of the live observation: the real router on a real socket,
//! with stand-ins for what vauban-web talks to.
//!
//! - vauban-audit is a mock that answers `AuditAck`, `AuditNack` or
//!   nothing, on demand, and keeps what it received. What it
//!   acknowledges is first written by the WORM writer of vauban-audit;
//! - vauban-proxy-ssh and vauban-proxy-rdp are mocks that keep what
//!   they received and let a test speak for the proxy;
//! - Casbin, the session-access seam and PostgreSQL are the real ones,
//!   borrowed from [`TestApp`].
//!
//! The server, the IPC pumps and the audit writer run on a runtime of
//! their own: a `#[tokio::test]` runtime ends with its test, and the
//! rig outlives every test of the binary.

use std::io::{Read, Seek};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum_test::TestServer;
use diesel_async::AsyncPgConnection;
use diesel_async::pooled_connection::AsyncDieselConnectionManager;
use diesel_async::pooled_connection::deadpool::Pool;
use futures_util::{SinkExt, StreamExt};
use secrecy::ExposeSecret;
use shared::ipc::IpcChannel;
use shared::messages::{AuditEventType, Message};
use tokio::net::TcpStream;
use tokio::sync::OnceCell;
use tokio_tungstenite::tungstenite::Error as WsError;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};
use uuid::Uuid;
use vauban_audit::worm::{self, GENESIS_HASH, VerifyError, VerifyReport, WormLog};
use vauban_web::AppState;
use vauban_web::ipc::audit::AuditClient;
use vauban_web::ipc::{ProxyRdpClient, ProxySshClient};
use vauban_web::services::live_observation::LiveObservationHub;

use crate::common::{TestApp, build_test_router};
use crate::fixtures::{
    TestUser, create_simple_rdp_asset, create_simple_ssh_asset, create_staff_only_user,
    create_test_session_with_access, create_test_user, unique_name,
};

pub type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

/// How long a test waits for something that must happen.
pub const WAIT: Duration = Duration::from_secs(8);
/// How long a test watches for something that must not happen.
pub const QUIET: Duration = Duration::from_millis(400);

/// The owner's page has this long to acknowledge a notice in the rig.
pub const RIG_ACK_TIMEOUT_MS: u64 = 1_500;
/// The owner has this long to come back in the rig.
pub const RIG_DETACH_GRACE_SECS: u64 = 3;

// ---------------------------------------------------------------------------
// Audit mock
// ---------------------------------------------------------------------------

/// What the audit mock answers to an event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum AuditMode {
    Ack = 0,
    Nack = 1,
    Silent = 2,
}

/// One event the audit mock received.
#[derive(Debug, Clone)]
pub struct AuditRecord {
    pub event_type: AuditEventType,
    pub user_id: Option<String>,
    pub session_id: Option<String>,
    pub details: serde_json::Value,
}

pub struct AuditMock {
    mode: Arc<AtomicU8>,
    log: Arc<Mutex<Vec<AuditRecord>>>,
    worm: Arc<Mutex<WormLog>>,
    /// The segment, open for reading.
    segment: Mutex<std::fs::File>,
}

/// Seed of the key that seals the journal of the rig. A test key.
const JOURNAL_SEED: [u8; 32] = [0x42; 32];
/// Its public half, written down here and not read from the journal: the
/// `signing_key.pub` of the rig.
const JOURNAL_PUBKEY: &str = "2152f8d19b791d24453242e15f2eab6cb7cffa7b6a5ed30097960e069881db12";

/// Replay a journal the way `vauban-audit verify --pubkey` does, against
/// a key that does not come from the journal.
pub fn verify_journal(bytes: &[u8]) -> Result<VerifyReport, VerifyError> {
    let pinned = worm::parse_pinned_verifying_key(JOURNAL_PUBKEY).unwrap();
    worm::verify_reader(bytes, GENESIS_HASH, 0, &pinned)
}

impl AuditMock {
    /// Seal the journal and read it back from the disk.
    pub fn sealed_journal(&self) -> Vec<u8> {
        let mut worm = self.worm.lock().unwrap();
        worm.seal(&From::from(&JOURNAL_SEED), 0).unwrap();
        let mut segment = self.segment.lock().unwrap();
        let mut bytes = Vec::new();
        segment.rewind().unwrap();
        segment.read_to_end(&mut bytes).unwrap();
        bytes
    }

    pub fn set_mode(&self, mode: AuditMode) {
        self.mode.store(mode as u8, Ordering::SeqCst);
    }

    /// The observation events received about `session`, in order.
    pub fn observation_events(&self, session: Uuid) -> Vec<AuditRecord> {
        let wanted = session.to_string();
        self.log
            .lock()
            .unwrap()
            .iter()
            .filter(|record| record.session_id.as_deref() == Some(wanted.as_str()))
            .filter(|record| {
                matches!(
                    record.event_type,
                    AuditEventType::SessionObservationStarted
                        | AuditEventType::SessionObservationStopped
                        | AuditEventType::SessionObservationDenied
                        | AuditEventType::SessionObservationRevoked
                )
            })
            .cloned()
            .collect()
    }

    pub fn count(&self, session: Uuid, event_type: AuditEventType) -> usize {
        self.observation_events(session)
            .iter()
            .filter(|record| record.event_type == event_type)
            .count()
    }

    /// Wait until `count` events of this type were received about
    /// `session`, and return them.
    pub async fn wait_for(
        &self,
        session: Uuid,
        event_type: AuditEventType,
        count: usize,
    ) -> Vec<AuditRecord> {
        self.wait_for_within(session, event_type, count, WAIT).await
    }

    pub async fn wait_for_within(
        &self,
        session: Uuid,
        event_type: AuditEventType,
        count: usize,
        within: Duration,
    ) -> Vec<AuditRecord> {
        let deadline = std::time::Instant::now() + within;
        loop {
            let found: Vec<AuditRecord> = self
                .observation_events(session)
                .into_iter()
                .filter(|record| record.event_type == event_type)
                .collect();
            if found.len() >= count {
                return found;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "audit never received {count} {event_type:?} for {session}; got {:?}",
                self.observation_events(session)
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

// ---------------------------------------------------------------------------
// Proxy mocks
// ---------------------------------------------------------------------------

/// The far end of a proxy pipe: keeps what vauban-web sent, and lets a
/// test send what the proxy would.
pub struct ProxyMock {
    peer: Arc<IpcChannel>,
    log: Arc<Mutex<Vec<Message>>>,
}

impl ProxyMock {
    fn spawn(peer: IpcChannel, name: &str) -> Self {
        let peer = Arc::new(peer);
        let log = Arc::new(Mutex::new(Vec::new()));
        let (reader, sink) = (Arc::clone(&peer), Arc::clone(&log));
        std::thread::Builder::new()
            .name(name.to_owned())
            .spawn(move || {
                while let Ok(message) = reader.recv() {
                    sink.lock().unwrap().push(message);
                }
            })
            .unwrap();
        Self { peer, log }
    }

    /// Speak for the proxy.
    pub fn send(&self, message: &Message) {
        self.peer.send(message).unwrap();
    }

    /// Everything vauban-web sent so far.
    pub fn log(&self) -> Vec<Message> {
        self.log.lock().unwrap().clone()
    }

    /// Wait until vauban-web sent a message matching `wanted`.
    pub async fn wait_for(&self, what: &str, wanted: impl Fn(&Message) -> bool) -> Message {
        let deadline = std::time::Instant::now() + WAIT;
        loop {
            if let Some(found) = self.log().into_iter().find(|message| wanted(message)) {
                return found;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the proxy mock never received {what}"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

/// A web-side client over a fresh pipe pair, and the far end of it.
fn pipe() -> (i32, i32, IpcChannel) {
    let (web_side, far_side) = IpcChannel::pair().unwrap();
    let (read_fd, write_fd) = (web_side.read_fd(), web_side.write_fd());
    std::mem::forget(web_side);
    (read_fd, write_fd, far_side)
}

// ---------------------------------------------------------------------------
// The rig
// ---------------------------------------------------------------------------

pub struct Rig {
    pub app: &'static TestApp,
    /// The state the socket server runs on.
    pub state: AppState,
    pub hub: LiveObservationHub,
    pub addr: SocketAddr,
    pub audit: AuditMock,
    pub ssh: ProxyMock,
    pub rdp: ProxyMock,
    runtime: tokio::runtime::Handle,
}

static RIG: OnceCell<Rig> = OnceCell::const_new();

/// The rig shared by the live observation tests. They are `#[serial]`:
/// the audit mode is one switch for all.
pub async fn rig() -> &'static Rig {
    let rig = RIG
        .get_or_init(|| async {
            let app = TestApp::spawn().await;
            std::thread::spawn(move || Rig::build(app)).join().unwrap()
        })
        .await;
    rig.audit.set_mode(AuditMode::Ack);
    rig
}

impl Rig {
    fn build(app: &'static TestApp) -> Self {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("live-rig")
            .enable_all()
            .build()
            .unwrap();
        let handle = runtime.handle().clone();

        let built = runtime.block_on(async {
            let mut state = app.app_state.clone();
            state.config.live_observation.enabled = true;
            state.config.live_observation.notice_ack_timeout_ms = RIG_ACK_TIMEOUT_MS;
            state.config.live_observation.owner_detach_grace_seconds = RIG_DETACH_GRACE_SECS;
            state.config.live_observation.keyframe_cooldown_ms = 500;
            let hub = LiveObservationHub::new(&state.config.live_observation);
            state.live_observation = hub.clone();

            // Its own small pool: the connections are made on this
            // runtime and live as long as it does.
            let manager = AsyncDieselConnectionManager::<AsyncPgConnection>::new(
                state.config.database.url.expose_secret(),
            );
            state.db_pool = Pool::builder(manager).max_size(6).build().unwrap();

            // vauban-audit.
            let (read_fd, write_fd, audit_peer) = pipe();
            let audit_client = AuditClient::new(read_fd, write_fd).unwrap();
            {
                let client = Arc::clone(&audit_client);
                tokio::spawn(async move {
                    let _ = client.process_incoming().await;
                });
            }
            state.audit_client = Some(audit_client);
            let mode = Arc::new(AtomicU8::new(AuditMode::Ack as u8));
            let audit_log = Arc::new(Mutex::new(Vec::new()));
            // The name goes as soon as both ends are open: the rig is
            // never dropped, and would leave the file behind.
            let named = tempfile::NamedTempFile::new().unwrap();
            let file = std::fs::OpenOptions::new()
                .append(true)
                .open(named.path())
                .unwrap();
            let segment = named.into_file();
            let worm = Arc::new(Mutex::new(WormLog::new(
                file,
                "live-journal".into(),
                GENESIS_HASH,
                0,
            )));
            {
                let (mode, log) = (Arc::clone(&mode), Arc::clone(&audit_log));
                let worm = Arc::clone(&worm);
                std::thread::Builder::new()
                    .name("mock-audit".into())
                    .spawn(move || {
                        while let Ok(message) = audit_peer.recv() {
                            let Message::AuditEvent {
                                timestamp,
                                event_type,
                                user_id,
                                session_id,
                                source_ip,
                                details,
                            } = message
                            else {
                                continue;
                            };
                            let mode = mode.load(Ordering::SeqCst);
                            if mode == AuditMode::Ack as u8 {
                                // As vauban-audit does: on the disk, then
                                // acknowledged.
                                let record = worm::AuditRecord {
                                    timestamp,
                                    event_type: format!("{event_type:?}"),
                                    user_id: user_id.clone(),
                                    session_id: session_id.clone(),
                                    source_ip: source_ip.map(|ip| ip.to_string()),
                                    details: details.clone(),
                                    producer: Some("web".into()),
                                };
                                worm.lock().unwrap().append_event(&record).unwrap();
                            }
                            log.lock().unwrap().push(AuditRecord {
                                event_type,
                                user_id,
                                session_id,
                                details: serde_json::from_str(&details)
                                    .unwrap_or(serde_json::Value::Null),
                            });
                            let answer = match mode {
                                0 => Message::AuditAck { timestamp },
                                1 => Message::AuditNack {
                                    timestamp,
                                    error: "worm segment open failed: disk full".into(),
                                },
                                _ => continue,
                            };
                            if audit_peer.send(&answer).is_err() {
                                break;
                            }
                        }
                    })
                    .unwrap();
            }

            // vauban-proxy-ssh.
            let (read_fd, write_fd, ssh_peer) = pipe();
            let ssh_client = ProxySshClient::new(read_fd, write_fd).unwrap();
            {
                let client = Arc::clone(&ssh_client);
                tokio::spawn(async move {
                    let _ = client.process_incoming().await;
                });
            }
            state.ssh_proxy = Some(ssh_client);

            // vauban-proxy-rdp.
            let (read_fd, write_fd, rdp_peer) = pipe();
            let rdp_client = ProxyRdpClient::new(read_fd, write_fd).unwrap();
            {
                let client = Arc::clone(&rdp_client);
                tokio::spawn(async move {
                    let _ = client.process_incoming().await;
                });
            }
            state.rdp_proxy = Some(rdp_client);

            let addr = serve(state.clone()).await;
            (
                state,
                hub,
                addr,
                AuditMock {
                    mode,
                    log: audit_log,
                    worm,
                    segment: Mutex::new(segment),
                },
                ProxyMock::spawn(ssh_peer, "mock-live-ssh"),
                ProxyMock::spawn(rdp_peer, "mock-live-rdp"),
            )
        });
        // The rig lives as long as the test binary.
        std::mem::forget(runtime);

        let (state, hub, addr, audit, ssh, rdp) = built;
        Self {
            app,
            state,
            hub,
            addr,
            audit,
            ssh,
            rdp,
            runtime: handle,
        }
    }

    /// Serve a variant of the rig's state on its own port (same hub,
    /// same mocks unless the variant replaced them).
    pub async fn serve_variant(&self, mutate: impl FnOnce(&mut AppState)) -> SocketAddr {
        let mut state = self.state.clone();
        mutate(&mut state);
        self.runtime.spawn(serve(state)).await.unwrap()
    }

    /// An in-memory client of the HTTP pages, on the rig's state.
    pub fn http(&self) -> TestServer {
        TestServer::new(build_test_router(self.state.clone())).unwrap()
    }

    /// The rig's state under the shipped policy minus the lines `revoked`.
    pub fn state_without(
        &self,
        revoked: &'static [(&'static str, &'static str, &'static str)],
    ) -> AppState {
        let service = crate::common::ipc_test_service::spawn_without(
            self.state.config.database.url.expose_secret(),
            revoked,
        );
        let mut state = self.state.clone();
        state.access_client = Arc::clone(&service.access_client);
        // Its threads end with the test binary.
        std::mem::forget(service);
        state
    }

    // ----- HTTP side -------------------------------------------------------

    /// POST the reason; the body of the answer and its status.
    pub async fn start_raw(&self, session: Uuid, token: &str, reason: &str) -> (u16, String) {
        self.start_on(&self.http(), session, token, reason).await
    }

    /// The same on another instance of the pages.
    pub async fn start_on(
        &self,
        http: &TestServer,
        session: Uuid,
        token: &str,
        reason: &str,
    ) -> (u16, String) {
        let csrf = self.app.generate_csrf_token();
        let response = http
            .post(&format!("/sessions/{session}/live/start"))
            .add_header(
                axum::http::header::COOKIE,
                format!("access_token={token}; __vauban_csrf={csrf}"),
            )
            .form(&[("csrf_token", csrf.as_str()), ("reason", reason)])
            .await;
        (response.status_code().as_u16(), response.text())
    }

    /// POST the reason and take the ticket out of the viewer page.
    pub async fn ticket(&self, session: Uuid, token: &str) -> String {
        let (status, body) = self
            .start_raw(session, token, "Incident INC-4821: unusual activity")
            .await;
        assert_eq!(status, 200, "start must render the viewer: {body}");
        ticket_in(&body).unwrap_or_else(|| panic!("no ticket in the viewer page: {body}"))
    }

    // ----- sockets ---------------------------------------------------------

    async fn connect(
        addr: SocketAddr,
        path: &str,
        token: &str,
        protocols: Option<&str>,
    ) -> Result<Ws, u16> {
        let mut request = format!("ws://{addr}{path}").into_client_request().unwrap();
        request.headers_mut().insert(
            axum::http::header::AUTHORIZATION,
            format!("Bearer {token}").parse().unwrap(),
        );
        if let Some(protocols) = protocols {
            request.headers_mut().insert(
                axum::http::header::SEC_WEBSOCKET_PROTOCOL,
                protocols.parse().unwrap(),
            );
        }
        match tokio_tungstenite::connect_async(request).await {
            Ok((ws, _)) => Ok(ws),
            Err(WsError::Http(response)) => {
                if response.status().is_server_error() {
                    let body = response.body().as_deref().map(String::from_utf8_lossy);
                    panic!("{path} answered {}: {body:?}", response.status());
                }
                Err(response.status().as_u16())
            }
            Err(other) => panic!("unexpected WebSocket error on {path}: {other}"),
        }
    }

    /// The owner's terminal or desktop socket, once its loop is in
    /// charge of the proxy stream: what the mock proxy sends from here
    /// on reaches it.
    pub async fn owner_ws(&self, kind: &str, session: Uuid, token: &str) -> Ws {
        let ws = Self::connect(self.addr, &format!("/ws/{kind}/{session}"), token, None)
            .await
            .unwrap_or_else(|status| panic!("owner socket refused with {status}"));
        let deadline = std::time::Instant::now() + WAIT;
        while !self.hub.owner_attached(session) {
            assert!(
                std::time::Instant::now() < deadline,
                "the owner's socket never took the session"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        ws
    }

    /// Probe a socket route; the HTTP status of the refusal.
    pub async fn probe_ws(&self, path: &str, token: &str) -> Result<Ws, u16> {
        Self::connect(self.addr, path, token, None).await
    }

    /// The operator's socket, offering `ticket` the way the page does.
    pub async fn observe_ws(&self, session: Uuid, token: &str, ticket: &str) -> Result<Ws, u16> {
        self.observe_ws_at(self.addr, session, token, ticket).await
    }

    pub async fn observe_ws_at(
        &self,
        addr: SocketAddr,
        session: Uuid,
        token: &str,
        ticket: &str,
    ) -> Result<Ws, u16> {
        Self::connect(
            addr,
            &format!("/ws/sessions/{session}/live"),
            token,
            Some(&format!("vauban-live.v1, vauban-live.ticket.{ticket}")),
        )
        .await
    }

    /// Open the operator's socket and bring it to the live state: the
    /// owner's page acknowledges the notice on `owner`.
    pub async fn watch(&self, scene: &Scene, owner: &mut Ws) -> Ws {
        let ticket = self.ticket(scene.session, &scene.operator.token).await;
        let observer = self
            .observe_ws(scene.session, &scene.operator.token, &ticket)
            .await
            .unwrap_or_else(|status| panic!("observation refused with {status}"));
        let (generation, _) = next_notice(owner).await;
        ack(owner, generation).await;
        observer
    }
}

async fn serve(state: AppState) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let service = build_test_router(state).into_make_service_with_connect_info::<SocketAddr>();
    tokio::spawn(async move {
        let _ = axum::serve(listener, service).await;
    });
    addr
}

/// The ticket a viewer page carries.
pub fn ticket_in(body: &str) -> Option<String> {
    let rest = body.split("data-ticket=\"").nth(1)?;
    let ticket = rest.split('"').next()?;
    (!ticket.is_empty()).then(|| ticket.to_owned())
}

// ---------------------------------------------------------------------------
// A session, its owner and an operator
// ---------------------------------------------------------------------------

pub struct Scene {
    pub owner: TestUser,
    pub operator: TestUser,
    pub session: Uuid,
}

impl Scene {
    /// An active session of `protocol` (`ssh` or `rdp`) owned by a plain
    /// user, and a staff operator who may observe it.
    pub async fn new(rig: &Rig, protocol: &str) -> Self {
        Self::of_type(rig, protocol, protocol).await
    }

    /// Same, with the asset of `asset_protocol` and a session row of
    /// `session_type`.
    pub async fn of_type(rig: &Rig, asset_protocol: &str, session_type: &str) -> Self {
        let mut conn = rig.app.get_conn().await;
        let owner =
            create_test_user(&mut conn, &rig.app.auth_service, &unique_name("lv_own")).await;
        let operator =
            create_staff_only_user(&mut conn, &rig.app.auth_service, &unique_name("lv_op")).await;
        let asset = if asset_protocol == "rdp" {
            create_simple_rdp_asset(&mut conn, &unique_name("lv-asset"), owner.user.id).await
        } else {
            create_simple_ssh_asset(&mut conn, &unique_name("lv-asset"), owner.user.id).await
        };
        let (_id, session, _rule) = create_test_session_with_access(
            &mut conn,
            owner.user.id,
            asset,
            session_type,
            "active",
        )
        .await;
        Self {
            owner,
            operator,
            session,
        }
    }

    /// Another staff operator.
    pub async fn another_operator(rig: &Rig) -> TestUser {
        let mut conn = rig.app.get_conn().await;
        create_staff_only_user(&mut conn, &rig.app.auth_service, &unique_name("lv_op")).await
    }

    pub fn id(&self) -> String {
        self.session.to_string()
    }
}

/// `auth_sessions.last_activity` of the login session behind `token`.
pub async fn last_activity(rig: &Rig, user_id: i32) -> chrono::DateTime<chrono::Utc> {
    use diesel::prelude::*;
    use diesel_async::RunQueryDsl;
    use vauban_web::schema::auth_sessions;
    let mut conn = rig.app.get_conn().await;
    auth_sessions::table
        .filter(auth_sessions::user_id.eq(user_id))
        .select(auth_sessions::last_activity)
        .order(auth_sessions::last_activity.desc())
        .first(&mut conn)
        .await
        .unwrap()
}

// ---------------------------------------------------------------------------
// Reading sockets
// ---------------------------------------------------------------------------

/// What a test reads from a socket.
#[derive(Debug, Clone, PartialEq)]
pub enum Got {
    Json(serde_json::Value),
    Text(String),
    Binary(Vec<u8>),
    Closed(Option<u16>),
}

/// The next frame that is not a ping or a pong, or `None` after `wait`.
pub async fn next_within(ws: &mut Ws, wait: Duration) -> Option<Got> {
    let deadline = tokio::time::Instant::now() + wait;
    loop {
        let frame = tokio::time::timeout_at(deadline, ws.next()).await.ok()?;
        return Some(match frame {
            Some(Ok(WsMessage::Text(text))) => match serde_json::from_str(text.as_str()) {
                Ok(json) => Got::Json(json),
                Err(_) => Got::Text(text.as_str().to_owned()),
            },
            Some(Ok(WsMessage::Binary(bytes))) => Got::Binary(bytes.to_vec()),
            Some(Ok(WsMessage::Close(frame))) => Got::Closed(frame.map(|f| u16::from(f.code))),
            Some(Ok(_)) => continue,
            Some(Err(_)) | None => Got::Closed(None),
        });
    }
}

pub async fn next(ws: &mut Ws) -> Got {
    next_within(ws, WAIT)
        .await
        .unwrap_or_else(|| panic!("nothing arrived on the socket within {WAIT:?}"))
}

/// The next JSON control message of type `kind`, skipping other frames.
pub async fn next_json(ws: &mut Ws, kind: &str) -> serde_json::Value {
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        match next_within(ws, left).await {
            Some(Got::Json(json)) if json["type"] == kind => return json,
            Some(Got::Closed(code)) => panic!("socket closed ({code:?}) while waiting for {kind}"),
            Some(_) => {}
            None => panic!("no `{kind}` message within {WAIT:?}"),
        }
    }
}

/// The next binary frame of `kind`, skipping other frames.
pub async fn next_frame(ws: &mut Ws, kind: u8) -> Vec<u8> {
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        match next_within(ws, left).await {
            Some(Got::Binary(bytes)) if bytes.as_slice().first() == Some(&kind) => return bytes,
            Some(Got::Closed(code)) => {
                panic!("socket closed ({code:?}) while waiting for frame {kind:#04x}")
            }
            Some(_) => {}
            None => panic!("no frame {kind:#04x} within {WAIT:?}"),
        }
    }
}

/// The next observation notice on the owner's socket: generation, count.
pub async fn next_notice(owner: &mut Ws) -> (u64, u64) {
    let notice = next_json(owner, "observation_notice").await;
    (
        notice["generation"].as_u64().unwrap(),
        notice["observer_count"].as_u64().unwrap(),
    )
}

/// Wait for the notice that brings the count to `count`.
pub async fn notice_reaching(owner: &mut Ws, count: u64) -> u64 {
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the owner's notice never reached {count}"
        );
        let (generation, seen) = next_notice(owner).await;
        if seen == count {
            return generation;
        }
    }
}

/// The owner's page acknowledges a notice.
pub async fn ack(owner: &mut Ws, generation: u64) {
    send_text(
        owner,
        &serde_json::json!({"type": "observation_ack", "generation": generation}).to_string(),
    )
    .await;
}

pub async fn send_text(ws: &mut Ws, text: &str) {
    ws.send(WsMessage::Text(text.to_owned().into()))
        .await
        .unwrap();
}

/// Read until the socket says why it ends: the `ended` message, then
/// the close code.
pub async fn ending(ws: &mut Ws) -> (String, Option<u16>) {
    let ended = next_json(ws, "ended").await;
    let cause = ended["cause"].as_str().unwrap().to_owned();
    assert!(
        ended["message"].as_str().is_some_and(|m| !m.is_empty()),
        "an ended message carries a text for the operator: {ended}"
    );
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        match next_within(ws, left).await {
            Some(Got::Closed(code)) => return (cause, code),
            Some(_) => {}
            None => panic!("no close frame after ended({cause})"),
        }
    }
}

/// Header of an observer frame: kind, stream generation, sequence.
pub fn header(frame: &[u8]) -> (u8, u32, u64) {
    assert!(frame.len() >= 13, "an observer frame has a 13-byte header");
    (
        frame[0],
        u32::from_le_bytes(frame[1..5].try_into().unwrap()),
        u64::from_le_bytes(frame[5..13].try_into().unwrap()),
    )
}

pub fn payload(frame: &[u8]) -> &[u8] {
    &frame[13..]
}

pub fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}
