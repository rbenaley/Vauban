//! An MCP proxy killed during a visit leaves a recording without a seal:
//! web seals what its files hold, as incomplete, and puts it on record.

use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use diesel::{ExpressionMethods, QueryDsl};
use diesel_async::RunQueryDsl;
use serial_test::serial;
use shared::messages::{AuditEventType, Message};
use uuid::Uuid;
use vauban_web::AppState;
use vauban_web::ipc::SupervisorClient;
use vauban_web::models::session::ProxySession;
use vauban_web::schema::proxy_sessions;
use vauban_web::services::recording_hydrator::{enqueue_hydration, enqueue_hydration_by_uuid};

use super::mcp_gaps_e2e_test::mcp_asset;
use crate::common::{AuditLog, TestApp, fake_audit, test_db};
use crate::fixtures::{create_admin_user, create_test_session_with_uuid, unique_name};

const JOURNAL: &str = "{\"ts\":\"2026-12-24T10:00:00Z\",\"event\":\"session_open\"}\n\
    {\"ts\":\"2026-12-24T10:00:04Z\",\"event\":\"tools/call\"}\n";

/// A supervisor that leases the files under `base`, for reading.
fn supervisor_over(base: PathBuf) -> Arc<SupervisorClient> {
    let (sup, web_side) = shared::ipc::IpcChannel::pair().unwrap();
    let (ours, theirs) = shared::ipc::socketpair_for_fd_passing().unwrap();
    let (client, _boot) = SupervisorClient::new(
        web_side.read_fd(),
        web_side.write_fd(),
        Some(theirs.as_raw_fd()),
        None,
    );
    std::mem::forget((web_side, theirs));
    std::thread::spawn(move || {
        while let Ok(msg) = sup.recv() {
            let Message::RecordingFileRequest {
                request_id,
                session_id,
                relative_path,
                read_only,
            } = msg
            else {
                continue;
            };
            assert!(read_only, "web never writes a recording");
            let file = std::fs::File::open(base.join(&relative_path));
            if let Ok(file) = &file {
                shared::ipc::send_fd(ours.as_raw_fd(), file.as_raw_fd()).unwrap();
            }
            let reply = Message::RecordingFileResponse {
                request_id,
                session_id,
                success: file.is_ok(),
                error: file.err().map(|e| e.to_string()),
            };
            if sup.send(&reply).is_err() {
                return;
            }
        }
    });
    Arc::new(client)
}

struct Rig {
    state: AppState,
    audit: AuditLog,
    dir: tempfile::TempDir,
    id: i32,
    uuid: Uuid,
}

impl Rig {
    /// An MCP visit cut `ended_secs_ago`, its recording under a store of
    /// its own.
    async fn new(app: &TestApp, accept: bool, ended_secs_ago: i64) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut state = app.app_state.clone();
        let audit = fake_audit(&mut state, accept);
        state.supervisor = Some(supervisor_over(dir.path().to_path_buf()));
        state.config.recording.storage_path = dir.path().to_str().unwrap().to_string();
        state.config.recording.hydration_enabled = true;
        state.config.recording.hydration_missing_meta_grace_secs = 300;
        let mut conn = app.get_conn().await;
        let user =
            create_admin_user(&mut conn, &app.auth_service, &unique_name("unsealed_adm")).await;
        let asset = mcp_asset(&mut conn, &["echo"]).await;
        let (id, uuid) =
            create_test_session_with_uuid(&mut conn, user.user.id, asset.id, "mcp", "terminated")
                .await;
        let path = format!("{}/2026/12/{uuid}/", dir.path().display());
        diesel::update(proxy_sessions::table.filter(proxy_sessions::id.eq(id)))
            .set((
                proxy_sessions::is_recorded.eq(true),
                proxy_sessions::recording_path.eq(path),
                proxy_sessions::disconnected_at
                    .eq(chrono::Utc::now() - chrono::Duration::seconds(ended_secs_ago)),
            ))
            .execute(&mut conn)
            .await
            .unwrap();
        std::fs::create_dir_all(dir.path().join(format!("2026/12/{uuid}"))).unwrap();
        Self {
            state,
            audit,
            dir,
            id,
            uuid,
        }
    }

    fn write(&self, name: &str, content: &str) {
        let dir: &Path = self.dir.path();
        std::fs::write(dir.join(format!("2026/12/{}/{name}", self.uuid)), content).unwrap();
    }

    async fn hydrate(&self, app: &TestApp) -> ProxySession {
        enqueue_hydration(&self.state, self.id, Duration::ZERO)
            .await
            .unwrap();
        self.row(app).await
    }

    async fn row(&self, app: &TestApp) -> ProxySession {
        let mut conn = app.get_conn().await;
        proxy_sessions::table
            .filter(proxy_sessions::id.eq(self.id))
            .first(&mut conn)
            .await
            .unwrap()
    }

    fn seals(&self) -> Vec<serde_json::Value> {
        let log = self.audit.lock().unwrap();
        log.iter()
            .filter(|(kind, _)| *kind == AuditEventType::McpRecordingFinalized)
            .map(|(_, details)| serde_json::from_str(details).unwrap())
            .collect()
    }
}

/// A killed proxy left a journal, a replay and an empty `meta.json`: the
/// visit gets a seal that says it is incomplete, once, and the audit has
/// the same digest.
#[tokio::test]
#[serial]
async fn e2e_a_recording_its_proxy_left_unsealed_is_sealed_as_incomplete() {
    let app = TestApp::spawn().await;
    let rig = Rig::new(app, true, 301).await;
    rig.write("session.mcp.jsonl", JOURNAL);
    rig.write("session.cast", "replay");
    rig.write("meta.json", "");
    let row = rig.hydrate(app).await;
    let digest = blake3::hash(JOURNAL.as_bytes()).to_hex().to_string();
    assert_eq!(row.recording_blake3.as_deref(), Some(digest.as_str()));
    assert_eq!(row.recording_event_count, Some(2));
    assert_eq!(row.recording_duration_ms, Some(4_000));
    assert_eq!(row.recording_format.as_deref(), Some("mcp-jsonl-v1"));
    assert!(row.recording_lossy, "the page says it is incomplete");
    assert!(row.recording_finalized_at.is_some());
    rig.hydrate(app).await;
    let seals = rig.seals();
    assert_eq!(seals.len(), 1, "{seals:?}");
    let dir = format!("2026/12/{}", rig.uuid);
    assert_eq!(
        seals[0],
        serde_json::json!({
            "session_id": rig.uuid.to_string(),
            "path": format!("{dir}/session.mcp.jsonl"),
            "cast_path": format!("{dir}/session.cast"),
            "blake3": digest,
            "cast_blake3": blake3::hash(b"replay").to_hex().to_string(),
            "equivalence_verified": false,
            "total_bytes": JOURNAL.len(),
            "total_events": 2,
            "partial": true,
            "reason": "proxy_left_no_seal",
            "sealed_by": "web",
        })
    );
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

/// Attack: a seal the audit refuses is shown nowhere; the next pass seals.
#[tokio::test]
#[serial]
async fn attack_a_seal_the_audit_refuses_is_not_shown() {
    let app = TestApp::spawn().await;
    let mut rig = Rig::new(app, false, 301).await;
    rig.write("session.mcp.jsonl", JOURNAL);
    let row = rig.hydrate(app).await;
    assert_eq!(rig.seals().len(), 1);
    assert!(row.recording_blake3.is_none() && row.recording_finalized_at.is_none());
    rig.audit = fake_audit(&mut rig.state, true);
    assert!(rig.hydrate(app).await.recording_blake3.is_some());
    assert_eq!(rig.seals()[0]["cast_blake3"], serde_json::Value::Null);
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

/// The proxy may still seal a visit that just ended, its own seal is taken
/// as it is, and a visit without a journal has nothing to seal.
#[tokio::test]
#[serial]
async fn e2e_only_a_recording_without_a_seal_to_come_is_sealed_by_web() {
    let app = TestApp::spawn().await;
    let recent = Rig::new(app, true, 10).await;
    recent.write("session.mcp.jsonl", JOURNAL);
    assert!(recent.hydrate(app).await.recording_finalized_at.is_none());

    let sealed = Rig::new(app, true, 301).await;
    sealed.write("session.mcp.jsonl", JOURNAL);
    let own = "cd".repeat(32);
    sealed.write(
        "meta.json",
        &serde_json::json!({"format": "mcp-jsonl-v1", "blake3_hex": own, "total_bytes": 1,
            "total_events": 1, "duration_ms": 1, "partial": false, "equivalence_verified": true})
        .to_string(),
    );
    let row = sealed.hydrate(app).await;
    assert_eq!(row.recording_blake3.as_deref(), Some(own.as_str()));
    assert!(!row.recording_lossy);

    let empty = Rig::new(app, true, 301).await;
    let row = empty.hydrate(app).await;
    assert!(row.recording_blake3.is_none() && row.recording_finalized_at.is_some());
    for rig in [recent, sealed, empty] {
        assert!(rig.seals().is_empty());
    }
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

/// The proxy dies with visits open: the reap that ends them also has their
/// recordings sealed once no seal of the proxy's can come.
#[tokio::test]
#[serial]
async fn battle_visits_a_dead_proxy_left_are_ended_then_sealed() {
    let app = TestApp::spawn().await;
    let mut rig = Rig::new(app, true, 0).await;
    rig.state.config.recording.hydration_missing_meta_grace_secs = 1;
    let mut conn = app.get_conn().await;
    let row = rig.row(app).await;
    let mut visits = vec![rig.id];
    for _ in 0..5 {
        let (id, _) =
            create_test_session_with_uuid(&mut conn, row.user_id, row.asset_id, "mcp", "active")
                .await;
        visits.push(id);
    }
    diesel::update(proxy_sessions::table.filter(proxy_sessions::id.eq_any(&visits)))
        .set((
            proxy_sessions::status.eq("active"),
            proxy_sessions::is_recorded.eq(true),
            proxy_sessions::recording_path.eq(None::<String>),
            proxy_sessions::disconnected_at.eq(None::<chrono::DateTime<chrono::Utc>>),
            proxy_sessions::connected_at.eq(chrono::Utc::now()),
        ))
        .execute(&mut conn)
        .await
        .unwrap();
    let rows = async || {
        let mut conn = app.get_conn().await;
        proxy_sessions::table
            .filter(proxy_sessions::id.eq_any(&visits))
            .load::<ProxySession>(&mut conn)
            .await
            .unwrap()
    };
    for r in rows().await {
        let dir = vauban_web_evidence::hydrator::recording_dir_for_session(
            &rig.state.config.recording.storage_path,
            &r.uuid.to_string(),
            r.connected_at.unwrap(),
        );
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(Path::new(&dir).join("session.mcp.jsonl"), JOURNAL).unwrap();
    }
    vauban_web::services::mcp_recheck::terminate_live_mcp_on_proxy_restart(&rig.state).await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        let now = rows().await;
        if now.iter().all(|r| r.recording_blake3.is_some()) {
            assert!(
                now.iter()
                    .all(|r| r.recording_lossy && r.status == "terminated")
            );
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "not all sealed");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(rig.seals().len(), visits.len());
    test_db::cleanup(&mut conn).await;
}

/// Every way a recording is looked at seals it: after a cut known by its
/// id only, and at the start of web for what an earlier crash left.
#[tokio::test]
#[serial]
async fn e2e_a_start_of_web_and_a_late_cut_seal_too() {
    let app = TestApp::spawn().await;
    let late = Rig::new(app, true, 301).await;
    late.write("session.mcp.jsonl", JOURNAL);
    enqueue_hydration_by_uuid(&late.state, late.uuid, Duration::ZERO)
        .await
        .unwrap();
    let start = Rig::new(app, true, 301).await;
    start.write("session.mcp.jsonl", JOURNAL);
    vauban_web::tasks::run_bootstrap_hydration(
        &tokio::runtime::Handle::current(),
        app.db_pool.clone(),
        Arc::clone(start.state.supervisor.as_ref().unwrap()),
        50,
        start.state.config.recording.storage_path.clone(),
        Duration::from_secs(300),
        start.state.broadcast.clone(),
        start.state.audit_client.clone(),
    )
    .await
    .unwrap();
    for rig in [&late, &start] {
        assert!(rig.row(app).await.recording_blake3.is_some());
        assert_eq!(rig.seals().len(), 1);
    }
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

/// A journal that cannot be read is tried again, never given up.
#[tokio::test]
#[serial]
async fn attack_an_unreadable_journal_is_not_a_lost_recording() {
    let app = TestApp::spawn().await;
    let rig = Rig::new(app, true, 301).await;
    let journal = format!("2026/12/{}/session.mcp.jsonl", rig.uuid);
    std::fs::create_dir(rig.dir.path().join(journal)).unwrap();
    assert!(rig.hydrate(app).await.recording_finalized_at.is_none());
    assert!(rig.seals().is_empty());
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}
