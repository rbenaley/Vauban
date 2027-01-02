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
use crate::common::{AuditLog, RowHold, TestApp, fake_audit, test_db};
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
            if let Message::RecordingDeleteRequest {
                request_id,
                session_id,
                relative_path,
            } = &msg
            {
                let freed = shared::recording_paths::delete_recording_storage_path(
                    &base,
                    relative_path,
                    session_id,
                );
                let _ = sup.send(&Message::RecordingDeleteResponse {
                    request_id: *request_id,
                    session_id: session_id.clone(),
                    success: freed.is_ok(),
                    bytes_freed: *freed.as_ref().unwrap_or(&0),
                    error: freed.err().map(|e| e.to_string()),
                });
                continue;
            }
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
                shared::ipc::send_fd(ours.as_raw_fd(), file.as_raw_fd(), request_id).unwrap();
            }
            let reply = Message::RecordingFileResponse {
                request_id,
                session_id,
                success: file.is_ok(),
                error: file.err().map(|e| match e.kind() {
                    std::io::ErrorKind::NotFound => {
                        shared::recording_open::FILE_NOT_FOUND.to_string()
                    }
                    _ => format!("open: {e}"),
                }),
            };
            if sup.send(&reply).is_err() {
                return;
            }
        }
    });
    Arc::new(client)
}

pub(super) struct Rig {
    pub state: AppState,
    pub audit: AuditLog,
    pub dir: tempfile::TempDir,
    id: i32,
    pub uuid: Uuid,
}

impl Rig {
    /// An MCP visit cut `ended_secs_ago`, its recording under a store of
    /// its own.
    pub async fn new(app: &TestApp, accept: bool, ended_secs_ago: i64) -> Self {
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

    pub fn write(&self, name: &str, content: &str) {
        let dir: &Path = self.dir.path();
        std::fs::write(dir.join(format!("2026/12/{}/{name}", self.uuid)), content).unwrap();
    }

    pub async fn hydrate(&self, app: &TestApp) -> ProxySession {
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

    pub fn seals(&self) -> Vec<serde_json::Value> {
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

/// Attack: a file of the recording that is there but cannot be opened (no
/// descriptor left, a disk error) is not a missing one: nothing is sealed,
/// audited, given up nor said altered, and the next look finds it.
#[tokio::test]
#[serial]
async fn attack_a_recording_file_refused_for_a_while_changes_nothing() {
    let app = TestApp::spawn().await;
    for refused in ["meta.json", "session.mcp.jsonl", "session.cast"] {
        let rig = Rig::new(app, true, 1_000).await;
        let dir = rig.dir.path().join(format!("2026/12/{}", rig.uuid));
        rig.write("session.mcp.jsonl", JOURNAL);
        rig.write("session.cast", "replay");
        if refused == "meta.json" {
            rig.write("meta.json", SEALED);
        }
        // A link to itself: it is there, and opens for nobody.
        let (file, aside) = (dir.join(refused), dir.join("aside"));
        std::fs::rename(&file, &aside).unwrap();
        std::os::unix::fs::symlink(&file, &file).unwrap();
        let row = rig.hydrate(app).await;
        assert!(row.recording_finalized_at.is_none(), "{refused}");
        assert!(row.recording_blake3.is_none(), "{refused}");
        assert!(rig.audit.lock().unwrap().is_empty(), "{refused}");

        std::fs::remove_file(&file).unwrap();
        std::fs::rename(&aside, &file).unwrap();
        let row = rig.hydrate(app).await;
        assert!(row.recording_finalized_at.is_some(), "{refused}");
        let whole = refused == "meta.json";
        assert_eq!(row.recording_lossy, !whole, "{refused}");
        assert_eq!(rig.seals().len(), usize::from(!whole), "{refused}");
    }
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

const SEALED: &str = r#"{"format":"mcp-jsonl-v1","blake3_hex":"cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd","total_bytes":1,"total_events":7,"duration_ms":1,"partial":false,"equivalence_verified":true}"#;

impl Rig {
    /// The visit is open again, as the proxy sees it just before its end.
    async fn reopen(&mut self, app: &TestApp, expires_in_secs: i64) {
        self.state.config.recording.hydration_enqueue_delay_secs = 0;
        let mut conn = app.get_conn().await;
        let now = chrono::Utc::now();
        diesel::update(proxy_sessions::table.filter(proxy_sessions::id.eq(self.id)))
            .set((
                proxy_sessions::status.eq("active"),
                proxy_sessions::connected_at.eq(now),
                proxy_sessions::expires_at.eq(now + chrono::Duration::seconds(expires_in_secs)),
                proxy_sessions::disconnected_at.eq(None::<chrono::DateTime<chrono::Utc>>),
                proxy_sessions::recording_path.eq(None::<String>),
            ))
            .execute(&mut conn)
            .await
            .unwrap();
        let dir = vauban_web_evidence::hydrator::recording_dir_for_session(
            &self.state.config.recording.storage_path,
            &self.uuid.to_string(),
            now,
        );
        std::fs::create_dir_all(dir).unwrap();
    }

    async fn write_here(&self, app: &TestApp, name: &str, content: &str) {
        let at = self.row(app).await.connected_at.unwrap();
        let dir = vauban_web_evidence::hydrator::recording_dir_for_session(
            &self.state.config.recording.storage_path,
            &self.uuid.to_string(),
            at,
        );
        std::fs::write(Path::new(&dir).join(name), content).unwrap();
    }

    /// The row once its recording is on it, or as it is after `secs`.
    async fn indexed(&self, app: &TestApp, secs: u64) -> ProxySession {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(secs);
        loop {
            let row = self.row(app).await;
            if row.recording_finalized_at.is_some() || tokio::time::Instant::now() > deadline {
                return row;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    async fn proxy_says(&self, status: &str, reason: &str) {
        vauban_web::services::mcp_control::apply_proxy_state_notify(
            &self.state,
            &self.uuid.to_string(),
            status,
            reason,
        )
        .await
        .unwrap();
    }
}

/// A visit the proxy ends by itself shows its recording within seconds,
/// whatever the reason, and keeps that reason.
#[tokio::test]
#[serial]
async fn e2e_a_visit_the_proxy_ended_shows_its_recording() {
    let app = TestApp::spawn().await;
    for reason in [
        "session_expired",
        "refusal_flood",
        "recording_limit",
        "foreign_mcp_session_id",
    ] {
        let mut rig = Rig::new(app, true, 0).await;
        rig.reopen(app, 600).await;
        rig.write_here(app, "session.mcp.jsonl", JOURNAL).await;
        rig.write_here(app, "meta.json", SEALED).await;
        rig.proxy_says("terminated", reason).await;
        let row = rig.indexed(app, 10).await;
        assert!(row.recording_finalized_at.is_some(), "{reason}: not shown");
        assert_eq!(row.recording_event_count, Some(7), "{reason}");
        assert!(row.recording_path.is_some() && !row.recording_lossy);
        assert_eq!(row.termination_reason.as_deref(), Some(reason));
        assert!(rig.seals().is_empty(), "the proxy's own seal is kept");
    }
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

/// The database fails as web writes where the recording is: the visit
/// still ends with its reason, the failure is logged, and the next start of
/// web shows the recording.
#[tokio::test]
#[serial]
async fn attack_a_place_the_database_refuses_is_logged_then_written_at_the_next_start() {
    let app = TestApp::spawn().await;
    let mut rig = Rig::new(app, true, 0).await;
    rig.reopen(app, 600).await;
    rig.write_here(app, "session.mcp.jsonl", JOURNAL).await;
    rig.write_here(app, "meta.json", SEALED).await;
    let (logs, _guard) = super::mcp_recheck_paths_e2e_test::capture();

    let mut hold = RowHold::take(app, "proxy_sessions", rig.id).await;
    let place = async {
        hold.wait_for_waiter(r#"UPDATE "proxy_sessions""#).await;
        // The end is written, then the row is held against the place.
        let mut hold = hold.pass_on(app, "proxy_sessions", rig.id).await;
        hold.cancel_waiter(r#"UPDATE "proxy_sessions" SET "recording_path""#)
            .await;
        hold.commit().await;
    };
    tokio::join!(rig.proxy_says("terminated", "session_expired"), place);
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while !logs
        .text()
        .contains("place of an MCP recording not written")
    {
        assert!(std::time::Instant::now() < deadline, "{}", logs.text());
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let row = rig.row(app).await;
    assert_eq!(row.termination_reason.as_deref(), Some("session_expired"));
    assert_eq!(
        (row.status.as_str(), row.recording_path),
        ("terminated", None)
    );

    let start = || {
        vauban_web::tasks::run_bootstrap_hydration(
            &tokio::runtime::Handle::current(),
            app.db_pool.clone(),
            Arc::clone(rig.state.supervisor.as_ref().unwrap()),
            50,
            rig.state.config.recording.storage_path.clone(),
            Duration::from_secs(300),
            rig.state.broadcast.clone(),
            rig.state.audit_client.clone(),
        )
    };
    // The next start fails the same way: it is logged, the start goes on.
    let mut hold = RowHold::take(app, "proxy_sessions", rig.id).await;
    let refuse = async {
        hold.cancel_waiter(r#"UPDATE "proxy_sessions" SET "recording_path""#)
            .await;
        hold.commit().await;
    };
    let (started, ()) = tokio::join!(start(), refuse);
    started.unwrap();
    assert!(rig.row(app).await.recording_path.is_none());
    start().await.unwrap();
    assert!(rig.row(app).await.recording_finalized_at.is_some());
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

/// The proxy's seal comes after web looked, or never: the second look
/// shows the first one and seals the other, both without a daily pass.
#[tokio::test]
#[serial]
async fn battle_a_seal_that_comes_after_the_first_look_is_still_shown() {
    let app = TestApp::spawn().await;
    let mut rigs = Vec::new();
    for _ in 0..6 {
        let mut rig = Rig::new(app, true, 0).await;
        rig.state.config.recording.hydration_missing_meta_grace_secs = 1;
        rig.reopen(app, 600).await;
        rig.write_here(app, "session.mcp.jsonl", JOURNAL).await;
        rigs.push(rig);
    }
    futures_util::future::join_all(
        rigs.iter()
            .map(|r| r.proxy_says("terminated", "session_expired")),
    )
    .await;
    tokio::time::sleep(Duration::from_millis(600)).await;
    for rig in rigs.iter().take(3) {
        assert!(rig.row(app).await.recording_finalized_at.is_none());
        rig.write_here(app, "meta.json", SEALED).await;
    }
    for (i, rig) in rigs.iter().enumerate() {
        let row = rig.indexed(app, 15).await;
        assert!(row.recording_finalized_at.is_some(), "visit {i}");
        assert_eq!(row.recording_lossy, i >= 3, "visit {i}");
        assert_eq!(rig.seals().len(), usize::from(i >= 3), "visit {i}");
    }
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

/// Attack: a word of the proxy about a visit that is over, or paused, or a
/// session that is not MCP, shows and seals nothing.
#[tokio::test]
#[serial]
async fn attack_only_the_end_of_an_open_mcp_visit_looks_for_its_recording() {
    let app = TestApp::spawn().await;
    let mut rigs = Vec::new();
    for (kind, status, says) in [
        ("mcp", "terminated", "terminated"),
        ("mcp", "active", "suspended"),
        ("ssh", "active", "terminated"),
    ] {
        let mut rig = Rig::new(app, true, 0).await;
        rig.reopen(app, 600).await;
        rig.write_here(app, "session.mcp.jsonl", JOURNAL).await;
        rig.write_here(app, "meta.json", SEALED).await;
        let mut conn = app.get_conn().await;
        diesel::update(proxy_sessions::table.filter(proxy_sessions::id.eq(rig.id)))
            .set((
                proxy_sessions::session_type.eq(kind),
                proxy_sessions::status.eq(status),
            ))
            .execute(&mut conn)
            .await
            .unwrap();
        rig.proxy_says(says, "session_expired").await;
        rigs.push(rig);
    }
    tokio::time::sleep(Duration::from_millis(800)).await;
    for rig in &rigs {
        let row = rig.row(app).await;
        assert!(row.recording_finalized_at.is_none(), "{}", row.status);
        assert!(row.termination_reason.is_none(), "{}", row.status);
    }
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

/// Property: after any words of the proxy about one visit, its recording is
/// on its row exactly when one of them ended it, with that first reason.
#[tokio::test]
#[serial]
async fn prop_a_recording_is_shown_exactly_when_the_visit_ended() {
    use proptest::strategy::{Strategy, ValueTree};
    let app = TestApp::spawn().await;
    let mut runner = proptest::test_runner::TestRunner::deterministic();
    let words = proptest::collection::vec(0..4usize, 0..5);
    for _ in 0..12 {
        let case = words.new_tree(&mut runner).unwrap().current();
        let mut rig = Rig::new(app, true, 0).await;
        rig.reopen(app, 600).await;
        rig.write_here(app, "session.mcp.jsonl", JOURNAL).await;
        rig.write_here(app, "meta.json", SEALED).await;
        let mut first_end = None;
        for word in &case {
            let (status, reason) = [
                ("suspended", "envelope"),
                ("active", "resumed"),
                ("terminated", "session_expired"),
                ("terminated", "refusal_flood"),
            ][*word];
            rig.proxy_says(status, reason).await;
            if status == "terminated" {
                first_end.get_or_insert(reason);
            }
        }
        let row = rig
            .indexed(app, if first_end.is_some() { 10 } else { 0 })
            .await;
        assert_eq!(
            row.recording_finalized_at.is_some(),
            first_end.is_some(),
            "{case:?}"
        );
        assert_eq!(row.termination_reason.as_deref(), first_end, "{case:?}");
    }
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

/// The general cleanup leaves an expired MCP visit to the MCP checks, which
/// give its end a reason and tell the proxy; it still ends the others.
#[tokio::test]
#[serial]
async fn e2e_the_general_cleanup_never_ends_an_mcp_visit_without_a_reason() {
    let app = TestApp::spawn().await;
    let mut mcp = Rig::new(app, true, 0).await;
    mcp.reopen(app, -5).await;
    let mut ssh = Rig::new(app, true, 0).await;
    ssh.reopen(app, -5).await;
    let mut conn = app.get_conn().await;
    diesel::update(proxy_sessions::table.filter(proxy_sessions::id.eq(ssh.id)))
        .set(proxy_sessions::session_type.eq("ssh"))
        .execute(&mut conn)
        .await
        .unwrap();
    vauban_web::tasks::cleanup::run_cleanup_pass(&mcp.state, 3600).await;
    assert_eq!(ssh.row(app).await.status, "terminated");
    assert_eq!(mcp.row(app).await.status, "active");
    vauban_web::services::policy_recheck::recheck_tick(&mcp.state, &mut Default::default()).await;
    let row = mcp.row(app).await;
    assert_eq!(row.status, "terminated");
    assert_eq!(row.termination_reason.as_deref(), Some("expired"));
    test_db::cleanup(&mut conn).await;
}

/// Visits that ended before their recording was placed on their row (an
/// older version, a crash of web in between) are repaired by the next start
/// of web; a visit still open, or never recorded, is left alone.
#[tokio::test]
#[serial]
async fn e2e_a_start_of_web_shows_the_recordings_an_older_version_lost() {
    let app = TestApp::spawn().await;
    let mut rigs = Vec::new();
    for (status, recorded) in [
        ("terminated", true),
        ("active", true),
        ("terminated", false),
    ] {
        let mut rig = Rig::new(app, true, 0).await;
        rig.reopen(app, 600).await;
        rig.write_here(app, "session.mcp.jsonl", JOURNAL).await;
        rig.write_here(app, "meta.json", SEALED).await;
        let mut conn = app.get_conn().await;
        diesel::update(proxy_sessions::table.filter(proxy_sessions::id.eq(rig.id)))
            .set((
                proxy_sessions::status.eq(status),
                proxy_sessions::is_recorded.eq(recorded),
                proxy_sessions::disconnected_at.eq((status == "terminated").then(chrono::Utc::now)),
            ))
            .execute(&mut conn)
            .await
            .unwrap();
        rigs.push(rig);
    }
    // One supervisor and one store per visit: a start of web for each.
    for (i, rig) in rigs.iter().enumerate() {
        let start = || {
            vauban_web::tasks::run_bootstrap_hydration(
                &tokio::runtime::Handle::current(),
                app.db_pool.clone(),
                Arc::clone(rig.state.supervisor.as_ref().unwrap()),
                50,
                rig.state.config.recording.storage_path.clone(),
                Duration::from_secs(300),
                rig.state.broadcast.clone(),
                rig.state.audit_client.clone(),
            )
        };
        start().await.unwrap();
        let row = rig.row(app).await;
        assert_eq!(row.recording_path.is_some(), i == 0, "visit {i}");
        assert_eq!(
            row.recording_event_count,
            (i == 0).then_some(7),
            "visit {i}"
        );
        start().await.unwrap();
        assert_eq!(rig.row(app).await.recording_path, row.recording_path);
    }
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

/// Attack: the audit refuses every seal at the start of web. The start
/// goes over each recording once and ends, instead of asking for ever.
#[tokio::test]
#[serial]
async fn attack_a_start_of_web_does_not_ask_a_refusing_audit_for_ever() {
    let app = TestApp::spawn().await;
    let rig = Rig::new(app, false, 301).await;
    rig.write("session.mcp.jsonl", JOURNAL);
    let start = vauban_web::tasks::run_bootstrap_hydration(
        &tokio::runtime::Handle::current(),
        app.db_pool.clone(),
        Arc::clone(rig.state.supervisor.as_ref().unwrap()),
        50,
        rig.state.config.recording.storage_path.clone(),
        Duration::from_secs(300),
        rig.state.broadcast.clone(),
        rig.state.audit_client.clone(),
    );
    tokio::time::timeout(Duration::from_secs(20), start)
        .await
        .expect("the start of web ends")
        .unwrap();
    assert_eq!(rig.seals().len(), 1);
    assert!(rig.row(app).await.recording_finalized_at.is_none());
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

/// The replay of a recording that misses its end says so, and only that one.
#[tokio::test]
#[serial]
async fn e2e_the_replay_says_a_recording_is_incomplete() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let rig = Rig::new(app, true, 301).await;
    let admin = crate::fixtures::create_admin_user(
        &mut conn,
        &app.auth_service,
        &crate::fixtures::unique_name("replay"),
    )
    .await;
    let row = proxy_sessions::table.filter(proxy_sessions::uuid.eq(rig.uuid));
    let id: i32 = row
        .select(proxy_sessions::id)
        .first(&mut conn)
        .await
        .unwrap();
    for lossy in [true, false] {
        diesel::update(row)
            .set((
                proxy_sessions::recording_lossy.eq(lossy),
                proxy_sessions::is_recorded.eq(true),
            ))
            .execute(&mut conn)
            .await
            .unwrap();
        let page = app
            .server
            .get(&format!("/sessions/recordings/{id}/play"))
            .add_header(
                axum::http::header::COOKIE,
                format!("access_token={}", admin.token),
            )
            .await
            .text();
        assert!(page.contains("Recording Playback"), "{page}");
        assert_eq!(page.contains("recording-incomplete"), lossy);
    }
    test_db::cleanup(&mut conn).await;
}
