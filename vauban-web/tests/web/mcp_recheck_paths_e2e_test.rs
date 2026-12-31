//! The access recheck (`policy_recheck`) and the MCP recheck
//! (`mcp_recheck`) on every path a live MCP visit can take (MCP Arch
//! §13.5): each reason a visit is cut, a pass the database or vauban-access
//! fails, a proxy that cannot be told, and the two background loops that
//! run these passes every 30 s.
//!
//! A fake proxy is an `IpcChannel` peer that records what web sends
//! ([`MockProxy`]); a gone proxy or a gone access service is a channel
//! whose peer was dropped, so every send fails. Log lines are read from a
//! subscriber installed on the test thread (current-thread runtime: the
//! tasks web spawns run on it too).
use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::Utc;
use diesel::{ExpressionMethods, QueryDsl};
use diesel_async::RunQueryDsl;
use serial_test::serial;
use shared::ipc::IpcChannel;
use shared::messages::Message;
use uuid::Uuid;
use vauban_web::ipc::{AccessIpcClient, ProxyMcpClient};
use vauban_web::schema::{access_rules, api_keys, assets, proxy_sessions, users};
use vauban_web::services::policy_recheck::{FailureTracker, recheck_tick};

use super::mcp_failure_paths_e2e_test::dead_pool;
use super::mcp_gaps_e2e_test::{MockProxy, grant, load, mcp_asset, terminates};
use crate::common::{RowHold, TestApp, test_db};
use crate::fixtures::{create_test_session_with_uuid, create_test_user, unique_name};
use crate::web::mcp_refused_steps_e2e_test::refusing_visit;

// ------------------------------------------------------------- helpers

/// Everything the subscriber of the test thread wrote.
#[derive(Clone, Default)]
pub(crate) struct Logs(Arc<Mutex<Vec<u8>>>);

impl Write for Logs {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Logs {
    pub(crate) fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap_or_else(|e| e.into_inner())).into_owned()
    }
}

/// Record every event of the test thread, down to TRACE.
pub(crate) fn capture() -> (Logs, tracing::subscriber::DefaultGuard) {
    let logs = Logs::default();
    let writer = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || writer.clone())
        .finish();
    (logs, tracing::subscriber::set_default(subscriber))
}

/// An access service that is gone: every request fails.
pub(crate) fn dead_access() -> Arc<AccessIpcClient> {
    let (web_side, peer) = IpcChannel::pair().unwrap();
    let access = AccessIpcClient::new(web_side.read_fd(), web_side.write_fd()).unwrap();
    std::mem::forget(web_side);
    drop(peer);
    access
}

/// A proxy-mcp that is gone: every send fails.
pub(crate) fn dead_proxy() -> Arc<ProxyMcpClient> {
    let (web_side, peer) = IpcChannel::pair().unwrap();
    let proxy = ProxyMcpClient::new(web_side.read_fd(), web_side.write_fd()).unwrap();
    std::mem::forget(web_side);
    drop(peer);
    proxy
}

/// A live MCP visit of `user_id` on `asset_id`.
async fn visit(conn: &mut vauban_web::db::DbConnection, user_id: i32, asset_id: i32) -> Uuid {
    create_test_session_with_uuid(conn, user_id, asset_id, "mcp", "active")
        .await
        .1
}

/// A user granted `echo` on a fresh MCP asset, with one live visit.
struct Granted {
    user_id: i32,
    asset_id: i32,
    rule: Uuid,
    visit: Uuid,
}

async fn granted(app: &TestApp, tag: &str) -> Granted {
    let mut conn = app.get_conn().await;
    let user = create_test_user(&mut conn, &app.auth_service, &unique_name(tag)).await;
    let asset = mcp_asset(&mut conn, &["echo"]).await;
    let rule = grant(&mut conn, user.user.id, &asset, &["echo"], &[], false).await;
    let visit = visit(&mut conn, user.user.id, asset.id).await;
    Granted {
        user_id: user.user.id,
        asset_id: asset.id,
        rule,
        visit,
    }
}

async fn status_and_reason(app: &TestApp, uuid: Uuid) -> (String, Option<String>) {
    let mut conn = app.get_conn().await;
    let s = load(&mut conn, uuid).await;
    (s.status, s.termination_reason)
}

async fn set_user(app: &TestApp, user_id: i32, active: bool, deleted: bool) {
    let mut conn = app.get_conn().await;
    diesel::update(users::table.filter(users::id.eq(user_id)))
        .set((
            users::is_active.eq(active),
            users::is_deleted.eq(deleted),
            users::deleted_at.eq(deleted.then(Utc::now)),
        ))
        .execute(&mut conn)
        .await
        .unwrap();
}

async fn set_visit_metadata(app: &TestApp, uuid: Uuid, metadata: serde_json::Value) {
    let mut conn = app.get_conn().await;
    diesel::update(proxy_sessions::table.filter(proxy_sessions::uuid.eq(uuid)))
        .set(proxy_sessions::metadata.eq(metadata))
        .execute(&mut conn)
        .await
        .unwrap();
}

/// The uuid of the API key `create_test_user` gave `user_id`.
async fn key_of(conn: &mut vauban_web::db::DbConnection, user_id: i32) -> Uuid {
    api_keys::table
        .filter(api_keys::user_id.eq(user_id))
        .select(api_keys::uuid)
        .first(conn)
        .await
        .unwrap()
}

/// An approved EWS of `user_id` (same rows as the IACS watchdog tests).
async fn ews_of(conn: &mut vauban_web::db::DbConnection, user_id: i32) -> Uuid {
    let request_uuid = Uuid::new_v4();
    let ews_uuid = Uuid::new_v4();
    let now = Utc::now();
    let label = unique_name("recheck_ews");
    let fp = format!("{:0>64}", Uuid::new_v4().simple().to_string());
    diesel::sql_query(
        "INSERT INTO ews_onboarding_requests \
         (uuid, user_id, name, public_key, public_key_fingerprint, key_algo, \
          status, justification, decided_by_id, decided_at, created_at, updated_at) \
         VALUES ($1, $2, $3, 'ssh-ed25519 placeholder', $4, 'ed25519', \
                 'approved', 'seed-justification', $2, $5, $5, $5)",
    )
    .bind::<diesel::sql_types::Uuid, _>(request_uuid)
    .bind::<diesel::sql_types::Integer, _>(user_id)
    .bind::<diesel::sql_types::Text, _>(label.clone())
    .bind::<diesel::sql_types::Text, _>(&fp)
    .bind::<diesel::sql_types::Timestamptz, _>(now)
    .execute(conn)
    .await
    .unwrap();
    diesel::sql_query(
        "INSERT INTO ews \
         (uuid, request_uuid, user_id, name, public_key, public_key_fingerprint, \
          key_algo, created_at, updated_at) \
         VALUES ($1, $2, $3, $4, 'ssh-ed25519 placeholder', $5, 'ed25519', $6, $6)",
    )
    .bind::<diesel::sql_types::Uuid, _>(ews_uuid)
    .bind::<diesel::sql_types::Uuid, _>(request_uuid)
    .bind::<diesel::sql_types::Integer, _>(user_id)
    .bind::<diesel::sql_types::Text, _>(label)
    .bind::<diesel::sql_types::Text, _>(&fp)
    .bind::<diesel::sql_types::Timestamptz, _>(now)
    .execute(conn)
    .await
    .unwrap();
    ews_uuid
}

/// A legacy IACS visit waiting for its client, with no end time.
async fn iacs_visit(conn: &mut vauban_web::db::DbConnection, user_id: i32, asset_id: i32) -> Uuid {
    let ews = ews_of(conn, user_id).await;
    let uuid = Uuid::new_v4();
    diesel::sql_query(
        "INSERT INTO proxy_sessions \
         (uuid, user_id, asset_id, credential_id, credential_username, \
          session_type, status, client_ip, ews_uuid, industrial_protocol) \
         VALUES ($1, $2, $3, '', '', 'iacs_tunnel', 'waiting_client', \
                 '127.0.0.1'::inet, $4, 'iacs_modbus')",
    )
    .bind::<diesel::sql_types::Uuid, _>(uuid)
    .bind::<diesel::sql_types::Integer, _>(user_id)
    .bind::<diesel::sql_types::Integer, _>(asset_id)
    .bind::<diesel::sql_types::Uuid, _>(ews)
    .execute(conn)
    .await
    .unwrap();
    uuid
}

async fn fresh(app: &TestApp) {
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

// ====================================================== policy_recheck

/// A visit of a disabled user and one of a soft-deleted user are cut by
/// the access recheck, each with its own reason, and proxy-mcp is told.
#[tokio::test]
#[serial]
async fn policy_recheck_cuts_the_visits_of_a_disabled_and_a_deleted_user() {
    let app = TestApp::spawn().await;
    fresh(app).await;
    let disabled = granted(app, "pr_off").await;
    let deleted = granted(app, "pr_del").await;
    set_user(app, disabled.user_id, false, false).await;
    set_user(app, deleted.user_id, false, true).await;

    let proxy = MockProxy::spawn(None, None);
    let (cut, _, _) = recheck_tick(&proxy.state(app), &mut FailureTracker::default()).await;
    assert_eq!(cut, 2);
    assert_eq!(
        status_and_reason(app, disabled.visit).await,
        ("terminated".into(), Some("user_disabled".into()))
    );
    assert_eq!(
        status_and_reason(app, deleted.visit).await,
        ("terminated".into(), Some("user_deleted".into()))
    );
    let told = terminates(&proxy.received().await);
    assert!(told.contains(&(disabled.visit.to_string(), "user_disabled".into())));
    assert!(told.contains(&(deleted.visit.to_string(), "user_deleted".into())));
    fresh(app).await;
}

/// A visit past its end time is cut (`expired`) without asking access.
#[tokio::test]
#[serial]
async fn policy_recheck_cuts_a_visit_past_its_end_time() {
    let app = TestApp::spawn().await;
    fresh(app).await;
    let g = granted(app, "pr_exp").await;
    let mut conn = app.get_conn().await;
    diesel::update(proxy_sessions::table.filter(proxy_sessions::uuid.eq(g.visit)))
        .set(proxy_sessions::expires_at.eq(Some(Utc::now() - chrono::Duration::minutes(1))))
        .execute(&mut conn)
        .await
        .unwrap();

    let proxy = MockProxy::spawn(None, None);
    let mut state = proxy.state(app);
    state.access_client = dead_access();
    let (cut, _, _) = recheck_tick(&state, &mut FailureTracker::default()).await;
    assert_eq!(cut, 1);
    assert_eq!(
        status_and_reason(app, g.visit).await,
        ("terminated".into(), Some("expired".into()))
    );
    fresh(app).await;
}

/// The rule's duration shrinks: a visit still inside the new duration gets
/// its earlier end time, in the database and on proxy-mcp
/// (`McpSessionUpdate.expires_at`); a visit already past it is cut
/// (`duration_reduced`).
#[tokio::test]
#[serial]
async fn policy_recheck_applies_a_shorter_rule_duration_to_live_visits() {
    let app = TestApp::spawn().await;
    fresh(app).await;
    let young = granted(app, "pr_young").await;
    let old = granted(app, "pr_old").await;
    let early = granted(app, "pr_early").await;
    let late = granted(app, "pr_late").await;
    let mut conn = app.get_conn().await;
    diesel::update(
        access_rules::table
            .filter(access_rules::uuid.eq_any([young.rule, old.rule, early.rule, late.rule])),
    )
    .set(access_rules::max_session_duration.eq(Some(600)))
    .execute(&mut conn)
    .await
    .unwrap();
    // A visit due to end before the rule's limit keeps its end time; one
    // due after it is brought forward.
    let early_end = Utc::now() + chrono::Duration::seconds(60);
    for (uuid, end) in [
        (early.visit, early_end),
        (late.visit, Utc::now() + chrono::Duration::hours(2)),
    ] {
        diesel::update(proxy_sessions::table.filter(proxy_sessions::uuid.eq(uuid)))
            .set(proxy_sessions::expires_at.eq(Some(end)))
            .execute(&mut conn)
            .await
            .unwrap();
    }
    diesel::update(proxy_sessions::table.filter(proxy_sessions::uuid.eq(old.visit)))
        .set(proxy_sessions::connected_at.eq(Some(Utc::now() - chrono::Duration::hours(2))))
        .execute(&mut conn)
        .await
        .unwrap();

    let proxy = MockProxy::spawn(None, None);
    let (cut, _, _) = recheck_tick(&proxy.state(app), &mut FailureTracker::default()).await;
    assert_eq!(cut, 1);

    let kept = load(&mut conn, young.visit).await;
    assert_eq!(kept.status, "active");
    assert_eq!(kept.max_session_duration, Some(600));
    let end = kept.expires_at.expect("an end time is set");
    let anchor = kept.connected_at.expect("connected");
    assert_eq!((end - anchor).num_seconds(), 600);
    assert_eq!(
        status_and_reason(app, old.visit).await,
        ("terminated".into(), Some("duration_reduced".into()))
    );
    let early_kept = load(&mut conn, early.visit).await;
    assert_eq!(early_kept.status, "active");
    assert_eq!(
        early_kept.expires_at.map(|e| e.timestamp()),
        Some(early_end.timestamp())
    );
    let late_kept = load(&mut conn, late.visit).await;
    let late_end = late_kept.expires_at.expect("an end time is set");
    let late_anchor = late_kept.connected_at.expect("connected");
    assert_eq!((late_end - late_anchor).num_seconds(), 600);

    let sent = proxy.received().await;
    let pushed: Vec<_> = sent
        .iter()
        .filter_map(|m| match m {
            Message::McpSessionUpdate {
                session_id,
                allowed_tools,
                envelope_on_exceed,
                expires_at,
                ..
            } => Some((
                session_id.clone(),
                allowed_tools.clone(),
                envelope_on_exceed.clone(),
                expires_at.clone(),
            )),
            _ => None,
        })
        .collect();
    let young_push = pushed
        .iter()
        .find(|(s, ..)| *s == young.visit.to_string())
        .expect("the shorter end time reaches proxy-mcp");
    assert_eq!(young_push.1, None, "the tool list is left as it is");
    assert_eq!(young_push.2, "", "the live on_exceed is left as it is");
    assert_eq!(
        young_push.3.as_deref(),
        Some(
            end.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
                .as_str()
        )
    );
    fresh(app).await;
}

/// MFA newly required on the rule cuts the visit on the next pass
/// (`mfa_now_required`); a rule that already required it does not.
#[tokio::test]
#[serial]
async fn policy_recheck_cuts_a_visit_when_its_rule_starts_requiring_mfa() {
    let app = TestApp::spawn().await;
    fresh(app).await;
    let g = granted(app, "pr_mfa").await;
    let proxy = MockProxy::spawn(None, None);
    let state = proxy.state(app);

    let (cut, _, _) = recheck_tick(&state, &mut FailureTracker::default()).await;
    assert_eq!(cut, 0, "the first pass only notes the rule's flags");

    let mut conn = app.get_conn().await;
    diesel::update(access_rules::table.filter(access_rules::uuid.eq(g.rule)))
        .set(access_rules::require_mfa.eq(true))
        .execute(&mut conn)
        .await
        .unwrap();
    let (cut, _, _) = recheck_tick(&state, &mut FailureTracker::default()).await;
    assert_eq!(cut, 1);
    assert_eq!(
        status_and_reason(app, g.visit).await,
        ("terminated".into(), Some("mfa_now_required".into()))
    );
    fresh(app).await;
}

/// Attack: the rule starts to require an approval and the database refuses
/// the end of the visit. The next pass ends it: the change is not forgotten.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_a_visit_whose_end_failed_does_not_escape_a_new_approval() {
    for (approval, reason) in [(true, "approval_now_required"), (false, "mfa_now_required")] {
        let app = TestApp::spawn().await;
        fresh(app).await;
        let g = granted(app, "pr_again").await;
        let proxy = MockProxy::spawn(None, None);
        let state = proxy.state(app);
        let mut failures = FailureTracker::default();
        assert_eq!(recheck_tick(&state, &mut failures).await.0, 0);

        let mut conn = app.get_conn().await;
        diesel::update(access_rules::table.filter(access_rules::uuid.eq(g.rule)))
            .set((
                access_rules::require_approval.eq(approval),
                access_rules::require_mfa.eq(!approval),
            ))
            .execute(&mut conn)
            .await
            .unwrap();
        let id: i32 = proxy_sessions::table
            .filter(proxy_sessions::uuid.eq(g.visit))
            .select(proxy_sessions::id)
            .first(&mut conn)
            .await
            .unwrap();
        let first = recheck_tick(&state, &mut failures);
        let (cut, _, _) = refusing_visit(app, id, 1, first).await;
        assert_eq!(cut, 0, "the database refused");
        assert_eq!(status_and_reason(app, g.visit).await.0, "active");

        assert_eq!(recheck_tick(&state, &mut failures).await.0, 1);
        assert_eq!(
            status_and_reason(app, g.visit).await,
            ("terminated".into(), Some(reason.into()))
        );
        fresh(app).await;
    }
}

/// vauban-access does not answer: the visit stays open through two
/// failed checks and is cut on the third (`access_unreachable`, fail
/// closed); each failure is logged.
#[tokio::test]
#[serial]
async fn policy_recheck_cuts_a_visit_after_three_failed_access_checks() {
    let app = TestApp::spawn().await;
    fresh(app).await;
    let g = granted(app, "pr_gone").await;
    let proxy = MockProxy::spawn(None, None);
    let mut state = proxy.state(app);
    state.access_client = dead_access();
    let (logs, _guard) = capture();

    let mut failures = FailureTracker::default();
    for _ in 0..2 {
        let (cut, _, _) = recheck_tick(&state, &mut failures).await;
        assert_eq!(cut, 0);
        assert_eq!(status_and_reason(app, g.visit).await.0, "active");
    }
    let (cut, _, _) = recheck_tick(&state, &mut failures).await;
    assert_eq!(cut, 1);
    assert_eq!(
        status_and_reason(app, g.visit).await,
        ("terminated".into(), Some("access_unreachable".into()))
    );
    assert_eq!(
        logs.text()
            .matches("policy_recheck: Access IPC error")
            .count(),
        3
    );
    assert!(logs.text().contains("policy_recheck: tick complete"));
    fresh(app).await;
}

/// The database cannot hand out a connection: the pass cuts nothing and
/// says so.
#[tokio::test]
#[serial]
async fn policy_recheck_on_an_unreachable_database_cuts_nothing_and_logs() {
    let app = TestApp::spawn().await;
    let (logs, _guard) = capture();
    let (cut, filled, resent) = recheck_tick(&dead_pool(app), &mut FailureTracker::default()).await;
    assert_eq!((cut, filled, resent), (0, 0, 0));
    assert!(
        logs.text().contains("policy_recheck: DB pool unavailable"),
        "{}",
        logs.text()
    );
}

/// The list of live visits fails: that pass cuts nothing; the next one
/// cuts the visit that was due.
#[tokio::test]
#[serial]
async fn policy_recheck_cuts_on_the_next_pass_when_the_visit_list_fails() {
    let app = TestApp::spawn().await;
    fresh(app).await;
    let g = granted(app, "pr_list").await;
    set_user(app, g.user_id, false, false).await;
    let proxy = MockProxy::spawn(None, None);
    let state = proxy.state(app);
    let (logs, _guard) = capture();

    let mut hold = RowHold::lock_table(app, "proxy_sessions").await;
    let pass = {
        let state = state.clone();
        tokio::spawn(async move { recheck_tick(&state, &mut FailureTracker::default()).await })
    };
    hold.cancel_waiter("SELECT").await;
    hold.commit().await;
    let (cut, _, _) = pass.await.unwrap();
    assert_eq!(cut, 0);
    assert_eq!(status_and_reason(app, g.visit).await.0, "active");
    assert!(
        logs.text()
            .contains("policy_recheck: load live sessions failed")
    );

    let (cut, _, _) = recheck_tick(&state, &mut FailureTracker::default()).await;
    assert_eq!(cut, 1);
    fresh(app).await;
}

/// The cut itself fails in the database: the visit stays open, the
/// failure is logged, and the next pass cuts it.
#[tokio::test]
#[serial]
async fn policy_recheck_retries_a_cut_the_database_refused() {
    let app = TestApp::spawn().await;
    fresh(app).await;
    let g = granted(app, "pr_cutfail").await;
    set_user(app, g.user_id, false, false).await;
    let proxy = MockProxy::spawn(None, None);
    let state = proxy.state(app);
    let (logs, _guard) = capture();
    let pk: i32 = {
        let mut conn = app.get_conn().await;
        proxy_sessions::table
            .filter(proxy_sessions::uuid.eq(g.visit))
            .select(proxy_sessions::id)
            .first(&mut conn)
            .await
            .unwrap()
    };

    let mut hold = RowHold::take(app, "proxy_sessions", pk).await;
    let pass = {
        let state = state.clone();
        tokio::spawn(async move { recheck_tick(&state, &mut FailureTracker::default()).await })
    };
    hold.cancel_waiter("UPDATE").await;
    hold.commit().await;
    let (cut, _, _) = pass.await.unwrap();
    assert_eq!(cut, 0);
    assert_eq!(status_and_reason(app, g.visit).await.0, "active");
    assert!(logs.text().contains("policy_recheck: terminate failed"));

    let (cut, _, _) = recheck_tick(&state, &mut FailureTracker::default()).await;
    assert_eq!(cut, 1);
    fresh(app).await;
}

/// The background loop: after its first 30 s it runs a pass on its own and
/// cuts a visit that is due (time is paused and moved by the test).
#[tokio::test]
#[serial]
async fn policy_recheck_loop_cuts_a_due_visit_on_its_own() {
    let app = TestApp::spawn().await;
    fresh(app).await;
    let g = granted(app, "pr_loop").await;
    set_user(app, g.user_id, false, false).await;
    let proxy = MockProxy::spawn(None, None);

    tokio::time::pause();
    let task = vauban_web::services::policy_recheck::spawn_policy_recheck(proxy.state(app));
    tokio::time::advance(vauban_web::services::policy_recheck::RECHECK_INTERVAL).await;
    let mut status = String::new();
    for _ in 0..500 {
        status = status_and_reason(app, g.visit).await.0;
        if status == "terminated" {
            break;
        }
        tokio::task::yield_now().await;
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    task.abort();
    tokio::time::resume();
    assert_eq!(status, "terminated", "the loop cut the visit on its own");
    fresh(app).await;
}

// ========================================================= mcp_recheck

/// The MCP recheck cuts a visit of a soft-deleted user (`user_deleted`)
/// and a visit past its end time (`session_expired`).
#[tokio::test]
#[serial]
async fn mcp_recheck_cuts_a_deleted_users_visit_and_an_expired_one() {
    use vauban_web::services::mcp_recheck::run_once;
    let app = TestApp::spawn().await;
    fresh(app).await;
    let deleted = granted(app, "mr_del").await;
    let expired = granted(app, "mr_exp").await;
    set_user(app, deleted.user_id, false, true).await;
    let mut conn = app.get_conn().await;
    diesel::update(proxy_sessions::table.filter(proxy_sessions::uuid.eq(expired.visit)))
        .set(proxy_sessions::expires_at.eq(Some(Utc::now() - chrono::Duration::seconds(5))))
        .execute(&mut conn)
        .await
        .unwrap();

    let proxy = MockProxy::spawn(None, None);
    let (_, terminated) = run_once(&proxy.state(app)).await;
    assert_eq!(terminated, 2);
    assert_eq!(
        status_and_reason(app, deleted.visit).await,
        ("terminated".into(), Some("user_deleted".into()))
    );
    assert_eq!(
        status_and_reason(app, expired.visit).await,
        ("terminated".into(), Some("session_expired".into()))
    );
    fresh(app).await;
}

/// An agent visit lives only as long as the API key that opened it: a key
/// that is unknown, not a UUID, revoked or past its expiry cuts the visit
/// (`api_key_inactive`); a live key keeps it.
#[tokio::test]
#[serial]
async fn mcp_recheck_cuts_agent_visits_whose_key_is_dead_and_keeps_a_live_key() {
    use vauban_web::services::mcp_recheck::run_once;
    let app = TestApp::spawn().await;
    fresh(app).await;
    let unknown = granted(app, "mr_k_unknown").await;
    let garbled = granted(app, "mr_k_garbled").await;
    let revoked = granted(app, "mr_k_revoked").await;
    let expired = granted(app, "mr_k_expired").await;
    let live = granted(app, "mr_k_live").await;

    let mut conn = app.get_conn().await;
    let revoked_key = key_of(&mut conn, revoked.user_id).await;
    let expired_key = key_of(&mut conn, expired.user_id).await;
    let live_key = key_of(&mut conn, live.user_id).await;
    diesel::update(api_keys::table.filter(api_keys::uuid.eq(revoked_key)))
        .set(api_keys::is_active.eq(false))
        .execute(&mut conn)
        .await
        .unwrap();
    diesel::update(api_keys::table.filter(api_keys::uuid.eq(expired_key)))
        .set(api_keys::expires_at.eq(Some(Utc::now() - chrono::Duration::minutes(1))))
        .execute(&mut conn)
        .await
        .unwrap();
    diesel::update(api_keys::table.filter(api_keys::uuid.eq(live_key)))
        .set(api_keys::expires_at.eq(Some(Utc::now() + chrono::Duration::hours(1))))
        .execute(&mut conn)
        .await
        .unwrap();
    for (v, key) in [
        (unknown.visit, Uuid::new_v4().to_string()),
        (garbled.visit, "not-a-uuid".to_string()),
        (revoked.visit, revoked_key.to_string()),
        (expired.visit, expired_key.to_string()),
        (live.visit, live_key.to_string()),
    ] {
        set_visit_metadata(app, v, serde_json::json!({ "api_key_id": key })).await;
    }

    let proxy = MockProxy::spawn(None, None);
    let (updated, terminated) = run_once(&proxy.state(app)).await;
    assert_eq!((updated, terminated), (1, 4));
    for (v, reason) in [
        (unknown.visit, "api_key_inactive"),
        (garbled.visit, "api_key_inactive"),
        (revoked.visit, "api_key_inactive"),
        (expired.visit, "api_key_expired"),
    ] {
        assert_eq!(
            status_and_reason(app, v).await,
            ("terminated".into(), Some(reason.into()))
        );
    }
    assert_eq!(status_and_reason(app, live.visit).await.0, "active");
    fresh(app).await;
}

/// The visit's asset was deleted meanwhile: the visit is cut
/// (`asset_gone`).
#[tokio::test]
#[serial]
async fn mcp_recheck_cuts_a_visit_whose_asset_is_gone() {
    use vauban_web::services::mcp_recheck::run_once;
    let app = TestApp::spawn().await;
    fresh(app).await;
    let g = granted(app, "mr_gone").await;
    let mut conn = app.get_conn().await;
    diesel::update(assets::table.filter(assets::id.eq(g.asset_id)))
        .set((
            assets::is_deleted.eq(true),
            assets::deleted_at.eq(Some(Utc::now())),
            assets::connection_config.eq(serde_json::json!({})),
        ))
        .execute(&mut conn)
        .await
        .unwrap();

    let proxy = MockProxy::spawn(None, None);
    let (_, terminated) = run_once(&proxy.state(app)).await;
    assert_eq!(terminated, 1);
    assert_eq!(
        status_and_reason(app, g.visit).await,
        ("terminated".into(), Some("asset_gone".into()))
    );
    let told = terminates(&proxy.received().await);
    assert_eq!(told, vec![(g.visit.to_string(), "asset_gone".to_string())]);
    fresh(app).await;
}

/// vauban-access cannot compute the visit's tools: the visit is cut
/// (`access_check_failed`, fail closed) and the cause is logged.
#[tokio::test]
#[serial]
async fn mcp_recheck_cuts_a_visit_whose_tools_access_cannot_compute() {
    use vauban_web::services::mcp_recheck::run_once;
    let app = TestApp::spawn().await;
    fresh(app).await;
    let g = granted(app, "mr_acc").await;
    let proxy = MockProxy::spawn(None, None);
    let mut state = proxy.state(app);
    state.access_client = dead_access();
    let (logs, _guard) = capture();

    let (_, terminated) = run_once(&state).await;
    assert_eq!(terminated, 1);
    assert_eq!(
        status_and_reason(app, g.visit).await,
        ("terminated".into(), Some("access_check_failed".into()))
    );
    assert!(logs.text().contains("terminating (fail-closed)"));
    fresh(app).await;
}

/// Audit: rules the database cannot read were taken as "no approval
/// needed". The visit is cut, as when vauban-access cannot answer.
#[tokio::test]
#[serial]
async fn mcp_recheck_cuts_a_visit_whose_approval_rules_cannot_be_read() {
    use vauban_web::services::mcp_recheck::run_once;
    let app = TestApp::spawn().await;
    fresh(app).await;
    let g = granted(app, "mr_rules").await;
    let proxy = MockProxy::spawn(None, None);
    let state = proxy.state(app);
    let (logs, _guard) = capture();

    let mut hold = crate::common::RowHold::lock_table(app, "asset_groups").await;
    let other = async {
        hold.cancel_waiter("SELECT \"asset_groups\".\"id\"").await;
        hold.commit().await;
    };
    let ((updated, terminated), ()) = tokio::join!(run_once(&state), other);
    assert_eq!((updated, terminated), (0, 1), "{}", logs.text());
    assert_eq!(
        status_and_reason(app, g.visit).await,
        ("terminated".into(), Some("access_check_failed".into()))
    );
    let text = logs.text();
    assert!(text.contains("approval rules") && text.contains("terminating (fail-closed)"));
    fresh(app).await;
}

/// The narrower tool list cannot reach proxy-mcp (the link is gone): the
/// visit is cut (`policy_update_failed`) rather than left with its old
/// tools, and the lost terminate is logged.
#[tokio::test]
#[serial]
async fn mcp_recheck_cuts_a_visit_the_proxy_cannot_be_told_about() {
    use vauban_web::services::mcp_recheck::run_once;
    let app = TestApp::spawn().await;
    fresh(app).await;
    let g = granted(app, "mr_noproxy").await;
    let mut state = app.app_state.clone();
    state.proxy_mcp = Some(dead_proxy());
    let (logs, _guard) = capture();

    let (updated, terminated) = run_once(&state).await;
    assert_eq!((updated, terminated), (0, 1));
    assert_eq!(
        status_and_reason(app, g.visit).await,
        ("terminated".into(), Some("policy_update_failed".into()))
    );
    let text = logs.text();
    assert!(text.contains("mcp policy: IPC update failed"), "{text}");
    assert!(
        text.contains("terminate IPC failed after the DB cut"),
        "{text}"
    );
    fresh(app).await;
}

/// No proxy-mcp link at all: same cut, and the missing link is logged.
#[tokio::test]
#[serial]
async fn mcp_recheck_without_a_proxy_link_cuts_the_visit() {
    use vauban_web::services::mcp_recheck::run_once;
    let app = TestApp::spawn().await;
    fresh(app).await;
    let g = granted(app, "mr_nolink").await;
    let mut state = app.app_state.clone();
    state.proxy_mcp = None;
    let (logs, _guard) = capture();

    let (_, terminated) = run_once(&state).await;
    assert_eq!(terminated, 1);
    assert_eq!(
        status_and_reason(app, g.visit).await.1.as_deref(),
        Some("policy_update_failed")
    );
    assert!(logs.text().contains("mcp policy: no IPC update"));
    fresh(app).await;
}

/// The database cannot hand out a connection, or the visit list fails:
/// the MCP recheck and the restart reap change nothing and log why.
#[tokio::test]
#[serial]
async fn mcp_recheck_and_reap_on_a_failing_database_change_nothing() {
    use vauban_web::services::mcp_recheck::{run_once, terminate_live_mcp_on_proxy_restart};
    let app = TestApp::spawn().await;
    fresh(app).await;
    let (logs, _guard) = capture();

    assert_eq!(run_once(&dead_pool(app)).await, (0, 0));
    terminate_live_mcp_on_proxy_restart(&dead_pool(app)).await;
    let text = logs.text();
    assert!(
        text.contains("mcp recheck: open visits unreadable"),
        "{text}"
    );
    assert!(
        text.contains("mcp proxy restart reap: visits left"),
        "{text}"
    );

    let g = granted(app, "mr_list").await;
    set_user(app, g.user_id, false, false).await;
    let proxy = MockProxy::spawn(None, None);
    let state = proxy.state(app);

    let mut hold = RowHold::lock_table(app, "proxy_sessions").await;
    let pass = {
        let state = state.clone();
        tokio::spawn(async move { run_once(&state).await })
    };
    hold.cancel_waiter("SELECT").await;
    hold.commit().await;
    assert_eq!(pass.await.unwrap(), (0, 0));

    let mut hold = RowHold::lock_table(app, "proxy_sessions").await;
    let reap = {
        let state = state.clone();
        tokio::spawn(async move { terminate_live_mcp_on_proxy_restart(&state).await })
    };
    hold.cancel_waiter("SELECT").await;
    hold.commit().await;
    reap.await.unwrap();

    assert_eq!(status_and_reason(app, g.visit).await.0, "active");
    let text = logs.text();
    assert_eq!(
        text.matches("mcp recheck: open visits unreadable").count(),
        2,
        "{text}"
    );
    assert_eq!(
        text.matches("mcp proxy restart reap: visits left").count(),
        2,
        "{text}"
    );
    assert!(terminates(&proxy.received().await).is_empty());
    fresh(app).await;
}

/// The visits of an earlier proxy end although the database refuses the
/// list, or the cut: nothing else would end them before their time.
#[tokio::test]
#[serial]
async fn battle_the_reap_goes_on_until_the_database_answers() {
    use vauban_web::schema::proxy_sessions;
    use vauban_web::services::mcp_recheck::reap_left_over_visits;
    let app = TestApp::spawn().await;
    fresh(app).await;
    for (name, refused) in [("mr_list2", "SELECT"), ("mr_cut2", "UPDATE")] {
        let g = granted(app, name).await;
        let proxy = MockProxy::spawn(None, None);
        let state = proxy.state(app);
        let mut hold = if refused == "SELECT" {
            RowHold::lock_table(app, "proxy_sessions").await
        } else {
            let mut conn = app.get_conn().await;
            let pk: i32 = proxy_sessions::table
                .filter(proxy_sessions::uuid.eq(g.visit))
                .select(proxy_sessions::id)
                .first(&mut conn)
                .await
                .unwrap();
            RowHold::take(app, "proxy_sessions", pk).await
        };
        let since = chrono::Utc::now();
        let reap = tokio::spawn(async move { reap_left_over_visits(&state, since).await });
        hold.cancel_waiter(refused).await;
        hold.commit().await;
        reap.await.unwrap();
        let (status, reason) = status_and_reason(app, g.visit).await;
        assert_eq!(status, "terminated", "{refused}");
        assert_eq!(reason.as_deref(), Some("mcp_proxy_restart"), "{refused}");
        fresh(app).await;
    }
}

/// A proxy restart with no live MCP visit tells the proxy nothing.
#[tokio::test]
#[serial]
async fn mcp_reap_with_no_live_visit_sends_nothing() {
    use vauban_web::services::mcp_recheck::terminate_live_mcp_on_proxy_restart;
    let app = TestApp::spawn().await;
    fresh(app).await;
    let proxy = MockProxy::spawn(None, None);
    terminate_live_mcp_on_proxy_restart(&proxy.state(app)).await;
    assert!(proxy.received().await.is_empty());
}

/// The background MCP loop: after its first 30 s it runs a pass on its
/// own and cuts a visit of an inactive user.
#[tokio::test]
#[serial]
async fn mcp_recheck_loop_cuts_a_due_visit_on_its_own() {
    let app = TestApp::spawn().await;
    fresh(app).await;
    let g = granted(app, "mr_loop").await;
    set_user(app, g.user_id, false, false).await;
    let proxy = MockProxy::spawn(None, None);

    tokio::time::pause();
    let task = vauban_web::services::mcp_recheck::spawn_recheck(proxy.state(app));
    tokio::time::advance(Duration::from_secs(
        vauban_web::services::mcp_recheck::RECHECK_INTERVAL_SECS,
    ))
    .await;
    let mut reason = None;
    for _ in 0..500 {
        let (status, r) = status_and_reason(app, g.visit).await;
        if status == "terminated" {
            reason = r;
            break;
        }
        tokio::task::yield_now().await;
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    task.abort();
    tokio::time::resume();
    assert_eq!(reason.as_deref(), Some("user_inactive"));
    fresh(app).await;
}

// ================================================ the cut and its lines

/// An MCP visit cut by the access recheck while the audit refuses the
/// decision line and proxy-mcp is gone: the visit is cut at once, both
/// failures are logged, and its decision is written once the audit
/// confirms it, never before.
#[tokio::test]
#[serial]
async fn an_mcp_cut_waits_for_no_one_and_is_decided_once_the_audit_answers() {
    let app = TestApp::spawn().await;
    fresh(app).await;
    let g = granted(app, "pr_lines").await;
    set_user(app, g.user_id, false, false).await;
    let mut state = app.app_state.clone();
    state.proxy_mcp = Some(dead_proxy());
    let _audit = crate::common::fake_audit(&mut state, false);
    let (logs, _guard) = capture();

    let (cut, _, _) = recheck_tick(&state, &mut FailureTracker::default()).await;
    assert_eq!(cut, 1);
    let mut conn = app.get_conn().await;
    let row = load(&mut conn, g.visit).await;
    assert_eq!(row.status, "terminated");
    assert!(row.decision_id.is_none(), "no decision without its line");
    let mut answering = app.app_state.clone();
    let _audit = crate::common::fake_audit(&mut answering, true);
    vauban_web::services::mcp_recheck::decide_undecided_cuts(&answering).await;
    assert!(load(&mut conn, g.visit).await.decision_id.is_some());
    let text = logs.text();
    assert!(
        text.contains("mcp: terminate IPC dispatch failed"),
        "{text}"
    );
    assert!(
        text.contains("the audit did not confirm its decision"),
        "{text}"
    );
    fresh(app).await;
}

/// The list of cuts to resend fails: nothing is resent, the next pass
/// resends.
#[tokio::test]
#[serial]
async fn a_resend_pass_whose_list_fails_resends_on_the_next_pass() {
    use vauban_web::services::session_termination::resend_lost_terminates;
    let app = TestApp::spawn().await;
    fresh(app).await;
    let g = granted(app, "pr_resend").await;
    set_user(app, g.user_id, false, false).await;
    let proxy = MockProxy::spawn(None, None);
    let state = proxy.state(app);
    // An automatic MCP cut is one the resend covers.
    let (_, terminated) = vauban_web::services::mcp_recheck::run_once(&state).await;
    assert_eq!(terminated, 1);

    let mut hold = RowHold::lock_table(app, "proxy_sessions").await;
    let pass = {
        let state = state.clone();
        tokio::spawn(async move { resend_lost_terminates(&state).await })
    };
    // The resend's own list: the end above also has its recording looked up.
    hold.cancel_waiter(r#"SELECT "proxy_sessions"."uuid""#)
        .await;
    hold.commit().await;
    assert_eq!(pass.await.unwrap(), 0);
    assert!(resend_lost_terminates(&state).await >= 1);
    fresh(app).await;
}

/// The access recheck asks vauban-access with each visit's own protocol
/// (RDP, SFTP, MySQL, PostgreSQL, IACS): with no rule, each is cut (`access_revoked`). A
/// legacy IACS visit without an end time first gets the default one. The
/// IACS cut is logged whether proxy-iacs is missing or gone.
#[tokio::test]
#[serial]
async fn policy_recheck_cuts_every_protocol_with_no_rule_left() {
    let app = TestApp::spawn().await;
    fresh(app).await;
    let mut conn = app.get_conn().await;
    let user = create_test_user(&mut conn, &app.auth_service, &unique_name("pr_proto")).await;
    let asset = mcp_asset(&mut conn, &["echo"]).await;
    let mut visits = Vec::new();
    for kind in ["rdp", "sftp", "mysql", "postgres"] {
        let (_, v) =
            create_test_session_with_uuid(&mut conn, user.user.id, asset.id, kind, "active").await;
        visits.push(v);
    }
    visits.push(iacs_visit(&mut conn, user.user.id, asset.id).await);
    let (logs, _guard) = capture();
    let mut state = app.app_state.clone();
    state.proxy_iacs = None;

    let (cut, filled, _) = recheck_tick(&state, &mut FailureTracker::default()).await;
    assert_eq!((cut, filled), (5, 1));
    for v in &visits {
        assert_eq!(status_and_reason(app, *v).await.0, "terminated");
    }
    let iacs = load(&mut conn, visits[4]).await;
    assert_eq!(iacs.max_session_duration, Some(4 * 3600));
    assert!(
        logs.text()
            .contains("proxy-iacs IPC client absent; cannot terminate live tunnel")
    );

    // Same IACS cut with a proxy-iacs whose link is gone.
    let v = iacs_visit(&mut conn, user.user.id, asset.id).await;
    let (web_side, peer) = IpcChannel::pair().unwrap();
    state.proxy_iacs = Some(
        vauban_web::ipc::proxy_iacs::ProxyIacsClient::new(web_side.read_fd(), web_side.write_fd())
            .unwrap(),
    );
    std::mem::forget(web_side);
    drop(peer);
    let (cut, _, _) = recheck_tick(&state, &mut FailureTracker::default()).await;
    assert_eq!(cut, 1);
    assert_eq!(status_and_reason(app, v).await.0, "terminated");
    assert!(
        logs.text()
            .contains("iacs_tunnel: terminate IPC dispatch failed")
    );
    fresh(app).await;
}

// ============================================== messages from proxy-mcp

/// A web client of a fake proxy-mcp whose pump runs; the peer is the
/// proxy's end.
pub(crate) fn proxy_link() -> (Arc<ProxyMcpClient>, IpcChannel) {
    let (web_side, peer) = IpcChannel::pair().unwrap();
    let client = ProxyMcpClient::new(web_side.read_fd(), web_side.write_fd()).unwrap();
    std::mem::forget(web_side);
    let pump = Arc::clone(&client);
    tokio::spawn(async move { pump.process_incoming().await });
    (client, peer)
}

/// Wait (at most 5 s) until the logs hold `needle`.
pub(crate) async fn logged(logs: &Logs, needle: &str) {
    for _ in 0..500 {
        if logs.text().contains(needle) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("never logged {needle:?}: {}", logs.text());
}

/// Before web binds its state to the link (boot), a restart notice, a
/// drift notice and a tool drift report are dropped and logged; a message
/// web does not expect is ignored and logged. Once bound, the restart
/// notice cuts every live MCP visit (`mcp_proxy_restart`).
#[tokio::test]
#[serial]
async fn a_proxy_restart_notice_reaps_live_visits_once_web_is_bound() {
    let app = TestApp::spawn().await;
    fresh(app).await;
    let g = granted(app, "ipc_ready").await;
    let (logs, _guard) = capture();
    let (client, peer) = proxy_link();

    peer.send(&Message::McpProxyReady).unwrap();
    peer.send(&Message::McpMandateDriftNotify {
        session_id: g.visit.to_string(),
        tool: "echo".into(),
        reason: "binding".into(),
        mandate_id: "M-boot".into(),
        sealed_digest: String::new(),
        requester_user_id: Uuid::new_v4().to_string(),
    })
    .unwrap();
    peer.send(&Message::McpToolDefinitionDrift {
        session_id: g.visit.to_string(),
        asset_id: Uuid::new_v4().to_string(),
        tool: "echo".into(),
        approved_fp: "a".into(),
        live_fp: "b".into(),
        live_definition_json: "{}".into(),
    })
    .unwrap();
    peer.send(&Message::McpProxyReady).unwrap();
    peer.send(&Message::McpSessionTerminate {
        request_id: 1,
        session_id: g.visit.to_string(),
        reason: "not from the proxy".into(),
    })
    .unwrap();
    logged(&logs, "Ignoring unexpected message from proxy-mcp").await;
    let text = logs.text();
    assert!(text.contains("McpProxyReady dropped: runtime AppState not bound yet"));
    assert!(text.contains("MCP mandate drift dropped: runtime AppState not bound yet"));
    assert!(text.contains("MCP tool drift dropped: runtime AppState not bound yet"));
    assert_eq!(status_and_reason(app, g.visit).await.0, "active");

    let mut state = app.app_state.clone();
    state.proxy_mcp = Some(Arc::clone(&client));
    client.set_runtime(state);
    peer.send(&Message::McpProxyReady).unwrap();
    let mut reason = None;
    for _ in 0..500 {
        let (status, r) = status_and_reason(app, g.visit).await;
        if status == "terminated" {
            reason = r;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(reason.as_deref(), Some("mcp_proxy_restart"));
    fresh(app).await;
}

/// A tool drift report web cannot record (its database is unreachable)
/// is not acknowledged (the proxy resends it): the failure is logged.
#[tokio::test]
#[serial]
async fn a_tool_drift_report_web_cannot_record_is_logged_and_not_acknowledged() {
    let app = TestApp::spawn().await;
    let (logs, _guard) = capture();
    let (client, peer) = proxy_link();
    let mut state = dead_pool(app);
    state.proxy_mcp = Some(Arc::clone(&client));
    client.set_runtime(state);

    peer.send(&Message::McpToolDefinitionDrift {
        session_id: Uuid::new_v4().to_string(),
        asset_id: Uuid::new_v4().to_string(),
        tool: "echo".into(),
        approved_fp: "a".into(),
        live_fp: "b".into(),
        live_definition_json: "{}".into(),
    })
    .unwrap();
    logged(&logs, "failed to apply MCP tool definition drift").await;
    assert!(!logs.text().contains("acknowledgement not sent"));
}

/// A state notice before web binds its state is dropped and logged; once
/// bound, a status web does not know is refused, logged, and leaves the
/// visit as it was.
#[tokio::test]
#[serial]
async fn a_state_notice_web_cannot_apply_is_logged_and_changes_nothing() {
    let app = TestApp::spawn().await;
    fresh(app).await;
    let g = granted(app, "ipc_state").await;
    let (logs, _guard) = capture();
    let (client, peer) = proxy_link();
    let notice = Message::McpSessionStateNotify {
        session_id: g.visit.to_string(),
        status: "paused".into(),
        reason: "envelope".into(),
    };
    peer.send(&notice).unwrap();
    logged(
        &logs,
        "MCP state notify dropped: runtime AppState not bound yet",
    )
    .await;

    let mut state = app.app_state.clone();
    state.proxy_mcp = Some(Arc::clone(&client));
    client.set_runtime(state);
    peer.send(&notice).unwrap();
    logged(&logs, "failed to apply MCP session state notify").await;
    assert!(logs.text().contains("unknown MCP state notify status"));
    assert_eq!(status_and_reason(app, g.visit).await.0, "active");
    fresh(app).await;
}

/// The tool list cannot reach proxy-mcp and the cut that should follow is
/// refused by the database: the pass counts nothing and the visit stays
/// for the next pass, which cuts it.
#[tokio::test]
#[serial]
async fn mcp_recheck_retries_a_cut_the_database_refused() {
    use vauban_web::services::mcp_recheck::run_once;
    let app = TestApp::spawn().await;
    fresh(app).await;
    let g = granted(app, "mr_cutfail").await;
    let mut state = app.app_state.clone();
    state.proxy_mcp = Some(dead_proxy());
    let pk: i32 = {
        let mut conn = app.get_conn().await;
        proxy_sessions::table
            .filter(proxy_sessions::uuid.eq(g.visit))
            .select(proxy_sessions::id)
            .first(&mut conn)
            .await
            .unwrap()
    };

    let mut hold = RowHold::take(app, "proxy_sessions", pk).await;
    let pass = {
        let state = state.clone();
        tokio::spawn(async move { run_once(&state).await })
    };
    hold.cancel_waiter("UPDATE").await;
    hold.commit().await;
    assert_eq!(pass.await.unwrap(), (0, 0));
    assert_eq!(status_and_reason(app, g.visit).await.0, "active");

    assert_eq!(run_once(&state).await, (0, 1));
    fresh(app).await;
}

/// Attack: the rule starts to ask for an approval, or for a second factor,
/// before any pass saw the visit (or while vauban-web restarts). The first
/// pass ends it: what the rule asked for at the open is on the visit. One
/// that asked for it then goes on.
#[tokio::test]
#[serial]
async fn attack_a_rule_tightened_before_the_first_check_ends_the_visit() {
    let app = TestApp::spawn().await;
    for (approval, reason) in [(true, "approval_now_required"), (false, "mfa_now_required")] {
        for had_it in [false, true] {
            fresh(app).await;
            let g = granted(app, "pr_first").await;
            let proxy = MockProxy::spawn(None, None);
            let state = proxy.state(app);
            let asks = serde_json::json!({"mfa": had_it, "approval": had_it});
            set_visit_metadata(app, g.visit, serde_json::json!({ "mcp_rule_asks": asks })).await;
            let mut conn = app.get_conn().await;
            diesel::update(access_rules::table.filter(access_rules::uuid.eq(g.rule)))
                .set((
                    access_rules::require_approval.eq(approval),
                    access_rules::require_mfa.eq(!approval),
                ))
                .execute(&mut conn)
                .await
                .unwrap();
            let (cut, _, _) = recheck_tick(&state, &mut FailureTracker::default()).await;
            assert_eq!(
                cut,
                usize::from(!had_it),
                "{reason}, asked at the open: {had_it}"
            );
            let now = status_and_reason(app, g.visit).await;
            if had_it {
                assert_eq!(now, ("active".into(), None));
            } else {
                assert_eq!(now, ("terminated".into(), Some(reason.into())));
            }
        }
    }
    fresh(app).await;
}
