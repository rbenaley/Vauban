//! E2E -- the limits of an MCP visit while it opens and after.
//!
//! An open that lasts too long or cannot be confirmed is closed with one
//! reason everywhere; the duration an approver granted holds as long as
//! the rule does not become stricter; a rule that changes during the open
//! gives neither more time nor fewer approvals.
use std::sync::Arc;
use std::time::Duration;

use axum::http::header::COOKIE;
use axum_test::TestServer;
use chrono::Utc;
use diesel::{ExpressionMethods, QueryDsl};
use diesel_async::RunQueryDsl;
use serde_json::json;
use serial_test::serial;
use shared::ipc::IpcChannel;
use shared::messages::Message;
use uuid::Uuid;
use vauban_web::ipc::SupervisorClient;
use vauban_web::models::session::SessionType;
use vauban_web::schema::{access_rules, proxy_sessions};
use vauban_web::services::policy_recheck::{FailureTracker, recheck_tick};

use crate::common::{TestApp, build_test_router, test_db};
use crate::fixtures::{create_test_session_with_uuid, create_test_user, unique_name};
use crate::web::mcp_gaps_e2e_test::{
    MockProxy, connect, cookie, grant, hop1, load, mcp_asset, terminates, toast,
};
use crate::web::mcp_open_gate_e2e_test::{request, scene};

/// The proxy takes the open and does not answer. After 25 s the caller
/// reads a sentence; the visit is over, for the same reason on its page and
/// in the proxy, and nothing is left active.
#[tokio::test]
#[serial]
async fn limit_an_open_too_slow_answers_and_leaves_no_active_visit() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let user = create_test_user(&mut conn, &app.auth_service, &unique_name("ol_slow")).await;
    let asset = mcp_asset(&mut conn, &["echo"]).await;
    grant(&mut conn, user.user.id, &asset, &["echo"], &[], false).await;
    for web in [false, true] {
        let (proxy, mut opening, go) = MockProxy::spawn_held();
        let server = TestServer::new(build_test_router(proxy.state(app))).unwrap();
        let csrf = app.generate_csrf_token();
        let open = async {
            if web {
                connect(&server, &user, asset.uuid, &csrf, &csrf, "a slow server").await
            } else {
                let body = json!({"asset_id": asset.uuid, "justification": "a slow server"});
                hop1(&server, app, &user, body).await
            }
        };
        let late = async {
            let sid = Uuid::parse_str(&opening.recv().await.unwrap()).unwrap();
            tokio::time::pause();
            tokio::time::advance(vauban_web::services::mcp_session::OPEN_LIMIT).await;
            tokio::time::resume();
            sid
        };
        let (resp, sid) = tokio::join!(open, late);
        let sentence = shared::mcp_policy::OPEN_TOO_SLOW;
        if web {
            assert!(toast(&resp).contains(sentence), "{}", toast(&resp));
        } else {
            assert_eq!(resp.status_code().as_u16(), 503, "{}", resp.text());
            assert!(resp.text().contains(sentence), "{}", resp.text());
        }
        assert!(!resp.text().contains("vbw_"));
        let row = load(&mut conn, sid).await;
        assert_eq!(row.status, "terminated");
        assert_eq!(row.termination_reason.as_deref(), Some("open_timeout"));
        go.send(()).unwrap();
        let told = (sid.to_string(), "open_timeout".to_string());
        assert!(terminates(&proxy.received().await).contains(&told));

        let csrf = app.generate_csrf_token();
        let page = server
            .get(&format!("/sessions/{sid}"))
            .add_header(COOKIE, cookie(&user, &csrf))
            .await;
        assert!(page.text().contains("It took too long to open"));
    }
    test_db::cleanup(&mut conn).await;
}

/// The proxy opened the visit but the database cannot confirm it: no
/// ticket, and the row stays with the reason the proxy was given.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_an_open_confirmed_too_late_keeps_its_row_and_its_reason() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let user = create_test_user(&mut conn, &app.auth_service, &unique_name("ol_conf")).await;
    let asset = mcp_asset(&mut conn, &["echo"]).await;
    grant(&mut conn, user.user.id, &asset, &["echo"], &[], false).await;
    let (proxy, mut opening, go) = MockProxy::spawn_held();
    let server = TestServer::new(build_test_router(proxy.state(app))).unwrap();
    let body = json!({"asset_id": asset.uuid, "justification": "to be confirmed"});
    let unread = async {
        let sid = Uuid::parse_str(&opening.recv().await.unwrap()).unwrap();
        let mut hold = crate::common::RowHold::lock_table(app, "proxy_sessions").await;
        go.send(()).unwrap();
        hold.cancel_waiter("SELECT").await;
        hold.commit().await;
        sid
    };
    let (resp, sid) = tokio::join!(hop1(&server, app, &user, body), unread);
    assert_eq!(resp.status_code().as_u16(), 409, "{}", resp.text());
    assert!(!resp.text().contains("vbw_"));
    let row = load(&mut conn, sid).await;
    assert_eq!(row.status, "terminated");
    assert_eq!(
        row.termination_reason.as_deref(),
        Some("open_not_confirmed")
    );
    let told = (sid.to_string(), "open_not_confirmed".to_string());
    assert!(terminates(&proxy.received().await).contains(&told));
    test_db::cleanup(&mut conn).await;
}

/// The approver grants an hour under a rule of ten minutes: the periodic
/// check leaves the hour. A rule made stricter since is applied.
#[tokio::test]
#[serial]
async fn e2e_the_duration_an_approver_granted_is_not_cut_back() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let (user, asset) = scene(app, &mut conn, "ol_grant").await;
    let rule = access_rules::table.filter(access_rules::require_approval.eq(true));
    diesel::update(rule)
        .set(access_rules::max_session_duration.eq(600))
        .execute(&mut conn)
        .await
        .unwrap();
    let until = Utc::now() + chrono::Duration::hours(2);
    let (uid, aid) = (user.user.id, asset.id);
    request(
        &mut conn,
        uid,
        aid,
        SessionType::Mcp,
        "approved",
        until,
        Some(3600),
    )
    .await;
    let proxy = MockProxy::spawn(None, None);
    let state = proxy.state(app);
    let server = TestServer::new(build_test_router(state.clone())).unwrap();
    let body = json!({"asset_id": asset.uuid, "justification": "an hour was granted"});
    let resp = hop1(&server, app, &user, body).await;
    assert!(resp.status_code().is_success(), "{}", resp.text());
    let left = async |conn: &mut vauban_web::db::DbConnection| {
        let (status, end): (String, Option<chrono::DateTime<Utc>>) = proxy_sessions::table
            .filter(proxy_sessions::user_id.eq(uid))
            .filter(proxy_sessions::connected_at.is_not_null())
            .select((proxy_sessions::status, proxy_sessions::expires_at))
            .first(conn)
            .await
            .unwrap();
        assert_eq!(status, "active");
        (end.unwrap() - Utc::now()).num_seconds()
    };
    recheck_tick(&state, &mut FailureTracker::default()).await;
    let kept = left(&mut conn).await;
    assert!((3500..=3600).contains(&kept), "{kept}");

    diesel::update(rule)
        .set(access_rules::max_session_duration.eq(300))
        .execute(&mut conn)
        .await
        .unwrap();
    recheck_tick(&state, &mut FailureTracker::default()).await;
    let cut = left(&mut conn).await;
    assert!((200..=300).contains(&cut), "{cut}");
    test_db::cleanup(&mut conn).await;
}

/// A supervisor that says when it is asked for the connection, then waits
/// for the test before it answers.
fn held_supervisor() -> (
    Arc<SupervisorClient>,
    tokio::sync::mpsc::UnboundedReceiver<()>,
    std::sync::mpsc::Sender<()>,
) {
    let (sup, web_side) = IpcChannel::pair().unwrap();
    let (read_fd, write_fd) = (web_side.read_fd(), web_side.write_fd());
    std::mem::forget(web_side);
    let (client, _boot) = SupervisorClient::new(read_fd, write_fd, None, None);
    let (asked, seen) = tokio::sync::mpsc::unbounded_channel();
    let (go, wait) = std::sync::mpsc::channel::<()>();
    std::thread::spawn(move || {
        while let Ok(msg) = sup.recv() {
            if let Message::TcpConnectRequest {
                request_id,
                session_id,
                ..
            } = msg
            {
                let _ = asked.send(());
                let _ = wait.recv_timeout(Duration::from_secs(10));
                let _ = sup.send(&Message::TcpConnectResponse {
                    request_id,
                    session_id,
                    success: true,
                    error: None,
                });
            }
        }
    });
    (Arc::new(client), seen, go)
}

/// Two rules grant the tool, one of them behind an approval. It is turned
/// off while the visit opens: the tool was granted under both, and the
/// approval travels with it.
#[tokio::test]
#[serial]
async fn attack_a_rule_ending_during_an_open_keeps_its_approval() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let user = create_test_user(&mut conn, &app.auth_service, &unique_name("ol_gate")).await;
    let asset = mcp_asset(&mut conn, &["echo"]).await;
    grant(&mut conn, user.user.id, &asset, &["echo"], &[], false).await;
    let asks = grant(&mut conn, user.user.id, &asset, &["echo"], &["echo"], false).await;
    let proxy = MockProxy::spawn(None, None);
    let mut state = proxy.state(app);
    let (supervisor, mut asked, go) = held_supervisor();
    state.supervisor = Some(supervisor);
    let server = TestServer::new(build_test_router(state)).unwrap();
    let body = json!({"asset_id": asset.uuid, "justification": "opened under two rules"});
    let ends = async {
        asked.recv().await.unwrap();
        diesel::update(access_rules::table.filter(access_rules::uuid.eq(asks)))
            .set(access_rules::is_active.eq(false))
            .execute(&mut conn)
            .await
            .unwrap();
        go.send(()).unwrap();
    };
    let (resp, ()) = tokio::join!(hop1(&server, app, &user, body), ends);
    assert!(resp.status_code().is_success(), "{}", resp.text());
    let sent = proxy.received().await;
    let constraints = sent
        .iter()
        .find_map(|m| match m {
            Message::McpSessionOpen {
                tool_constraints_json,
                ..
            } => Some(tool_constraints_json.clone()),
            _ => None,
        })
        .expect("opened");
    let constraints: serde_json::Value = serde_json::from_str(&constraints).unwrap();
    assert!(
        constraints.to_string().contains("\"require_hitl\":true")
            || constraints.to_string().contains("\"hitl\":true"),
        "{constraints}"
    );
    test_db::cleanup(&mut conn).await;
}

/// The rule is shortened between the moment the open read it and the
/// ticket: the visit, its row and the proxy all get the shorter end.
#[tokio::test]
#[serial]
async fn limit_a_duration_shortened_during_an_open_is_respected() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let user = create_test_user(&mut conn, &app.auth_service, &unique_name("ol_short")).await;
    let asset = mcp_asset(&mut conn, &["echo"]).await;
    let rule = grant(&mut conn, user.user.id, &asset, &["echo"], &[], false).await;
    let (id, visit) =
        create_test_session_with_uuid(&mut conn, user.user.id, asset.id, "mcp", "active").await;
    let opened_at = Utc::now();
    // What the caller read: an hour. The rule says ten minutes by now.
    let read = opened_at + chrono::Duration::hours(1);
    diesel::update(proxy_sessions::table.filter(proxy_sessions::id.eq(id)))
        .set(proxy_sessions::expires_at.eq(read))
        .execute(&mut conn)
        .await
        .unwrap();
    diesel::update(access_rules::table.filter(access_rules::uuid.eq(rule)))
        .set(access_rules::max_session_duration.eq(600))
        .execute(&mut conn)
        .await
        .unwrap();
    let proxy = MockProxy::spawn(None, None);
    let mut state = proxy.state(app);
    state.access_client = crate::web::mcp_handler_paths_e2e_test::access_failing(app, |_| false);
    let opened = vauban_web::services::mcp_session::open_on_proxy(
        &state,
        &user.user.uuid.to_string(),
        None,
        &asset,
        visit,
        read,
        "shortened meanwhile",
        opened_at,
        true,
    )
    .await
    .unwrap();
    assert_eq!((opened.expires_at - opened_at).num_seconds(), 600);
    let row = load(&mut conn, visit).await;
    assert_eq!(
        row.expires_at.map(|e| e.timestamp()),
        Some(opened.expires_at.timestamp())
    );
    let sent = proxy.received().await;
    let told = sent.iter().find_map(|m| match m {
        Message::McpSessionOpen { expires_at, .. } => Some(expires_at.clone()),
        _ => None,
    });
    assert_eq!(
        told,
        Some(
            opened
                .expires_at
                .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
        )
    );
    test_db::cleanup(&mut conn).await;
}

/// An administrator gives the asset another server, or deletes it, while
/// a visit of the old one is being written: no visit opens, the proxy is not asked, and
/// the caller is told to open it again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_a_visit_never_opens_on_a_server_the_asset_no_longer_names() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    for change in [
        "port = port + 1",
        "is_deleted = true, connection_config = '{}'",
    ] {
        let user = create_test_user(&mut conn, &app.auth_service, &unique_name("ol_moved")).await;
        let asset = mcp_asset(&mut conn, &["echo"]).await;
        grant(&mut conn, user.user.id, &asset, &["echo"], &[], false).await;
        let proxy = MockProxy::spawn(None, None);
        let server = TestServer::new(build_test_router(proxy.state(app))).unwrap();
        let mut hold = crate::common::RowHold::lock_table(app, "proxy_sessions").await;
        let other = async {
            hold.wait_for_waiter("").await;
            diesel::sql_query(format!("UPDATE assets SET {change} WHERE id = $1"))
                .bind::<diesel::sql_types::Integer, _>(asset.id)
                .execute(hold.conn())
                .await
                .unwrap();
            hold.commit().await;
        };
        let open = crate::web::mcp_open_gate_e2e_test::api_open(app, &server, &user, &asset);
        let (resp, ()) = tokio::join!(open, other);
        assert_eq!(resp.status_code().as_u16(), 409, "{}", resp.text());
        assert!(resp.text().contains("settings changed"), "{}", resp.text());
        let asked = proxy.received().await;
        assert!(
            !asked
                .iter()
                .any(|m| matches!(m, Message::McpSessionOpen { .. })),
            "{asked:?}"
        );
        let live: i64 = proxy_sessions::table
            .filter(proxy_sessions::user_id.eq(user.user.id))
            .filter(proxy_sessions::status.eq_any(["connecting", "active", "pending"]))
            .count()
            .get_result(&mut conn)
            .await
            .unwrap();
        assert_eq!(live, 0);
    }
    test_db::cleanup(&mut conn).await;
}

/// The rule is changed during the open but still allows more than what the
/// caller was told: the end does not move.
#[tokio::test]
#[serial]
async fn limit_a_duration_lengthened_during_an_open_gives_no_more_time() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let user = create_test_user(&mut conn, &app.auth_service, &unique_name("ol_long")).await;
    let asset = mcp_asset(&mut conn, &["echo"]).await;
    let rule = grant(&mut conn, user.user.id, &asset, &["echo"], &[], false).await;
    let (_, visit) =
        create_test_session_with_uuid(&mut conn, user.user.id, asset.id, "mcp", "active").await;
    let opened_at = Utc::now();
    let read = opened_at + chrono::Duration::hours(1);
    diesel::update(access_rules::table.filter(access_rules::uuid.eq(rule)))
        .set(access_rules::max_session_duration.eq(7200))
        .execute(&mut conn)
        .await
        .unwrap();
    let proxy = MockProxy::spawn(None, None);
    let mut state = proxy.state(app);
    state.access_client = crate::web::mcp_handler_paths_e2e_test::access_failing(app, |_| false);
    let opened = vauban_web::services::mcp_session::open_on_proxy(
        &state,
        &user.user.uuid.to_string(),
        None,
        &asset,
        visit,
        read,
        "lengthened meanwhile",
        opened_at,
        true,
    )
    .await
    .unwrap();
    assert_eq!((opened.expires_at - opened_at).num_seconds(), 3600);
    test_db::cleanup(&mut conn).await;
}

/// The rule of an SSH session is shortened: its end follows, as before; older
/// than its rule now allows, it is cut.
#[tokio::test]
#[serial]
async fn e2e_an_ssh_session_follows_its_shortened_rule_as_before() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let user = create_test_user(&mut conn, &app.auth_service, &unique_name("ol_ssh")).await;
    let asset = crate::fixtures::create_test_ssh_asset(&mut conn, &unique_name("ol-ssh"))
        .await
        .asset;
    let rule = grant(&mut conn, user.user.id, &asset, &[], &[], false).await;
    diesel::update(access_rules::table.filter(access_rules::uuid.eq(rule)))
        .set((
            access_rules::allowed_protocols.eq(vec![Some("ssh".to_string())]),
            access_rules::max_session_duration.eq(600),
        ))
        .execute(&mut conn)
        .await
        .unwrap();
    let (id, shell) =
        create_test_session_with_uuid(&mut conn, user.user.id, asset.id, "ssh", "active").await;
    let opened = Utc::now();
    diesel::update(proxy_sessions::table.filter(proxy_sessions::id.eq(id)))
        .set((
            proxy_sessions::connected_at.eq(opened),
            proxy_sessions::expires_at.eq(opened + chrono::Duration::hours(1)),
        ))
        .execute(&mut conn)
        .await
        .unwrap();
    recheck_tick(&app.app_state, &mut FailureTracker::default()).await;
    let row = load(&mut conn, shell).await;
    assert_eq!(row.status, "active");
    let lasts = (row.expires_at.unwrap() - opened).num_seconds();
    assert!((599..=600).contains(&lasts), "{lasts}");

    diesel::update(proxy_sessions::table.filter(proxy_sessions::id.eq(id)))
        .set((
            proxy_sessions::connected_at.eq(opened - chrono::Duration::minutes(20)),
            proxy_sessions::expires_at.eq(opened + chrono::Duration::hours(1)),
        ))
        .execute(&mut conn)
        .await
        .unwrap();
    let (cut, ..) = recheck_tick(&app.app_state, &mut FailureTracker::default()).await;
    assert_eq!(cut, 1);
    let row = load(&mut conn, shell).await;
    assert_eq!(row.status, "terminated");
    test_db::cleanup(&mut conn).await;
}
