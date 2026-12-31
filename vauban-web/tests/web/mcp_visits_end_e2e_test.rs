//! E2E -- the end of an MCP visit, whatever happens around it.
//!
//! A change that closes visits closes them all even when the browser
//! leaves or the database refuses once; the end waits for nobody; one task
//! decides it; no action needs two database connections; and nothing
//! reaches a visit opened since.
use std::time::Duration;

use axum::http::header::COOKIE;
use axum_test::TestServer;
use chrono::Utc;
use diesel::{ExpressionMethods, JoinOnDsl, QueryDsl};
use diesel_async::RunQueryDsl;
use serde_json::json;
use serial_test::serial;
use shared::messages::{AuditEventType, Message};
use uuid::Uuid;
use vauban_web::AppState;
use vauban_web::models::asset::Asset;
use vauban_web::models::session::ProxySession;
use vauban_web::schema::{access_rules, assets, proxy_sessions, user_groups, vauban_groups};
use vauban_web::services::mcp_recheck::{
    decide_undecided_cuts, reap_left_over_visits, run_once, terminate_live_mcp_on_proxy_restart,
};

use crate::common::{
    AuditLog, RowHold, TestApp, build_test_router, fake_audit, fake_audit_deciding, test_db,
};
use crate::fixtures::{
    TestUser, add_user_to_vauban_group, create_admin_user, create_simple_ssh_asset,
    create_test_api_key, create_test_asset_group, create_test_session_with_uuid, create_test_user,
    create_test_vauban_group, unique_name,
};
use crate::web::mcp_failure_paths_e2e_test::dead_pool;
use crate::web::mcp_gaps_e2e_test::{MockProxy, cookie, grant, load, mcp_asset, terminates};

/// Three members of one group, each with a live visit under one rule.
pub(crate) struct Three {
    pub(crate) admin: TestUser,
    pub(crate) users: Vec<TestUser>,
    pub(crate) asset: Asset,
    pub(crate) rule: Uuid,
    pub(crate) group: Uuid,
    pub(crate) visits: Vec<(i32, Uuid)>,
}

pub(crate) async fn three_visits(app: &TestApp, tag: &str) -> Three {
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name(tag)).await;
    let asset = mcp_asset(&mut conn, &["echo"]).await;
    let mut users = Vec::new();
    for _ in 0..3 {
        users.push(create_test_user(&mut conn, &app.auth_service, &unique_name(tag)).await);
    }
    let rule = grant(&mut conn, users[0].user.id, &asset, &["echo"], &[], false).await;
    let group: Uuid = access_rules::table
        .inner_join(vauban_groups::table.on(vauban_groups::id.eq(access_rules::user_group_id)))
        .filter(access_rules::uuid.eq(rule))
        .select(vauban_groups::uuid)
        .first(&mut conn)
        .await
        .unwrap();
    let mut visits = Vec::new();
    for (i, user) in users.iter().enumerate() {
        if i > 0 {
            add_user_to_vauban_group(&mut conn, user.user.id, &group).await;
        }
        visits.push(
            create_test_session_with_uuid(&mut conn, user.user.id, asset.id, "mcp", "active").await,
        );
    }
    Three {
        admin,
        users,
        asset,
        rule,
        group,
        visits,
    }
}

pub(crate) async fn row(app: &TestApp, visit: Uuid) -> ProxySession {
    let mut conn = app.get_conn().await;
    load(&mut conn, visit).await
}

/// Wait until every visit has ended (10 s).
pub(crate) async fn all_end(app: &TestApp, visits: &[(i32, Uuid)]) {
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    for (_, visit) in visits {
        while row(app, *visit).await.status != "terminated" {
            assert!(
                std::time::Instant::now() < deadline,
                "visit {visit} is still open"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}

fn decisions(log: &AuditLog) -> Vec<serde_json::Value> {
    log.lock()
        .unwrap()
        .iter()
        .filter(|(t, _)| *t == AuditEventType::McpAccessDecision)
        .map(|(_, d)| serde_json::from_str(d).unwrap())
        .collect()
}

/// POST `path` as `who`, with `extra` form fields. The status.
pub(crate) async fn post(
    app: &TestApp,
    server: &TestServer,
    who: &TestUser,
    path: &str,
    extra: &[(&str, &str)],
) -> u16 {
    let csrf = app.generate_csrf_token();
    let mut form = vec![("csrf_token", csrf.as_str())];
    form.extend_from_slice(extra);
    server
        .post(path)
        .add_header(COOKIE, cookie(who, &csrf))
        .form(&form)
        .await
        .status_code()
        .as_u16()
}

/// The administrator deletes the rule and closes the browser while the
/// first visit is being cut: the rule is gone, so all three visits end.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn e2e_a_rule_deletion_whose_browser_leaves_still_ends_every_visit() {
    let app = TestApp::spawn().await;
    let t = three_visits(app, "ve_leave").await;
    let proxy = MockProxy::spawn(None, None);
    let server = TestServer::new(build_test_router(proxy.state(app))).unwrap();
    let mut holds = Vec::new();
    for (id, _) in &t.visits {
        holds.push(RowHold::take(app, "proxy_sessions", *id).await);
    }
    let path = format!("/assets/access/{}/delete", t.rule);
    tokio::select! {
        status = post(app, &server, &t.admin, &path, &[]) => panic!("answered {status} too soon"),
        () = holds[0].wait_for_waiter("UPDATE \"proxy_sessions\"") => {}
    }
    for hold in holds {
        hold.commit().await;
    }
    all_end(app, &t.visits).await;
    let told = terminates(&proxy.received().await);
    for (_, visit) in &t.visits {
        assert!(
            told.iter().any(|(sid, _)| *sid == visit.to_string()),
            "the proxy closes {visit}"
        );
    }
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

/// The browser leaves in the middle of an action: one on an MCP server,
/// visit or rule ends all the same; one on anything else stops there, as it
/// always did.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn e2e_only_an_action_on_mcp_outlives_its_browser() {
    use axum::{Router, body::Body, extract::Request, routing::any};
    use tokio::sync::Notify;
    use tower::ServiceExt as _;
    let app = TestApp::spawn().await;
    let t = three_visits(app, "ve_scope").await;
    let mut conn = app.get_conn().await;
    let ssh = create_simple_ssh_asset(&mut conn, "ve-scope-ssh", t.admin.user.id).await;
    let ssh_uuid: Uuid = assets::table
        .filter(assets::id.eq(ssh))
        .select(assets::uuid)
        .first(&mut conn)
        .await
        .unwrap();
    let (_, ssh_session) =
        create_test_session_with_uuid(&mut conn, t.users[0].user.id, ssh, "ssh", "active").await;
    let other = (
        create_test_vauban_group(&mut conn, "ve_scope_users").await,
        create_test_asset_group(&mut conn, "ve_scope_assets").await,
    );
    let form = |kind: &str| format!("name=mcp&asset_type={kind}");
    let api_rule = |p: &str| json!({"name": "mcp", "allowed_protocols": [p]}).to_string();
    let none = String::new;
    let actions = [
        (
            format!("/sessions/{}/terminate", t.visits[0].1),
            none(),
            true,
        ),
        (
            format!("/assets/manage/{}/edit", t.asset.uuid),
            none(),
            true,
        ),
        (format!("/assets/access/{}/delete", t.rule), none(), true),
        ("/assets/manage/new".into(), form("mcp"), true),
        ("/api/v1/access-rules".into(), api_rule("mcp"), true),
        (format!("/sessions/{ssh_session}/terminate"), none(), false),
        (format!("/assets/manage/{ssh_uuid}/edit"), none(), false),
        ("/assets/manage/new".into(), form("ssh"), false),
        ("/api/v1/access-rules".into(), api_rule("ssh"), false),
        (
            format!("/accounts/users/{}/delete", t.users[0].user.uuid),
            none(),
            false,
        ),
        // A group with an MCP rule or an MCP server, or that is given one.
        (format!("/accounts/groups/{}/delete", t.group), none(), true),
        (
            format!("/accounts/groups/{}/delete", other.0),
            none(),
            false,
        ),
        (
            format!("/accounts/groups/{}/members", t.group),
            none(),
            true,
        ),
        (
            format!("/accounts/groups/{}/members", other.0),
            none(),
            false,
        ),
        (
            format!("/assets/manage/groups/{}/delete", other.1),
            none(),
            false,
        ),
        (
            format!("/assets/manage/groups/{}/add-asset", other.1),
            format!("asset_uuids={}", t.asset.uuid),
            true,
        ),
        (
            format!("/assets/manage/groups/{}/add-asset", other.1),
            format!("asset_uuids={ssh_uuid}"),
            false,
        ),
    ];
    // Whether the group has MCP cannot be told: it is taken for one that has.
    let untold = (
        format!("/assets/manage/groups/{}/delete", other.1),
        none(),
        true,
    );
    let actions = actions.map(|action| (app.app_state.clone(), action));
    for (state, (path, body, ends)) in actions.into_iter().chain([(dead_pool(app), untold)]) {
        let (started, go, done) = (
            std::sync::Arc::new(Notify::new()),
            std::sync::Arc::new(Notify::new()),
            std::sync::Arc::new(Notify::new()),
        );
        let (s, g, d) = (started.clone(), go.clone(), done.clone());
        let expected = body.clone();
        let router = Router::new()
            .fallback(any(move |got: String| async move {
                assert_eq!(got, expected, "the body is handed on");
                s.notify_one();
                g.notified().await;
                d.notify_one();
            }))
            .layer(axum::middleware::from_fn_with_state(
                state,
                vauban_web::middleware::run_to_end::run_to_end,
            ))
            .layer(axum::middleware::from_fn(
                crate::common::as_an_administrator,
            ));
        let req = Request::post(&path).body(Body::from(body)).unwrap();
        let call = tokio::spawn(router.oneshot(req));
        started.notified().await;
        call.abort();
        assert!(call.await.unwrap_err().is_cancelled());
        go.notify_one();
        let limit = Duration::from_millis(if ends { 10_000 } else { 200 });
        let end = tokio::time::timeout(limit, done.notified()).await;
        assert_eq!(end.is_ok(), ends, "{path}");
    }
    test_db::cleanup(&mut conn).await;
}

/// The administrator disables an account and leaves while its SSH session is
/// being ended: the MCP visit of the account ends all the same, and the SSH
/// session is left where it was before, to its own check.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn e2e_an_account_disabled_whose_browser_leaves_ends_the_mcp_visit_alone() {
    let app = TestApp::spawn().await;
    let t = three_visits(app, "ve_gone").await;
    let mut conn = app.get_conn().await;
    let who = &t.users[0].user;
    let ssh = create_simple_ssh_asset(&mut conn, "ve-gone-ssh", t.admin.user.id).await;
    let (ssh_id, ssh_session) =
        create_test_session_with_uuid(&mut conn, who.id, ssh, "ssh", "active").await;
    let proxy = MockProxy::spawn(None, None);
    let server = TestServer::new(build_test_router(proxy.state(app))).unwrap();
    let mut hold = RowHold::take(app, "proxy_sessions", ssh_id).await;
    let path = format!("/accounts/users/{}", who.uuid);
    let kept = [("username", who.username.as_str()), ("email", &who.email)];
    tokio::select! {
        status = post(app, &server, &t.admin, &path, &kept) => panic!("answered {status} too soon"),
        () = hold.wait_for_waiter("UPDATE \"proxy_sessions\"") => {}
    }
    hold.commit().await;
    all_end(app, &t.visits[..1]).await;
    assert_ne!(row(app, ssh_session).await.status, "terminated");
    for (_, other) in &t.visits[1..] {
        assert_eq!(row(app, *other).await.status, "active");
    }
    test_db::cleanup(&mut conn).await;
}

/// Nobody waits any more for the cut of a visit while its row is being
/// ended: the proxy is told all the same, or the visit would stay open there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_a_cut_left_by_its_caller_still_closes_the_visit_in_the_proxy() {
    let app = TestApp::spawn().await;
    let t = three_visits(app, "ve_left").await;
    let proxy = MockProxy::spawn(None, None);
    let state = proxy.state(app);
    let (id, visit) = t.visits[0];
    let session = row(app, visit).await;
    let mut hold = RowHold::take(app, "proxy_sessions", id).await;
    tokio::select! {
        _ = vauban_web::services::session_termination::terminate_live_session(
            &state, &session, "user_terminated", Some(t.admin.user.id),
        ) => panic!("ended too soon"),
        () = hold.wait_for_waiter("UPDATE \"proxy_sessions\"") => {}
    }
    hold.commit().await;
    all_end(app, &t.visits[..1]).await;
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while row(app, visit).await.decision_id.is_none() {
        assert!(std::time::Instant::now() < deadline, "never decided");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let told = terminates(&proxy.received().await);
    assert!(told.iter().any(|(sid, _)| *sid == visit.to_string()));
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

/// The database refuses the first cut of a rule change once: that visit is
/// cut on the next try, and the same user's visit opened meanwhile, judged
/// under the new state, is left alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn battle_a_cut_tried_again_spares_a_visit_opened_since() {
    let app = TestApp::spawn().await;
    let t = three_visits(app, "ve_retry").await;
    let mut conn = app.get_conn().await;
    let proxy = MockProxy::spawn(None, None);
    let state = proxy.state(app);
    let ids: (i32, i32) = access_rules::table
        .filter(access_rules::uuid.eq(t.rule))
        .select((access_rules::user_group_id, access_rules::asset_group_id))
        .first(&mut conn)
        .await
        .unwrap();
    let cohorts = [vauban_web::services::rule_revoke::RuleCohort {
        user_group_id: ids.0,
        asset_group_id: ids.1,
    }];
    let mut hold = RowHold::take(app, "proxy_sessions", t.visits[0].0).await;
    let revoke = vauban_web::services::rule_revoke::revoke_sessions_for_rule_change(
        &state,
        "retry",
        &cohorts,
        Some(t.admin.user.id),
    );
    let refuse_once = async {
        hold.cancel_waiter("UPDATE \"proxy_sessions\"").await;
        hold
    };
    let (ended, hold) = tokio::join!(revoke, refuse_once);
    assert_eq!(ended, 2, "the refused one is not counted");
    assert_eq!(row(app, t.visits[0].1).await.status, "active");
    let (_, since) =
        create_test_session_with_uuid(&mut conn, t.users[0].user.id, t.asset.id, "mcp", "active")
            .await;
    hold.commit().await;
    all_end(app, &t.visits).await;
    assert_eq!(row(app, since).await.status, "active");
    assert_eq!(
        row(app, t.visits[0].1).await.decision_by_id,
        Some(t.admin.user.id),
        "the retry keeps the author"
    );
    test_db::cleanup(&mut conn).await;
}

/// The asset is moved to another server without its visits being told
/// (an edit racing the open): the periodic check ends the visit opened for
/// the old server, not one opened for the new.
#[tokio::test]
#[serial]
async fn attack_a_visit_never_outlives_the_server_it_was_opened_for() {
    let app = TestApp::spawn().await;
    let t = three_visits(app, "ve_server").await;
    let mut conn = app.get_conn().await;
    let note = async |conn: &mut vauban_web::db::DbConnection, visit: Uuid, asset: &Asset| {
        let meta = vauban_web::services::mcp_session::visit_metadata(
            asset,
            None,
            None,
            Default::default(),
            None,
        );
        diesel::update(proxy_sessions::table.filter(proxy_sessions::uuid.eq(visit)))
            .set(proxy_sessions::metadata.eq(meta))
            .execute(conn)
            .await
            .unwrap();
    };
    note(&mut conn, t.visits[0].1, &t.asset).await;
    let moved: Asset = diesel::update(assets::table.filter(assets::id.eq(t.asset.id)))
        .set(assets::hostname.eq(format!("{}.moved.test", unique_name("up"))))
        .get_result(&mut conn)
        .await
        .unwrap();
    note(&mut conn, t.visits[1].1, &moved).await;
    let proxy = MockProxy::spawn(None, None);
    assert_eq!(run_once(&proxy.state(app)).await, (2, 1));
    let old = row(app, t.visits[0].1).await;
    assert_eq!(old.status, "terminated");
    assert_eq!(
        old.termination_reason.as_deref(),
        Some("asset_reconfigured")
    );
    assert_eq!(row(app, t.visits[1].1).await.status, "active");
    test_db::cleanup(&mut conn).await;
}

/// The proxy says a visit ended while the database refuses the write: it
/// is written on a later try, with the proxy's reason.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn e2e_an_end_told_while_the_database_refuses_is_written_later() {
    let app = TestApp::spawn().await;
    let t = three_visits(app, "ve_told").await;
    let link = crate::web::mcp_session_control_e2e_test::Proxy::new(app);
    let (id, visit) = t.visits[0];
    let mut hold = RowHold::take(app, "proxy_sessions", id).await;
    link.peer
        .send(&Message::McpSessionStateNotify {
            session_id: visit.to_string(),
            status: "terminated".into(),
            reason: "clientinfo_drift".into(),
        })
        .unwrap();
    hold.cancel_waiter("UPDATE \"proxy_sessions\"").await;
    assert_eq!(row(app, visit).await.status, "active");
    hold.commit().await;
    all_end(app, &t.visits[..1]).await;
    assert_eq!(
        row(app, visit).await.termination_reason.as_deref(),
        Some("clientinfo_drift")
    );
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

/// An audit that answers only when the test says so.
fn waiting_audit(state: &mut AppState) -> (AuditLog, std::sync::mpsc::Sender<()>) {
    let (go, wait) = std::sync::mpsc::channel::<()>();
    let log = fake_audit_deciding(state, move |t, _| {
        if *t == AuditEventType::McpAccessDecision {
            let _ = wait.recv_timeout(Duration::from_secs(10));
        }
        true
    });
    (log, go)
}

/// The audit is slow: every visit has already ended, and the proxy is
/// told, before the first line is confirmed. The decisions follow.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_a_slow_audit_keeps_no_visit_open() {
    let app = TestApp::spawn().await;
    let t = three_visits(app, "ve_slow").await;
    let proxy = MockProxy::spawn(None, None);
    let mut state = proxy.state(app);
    let (log, go) = waiting_audit(&mut state);
    let task = tokio::spawn(async move { terminate_live_mcp_on_proxy_restart(&state).await });
    all_end(app, &t.visits).await;
    assert!(decisions(&log).is_empty(), "no answer yet");
    for (_, visit) in &t.visits {
        assert!(row(app, *visit).await.decision_id.is_none());
    }
    assert_eq!(terminates(&proxy.received().await).len(), 3);
    for _ in 0..3 {
        go.send(()).unwrap();
    }
    task.await.unwrap();
    for (_, visit) in &t.visits {
        assert!(row(app, *visit).await.decision_id.is_some());
    }
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

/// Two passes meet on the same undecided cuts while the audit is slow:
/// each cut is announced once, and no pass waits for the other.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn battle_two_passes_decide_a_cut_once() {
    let app = TestApp::spawn().await;
    let t = three_visits(app, "ve_two").await;
    let mut refusing = app.app_state.clone();
    let _refused = fake_audit(&mut refusing, false);
    terminate_live_mcp_on_proxy_restart(&refusing).await;
    let mut state = app.app_state.clone();
    let (log, go) = waiting_audit(&mut state);
    let first = {
        let state = state.clone();
        tokio::spawn(async move { decide_undecided_cuts(&state).await })
    };
    // The first pass holds a visit once its line waits for its answer: the
    // second pass, given every answer, decides the two others.
    tokio::time::timeout(Duration::from_secs(10), async {
        for _ in 0..3 {
            go.send(()).unwrap();
        }
        let (a, b) = tokio::join!(first, decide_undecided_cuts(&state));
        assert_eq!(a.unwrap() + b, 3, "each cut is decided by one pass");
    })
    .await
    .expect("the two passes wait for each other");
    let lines = decisions(&log);
    assert_eq!(lines.len(), 3, "{lines:?}");
    for (_, visit) in &t.visits {
        let decision = row(app, *visit).await.decision_id.unwrap();
        let named: Vec<_> = lines
            .iter()
            .filter(|l| l["session_id"] == visit.to_string())
            .collect();
        assert_eq!(named.len(), 1);
        assert_eq!(named[0]["decision_id"], decision);
    }
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

/// One connection left in the pool: every action that cuts visits answers
/// and cuts them. Holding one while asking for another froze all of
/// vauban-web.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn battle_no_action_that_cuts_visits_needs_two_connections() {
    let app = TestApp::spawn().await;
    for action in [
        "rule", "account", "member", "key", "asset", "tool", "group", "visit", "join",
    ] {
        let t = three_visits(app, "ve_pool").await;
        let mut conn = app.get_conn().await;
        let key = create_test_api_key(&mut conn, t.users[0].user.id, "ve key", true).await;
        diesel::update(proxy_sessions::table.filter(proxy_sessions::id.eq(t.visits[0].0)))
            .set(proxy_sessions::metadata.eq(json!({ "api_key_id": key.to_string() })))
            .execute(&mut conn)
            .await
            .unwrap();
        let proxy = MockProxy::spawn(None, None);
        let mut state = proxy.state(app);
        state.config.database.max_connections = 4;
        state.db_pool = vauban_web::db::create_pool(&state.config).await.unwrap();
        let pool = state.db_pool.clone();
        let mut held = Vec::new();
        while held.len() + 1 < pool.status().max_size {
            held.push(pool.get().await.unwrap());
        }
        let server = TestServer::new(build_test_router(state)).unwrap();
        let (first, asset) = (&t.users[0], t.asset.uuid);
        let user = first.user.uuid.to_string();
        let newcomer = t.admin.user.uuid.to_string();
        let ended = match action {
            "rule" | "asset" | "tool" => 3,
            // A new member, a group kept for its members: nothing ends.
            "join" | "group" => 0,
            _ => 1,
        };
        let (who, path, extra): (&TestUser, String, Vec<(&str, &str)>) = match action {
            "rule" => (
                &t.admin,
                format!("/assets/access/{}/delete", t.rule),
                vec![],
            ),
            "account" => (
                &t.admin,
                format!("/accounts/users/{user}"),
                vec![
                    ("username", first.user.username.as_str()),
                    ("email", first.user.email.as_str()),
                ],
            ),
            "member" => (
                &t.admin,
                format!("/accounts/groups/{}/members/{user}/remove", t.group),
                vec![],
            ),
            "key" => (first, format!("/accounts/apikeys/{key}/revoke"), vec![]),
            "asset" => (&t.admin, format!("/assets/manage/{asset}/delete"), vec![]),
            "tool" => (
                &t.admin,
                format!("/assets/manage/{asset}/disapprove-mcp-tool"),
                vec![("tool_name", "echo")],
            ),
            "group" => (
                &t.admin,
                format!("/accounts/groups/{}/delete", t.group),
                vec![],
            ),
            "join" => (
                &t.admin,
                format!("/accounts/groups/{}/members", t.group),
                vec![("user_uuid", newcomer.as_str())],
            ),
            _ => (
                &t.admin,
                format!("/sessions/{}/terminate", t.visits[0].1),
                vec![],
            ),
        };
        let status = tokio::time::timeout(
            Duration::from_secs(15),
            post(app, &server, who, &path, &extra),
        )
        .await
        .unwrap_or_else(|_| panic!("{action}: waits for a connection only it could give back"));
        assert!(matches!(status, 200 | 302 | 303), "{action}: {status}");
        all_end(app, &t.visits[..ended]).await;
        drop(held);
        test_db::cleanup(&mut conn).await;
    }
}

/// A visit that ends while the drift of its mission waits for the database:
/// the sanction applies all the same. One a check cut keeps its decision;
/// one whose time was up becomes the drift's, which can be contested.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_a_visit_ending_during_an_outage_does_not_escape_its_drift() {
    let app = TestApp::spawn().await;
    for (end, keeps) in [("access_revoked", true), ("session_expired", false)] {
        ended_during_the_drift(app, end, keeps).await;
    }
}

async fn ended_during_the_drift(app: &TestApp, end: &str, keeps: bool) {
    let t = three_visits(app, "ve_drift").await;
    let mut state = app.app_state.clone();
    let log = fake_audit(&mut state, true);
    let (id, visit) = t.visits[0];
    let subject = &t.users[0].user;
    let mut hold = RowHold::take(app, "proxy_sessions", id).await;
    let sid = visit.to_string();
    let user = subject.uuid.to_string();
    let drift = vauban_web::services::mcp_drift::apply_mandate_drift(
        &state, &sid, "echo", "binding", "M-out", &user,
    );
    let ends = async {
        hold.wait_for_waiter("UPDATE proxy_sessions SET metadata")
            .await;
        diesel::update(proxy_sessions::table.filter(proxy_sessions::id.eq(id)))
            .set((
                proxy_sessions::status.eq("terminated"),
                proxy_sessions::disconnected_at.eq(Utc::now()),
                proxy_sessions::termination_reason.eq(end),
                proxy_sessions::decision_actor.eq("system:mcp_recheck"),
                proxy_sessions::decision_id.eq("D-first"),
            ))
            .execute(hold.conn())
            .await
            .unwrap();
        hold.commit().await;
    };
    let (applied, ()) = tokio::join!(drift, ends);
    applied.unwrap();
    let mut conn = app.get_conn().await;
    let member: i64 = user_groups::table
        .filter(user_groups::user_id.eq(subject.id))
        .count()
        .get_result(&mut conn)
        .await
        .unwrap();
    assert_eq!(member, 0, "the group is taken away");
    assert!(
        log.lock()
            .unwrap()
            .iter()
            .any(|(t, _)| *t == AuditEventType::GroupMemberRemoved)
    );
    let row = row(app, visit).await;
    let reason = if keeps { end } else { "mandate_drift" };
    assert_eq!(row.termination_reason.as_deref(), Some(reason));
    assert!(row.decision_id.is_some(), "{end}");
    assert_eq!(row.decision_id.as_deref() == Some("D-first"), keeps);
    if !keeps {
        let taken = row.decision_source_group_ids;
        assert_eq!(taken.unwrap().as_array().unwrap().len(), 1);
    }
    test_db::cleanup(&mut conn).await;
}

/// MCP was turned off after a crash: no proxy will ever say that it
/// started, and the visits left open are ended all the same. While MCP is
/// on, or without the audit log, this pass does nothing.
#[tokio::test]
#[serial]
async fn e2e_visits_left_open_end_when_mcp_was_turned_off() {
    use vauban_web::services::mcp_drift::META_DRIFT_SANCTIONED;
    use vauban_web::services::mcp_recheck::settle_when_off;
    let app = TestApp::spawn().await;
    let t = three_visits(app, "ve_off").await;
    let mut conn = app.get_conn().await;
    let mut state = app.app_state.clone();
    state.proxy_mcp = None;
    state.config.mcp.enabled = false;
    state.audit_client = None;
    assert!(settle_when_off(&state).is_none(), "no audit log");
    let _log = fake_audit(&mut state, true);
    state.config.mcp.enabled = true;
    assert!(settle_when_off(&state).is_none(), "MCP is on");
    assert_eq!(row(app, t.visits[0].1).await.status, "active");

    state.config.mcp.enabled = false;
    // The audit refuses every decision of the first look: no background check
    // runs while MCP is off, and the pass itself comes back to them.
    let refused = std::sync::atomic::AtomicUsize::new(0);
    let t_len = t.visits.len();
    let _log = fake_audit_deciding(&mut state, move |kind, _| {
        *kind != shared::messages::AuditEventType::McpAccessDecision
            || refused.fetch_add(1, std::sync::atomic::Ordering::SeqCst) >= t_len
    });
    settle_when_off(&state).expect("a pass").await.unwrap();
    for (i, (_, visit)) in t.visits.iter().enumerate() {
        let ended = row(app, *visit).await;
        assert_eq!(ended.status, "terminated", "visit {i}");
        let reason = ended.termination_reason.as_deref();
        assert_eq!(reason, Some("mcp_proxy_restart"), "visit {i}");
        assert!(ended.decision_id.is_some(), "visit {i}");
    }

    // A visit whose sanction was cut halfway ends for its drift.
    let user = t.users[0].user.id;
    let (id, drifted) =
        create_test_session_with_uuid(&mut conn, user, t.asset.id, "mcp", "active").await;
    diesel::update(proxy_sessions::table.filter(proxy_sessions::id.eq(id)))
        .set(proxy_sessions::metadata.eq(json!({ META_DRIFT_SANCTIONED: {
            "run": Uuid::new_v4(), "tool": "echo", "reason": "binding",
            "mandate_id": "M-left", "groups": [], "iam": "suspend_group",
        }})))
        .execute(&mut conn)
        .await
        .unwrap();
    settle_when_off(&state).expect("a pass").await.unwrap();
    let ended = row(app, drifted).await;
    assert_eq!(ended.status, "terminated");
    assert_eq!(ended.termination_reason.as_deref(), Some("mandate_drift"));
    let main = include_str!("../../src/main.rs");
    assert_eq!(
        main.matches("mcp_recheck::settle_when_off(&app_state)")
            .count(),
        1
    );
    test_db::cleanup(&mut conn).await;
}

/// The visits of the proxy's earlier life end; one opened since does not.
#[tokio::test]
#[serial]
async fn e2e_a_start_spares_the_visit_it_just_opened() {
    let app = TestApp::spawn().await;
    let t = three_visits(app, "ve_boot").await;
    let mut conn = app.get_conn().await;
    let since = Utc::now() - chrono::Duration::seconds(30);
    for (i, (id, _)) in t.visits.iter().enumerate() {
        let at = [
            Some(since - chrono::Duration::seconds(1)),
            None,
            Some(since + chrono::Duration::seconds(1)),
        ][i];
        diesel::update(proxy_sessions::table.filter(proxy_sessions::id.eq(id)))
            .set(proxy_sessions::connected_at.eq(at))
            .execute(&mut conn)
            .await
            .unwrap();
    }
    let proxy = MockProxy::spawn(None, None);
    reap_left_over_visits(&proxy.state(app), since).await;
    for (i, want) in ["terminated", "terminated", "active"].iter().enumerate() {
        assert_eq!(row(app, t.visits[i].1).await.status, *want, "visit {i}");
    }
    let sent = proxy.received().await;
    assert!(!sent.iter().any(
        |m| matches!(m, Message::McpSessionTerminate { session_id, .. }
                if *session_id == t.visits[2].1.to_string())
    ));
    test_db::cleanup(&mut conn).await;
}

/// The periodic check ends the visit of a disabled account first, and
/// names nobody. The administrator who disabled it is noted all the same,
/// and cannot judge the contestation.
#[tokio::test]
#[serial]
async fn attack_who_disables_an_account_never_judges_the_cut_the_check_made() {
    use vauban_web::services::access_contestation as svc;
    let app = TestApp::spawn().await;
    let t = three_visits(app, "ve_judge").await;
    let mut state = app.app_state.clone();
    let _log = fake_audit(&mut state, true);
    let (_, visit) = t.visits[0];
    let subject = &t.users[0].user;
    vauban_web::services::mcp_recheck::reap_left_over_visits(&state, Utc::now()).await;
    let cut = row(app, visit).await;
    assert!(cut.decision_id.is_some() && cut.decision_by_id.is_none());

    let server = TestServer::new(build_test_router(state.clone())).unwrap();
    let status = post(
        app,
        &server,
        &t.admin,
        &format!("/accounts/users/{}", subject.uuid),
        &[("username", &subject.username), ("email", &subject.email)],
    )
    .await;
    assert!(matches!(status, 200 | 302 | 303), "{status}");

    let session = svc::load_session_by_uuid(&state, visit).await.unwrap();
    let opened = svc::open_contestation(&state, &session, subject.id, "I needed it")
        .await
        .unwrap();
    let refused = svc::claim_contestation(&state, opened.uuid, t.admin.user.id)
        .await
        .unwrap_err()
        .to_string();
    assert!(refused.contains("a decision you made"), "{refused}");
    let mut conn = app.get_conn().await;
    let other = create_admin_user(&mut conn, &app.auth_service, &unique_name("ve_other")).await;
    svc::claim_contestation(&state, opened.uuid, other.user.id)
        .await
        .expect("somebody who did not close the account");
    test_db::cleanup(&mut conn).await;
}

/// The page of a visit and the page of its recording, opened with one
/// connection left: they answer. Each held one while its menu asked for
/// another.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn battle_the_page_of_a_visit_needs_one_connection() {
    let app = TestApp::spawn().await;
    let t = three_visits(app, "ve_page").await;
    let mut conn = app.get_conn().await;
    diesel::update(proxy_sessions::table.filter(proxy_sessions::id.eq(t.visits[0].0)))
        .set((
            proxy_sessions::status.eq("terminated"),
            proxy_sessions::is_recorded.eq(true),
            proxy_sessions::recording_path.eq("mcp/none"),
        ))
        .execute(&mut conn)
        .await
        .unwrap();
    let mut state = app.app_state.clone();
    state.config.database.max_connections = 4;
    state.db_pool = vauban_web::db::create_pool(&state.config).await.unwrap();
    let pool = state.db_pool.clone();
    let mut held = Vec::new();
    while held.len() + 1 < pool.status().max_size {
        held.push(pool.get().await.unwrap());
    }
    let server = TestServer::new(build_test_router(state)).unwrap();
    let visit = t.visits[0].1;
    for path in [
        format!("/sessions/{visit}"),
        format!("/sessions/recordings/{visit}"),
    ] {
        let csrf = app.generate_csrf_token();
        let page = server
            .get(&path)
            .add_header(COOKIE, cookie(&t.admin, &csrf));
        let answer = tokio::time::timeout(Duration::from_secs(10), async { page.await })
            .await
            .unwrap_or_else(|_| panic!("{path} waits for a connection only it could give back"));
        assert_eq!(answer.status_code().as_u16(), 200, "{path}");
    }
    drop(held);
    test_db::cleanup(&mut conn).await;
}

/// Attack: the rule is changed, then the database loses the list of the
/// visits it covers. The change is said made, by the page as by the API, and
/// the visits end as soon as the database answers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_visits_the_database_could_not_list_still_end_with_their_rule() {
    let app = TestApp::spawn().await;
    for api in [true, false] {
        let t = three_visits(app, "ve_list").await;
        let mut conn = app.get_conn().await;
        // Opened after the change, under the new rules, before the list
        // could be read.
        let after = create_test_session_with_uuid(
            &mut conn,
            t.users[0].user.id,
            t.asset.id,
            "mcp",
            "active",
        )
        .await;
        diesel::update(proxy_sessions::table.filter(proxy_sessions::id.eq(after.0)))
            .set(proxy_sessions::created_at.eq(chrono::Utc::now() + chrono::Duration::minutes(1)))
            .execute(&mut conn)
            .await
            .unwrap();
        let proxy = MockProxy::spawn(None, None);
        let server = TestServer::new(build_test_router(proxy.state(app))).unwrap();
        let mut hold = crate::common::RowHold::lock_table(app, "proxy_sessions").await;
        let change = async {
            if api {
                let r = server
                    .delete(&format!("/api/v1/access-rules/{}", t.rule))
                    .add_header(
                        axum::http::header::AUTHORIZATION,
                        app.api_key_header(&t.admin.api_key),
                    )
                    .await;
                r.status_code().as_u16()
            } else {
                post(
                    app,
                    &server,
                    &t.admin,
                    &format!("/sessions/mcp/access/{}/delete", t.rule),
                    &[],
                )
                .await
            }
        };
        let lose = async {
            hold.cancel_waiter("SELECT").await;
            hold
        };
        let (status, hold) = tokio::join!(change, lose);
        assert_eq!(status, if api { 200 } else { 303 }, "api: {api}");
        let left: i64 = access_rules::table
            .filter(access_rules::uuid.eq(t.rule))
            .filter(access_rules::is_active.eq(true))
            .count()
            .get_result(&mut conn)
            .await
            .unwrap();
        assert_eq!(left, 0, "the rule is gone");
        hold.commit().await;
        all_end(app, &t.visits).await;
        assert_eq!(row(app, after.1).await.status, "active", "opened since");
        test_db::cleanup(&mut conn).await;
    }
}
