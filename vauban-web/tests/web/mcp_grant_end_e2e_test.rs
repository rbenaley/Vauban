//! E2E -- the end of an access grant and the MCP visits it opened: a
//! revocation or a shorter duration reaches them, and them only, even when
//! an answer is lost on the way.
use axum::http::header::AUTHORIZATION;
use axum_test::TestServer;
use chrono::{DateTime, Duration, Utc};
use diesel::{ExpressionMethods, JoinOnDsl, QueryDsl};
use diesel_async::RunQueryDsl;
use serde_json::json;
use serial_test::serial;
use shared::messages::{AccessRequest, Message};
use uuid::Uuid;
use vauban_web::db::DbConnection;
use vauban_web::models::asset::Asset;
use vauban_web::schema::{access_rules, api_keys, proxy_sessions, users, vauban_groups};
use vauban_web::services::mcp_control::apply_in_turn;
use vauban_web::services::mcp_notice_order::Turn;
use vauban_web::services::mcp_recheck::{notify_policy_changed, run_once};
use vauban_web::services::mcp_session::NotedGrant;
use vauban_web::services::policy_recheck::{FailureTracker, recheck_tick};

use crate::common::{TestApp, build_test_router, fake_audit_deciding, flash_of, test_db};
use crate::fixtures::{
    TestUser, create_admin_user, create_approved_session, create_test_session_with_uuid,
    create_test_user, unique_name,
};
use crate::web::mcp_gaps_e2e_test::{MockProxy, grant, load, mcp_asset};
use crate::web::mcp_handler_paths_e2e_test::access_losing;
use crate::web::mcp_lost_answer_e2e_test::{Lost, Relay};
use crate::web::mcp_rule_audit_e2e_test::post;

/// A user, an MCP server behind an approval, and the grant of two hours.
struct Scene {
    admin: TestUser,
    user: TestUser,
    asset: Asset,
    grant: Uuid,
}

async fn scene(app: &TestApp, conn: &mut DbConnection) -> Scene {
    test_db::cleanup(conn).await;
    let admin = create_admin_user(conn, &app.auth_service, &unique_name("ge_admin")).await;
    let user = create_test_user(conn, &app.auth_service, &unique_name("ge_user")).await;
    let asset = mcp_asset(conn, &["echo"]).await;
    let rule = grant(conn, user.user.id, &asset, &["echo"], &[], false).await;
    diesel::update(access_rules::table.filter(access_rules::uuid.eq(rule)))
        .set(access_rules::require_approval.eq(true))
        .execute(conn)
        .await
        .unwrap();
    let grant = create_approved_session(conn, user.user.id, asset.id, Some(7200)).await;
    diesel::update(proxy_sessions::table.filter(proxy_sessions::uuid.eq(grant)))
        .set(proxy_sessions::session_type.eq("mcp"))
        .execute(conn)
        .await
        .unwrap();
    Scene {
        admin,
        user,
        asset,
        grant,
    }
}

/// An open visit of two hours, opened under `noted`.
async fn visit(conn: &mut DbConnection, s: &Scene, noted: Option<Uuid>) -> Uuid {
    let (id, uuid) =
        create_test_session_with_uuid(conn, s.user.user.id, s.asset.id, "mcp", "active").await;
    let mut metadata = json!({"mcp_rule_asks": {"mfa": false, "approval": true}});
    if let Some(uuid) = noted {
        metadata["mcp_grant"] = json!(NotedGrant {
            uuid,
            secs: Some(7200)
        });
    }
    diesel::update(proxy_sessions::table.filter(proxy_sessions::id.eq(id)))
        .set((
            proxy_sessions::metadata.eq(metadata),
            proxy_sessions::expires_at.eq(Utc::now() + Duration::hours(2)),
        ))
        .execute(conn)
        .await
        .unwrap();
    uuid
}

async fn state_of(conn: &mut DbConnection, visit: Uuid) -> (String, Option<String>) {
    let row = load(conn, visit).await;
    (row.status, row.termination_reason)
}

fn revoked() -> (String, Option<String>) {
    ("terminated".into(), Some("access_revoked".into()))
}

/// The ends the proxy was told, by visit.
async fn ends_told(proxy: &MockProxy) -> Vec<(String, String)> {
    let all = proxy.received().await;
    all.into_iter()
        .filter_map(|m| match m {
            Message::McpSessionUpdate {
                session_id,
                expires_at: Some(end),
                ..
            } => Some((session_id, end)),
            _ => None,
        })
        .collect()
}

fn on_wire(end: DateTime<Utc>) -> String {
    end.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

/// Attack: vauban-access revokes the grant and its answer is lost. The visits
/// it opened end all the same, one opened under another grant goes on; and a
/// second click, refused since nothing is left to revoke, ends what is open.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_a_revocation_whose_answer_is_lost_ends_its_visits() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let s = scene(app, &mut conn).await;
    let own = visit(&mut conn, &s, Some(s.grant)).await;
    let before_it_was_noted = visit(&mut conn, &s, None).await;
    let other = visit(&mut conn, &s, Some(Uuid::new_v4())).await;
    let proxy = MockProxy::spawn(None, None);
    let path = format!("/sessions/approvals/{}/revoke", s.grant);
    let form = [("reason", "contract ended")];

    let mut state = proxy.state(app);
    state.access_client = access_losing(
        app,
        |r| matches!(r, AccessRequest::RecordApprovalDecision { .. }),
        |_| false,
    );
    let server = TestServer::new(build_test_router(state)).unwrap();
    let said = flash_of(&post(app, &server, &s.admin, &path, &form).await);
    assert!(!said.contains("live sessions terminated"), "{said}");
    assert_eq!(load(&mut conn, s.grant).await.status, "revoked");
    assert_eq!(state_of(&mut conn, own).await, revoked());
    assert_eq!(state_of(&mut conn, before_it_was_noted).await, revoked());
    assert_eq!(state_of(&mut conn, other).await, ("active".into(), None));

    let late = visit(&mut conn, &s, Some(s.grant)).await;
    let server = TestServer::new(build_test_router(proxy.state(app))).unwrap();
    post(app, &server, &s.admin, &path, &form).await;
    assert_eq!(state_of(&mut conn, late).await, revoked());
    assert_eq!(state_of(&mut conn, other).await, ("active".into(), None));
    test_db::cleanup(&mut conn).await;
}

/// The recheck looks at the grant a visit was opened under: revoked, the
/// visit ends; shortened, its end is brought forward and the proxy is told;
/// not readable, nothing says that the visit may go on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_a_visit_whose_grant_changed_unseen_is_caught_by_the_recheck() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let s = scene(app, &mut conn).await;
    let own = visit(&mut conn, &s, Some(s.grant)).await;
    let proxy = MockProxy::spawn(None, None);
    run_once(&proxy.state(app)).await;
    assert_eq!(state_of(&mut conn, own).await, ("active".into(), None));
    assert!(ends_told(&proxy).await.is_empty(), "the grant holds");
    diesel::update(proxy_sessions::table.filter(proxy_sessions::uuid.eq(s.grant)))
        .set((
            proxy_sessions::status.eq("revoked"),
            proxy_sessions::revoked_at.eq(Utc::now()),
        ))
        .execute(&mut conn)
        .await
        .unwrap();
    run_once(&proxy.state(app)).await;
    assert_eq!(state_of(&mut conn, own).await, revoked());

    let s = scene(app, &mut conn).await;
    let own = visit(&mut conn, &s, Some(s.grant)).await;
    let other = visit(&mut conn, &s, Some(Uuid::new_v4())).await;
    let kept = load(&mut conn, other).await.expires_at;
    diesel::update(proxy_sessions::table.filter(proxy_sessions::uuid.eq(s.grant)))
        .set((
            proxy_sessions::max_session_duration.eq(600),
            proxy_sessions::expires_at.eq(Utc::now() + Duration::seconds(600)),
        ))
        .execute(&mut conn)
        .await
        .unwrap();
    let proxy = MockProxy::spawn(None, None);
    run_once(&proxy.state(app)).await;
    let end = load(&mut conn, s.grant).await.expires_at.unwrap();
    assert_eq!(load(&mut conn, own).await.expires_at, Some(end));
    assert_eq!(load(&mut conn, other).await.expires_at, kept);
    assert_eq!(ends_told(&proxy).await, [(own.to_string(), on_wire(end))]);
    // The row is right, but the proxy may have missed it: it is told again.
    let proxy = MockProxy::spawn(None, None);
    run_once(&proxy.state(app)).await;
    assert_eq!(ends_told(&proxy).await, [(own.to_string(), on_wire(end))]);

    let s = scene(app, &mut conn).await;
    let own = visit(&mut conn, &s, Some(s.grant)).await;
    let mut state = MockProxy::spawn(None, None).state(app);
    let needle =
        "SELECT \"proxy_sessions\".\"status\", \"proxy_sessions\".\"max_session_duration\"";
    let relay = Relay::before(&mut state, needle, Lost::Statement).await;
    run_once(&state).await;
    relay.assert_lost("the grant is read");
    let (status, why) = state_of(&mut conn, own).await;
    assert_eq!(status, "terminated", "{why:?}");
    test_db::cleanup(&mut conn).await;
}

/// The page shortens a grant: the visits it opened, and those opened before
/// a grant was noted, end with it, and the proxy is told at once. A visit of
/// another grant keeps its end.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn gwt_a_grant_shortened_on_its_page_shortens_its_visits_in_the_proxy() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let s = scene(app, &mut conn).await;
    let own = visit(&mut conn, &s, Some(s.grant)).await;
    let before_it_was_noted = visit(&mut conn, &s, None).await;
    let other = visit(&mut conn, &s, Some(Uuid::new_v4())).await;
    let kept = load(&mut conn, other).await.expires_at;
    let proxy = MockProxy::spawn(None, None);
    let server = TestServer::new(build_test_router(proxy.state(app))).unwrap();
    let path = format!("/sessions/approvals/{}/duration", s.grant);
    let form = [("duration_value", "30"), ("duration_unit", "minutes")];
    let said = flash_of(&post(app, &server, &s.admin, &path, &form).await);
    assert!(said.contains("duration updated"), "{said}");
    let end = load(&mut conn, s.grant).await.expires_at.unwrap();
    let mut told = ends_told(&proxy).await;
    told.sort();
    let mut wanted = [
        (own.to_string(), on_wire(end)),
        (before_it_was_noted.to_string(), on_wire(end)),
    ];
    wanted.sort();
    assert_eq!(told, wanted);
    for visit in [own, before_it_was_noted] {
        assert_eq!(load(&mut conn, visit).await.expires_at, Some(end));
    }
    assert_eq!(load(&mut conn, other).await.expires_at, kept);
    test_db::cleanup(&mut conn).await;
}

/// A shorter duration vauban-access refuses changes no visit; one it accepts
/// is kept on the row even when the proxy cannot be told.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn e2e_a_shorter_grant_is_kept_without_the_proxy_and_never_when_refused() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    for refused in [true, false] {
        let s = scene(app, &mut conn).await;
        let own = visit(&mut conn, &s, Some(s.grant)).await;
        let before = load(&mut conn, own).await.expires_at;
        let proxy = MockProxy::spawn(None, None);
        let mut state = proxy.state(app);
        if refused {
            state.access_client = access_losing(
                app,
                |_| false,
                |r| matches!(r, AccessRequest::RecordApprovalDecision { .. }),
            );
        } else {
            state.proxy_mcp = Some(crate::web::mcp_recheck_paths_e2e_test::dead_proxy());
        }
        let server = TestServer::new(build_test_router(state)).unwrap();
        let path = format!("/sessions/approvals/{}/duration", s.grant);
        let form = [("duration_value", "30"), ("duration_unit", "minutes")];
        let said = flash_of(&post(app, &server, &s.admin, &path, &form).await);
        assert_eq!(said.contains("duration updated"), !refused, "{said}");
        let after = load(&mut conn, own).await.expires_at;
        assert!(ends_told(&proxy).await.is_empty());
        if refused {
            assert_eq!(after, before);
        } else {
            assert_eq!(after, load(&mut conn, s.grant).await.expires_at);
        }
    }
    test_db::cleanup(&mut conn).await;
}

/// The grant is shortened between the moment the open read it and the
/// ticket: the visit gets the shorter end, and never one later than its row.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn limit_a_grant_shortened_during_an_open_is_respected() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    // The row was written with two hours; or a shorter end reached it already.
    for (row_secs, expected) in [(7200, 600), (300, 300)] {
        let s = scene(app, &mut conn).await;
        let own = visit(&mut conn, &s, Some(s.grant)).await;
        let opened_at = Utc::now();
        let read = opened_at + Duration::hours(2);
        diesel::update(proxy_sessions::table.filter(proxy_sessions::uuid.eq(own)))
            .set(proxy_sessions::expires_at.eq(opened_at + Duration::seconds(row_secs)))
            .execute(&mut conn)
            .await
            .unwrap();
        diesel::update(proxy_sessions::table.filter(proxy_sessions::uuid.eq(s.grant)))
            .set(proxy_sessions::max_session_duration.eq(600))
            .execute(&mut conn)
            .await
            .unwrap();
        let proxy = MockProxy::spawn(None, None);
        let mut state = proxy.state(app);
        state.access_client = access_losing(app, |_| false, |_| false);
        let opened = vauban_web::services::mcp_session::open_on_proxy(
            &state,
            &s.user.user.uuid.to_string(),
            None,
            &s.asset,
            own,
            read,
            "shortened meanwhile",
            opened_at,
            true,
        )
        .await
        .unwrap();
        let given = |end: DateTime<Utc>| ((end - opened_at).num_milliseconds() + 500) / 1000;
        assert_eq!(given(opened.expires_at), expected);
        let row = load(&mut conn, own).await.expires_at.unwrap();
        assert_eq!(given(row), expected);
        let told = proxy.received().await.into_iter().find_map(|m| match m {
            Message::McpSessionOpen { expires_at, .. } => Some(expires_at),
            _ => None,
        });
        assert_eq!(told, Some(on_wire(opened.expires_at)));
    }
    test_db::cleanup(&mut conn).await;
}

/// Attack: a leaked key asks for a visit and is revoked before the row of
/// the visit is written, so the revocation found nothing to end. The visit
/// never opens, and the proxy is not asked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_a_key_revoked_while_its_visit_opens_opens_none() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    for revoked in [false, true] {
        let s = scene(app, &mut conn).await;
        let own = visit(&mut conn, &s, Some(s.grant)).await;
        let key: Uuid = diesel::update(api_keys::table)
            .filter(api_keys::user_id.eq(s.user.user.id))
            .set(api_keys::is_active.eq(!revoked))
            .returning(api_keys::uuid)
            .get_result(&mut conn)
            .await
            .unwrap();
        let proxy = MockProxy::spawn(None, None);
        let mut state = proxy.state(app);
        state.access_client = access_losing(app, |_| false, |_| false);
        let opened = vauban_web::services::mcp_session::open_on_proxy(
            &state,
            &s.user.user.uuid.to_string(),
            Some(&key.to_string()),
            &s.asset,
            own,
            Utc::now() + Duration::hours(1),
            "a key that leaked",
            Utc::now(),
            true,
        )
        .await;
        assert_eq!(opened.is_ok(), !revoked, "{:?}", opened.err());
        let asked = proxy.received().await;
        let asked = asked
            .iter()
            .any(|m| matches!(m, Message::McpSessionOpen { .. }));
        assert_eq!(asked, !revoked);
    }
    test_db::cleanup(&mut conn).await;
}

/// Attack: the background pass cut a visit and the audit takes its time to
/// write it down. An administrator's change meanwhile waits for nothing: the
/// visits it closes end at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_a_slow_audit_never_delays_the_cuts_of_a_change() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let s = scene(app, &mut conn).await;
    let over = visit(&mut conn, &s, None).await;
    diesel::update(proxy_sessions::table.filter(proxy_sessions::uuid.eq(over)))
        .set(proxy_sessions::expires_at.eq(Utc::now() - Duration::seconds(5)))
        .execute(&mut conn)
        .await
        .unwrap();
    let proxy = MockProxy::spawn(None, None);
    let mut state = proxy.state(app);
    let (asked, mut waits) = tokio::sync::mpsc::unbounded_channel();
    let (go, held) = std::sync::mpsc::channel::<()>();
    let _log = fake_audit_deciding(&mut state, move |_, _| {
        let _ = asked.send(());
        // Slow until the test is over.
        let _ = held.recv();
        true
    });
    let tick = {
        let state = state.clone();
        tokio::spawn(async move { recheck_tick(&state, &mut FailureTracker::default()).await })
    };
    waits.recv().await.unwrap();
    assert_eq!(state_of(&mut conn, over).await.0, "terminated");

    let next = visit(&mut conn, &s, None).await;
    diesel::update(users::table.filter(users::id.eq(s.user.user.id)))
        .set(users::is_active.eq(false))
        .execute(&mut conn)
        .await
        .unwrap();
    let change = {
        let state = state.clone();
        tokio::spawn(async move { notify_policy_changed(&state, None).await })
    };
    let limit = std::time::Instant::now() + std::time::Duration::from_secs(3);
    while state_of(&mut conn, next).await.0 != "terminated" {
        assert!(
            std::time::Instant::now() < limit,
            "it waits for the audit of another visit"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(!tick.is_finished(), "the audit still holds the first one");
    drop(go);
    tick.await.unwrap();
    change.await.unwrap();
    test_db::cleanup(&mut conn).await;
}

/// The proxy paused a visit and resumed it; the pause is written last. The
/// row says what the proxy said last, and an end holds over both.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn battle_a_pause_written_late_never_covers_its_resume() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let s = scene(app, &mut conn).await;
    let own = visit(&mut conn, &s, None).await;
    let id = own.to_string();
    let state = &app.app_state;
    let (pause, resume) = (Turn::take(&id), Turn::take(&id));
    apply_in_turn(state, resume, &id, "active", "")
        .await
        .unwrap();
    apply_in_turn(state, pause, &id, "suspended", "envelope")
        .await
        .unwrap();
    assert_eq!(state_of(&mut conn, own).await.0, "active");
    apply_in_turn(state, Turn::take(&id), &id, "suspended", "envelope")
        .await
        .unwrap();
    assert_eq!(state_of(&mut conn, own).await.0, "suspended");
    let (end, late) = (Turn::take(&id), Turn::take(&id));
    apply_in_turn(state, late, &id, "active", "").await.unwrap();
    apply_in_turn(state, end, &id, "terminated", "session_expired")
        .await
        .unwrap();
    assert_eq!(state_of(&mut conn, own).await.0, "terminated");
    test_db::cleanup(&mut conn).await;
    // The place is taken where the notices are read, not in their tasks.
    let pump = include_str!("../../src/ipc/proxy_mcp.rs");
    let (_, notice) = pump.split_once("\"MCP session state notify\"").unwrap();
    assert!(notice.find("Turn::take(").unwrap() < notice.find("tokio::spawn(").unwrap());
}

/// Attack: an MCP rule is edited, its visits keep every right they had, and
/// the answer is lost. They end as when it is answered, told why.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_a_rule_edit_whose_answer_is_lost_ends_the_visits_it_covers() {
    let app = TestApp::spawn().await;
    let t = crate::web::mcp_visits_end_e2e_test::three_visits(app, "ge_edit_lost").await;
    let mut state = MockProxy::spawn(None, None).state(app);
    let _log = crate::common::fake_audit(&mut state, true);
    state.access_client = access_losing(
        app,
        |r| matches!(r, AccessRequest::UpdateAccessRule { .. }),
        |_| false,
    );
    let server = TestServer::new(build_test_router(state)).unwrap();
    let answer = server
        .put(&format!("/api/v1/access-rules/{}", t.rule))
        .json(&json!({ "priority": 7 }))
        .add_header(AUTHORIZATION, app.api_key_header(&t.admin.api_key))
        .await;
    assert!(!answer.status_code().is_success(), "{}", answer.text());
    let mut conn = app.get_conn().await;
    for (_, visit) in &t.visits {
        let (status, why) = state_of(&mut conn, *visit).await;
        assert_eq!(status, "terminated");
        let why = why.unwrap();
        assert!(why.contains("the access rule"), "{why}");
    }
    test_db::cleanup(&mut conn).await;
}

/// Limit: the grant is shortened while the proxy opens the visit, which it
/// did not know when it was told. The ticket carries the end of the row, and
/// the proxy is told again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn limit_an_end_brought_forward_while_the_proxy_opens_reaches_it() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let s = scene(app, &mut conn).await;
    let own = visit(&mut conn, &s, Some(s.grant)).await;
    let (proxy, mut opening, go) = MockProxy::spawn_held();
    let mut state = proxy.state(app);
    state.access_client = access_losing(app, |_| false, |_| false);
    let end = DateTime::from_timestamp(Utc::now().timestamp() + 600, 0).unwrap();
    let user = s.user.user.uuid.to_string();
    let open = vauban_web::services::mcp_session::open_on_proxy(
        &state,
        &user,
        None,
        &s.asset,
        own,
        Utc::now() + Duration::hours(2),
        "shortened while it opens",
        Utc::now(),
        true,
    );
    let shorten = async {
        opening.recv().await.unwrap();
        diesel::update(proxy_sessions::table.filter(proxy_sessions::uuid.eq(own)))
            .set(proxy_sessions::expires_at.eq(end))
            .execute(&mut conn)
            .await
            .unwrap();
        go.send(()).unwrap();
    };
    let (opened, ()) = tokio::join!(open, shorten);
    assert_eq!(opened.unwrap().expires_at, end);
    assert_eq!(ends_told(&proxy).await, [(own.to_string(), on_wire(end))]);
    test_db::cleanup(&mut conn).await;
}

/// Attack: vauban-access changes the members of a group and its answer is
/// lost. The visits follow at once: a removal ends those of the member, and
/// they keep the group for an overturn; a join takes the tools its rules do
/// not give. A removal that was not made ends nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_a_group_change_whose_answer_is_lost_reaches_the_visits() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    for made in [false, true] {
        let t = crate::web::mcp_visits_end_e2e_test::three_visits(app, "ge_member").await;
        let mut state = MockProxy::spawn(None, None).state(app);
        let is_removal = |r: &AccessRequest| matches!(r, AccessRequest::RemoveGroupMember { .. });
        state.access_client = access_losing(
            app,
            move |r| made && is_removal(r),
            move |r| !made && is_removal(r),
        );
        let server = TestServer::new(build_test_router(state)).unwrap();
        let member = t.users[0].user.uuid;
        let path = format!("/accounts/groups/{}/members/{member}/remove", t.group);
        let said = flash_of(&post(app, &server, &t.admin, &path, &[]).await);
        assert!(said.contains("Failed to remove member"), "{said}");
        let cut = load(&mut conn, t.visits[0].1).await;
        assert_eq!(
            cut.status == "terminated",
            made,
            "{:?}",
            cut.termination_reason
        );
        if made {
            assert!(cut.decision_source_group_id.is_some(), "for an overturn");
        }
        assert_eq!(load(&mut conn, t.visits[1].1).await.status, "active");
    }

    let t = crate::web::mcp_visits_end_e2e_test::three_visits(app, "ge_join").await;
    let narrow = grant(&mut conn, t.admin.user.id, &t.asset, &[], &[], false).await;
    let group: Uuid = access_rules::table
        .inner_join(vauban_groups::table.on(vauban_groups::id.eq(access_rules::user_group_id)))
        .filter(access_rules::uuid.eq(narrow))
        .select(vauban_groups::uuid)
        .first(&mut conn)
        .await
        .unwrap();
    let mut state = MockProxy::spawn(None, None).state(app);
    let _log = crate::common::fake_audit(&mut state, true);
    state.access_client = access_losing(
        app,
        |r| matches!(r, AccessRequest::AddGroupMember { .. }),
        |_| false,
    );
    let server = TestServer::new(build_test_router(state)).unwrap();
    let path = format!("/accounts/groups/{group}/members");
    let member = t.users[0].user.uuid.to_string();
    let form = [("user_uuid", member.as_str())];
    let said = flash_of(&post(app, &server, &t.admin, &path, &form).await);
    assert!(said.contains("Failed to add member"), "{said}");
    let left = state_of(&mut conn, t.visits[0].1).await;
    assert_eq!(left.0, "terminated", "no tool is left: {:?}", left.1);
    assert_eq!(state_of(&mut conn, t.visits[1].1).await.0, "active");
    test_db::cleanup(&mut conn).await;
}
