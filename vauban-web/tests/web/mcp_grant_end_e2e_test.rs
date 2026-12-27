//! E2E -- the end of an access grant and the MCP visits it opened: a
//! revocation or a shorter duration reaches them, and them only, even when
//! an answer is lost on the way.
use axum_test::TestServer;
use chrono::{DateTime, Duration, Utc};
use diesel::{ExpressionMethods, QueryDsl};
use diesel_async::RunQueryDsl;
use serde_json::json;
use serial_test::serial;
use shared::messages::{AccessRequest, Message};
use uuid::Uuid;
use vauban_web::db::DbConnection;
use vauban_web::models::asset::Asset;
use vauban_web::schema::{access_rules, proxy_sessions};
use vauban_web::services::mcp_recheck::run_once;
use vauban_web::services::mcp_session::NotedGrant;

use crate::common::{TestApp, build_test_router, flash_of, test_db};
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
