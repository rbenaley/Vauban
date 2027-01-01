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
use vauban_web::schema::{access_rules, api_keys, assets, proxy_sessions, users, vauban_groups};
use vauban_web::services::mcp_control::apply_in_turn;
use vauban_web::services::mcp_notice_order::Turn;
use vauban_web::services::mcp_recheck::{cut_then_decide_apart, notify_policy_changed, run_once};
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
use crate::web::mcp_rule_audit_e2e_test::{lines, post};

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

/// Attack: a grant is shortened to less than its visits already took. They
/// are cut as that administrator's decision, by the page, even when the answer
/// of access is lost, or, the grant not read, by its retry; the background check cuts them for
/// the same reason. The proxy is never told an end already past, which it
/// would end as over in time.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_a_grant_shortened_below_its_visit_names_who_did_it() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    for how in ["page", "unread", "lost", "check"] {
        let s = scene(app, &mut conn).await;
        let own = visit(&mut conn, &s, Some(s.grant)).await;
        let other = visit(&mut conn, &s, Some(Uuid::new_v4())).await;
        diesel::update(proxy_sessions::table.filter(proxy_sessions::uuid.eq(s.grant)))
            .set((
                proxy_sessions::approved_at.eq(Utc::now() - Duration::hours(2)),
                proxy_sessions::connected_at.eq(None::<DateTime<Utc>>),
            ))
            .execute(&mut conn)
            .await
            .unwrap();
        let proxy = MockProxy::spawn(None, None);
        let mut state = proxy.state(app);
        if how == "check" {
            diesel::update(proxy_sessions::table.filter(proxy_sessions::uuid.eq(s.grant)))
                .set((
                    proxy_sessions::max_session_duration.eq(600),
                    proxy_sessions::expires_at.eq(Utc::now() - Duration::hours(1)),
                ))
                .execute(&mut conn)
                .await
                .unwrap();
            // An administrator's change is underway: theirs to cut first.
            let check = state.clone();
            vauban_web::services::mcp_change::change(async {
                tokio::spawn(async move { run_once(&check).await })
                    .await
                    .unwrap();
                assert_eq!(state_of(&mut conn, own).await, ("active".into(), None));
            })
            .await;
            run_once(&state).await;
        } else {
            let relay = if how == "unread" {
                let needle = "SELECT \"proxy_sessions\".\"expires_at\", \
                              \"proxy_sessions\".\"max_session_duration\"";
                Some(Relay::before(&mut state, needle, Lost::Statement).await)
            } else {
                None
            };
            if how == "lost" {
                state.access_client = access_losing(
                    app,
                    |r| matches!(r, AccessRequest::RecordApprovalDecision { .. }),
                    |_| false,
                );
            }
            let server = TestServer::new(build_test_router(state)).unwrap();
            let path = format!("/sessions/approvals/{}/duration", s.grant);
            let form = [("duration_value", "1"), ("duration_unit", "hours")];
            post(app, &server, &s.admin, &path, &form).await;
            if let Some(relay) = relay {
                relay.assert_lost("the end of the grant");
            }
            let end = load(&mut conn, s.grant).await.expires_at.unwrap();
            assert!(end < Utc::now(), "{end}");
        }
        let limit = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while state_of(&mut conn, own).await.0 != "terminated" {
            assert!(std::time::Instant::now() < limit, "{how}: still open");
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let cut = load(&mut conn, own).await;
        assert_eq!(cut.termination_reason.as_deref(), Some("duration_reduced"));
        let by = (how != "check").then_some(s.admin.user.id);
        assert_eq!(cut.decision_by_id, by, "{how}");
        assert!(ends_told(&proxy).await.is_empty(), "{how}");
        assert_eq!(state_of(&mut conn, other).await, ("active".into(), None));
    }
    test_db::cleanup(&mut conn).await;
}

/// A grant made longer takes nothing from its visits, even one that ends
/// after it: neither its new end nor a cut.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn gwt_a_grant_made_longer_shortens_no_visit() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    // Its new end is ahead, then already past.
    for approved in [2, 5] {
        let s = scene(app, &mut conn).await;
        let own = visit(&mut conn, &s, Some(s.grant)).await;
        let kept = load(&mut conn, own).await.expires_at;
        diesel::update(proxy_sessions::table.filter(proxy_sessions::uuid.eq(s.grant)))
            .set(proxy_sessions::approved_at.eq(Utc::now() - Duration::hours(approved)))
            .execute(&mut conn)
            .await
            .unwrap();
        let proxy = MockProxy::spawn(None, None);
        let server = TestServer::new(build_test_router(proxy.state(app))).unwrap();
        let path = format!("/sessions/approvals/{}/duration", s.grant);
        let form = [("duration_value", "3"), ("duration_unit", "hours")];
        let said = flash_of(&post(app, &server, &s.admin, &path, &form).await);
        assert!(said.contains("duration updated"), "{said}");
        let visit = load(&mut conn, own).await;
        assert_eq!((visit.status.as_str(), visit.expires_at), ("active", kept));
        assert!(ends_told(&proxy).await.is_empty());
    }
    test_db::cleanup(&mut conn).await;
}

/// A visit opened when the rule asked for no approval owes nothing to the
/// grant its user also holds: shortening that grant changes neither its end
/// nor its life, whether the grant's new end is ahead or past.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn gwt_a_visit_opened_without_a_grant_never_follows_one() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    for approved in [0, 2] {
        let s = scene(app, &mut conn).await;
        let own = visit(&mut conn, &s, None).await;
        diesel::update(proxy_sessions::table.filter(proxy_sessions::uuid.eq(own)))
            .set(proxy_sessions::metadata.eq(json!({
                "mcp_rule_asks": {"mfa": false, "approval": false}
            })))
            .execute(&mut conn)
            .await
            .unwrap();
        diesel::update(proxy_sessions::table.filter(proxy_sessions::uuid.eq(s.grant)))
            .set(proxy_sessions::approved_at.eq(Utc::now() - Duration::hours(approved)))
            .execute(&mut conn)
            .await
            .unwrap();
        let kept = load(&mut conn, own).await.expires_at;
        let proxy = MockProxy::spawn(None, None);
        let server = TestServer::new(build_test_router(proxy.state(app))).unwrap();
        let path = format!("/sessions/approvals/{}/duration", s.grant);
        let form = [("duration_value", "1"), ("duration_unit", "hours")];
        let said = flash_of(&post(app, &server, &s.admin, &path, &form).await);
        assert!(said.contains("duration updated"), "{said}");
        let visit = load(&mut conn, own).await;
        assert_eq!((visit.status.as_str(), visit.expires_at), ("active", kept));
        assert!(ends_told(&proxy).await.is_empty());
    }
    test_db::cleanup(&mut conn).await;
}

/// Attack: a grant is revoked, or shortened below the age of its visit, and
/// web never hears of it: the background check cuts the visit, in nobody's
/// name. The approval log, written with the change, still says who did it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_who_changed_a_grant_unseen_never_judges_the_cut() {
    use vauban_web::services::access_contestation::decision_authors_of;
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    for kind in [
        shared::messages::ApprovalDecisionKind::Revoke,
        shared::messages::ApprovalDecisionKind::UpdateDuration,
    ] {
        let s = scene(app, &mut conn).await;
        let own = visit(&mut conn, &s, Some(s.grant)).await;
        diesel::update(proxy_sessions::table.filter(proxy_sessions::uuid.eq(s.grant)))
            .set(proxy_sessions::approved_at.eq(Utc::now() - Duration::hours(2)))
            .execute(&mut conn)
            .await
            .unwrap();
        // vauban-access alone: what web would have done is not.
        let secs = (kind == shared::messages::ApprovalDecisionKind::UpdateDuration).then_some(3600);
        app.app_state
            .access_client
            .record_approval_decision(
                &s.admin.user.uuid.to_string(),
                &s.grant.to_string(),
                kind,
                secs,
                Some("contract ended".into()),
                None,
                None,
                None,
            )
            .await
            .unwrap()
            .unwrap();
        run_once(&MockProxy::spawn(None, None).state(app)).await;
        let cut = load(&mut conn, own).await;
        assert_eq!(
            (cut.status.as_str(), cut.decision_by_id),
            ("terminated", None)
        );
        let authors = decision_authors_of(&app.app_state, own).await;
        assert!(authors.contains(&s.admin.user.id), "{kind:?}: {authors:?}");
    }
    test_db::cleanup(&mut conn).await;
}

/// Attack: the answer of a revocation is lost while the database still makes
/// it. Web waits for the row: the cut is that administrator's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_a_revocation_that_lands_late_still_ends_its_visits() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let s = scene(app, &mut conn).await;
    let own = visit(&mut conn, &s, Some(s.grant)).await;
    let mut state = MockProxy::spawn(None, None).state(app);
    state.access_client = access_losing(
        app,
        |_| false,
        |r| matches!(r, AccessRequest::RecordApprovalDecision { .. }),
    );
    let server = TestServer::new(build_test_router(state)).unwrap();
    let path = format!("/sessions/approvals/{}/revoke", s.grant);
    let form = [("reason", "contract ended")];
    let lands = async {
        // After the first look at the row, before the last.
        tokio::time::sleep(vauban_web::waits::wait(std::time::Duration::from_millis(
            700,
        )))
        .await;
        diesel::update(proxy_sessions::table.filter(proxy_sessions::uuid.eq(s.grant)))
            .set((
                proxy_sessions::status.eq("revoked"),
                proxy_sessions::revoked_at.eq(Utc::now()),
            ))
            .execute(&mut app.get_conn().await)
            .await
            .unwrap();
    };
    tokio::join!(post(app, &server, &s.admin, &path, &form), lands);
    let cut = load(&mut conn, own).await;
    assert_eq!(cut.termination_reason.as_deref(), Some("access_revoked"));
    assert_eq!(cut.decision_by_id, Some(s.admin.user.id));

    // Nothing to wait for behind a grant that does not exist.
    let asked = std::time::Instant::now();
    let path = format!("/sessions/approvals/{}/revoke", Uuid::new_v4());
    post(app, &server, &s.admin, &path, &form).await;
    assert!(asked.elapsed() < std::time::Duration::from_secs(4));
    test_db::cleanup(&mut conn).await;
}

/// Attack: the statement that reads who deletes a server fails, and that one
/// only. The visits it cuts still name the administrator.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_a_deletion_that_cannot_read_its_author_keeps_it() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let s = scene(app, &mut conn).await;
    let own = visit(&mut conn, &s, Some(s.grant)).await;
    let mut state = MockProxy::spawn(None, None).state(app);
    let _log = crate::common::fake_audit(&mut state, true);
    // An earlier action of theirs.
    let uuid = s.admin.user.uuid.to_string();
    vauban_web::services::session_termination::decided_by(&app.app_state, &uuid).await;
    let needle = "SELECT \"users\".\"id\" FROM \"users\" WHERE (\"users\".\"uuid\"";
    let _relay = Relay::before(&mut state, needle, Lost::Statement).await;
    let server = TestServer::new(build_test_router(state)).unwrap();
    let path = format!("/assets/manage/{}/delete", s.asset.uuid);
    let said = flash_of(&post(app, &server, &s.admin, &path, &[]).await);
    assert!(said.contains("deleted"), "{said}");
    let cut = load(&mut conn, own).await;
    assert_eq!(cut.termination_reason.as_deref(), Some("asset_deleted"));
    assert_eq!(cut.decision_by_id, Some(s.admin.user.id));
    test_db::cleanup(&mut conn).await;
}

/// Attack: the database goes away between an administrator's action and the
/// cut it makes. Who acts is read when the action begins, and kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_an_author_is_known_before_the_database_goes_away() {
    use vauban_web::services::session_termination::decided_by;
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let s = scene(app, &mut conn).await;
    let away = crate::web::mcp_failure_paths_e2e_test::dead_pool(app);
    assert_eq!(
        decided_by(&away, &s.admin.user.uuid.to_string()).await,
        None
    );
    let server = TestServer::new(build_test_router(app.app_state.clone())).unwrap();
    let path = format!("/sessions/approvals/{}/approve", s.grant);
    post(app, &server, &s.admin, &path, &[]).await;
    assert_eq!(
        decided_by(&away, &s.admin.user.uuid.to_string()).await,
        Some(s.admin.user.id)
    );
    test_db::cleanup(&mut conn).await;
}

/// Attack: two administrators' changes are underway, and one ends a visit
/// with their own rule, tool or server. The other took its right too: they
/// never judge its contestation either.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_every_kind_of_cut_notes_the_other_administrator() {
    use shared::access_rule_revoke::{tool_disapproved_wire_reason, wire_reason};
    use vauban_web::services::access_contestation::decision_authors_of;
    use vauban_web::services::session_termination::{REASON_ASSET_DELETED, terminate_live_session};
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let state = &app.app_state;
    for reason in [
        wire_reason("night shift"),
        tool_disapproved_wire_reason("echo", "srv"),
        REASON_ASSET_DELETED.to_string(),
    ] {
        let s = scene(app, &mut conn).await;
        let other = create_admin_user(&mut conn, &app.auth_service, &unique_name("ge_two")).await;
        let own = visit(&mut conn, &s, Some(s.grant)).await;
        let row = load(&mut conn, own).await;
        vauban_web::services::mcp_change::change(async {
            terminate_live_session(state, &row, &reason, Some(s.admin.user.id))
                .await
                .unwrap();
            notify_policy_changed(state, Some(other.user.id)).await;
        })
        .await;
        let authors = decision_authors_of(state, own).await;
        for by in [s.admin.user.id, other.user.id] {
            assert!(authors.contains(&by), "{reason}: {authors:?}");
        }
    }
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
        let says = if made {
            "Member removed successfully"
        } else {
            "Failed to remove member"
        };
        assert!(said.contains(says), "{said}");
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
    assert!(said.contains("the member may have been added"), "{said}");
    let left = state_of(&mut conn, t.visits[0].1).await;
    assert_eq!(left.0, "terminated", "no tool is left: {:?}", left.1);
    assert_eq!(state_of(&mut conn, t.visits[1].1).await.0, "active");
    test_db::cleanup(&mut conn).await;
}

/// Attack: the audit takes its time over the cut of one visit. The next
/// passes of the background loop come all the same and end what the clock
/// ends; each cut has its one decision once the audit answers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_a_slow_audit_never_holds_the_next_background_pass() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let s = scene(app, &mut conn).await;
    let mut state = MockProxy::spawn(None, None).state(app);
    let (asked, mut waits) = tokio::sync::mpsc::unbounded_channel();
    let (go, held) = std::sync::mpsc::channel::<()>();
    let _log = fake_audit_deciding(&mut state, move |_, _| {
        let _ = asked.send(());
        let _ = held.recv();
        true
    });
    let mut cut = Vec::new();
    for n in 0..3 {
        let over = visit(&mut conn, &s, None).await;
        diesel::update(proxy_sessions::table.filter(proxy_sessions::uuid.eq(over)))
            .set(proxy_sessions::expires_at.eq(Utc::now() - Duration::seconds(5)))
            .execute(&mut conn)
            .await
            .unwrap();
        let mut failures = FailureTracker::default();
        let pass = cut_then_decide_apart(&state, recheck_tick(&state, &mut failures));
        tokio::time::timeout(std::time::Duration::from_secs(3), pass)
            .await
            .expect("the pass waits for the audit");
        assert_eq!(state_of(&mut conn, over).await.0, "terminated");
        if n == 0 {
            waits.recv().await.unwrap();
        }
        cut.push(over);
    }
    drop(go);
    let limit = std::time::Instant::now() + std::time::Duration::from_secs(10);
    for visit in cut {
        while load(&mut conn, visit).await.decision_id.is_none() {
            assert!(std::time::Instant::now() < limit, "never decided");
            // The next pass takes what the busy one left.
            cut_then_decide_apart(&state, async {}).await;
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    }
    test_db::cleanup(&mut conn).await;
}

/// Attack: the rule asks for an approval between the look of the caller and
/// the token. The caller noted no grant: nothing opens, and it is told to
/// open again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_a_rule_that_asks_for_an_approval_during_an_open_opens_nothing() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let s = scene(app, &mut conn).await;
    let own = visit(&mut conn, &s, None).await;
    diesel::update(proxy_sessions::table.filter(proxy_sessions::uuid.eq(own)))
        .set(
            proxy_sessions::metadata
                .eq(json!({"mcp_rule_asks": {"mfa": false, "approval": false}})),
        )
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
        Utc::now() + Duration::hours(1),
        "the rule changed meanwhile",
        Utc::now(),
        true,
    )
    .await;
    let Err(refused) = opened else {
        panic!("a visit was opened");
    };
    let sentence = vauban_web::services::mcp_session::RULE_CHANGED_WHILE_OPENING;
    assert!(
        matches!(&refused, vauban_web::error::AppError::Conflict(said) if said == sentence),
        "{refused:?}"
    );
    let asked = proxy.received().await;
    assert!(
        !asked
            .iter()
            .any(|m| matches!(m, Message::McpSessionOpen { .. }))
    );
    let open: i64 = proxy_sessions::table
        .filter(proxy_sessions::uuid.eq(own))
        .filter(proxy_sessions::status.eq("active"))
        .count()
        .get_result(&mut conn)
        .await
        .unwrap();
    assert_eq!(open, 0);
    test_db::cleanup(&mut conn).await;
}

/// The page of all the rules deletes an MCP rule: every visit it covers
/// ends, one that another rule covers too, as from the page of the MCP rules.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn e2e_an_mcp_rule_deleted_from_the_general_page_ends_its_visits() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    for page in ["/sessions/mcp/access", "/assets/access"] {
        let t = crate::web::mcp_visits_end_e2e_test::three_visits(app, "ge_general").await;
        grant(
            &mut conn,
            t.users[0].user.id,
            &t.asset,
            &["echo"],
            &[],
            false,
        )
        .await;
        let mut state = MockProxy::spawn(None, None).state(app);
        let _log = crate::common::fake_audit(&mut state, true);
        let server = TestServer::new(build_test_router(state)).unwrap();
        let path = format!("{page}/{}/delete", t.rule);
        flash_of(&post(app, &server, &t.admin, &path, &[]).await);
        for (_, visit) in &t.visits {
            let (status, why) = state_of(&mut conn, *visit).await;
            assert_eq!(status, "terminated", "{page}: {why:?}");
        }
    }
    test_db::cleanup(&mut conn).await;
}

/// Attack: PostgreSQL deletes an MCP server and its answer is lost. The log
/// names who asked for it: as made when the row says so, as unknown when it
/// cannot be read, and not at all when nothing was deleted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_a_server_deletion_whose_answer_is_lost_names_its_author() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    for (lost, says) in [
        (Lost::Answer, "Asset deleted successfully"),
        (Lost::AnswerThenAll, "this change may have been saved"),
        (Lost::Statement, "Failed to delete asset"),
    ] {
        let s = scene(app, &mut conn).await;
        let own = visit(&mut conn, &s, Some(s.grant)).await;
        let mut state = MockProxy::spawn(None, None).state(app);
        let log = crate::common::fake_audit(&mut state, true);
        let relay = Relay::before(&mut state, "UPDATE \"assets\"", lost).await;
        let server = TestServer::new(build_test_router(state)).unwrap();
        let path = format!("/assets/manage/{}/delete", s.asset.uuid);
        let said = flash_of(&post(app, &server, &s.admin, &path, &[]).await);
        relay.assert_lost("the deletion");
        assert!(said.contains(says), "{lost:?}: {said}");
        let deletions = || lines(&log, shared::messages::AuditEventType::AssetDeleted);
        let wanted = usize::from(lost != Lost::Statement);
        let limit = std::time::Instant::now() + std::time::Duration::from_secs(3);
        while deletions().len() < wanted && std::time::Instant::now() < limit {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let deletions = deletions();
        assert_eq!(deletions.len(), wanted, "{lost:?}");
        let (status, why) = state_of(&mut conn, own).await;
        match lost {
            Lost::Answer => {
                assert_eq!(deletions[0], json!({ "asset": s.asset.uuid }));
                assert_eq!(
                    (status.as_str(), why.as_deref()),
                    ("terminated", Some("asset_deleted"))
                );
            }
            Lost::AnswerThenAll => {
                let asset = s.asset.uuid;
                let doubt = json!({"asset": asset, "applied": null, "reason": "outcome_unknown"});
                assert_eq!(deletions[0], doubt);
            }
            _ => assert_eq!(status, "active"),
        }
    }
    // Deleted by somebody else meanwhile: whose deletion it is, nobody knows.
    let s = scene(app, &mut conn).await;
    let mut state = MockProxy::spawn(None, None).state(app);
    let relay = Relay::before(&mut state, "UPDATE \"assets\"", Lost::Statement).await;
    let server = TestServer::new(build_test_router(state)).unwrap();
    let path = format!("/assets/manage/{}/delete", s.asset.uuid);
    let deleted_by_another = async {
        while !relay.was_lost() {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        diesel::update(assets::table.filter(assets::id.eq(s.asset.id)))
            .set((
                assets::is_deleted.eq(true),
                assets::deleted_at.eq(Utc::now()),
                assets::connection_config.eq(json!({})),
            ))
            .execute(&mut conn)
            .await
            .unwrap();
    };
    let (answer, ()) = tokio::join!(post(app, &server, &s.admin, &path, &[]), deleted_by_another);
    let said = flash_of(&answer);
    assert!(said.contains("this change may have been saved"), "{said}");
    test_db::cleanup(&mut conn).await;
}

/// Attack: the audit refuses the line of a server just deleted. It is asked
/// again until it has it: the log always names who deleted the server.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_the_line_of_a_server_deletion_is_sent_until_the_audit_has_it() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let s = scene(app, &mut conn).await;
    let mut state = MockProxy::spawn(None, None).state(app);
    let asked = std::sync::Arc::new(AtomicUsize::new(0));
    let count = std::sync::Arc::clone(&asked);
    let _log = fake_audit_deciding(&mut state, move |of, _| {
        *of != shared::messages::AuditEventType::AssetDeleted
            || AtomicUsize::fetch_add(&count, 1, Ordering::SeqCst) > 0
    });
    let server = TestServer::new(build_test_router(state)).unwrap();
    let path = format!("/assets/manage/{}/delete", s.asset.uuid);
    let said = flash_of(&post(app, &server, &s.admin, &path, &[]).await);
    assert!(said.contains("Asset deleted successfully"), "{said}");
    let limit = std::time::Instant::now() + std::time::Duration::from_secs(15);
    while AtomicUsize::load(&asked, Ordering::SeqCst) < 2 {
        assert!(std::time::Instant::now() < limit, "never sent again");
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    test_db::cleanup(&mut conn).await;
}
