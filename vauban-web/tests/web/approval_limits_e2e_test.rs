//! E2E of an approval over the life of the sessions it opened, whatever
//! their protocol: how long they last, what revoking or shortening it does
//! to them, and how many may be open at once.

use std::sync::Arc;

use axum::http::header::COOKIE;
use chrono::{DateTime, Duration, Utc};
use diesel::{ExpressionMethods, QueryDsl};
use diesel_async::{AsyncPgConnection, RunQueryDsl};
use serde_json::{Value, json};
use serial_test::serial;
use uuid::Uuid;
use vauban_web::models::session::{NewProxySession, SessionType};
use vauban_web::schema::proxy_sessions as ps;
use vauban_web::services::policy_recheck::{FailureTracker, recheck_tick};
use vauban_web::services::session_limits::insert_admitted;

use crate::common::{TestApp, flash_of, test_db};
use crate::fixtures::{
    TestUser, create_admin_user, create_approval_request, create_approved_session,
    create_simple_ssh_asset, create_test_user, setup_approval_rule, unique_name,
};

struct Scene {
    admin: TestUser,
    user: TestUser,
    asset: i32,
}

async fn scene(app: &TestApp, conn: &mut AsyncPgConnection) -> Scene {
    test_db::cleanup(conn).await;
    let admin = create_admin_user(conn, &app.auth_service, &unique_name("lim_adm")).await;
    let user = create_test_user(conn, &app.auth_service, &unique_name("lim_usr")).await;
    let asset = create_simple_ssh_asset(conn, &unique_name("lim"), admin.user.id).await;
    setup_approval_rule(conn, user.user.id, asset).await;
    Scene { admin, user, asset }
}

fn row(s: &Scene, kind: SessionType, metadata: Value) -> NewProxySession {
    NewProxySession {
        uuid: Uuid::new_v4(),
        user_id: s.user.user.id,
        asset_id: s.asset,
        credential_id: "local".into(),
        credential_username: "root".into(),
        session_type: kind,
        status: "active".into(),
        client_ip: "192.0.2.10/32".parse().unwrap(),
        client_user_agent: None,
        proxy_instance: None,
        justification: None,
        is_recorded: false,
        metadata,
        max_session_duration: None,
        industrial_protocol: None,
        ews_uuid: None,
        tunnel_target_addr: None,
        expires_at: None,
        connected_at: Some(Utc::now()),
    }
}

async fn open(conn: &mut AsyncPgConnection, new: &NewProxySession) -> Uuid {
    diesel::insert_into(ps::table)
        .values(new)
        .execute(conn)
        .await
        .unwrap();
    new.uuid
}

async fn now_is(conn: &mut AsyncPgConnection, session: Uuid) -> (String, Option<DateTime<Utc>>) {
    ps::table
        .filter(ps::uuid.eq(session))
        .select((ps::status, ps::expires_at))
        .first(conn)
        .await
        .unwrap()
}

fn under(grant: Uuid, secs: i32, cap: i32) -> Value {
    json!({
        "mcp_rule_asks": {"mfa": false, "approval": true},
        "mcp_grant": {"uuid": grant, "secs": secs},
        "mcp_rule_cap_secs": cap,
    })
}

async fn decide(app: &TestApp, s: &Scene, path: &str, field: (&str, &str)) -> String {
    let csrf = app.generate_csrf_token();
    let cookie = format!("access_token={}; __vauban_csrf={csrf}", s.admin.token);
    let answer = app
        .server
        .post(path)
        .add_header(COOKIE, cookie)
        .form(&[("csrf_token", csrf.as_str()), field])
        .await;
    flash_of(&answer)
}

/// Revoking an approval ends what was opened under it, of its protocol, and
/// nothing else: another approval and another protocol carry their own.
#[tokio::test]
#[serial]
async fn e2e_revoking_an_approval_ends_what_it_opened() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let s = scene(app, &mut conn).await;
    for kind in [
        SessionType::Ssh,
        SessionType::Rdp,
        SessionType::Sftp,
        SessionType::Mysql,
        SessionType::Postgres,
    ] {
        let grant = create_approved_session(&mut conn, s.user.user.id, s.asset, Some(600)).await;
        diesel::update(ps::table.filter(ps::uuid.eq(grant)))
            .set(ps::session_type.eq(kind))
            .execute(&mut conn)
            .await
            .unwrap();
        let other = if kind == SessionType::Ssh {
            SessionType::Sftp
        } else {
            SessionType::Ssh
        };
        let under_it = open(&mut conn, &row(&s, kind, under(grant, 600, 0))).await;
        let before_notes = open(&mut conn, &row(&s, kind, json!({}))).await;
        let elsewhere = open(&mut conn, &row(&s, kind, under(Uuid::new_v4(), 600, 0))).await;
        let other = open(&mut conn, &row(&s, other, json!({}))).await;
        let path = format!("/sessions/approvals/{grant}/revoke");
        let said = decide(app, &s, &path, ("reason", "over")).await;
        assert!(said.contains("revoked"), "{kind:?}: {said}");
        for (session, want) in [
            (under_it, "terminated"),
            (before_notes, "terminated"),
            (elsewhere, "active"),
            (other, "active"),
        ] {
            assert_eq!(now_is(&mut conn, session).await.0, want, "{kind:?}");
        }
        diesel::delete(ps::table.filter(ps::user_id.eq(s.user.user.id)))
            .execute(&mut conn)
            .await
            .unwrap();
    }
    test_db::cleanup(&mut conn).await;
}

/// The recheck compares the rule of now with the one the session was opened
/// with, from its first pass: what became mandatory since cuts it, what was
/// asked for already does not, and neither does a duration its approver gave.
#[tokio::test]
#[serial]
async fn attack_a_session_that_outlives_its_rule_is_rejected() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let s = scene(app, &mut conn).await;
    let grant = create_approved_session(&mut conn, s.user.user.id, s.asset, Some(1800)).await;
    let asked_nothing = json!({"mcp_rule_asks": {"mfa": false, "approval": false}});
    let without = open(&mut conn, &row(&s, SessionType::Ssh, asked_nothing)).await;
    let end = Utc::now() + Duration::seconds(1800);
    let mut granted = row(&s, SessionType::Ssh, under(grant, 1800, 600));
    granted.expires_at = Some(end);
    let granted = open(&mut conn, &granted).await;
    let revoked = open(
        &mut conn,
        &row(&s, SessionType::Rdp, under(grant, 1800, 600)),
    )
    .await;
    let limit = |secs: i32| {
        diesel::sql_query(format!(
            "UPDATE access_rules SET max_session_duration = {secs} WHERE user_group_id IN \
             (SELECT group_id FROM user_groups WHERE user_id = {})",
            s.user.user.id
        ))
    };
    limit(600).execute(&mut conn).await.unwrap();
    let mut failures = FailureTracker::default();
    recheck_tick(&app.app_state, &mut failures).await;
    assert_eq!(now_is(&mut conn, without).await.0, "terminated");
    let (status, kept) = now_is(&mut conn, granted).await;
    assert_eq!(status, "active");
    assert!((kept.unwrap() - end).num_seconds().abs() < 2, "{kept:?}");

    // A stricter rule shortens it all the same.
    limit(300).execute(&mut conn).await.unwrap();
    recheck_tick(&app.app_state, &mut failures).await;
    let (_, shorter) = now_is(&mut conn, granted).await;
    assert!(shorter.unwrap() < end - Duration::seconds(1000));

    // The grant was revoked and nothing told the session.
    assert_eq!(now_is(&mut conn, revoked).await.0, "active");
    diesel::update(ps::table.filter(ps::uuid.eq(grant)))
        .set(ps::status.eq("revoked"))
        .execute(&mut conn)
        .await
        .unwrap();
    recheck_tick(&app.app_state, &mut failures).await;
    assert_eq!(now_is(&mut conn, revoked).await.0, "terminated");
    test_db::cleanup(&mut conn).await;
}

/// The duration of a session counts from its connection, and never passes
/// the end of its approval.
#[tokio::test]
#[serial]
async fn attack_a_late_opening_past_its_approval_is_rejected() {
    use vauban_web::handlers::websocket::activate_proxy_session;
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let s = scene(app, &mut conn).await;
    for (secs, approval, want) in [
        (600, Some(30), 30),
        (600, Some(3600), 600),
        (600, None, 600),
    ] {
        let mut new = row(&s, SessionType::Ssh, json!({}));
        new.status = "connecting".into();
        new.connected_at = None;
        new.max_session_duration = Some(secs);
        new.expires_at = approval.map(|left| Utc::now() + Duration::seconds(left));
        let session = open(&mut conn, &new).await;
        activate_proxy_session(&app.app_state, &session.to_string()).await;
        let (status, end) = now_is(&mut conn, session).await;
        assert_eq!(status, "active");
        let left = (end.unwrap() - Utc::now()).num_seconds();
        assert!((want - 3..=want).contains(&left), "{approval:?}: {left}");
    }
    test_db::cleanup(&mut conn).await;
}

/// Openings at the same time never pass a quota, of the user nor of the
/// asset.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn battle_openings_at_the_same_time_keep_the_quota() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let s = Arc::new(scene(app, &mut conn).await);
    for (per_user, per_asset) in [(3, 0), (0, 2)] {
        let mut state = app.app_state.clone();
        state.config.security.max_concurrent_sessions_per_user = per_user;
        state.config.security.max_concurrent_sessions_per_asset = per_asset;
        let barrier = Arc::new(tokio::sync::Barrier::new(8));
        let mut tries = tokio::task::JoinSet::new();
        for _ in 0..8 {
            let (state, s, barrier) = (state.clone(), s.clone(), barrier.clone());
            tries.spawn(async move {
                let mut conn = state.db_pool.get().await.unwrap();
                let new = row(&s, SessionType::Ssh, json!({}));
                barrier.wait().await;
                insert_admitted(&state, &mut conn, &new, None)
                    .await
                    .unwrap()
            });
        }
        let admitted = tries.join_all().await.iter().filter(|r| r.is_ok()).count();
        assert_eq!(admitted as i64, per_user.max(per_asset));
        let open: i64 = ps::table
            .filter(ps::user_id.eq(s.user.user.id))
            .count()
            .get_result(&mut conn)
            .await
            .unwrap();
        assert_eq!(open, per_user.max(per_asset));
        diesel::delete(ps::table.filter(ps::user_id.eq(s.user.user.id)))
            .execute(&mut conn)
            .await
            .unwrap();
    }
    test_db::cleanup(&mut conn).await;
}

/// A request taken back says so, to its author and on the lists, and only
/// while nobody has decided on it.
#[tokio::test]
#[serial]
async fn e2e_a_cancelled_request_is_called_cancelled() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let s = scene(app, &mut conn).await;
    let request = create_approval_request(&mut conn, s.user.user.id, s.asset).await;
    let csrf = app.generate_csrf_token();
    let cookie = format!("access_token={}; __vauban_csrf={csrf}", s.user.token);
    for (status, said) in [
        ("cancelled", "Request cancelled"),
        ("cancelled", "no longer pending"),
    ] {
        let answer = app
            .server
            .post(&format!("/sessions/my-requests/{request}/cancel"))
            .add_header(COOKIE, cookie.clone())
            .add_header("HX-Request", "true")
            .form(&[("csrf_token", csrf.as_str())])
            .await;
        assert_eq!(answer.headers()["hx-redirect"], "/sessions/my-requests");
        assert!(flash_of(&answer).contains(said), "{}", flash_of(&answer));
        assert_eq!(now_is(&mut conn, request).await.0, status);
    }
    for (token, path) in [
        (&s.user.token, "/sessions/my-requests?status=cancelled"),
        (&s.admin.token, "/sessions/approvals?status=cancelled"),
    ] {
        let page = app
            .server
            .get(path)
            .add_header(COOKIE, format!("access_token={token}"))
            .await
            .text();
        // The badge of the row, not only the option of the filter.
        assert!(page.matches("Cancelled").count() > 1, "{path}");
    }
    test_db::cleanup(&mut conn).await;
}
