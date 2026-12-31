//! E2E -- one step of an MCP action is refused by the database or the
//! audit, after the ones before it were done.
//!
//! What was not done is never said to be done, one refusal holds back no
//! other visit, and what could not be ended is ended by the next check.
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use axum_test::TestServer;
use chrono::Utc;
use diesel::{ExpressionMethods, QueryDsl};
use diesel_async::RunQueryDsl;
use serde_json::json;
use serial_test::serial;
use shared::messages::{AuditEventType, Message};
use tower::ServiceExt;
use uuid::Uuid;
use vauban_web::AppState;
use vauban_web::models::api_key::ApiKeyScope;
use vauban_web::models::session::ProxySession;
use vauban_web::schema::{access_contestations, assets, proxy_sessions, users};
use vauban_web::services::access_contestation as svc;
use vauban_web::services::mcp_recheck::{
    decide_undecided_cuts, run_once, terminate_live_mcp_on_proxy_restart,
};

use crate::common::{
    AuditLog, RowHold, TestApp, build_test_router, fake_audit, fake_audit_deciding, flash_of,
    test_db,
};
use crate::fixtures::{
    create_admin_user, create_real_api_key, create_test_asset_group, create_test_session_with_uuid,
    create_test_ssh_asset, unique_name,
};
use crate::web::mcp_audit_late_e2e_test::{late_audit, two_lines};
use crate::web::mcp_contestation_claims_e2e_test::contested;
use crate::web::mcp_contestation_user_zone_e2e_test::seed_terminated_mcp;
use crate::web::mcp_failure_paths_e2e_test::dead_pool;
use crate::web::mcp_gaps_e2e_test::{MockProxy, connect, cookie, terminates, toast, updates};
use crate::web::mcp_visits_end_e2e_test::{all_end, post, row, three_visits};

const END: &str = "UPDATE \"proxy_sessions\"";

/// Refuse the next `times` writes on visit `id`, while `work` runs.
pub(crate) async fn refusing_visit<T>(
    app: &TestApp,
    id: i32,
    times: usize,
    work: impl Future<Output = T>,
) -> T {
    let mut hold = RowHold::take(app, "proxy_sessions", id).await;
    let refuse = async {
        for _ in 0..times {
            hold.cancel_waiter(END).await;
        }
        hold.commit().await;
    };
    tokio::join!(work, refuse).0
}

/// `state` with a pool of its own, which the test can close.
pub(crate) async fn own_pool(mut state: AppState) -> AppState {
    state.db_pool = vauban_web::db::create_pool(&state.config).await.unwrap();
    state
}

/// Run `work` and lose the database of `state` while a statement of the
/// work waits on `table`.
async fn losing_the_database<T>(
    app: &TestApp,
    state: &AppState,
    table: &str,
    work: impl Future<Output = T>,
) -> T {
    let mut hold = RowHold::lock_table(app, table).await;
    let pool = state.db_pool.clone();
    let lose = async {
        hold.wait_for_waiter("").await;
        pool.close();
        hold.commit().await;
    };
    tokio::join!(work, lose).0
}

async fn session_of(app: &TestApp, visit: Uuid) -> ProxySession {
    row(app, visit).await
}

async fn deactivate_in_db(app: &TestApp, user: i32) {
    let mut conn = app.get_conn().await;
    diesel::update(users::table.filter(users::id.eq(user)))
        .set(users::is_active.eq(false))
        .execute(&mut conn)
        .await
        .unwrap();
}

/// The database refuses to end one visit of an asset, of an API key, of a
/// closed account: the others end, that one is still open and said open,
/// and the next check ends it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn battle_a_visit_the_database_refuses_to_end_holds_back_no_other() {
    let app = TestApp::spawn().await;
    for who in ["asset", "key", "account"] {
        let t = three_visits(app, "rs_one").await;
        let mut conn = app.get_conn().await;
        let owner = t.users[0].user.clone();
        let (key, _) = create_real_api_key(&mut conn, owner.id, &[ApiKeyScope::Write], None).await;
        diesel::update(proxy_sessions::table)
            .filter(proxy_sessions::asset_id.eq(t.asset.id))
            .set((
                proxy_sessions::user_id.eq(owner.id),
                proxy_sessions::metadata.eq(json!({ "api_key_id": key.to_string() })),
            ))
            .execute(&mut conn)
            .await
            .unwrap();
        let proxy = MockProxy::spawn(None, None);
        let mut state = proxy.state(app);
        let log = fake_audit(&mut state, true);
        let (stuck, open) = t.visits[1];
        match who {
            "asset" => {
                diesel::update(assets::table.filter(assets::id.eq(t.asset.id)))
                    .set((
                        assets::is_deleted.eq(true),
                        assets::connection_config.eq(json!({})),
                    ))
                    .execute(&mut conn)
                    .await
                    .unwrap();
                let end =
                    vauban_web::services::session_termination::terminate_open_sessions_on_asset(
                        &state,
                        t.asset.id,
                        "asset_deleted",
                        None,
                    );
                let ended = refusing_visit(app, stuck, 1, end).await;
                assert_eq!(ended.unwrap(), 2, "says what it did");
            }
            "key" => {
                use vauban_web::services::api_key_lifecycle::{
                    ApiKeyLifecycleAction, after_api_key_invalidated,
                };
                diesel::update(vauban_web::schema::api_keys::table)
                    .filter(vauban_web::schema::api_keys::uuid.eq(key))
                    .set(vauban_web::schema::api_keys::is_active.eq(false))
                    .execute(&mut conn)
                    .await
                    .unwrap();
                let actor = t.admin.user.uuid.to_string();
                let end = after_api_key_invalidated(
                    &state,
                    key,
                    owner.id,
                    Some(&actor),
                    ApiKeyLifecycleAction::Revoked,
                );
                refusing_visit(app, stuck, 1, end).await;
                let lines = log.lock().unwrap().clone();
                let revoked = lines
                    .iter()
                    .find(|(t, _)| *t == AuditEventType::ApiKeyRevoked)
                    .expect("audited");
                assert!(
                    revoked.1.contains("\"mcp_sessions_terminated\":2"),
                    "{}",
                    revoked.1
                );
            }
            _ => {
                deactivate_in_db(app, owner.id).await;
                let user = owner.uuid.to_string();
                let end = vauban_web::handlers::web::deactivate_user(
                    &state,
                    owner.id,
                    &user,
                    "account_deactivated",
                    None,
                );
                refusing_visit(app, stuck, 1, end).await;
                // Ended by itself a moment later, for the reason it was asked
                // for: the check would say that its user is inactive.
                all_end(app, &t.visits).await;
                let ended = row(app, open).await.termination_reason;
                assert_eq!(ended.as_deref(), Some("account_deactivated"));
            }
        }
        all_end(app, &[t.visits[0], t.visits[2]]).await;
        // The revocation of a key looks at every visit again by itself.
        run_once(&state).await;
        all_end(app, &t.visits).await;
        let told = terminates(&proxy.received().await);
        for (_, visit) in &t.visits {
            assert!(
                told.iter().any(|(s, _)| *s == visit.to_string()),
                "{who}: {told:?}"
            );
        }
        test_db::cleanup(&mut conn).await;
    }
}

/// A tool is withdrawn; the database refuses twice to end a visit, and
/// another is gone with its account: the first is ended by itself a moment
/// later, the second is no failure.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn battle_a_visit_refused_twice_is_still_ended_after_a_withdrawal() {
    let app = TestApp::spawn().await;
    let t = three_visits(app, "rs_twice").await;
    let mut conn = app.get_conn().await;
    let proxy = MockProxy::spawn(None, None);
    let state = proxy.state(app);
    let mut listed = Vec::new();
    for (_, visit) in &t.visits {
        listed.push(session_of(app, *visit).await);
    }
    diesel::delete(proxy_sessions::table.filter(proxy_sessions::id.eq(t.visits[0].0)))
        .execute(&mut conn)
        .await
        .unwrap();
    let work = async {
        let ended = vauban_web::services::rule_revoke::revoke_sessions_for_tool_disapproval(
            &state,
            &listed,
            "echo",
            &t.asset.name,
            None,
        )
        .await;
        let ended: Vec<Uuid> = ended.iter().map(|s| s.uuid).collect();
        assert_eq!(ended, [t.visits[2].1], "only what ended");
    };
    refusing_visit(app, t.visits[1].0, 2, work).await;
    all_end(app, &t.visits[1..]).await;
    test_db::cleanup(&mut conn).await;
}

/// What a check cannot read ends the visit, and the reason says it could
/// not be checked: never that the key or the server is gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_a_visit_whose_key_or_server_cannot_be_read_is_ended() {
    let app = TestApp::spawn().await;
    for table in ["api_keys", "assets"] {
        let t = three_visits(app, "rs_read").await;
        let mut conn = app.get_conn().await;
        let owner = t.users[0].user.id;
        let (key, _) = create_real_api_key(&mut conn, owner, &[ApiKeyScope::Write], None).await;
        diesel::delete(proxy_sessions::table.filter(proxy_sessions::id.ne(t.visits[0].0)))
            .execute(&mut conn)
            .await
            .unwrap();
        diesel::update(proxy_sessions::table)
            .set(proxy_sessions::metadata.eq(json!({ "api_key_id": key.to_string() })))
            .execute(&mut conn)
            .await
            .unwrap();
        let proxy = MockProxy::spawn(None, None);
        let state = proxy.state(app);
        let mut hold = RowHold::lock_table(app, table).await;
        let refuse = async {
            hold.cancel_waiter("SELECT \"").await;
            hold.commit().await;
        };
        let (done, ()) = tokio::join!(run_once(&state), refuse);
        assert_eq!(done, (0, 1), "{table}");
        let ended = row(app, t.visits[0].1).await;
        assert_eq!(ended.status, "terminated");
        assert_eq!(
            ended.termination_reason.as_deref(),
            Some("access_check_failed"),
            "{table}"
        );
        test_db::cleanup(&mut conn).await;
    }
}

/// The database is lost after the tools of a visit were read and before
/// its approval rules were: the visit is given nothing new. Back, the check
/// looks at it again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_a_visit_whose_approval_rules_cannot_be_read_gets_no_update() {
    let app = TestApp::spawn().await;
    let t = three_visits(app, "rs_gates").await;
    let proxy = MockProxy::spawn(None, None);
    let state = own_pool(proxy.state(app)).await;
    let done = losing_the_database(app, &state, "access_rules", run_once(&state)).await;
    assert_eq!(done, (0, 0));
    let told = proxy.received().await;
    assert!(updates(&told).is_empty(), "{told:?}");
    let mut state = state;
    state.db_pool = app.db_pool.clone();
    assert_eq!(run_once(&state).await, (3, 0), "still allowed");
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    drop(t);
}

/// A visit removed while it is judged is not counted as ended, nor
/// announced.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn battle_a_visit_gone_while_it_is_judged_is_not_announced() {
    let app = TestApp::spawn().await;
    let t = three_visits(app, "rs_gone").await;
    let mut conn = app.get_conn().await;
    diesel::delete(proxy_sessions::table.filter(proxy_sessions::id.ne(t.visits[0].0)))
        .execute(&mut conn)
        .await
        .unwrap();
    let mut state = app.app_state.clone();
    let log = fake_audit(&mut state, true);
    let mut hold = RowHold::lock_table(app, "access_rules").await;
    let gone = async {
        hold.wait_for_waiter("").await;
        for sql in ["DELETE FROM proxy_sessions", "DELETE FROM access_rules"] {
            diesel::sql_query(sql).execute(hold.conn()).await.unwrap();
        }
        hold.commit().await;
    };
    let (done, ()) = tokio::join!(run_once(&state), gone);
    assert_eq!(done, (0, 0));
    assert!(log.lock().unwrap().is_empty());
    test_db::cleanup(&mut conn).await;
}

/// Two passes list the same undecided cuts. While the first waits for the
/// audit on one, the second decides the other: the first does not decide it
/// again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn battle_a_cut_decided_since_the_list_is_not_decided_again() {
    let app = TestApp::spawn().await;
    let t = three_visits(app, "rs_listed").await;
    let mut conn = app.get_conn().await;
    let mut refusing = app.app_state.clone();
    let _refused = fake_audit(&mut refusing, false);
    terminate_live_mcp_on_proxy_restart(&refusing).await;
    // The first pass takes the oldest cut first.
    for (i, (id, _)) in t.visits.iter().enumerate() {
        diesel::update(proxy_sessions::table.filter(proxy_sessions::id.eq(id)))
            .set(
                proxy_sessions::disconnected_at
                    .eq(Utc::now() - chrono::Duration::seconds(30 - i as i64)),
            )
            .execute(&mut conn)
            .await
            .unwrap();
    }
    let (asked, mut asking) = tokio::sync::mpsc::unbounded_channel();
    let (go, wait) = std::sync::mpsc::channel::<()>();
    let mut slow = app.app_state.clone();
    let slow_log = fake_audit_deciding(&mut slow, move |_, _| {
        let _ = asked.send(());
        let _ = wait.recv_timeout(Duration::from_secs(4));
        true
    });
    let mut quick = app.app_state.clone();
    let quick_log = fake_audit(&mut quick, true);
    let second = async {
        asking.recv().await.unwrap();
        let decided = decide_undecided_cuts(&quick).await;
        go.send(()).unwrap();
        decided
    };
    let (first, second) = tokio::join!(decide_undecided_cuts(&slow), second);
    assert_eq!((first, second), (1, 2));
    assert_eq!(slow_log.lock().unwrap().len(), 1);
    assert_eq!(quick_log.lock().unwrap().len(), 2);
    test_db::cleanup(&mut conn).await;
}

/// A cut the audit refused to decide is decided by the check that runs by
/// itself, with nobody asking.
#[tokio::test]
#[serial]
async fn e2e_the_check_in_the_background_decides_a_waiting_cut() {
    let app = TestApp::spawn().await;
    let t = three_visits(app, "rs_loop").await;
    let mut refusing = app.app_state.clone();
    let _refused = fake_audit(&mut refusing, false);
    terminate_live_mcp_on_proxy_restart(&refusing).await;
    let mut state = app.app_state.clone();
    let log = fake_audit(&mut state, true);
    let check = vauban_web::services::mcp_recheck::spawn_recheck(state);
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(log.lock().unwrap().is_empty(), "not before its time");
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(31)).await;
    tokio::time::resume();
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    for (_, visit) in &t.visits {
        while row(app, *visit).await.decision_id.is_none() {
            assert!(std::time::Instant::now() < deadline, "never decided");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
    check.abort();
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

/// The audit confirms the decision of a cut too late: the visit is closed
/// but undecided, the line is corrected, and the next pass decides it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_a_cut_whose_decision_is_confirmed_too_late_stays_undecided() {
    let app = TestApp::spawn().await;
    let t = three_visits(app, "rs_late").await;
    let mut conn = app.get_conn().await;
    diesel::delete(proxy_sessions::table.filter(proxy_sessions::id.ne(t.visits[0].0)))
        .execute(&mut conn)
        .await
        .unwrap();
    let mut state = app.app_state.clone();
    let log = late_audit(&mut state);
    terminate_live_mcp_on_proxy_restart(&state).await;
    let lines = two_lines(&log).await;
    assert_eq!(lines[1]["event"], "mcp_access_decision_not_applied");
    assert_eq!(lines[1]["not_applied"], "audit_not_confirmed");
    assert_eq!(lines[0]["decision_id"], lines[1]["decision_id"]);
    let cut = row(app, t.visits[0].1).await;
    assert_eq!((cut.status.as_str(), cut.decision_id), ("terminated", None));
    assert_eq!(decide_undecided_cuts(&state).await, 1);
    test_db::cleanup(&mut conn).await;
}

/// An account is closed while the database is away: nothing is said to be
/// ended, and the check ends the visit as soon as it is back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_an_account_closed_during_an_outage_keeps_no_visit() {
    let app = TestApp::spawn().await;
    for lost in ["before", "between"] {
        let t = three_visits(app, "rs_away").await;
        let owner = t.users[0].user.clone();
        let admin = Some(t.admin.user.id);
        deactivate_in_db(app, owner.id).await;
        let user = owner.uuid.to_string();
        let close = |state: AppState| {
            let user = user.clone();
            async move {
                vauban_web::handlers::web::deactivate_user(
                    &state,
                    owner.id,
                    &user,
                    "account_deactivated",
                    admin,
                )
                .await;
            }
        };
        if lost == "before" {
            close(dead_pool(app)).await;
        } else {
            let state = own_pool(app.app_state.clone()).await;
            let work = close(state.clone());
            losing_the_database(app, &state, "proxy_sessions", work).await;
        }
        let kept = row(app, t.visits[0].1).await;
        assert_eq!(kept.status, "active", "{lost}");
        let proxy = MockProxy::spawn(None, None);
        run_once(&proxy.state(app)).await;
        let ended = row(app, t.visits[0].1).await;
        assert_eq!(ended.termination_reason.as_deref(), Some("user_inactive"));
        assert_eq!(row(app, t.visits[1].1).await.status, "active", "{lost}");
        let mut conn = app.get_conn().await;
        test_db::cleanup(&mut conn).await;
    }
}

/// Who closes an account is noted on its visits; when the database refuses
/// the note, the visit and what is known of it stay as they were.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn e2e_a_note_of_the_closer_that_fails_changes_nothing() {
    use vauban_web::services::access_decision::stamp_account_closer;
    let app = TestApp::spawn().await;
    let t = three_visits(app, "rs_note").await;
    let (id, visit) = t.visits[0];
    let mut conn = app.get_conn().await;
    let noted = async || -> Option<i32> {
        let mut conn = app.get_conn().await;
        proxy_sessions::table
            .filter(proxy_sessions::uuid.eq(visit))
            .select(proxy_sessions::decision_removal_by_id)
            .first(&mut conn)
            .await
            .unwrap()
    };
    let (owner, closer) = (t.users[0].user.id, Some(t.admin.user.id));
    let note = stamp_account_closer(&app.app_state, owner, closer);
    refusing_visit(app, id, 1, note).await;
    assert_eq!(noted().await, None);
    stamp_account_closer(&app.app_state, owner, closer).await;
    assert_eq!(noted().await, closer);
    test_db::cleanup(&mut conn).await;
}

/// An account is edited and stays open, from the page and over the API:
/// its visits go on, and nobody is noted as having closed the account.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn e2e_an_account_edited_and_kept_open_marks_no_visit() {
    let app = TestApp::spawn().await;
    let t = three_visits(app, "rs_edit").await;
    let mut conn = app.get_conn().await;
    let (_, key) =
        create_real_api_key(&mut conn, t.admin.user.id, &[ApiKeyScope::Admin], None).await;
    let user = &t.users[0].user;
    let server = TestServer::new(build_test_router(app.app_state.clone())).unwrap();
    let path = format!("/accounts/users/{}", user.uuid);
    let form = [
        ("username", user.username.as_str()),
        ("email", user.email.as_str()),
        ("first_name", "Edited"),
        ("is_active", "on"),
    ];
    let status = post(app, &server, &t.admin, &path, &form).await;
    assert!(matches!(status, 200 | 302 | 303), "{status}");
    let first_name = async || -> Option<String> {
        let mut conn = app.get_conn().await;
        users::table
            .filter(users::id.eq(user.id))
            .select(users::first_name)
            .first(&mut conn)
            .await
            .unwrap()
    };
    assert_eq!(first_name().await.as_deref(), Some("Edited"));
    let resp = server
        .put(&format!("/api/v1/accounts/{}", user.uuid))
        .add_header(header::AUTHORIZATION, app.api_key_header(&key))
        .json(&json!({ "first_name": "Again" }))
        .await;
    assert_eq!(resp.status_code().as_u16(), 200, "{}", resp.text());
    assert_eq!(first_name().await.as_deref(), Some("Again"));
    let (status, closer): (String, Option<i32>) = proxy_sessions::table
        .filter(proxy_sessions::uuid.eq(t.visits[0].1))
        .select((
            proxy_sessions::status,
            proxy_sessions::decision_removal_by_id,
        ))
        .first(&mut conn)
        .await
        .unwrap();
    assert_eq!((status.as_str(), closer), ("active", None));
    test_db::cleanup(&mut conn).await;
}

/// The row of a visit that never opened cannot be removed: it stays, and
/// the check, which finds no right behind it, ends it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn e2e_the_row_of_a_failed_open_left_by_an_outage_is_ended() {
    let app = TestApp::spawn().await;
    let t = three_visits(app, "rs_row").await;
    let mut conn = app.get_conn().await;
    let (_, left) =
        create_test_session_with_uuid(&mut conn, t.admin.user.id, t.asset.id, "mcp", "active")
            .await;
    vauban_web::services::mcp_session::forget_failed_open(&dead_pool(app), left).await;
    assert_eq!(row(app, left).await.status, "active");
    run_once(&app.app_state).await;
    let ended = row(app, left).await;
    assert_eq!(ended.status, "terminated");
    assert_eq!(
        ended.termination_reason.as_deref(),
        Some("no_tools_granted")
    );
    test_db::cleanup(&mut conn).await;
}

/// A claim the audit refuses, or confirms too late, is not made: the page
/// says so, and the late line is corrected. An opening the database refuses
/// is corrected too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_a_contestation_step_that_is_not_confirmed_is_not_made() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let author = create_admin_user(&mut conn, &app.auth_service, &unique_name("rs_auth")).await;
    let judge = create_admin_user(&mut conn, &app.auth_service, &unique_name("rs_judge")).await;
    let (opened, subject) = contested(app, &mut conn, author.user.id).await;
    let claimed = async || -> (String, Option<i32>) {
        let mut conn = app.get_conn().await;
        access_contestations::table
            .filter(access_contestations::id.eq(opened.id))
            .select((
                access_contestations::status,
                access_contestations::claimed_by_id,
            ))
            .first(&mut conn)
            .await
            .unwrap()
    };

    let mut state = app.app_state.clone();
    let _log = fake_audit(&mut state, false);
    let server = TestServer::new(build_test_router(state)).unwrap();
    let csrf = app.generate_csrf_token();
    let resp = server
        .post(&format!(
            "/sessions/mcp/contestations/{}/claim",
            opened.uuid
        ))
        .add_header(header::COOKIE, cookie(&judge, &csrf))
        .form(&[("csrf_token", csrf.as_str())])
        .await;
    let said = flash_of(&resp);
    assert!(said.contains(svc::CONTESTATION_AUDIT_REFUSED), "{said}");
    assert_eq!(claimed().await, ("open".into(), None));

    let mut state = app.app_state.clone();
    let log = late_audit(&mut state);
    svc::claim_contestation(&state, opened.uuid, judge.user.id)
        .await
        .expect_err("not confirmed");
    let lines = two_lines(&log).await;
    assert_eq!(lines[1]["change"], "claimed_not_applied");
    assert_eq!(claimed().await, ("open".into(), None));

    // The audit has the line; the database then refuses the row.
    let (visit, _) = seed_terminated_mcp(&mut conn, subject, author.user.id).await;
    let session = svc::load_session_by_uuid(&app.app_state, visit)
        .await
        .unwrap();
    let (asked, mut asking) = tokio::sync::mpsc::unbounded_channel();
    let (go, wait) = std::sync::mpsc::channel::<()>();
    let mut state = app.app_state.clone();
    let log = fake_audit_deciding(&mut state, move |_, _| {
        let _ = asked.send(());
        let _ = wait.recv_timeout(Duration::from_secs(4));
        true
    });
    let refuse = async {
        asking.recv().await.unwrap();
        let mut hold = RowHold::lock_table(app, "access_contestations").await;
        go.send(()).unwrap();
        hold.cancel_waiter("INSERT INTO \"access_contestations\"")
            .await;
        hold.commit().await;
        go.send(()).unwrap();
    };
    let open = svc::open_contestation(&state, &session, subject, "I needed this access");
    let (got, ()) = tokio::join!(open, refuse);
    assert!(
        matches!(got, Err(vauban_web::error::AppError::Database(_))),
        "{got:?}"
    );
    let lines = two_lines(&log).await;
    assert_eq!(lines[1]["applied"], false, "{lines:?}");
    let n: i64 = access_contestations::table
        .filter(access_contestations::session_uuid.eq(visit))
        .count()
        .get_result(&mut conn)
        .await
        .unwrap();
    assert_eq!(n, 0);
    test_db::cleanup(&mut conn).await;
}

/// A group that cannot be read is named by its number, never said to be
/// deleted.
#[tokio::test]
#[serial]
async fn e2e_a_group_that_cannot_be_read_is_not_said_to_be_gone() {
    let app = TestApp::spawn().await;
    let said = svc::group_label(&dead_pool(app), 41).await;
    assert_eq!(said, "Group 41 (name not available now)");
    assert_eq!(svc::group_label(&app.app_state, -1).await, svc::GROUP_GONE);
}

/// The database is lost in the middle of a page's action, after
/// vauban-access answered: nothing is opened, added or deleted, and the page
/// says why.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_an_action_the_database_leaves_midway_does_nothing_more() {
    let app = TestApp::spawn().await;
    for action in ["connect", "add", "delete"] {
        let t = three_visits(app, "rs_mid").await;
        let mut conn = app.get_conn().await;
        let group = create_test_asset_group(&mut conn, &unique_name("rs-ag")).await;
        let members = async || -> i64 {
            use vauban_web::schema::{asset_asset_groups as aag, asset_groups as ag};
            let mut conn = app.get_conn().await;
            aag::table
                .inner_join(ag::table)
                .filter(ag::uuid.eq(group))
                .count()
                .get_result(&mut conn)
                .await
                .unwrap()
        };
        let proxy = MockProxy::spawn(None, None);
        let state = own_pool(proxy.state(app)).await;
        let server = TestServer::new(build_test_router(state.clone())).unwrap();
        let csrf = app.generate_csrf_token();
        let table = if action == "delete" {
            "asset_groups"
        } else {
            "access_rules"
        };
        let asset = t.asset.uuid.to_string();
        let send = async {
            if action == "connect" {
                let r = connect(
                    &server,
                    &t.users[0],
                    t.asset.uuid,
                    &csrf,
                    &csrf,
                    "close the books",
                )
                .await;
                return toast(&r);
            }
            let (path, field) = if action == "add" {
                (
                    format!("/assets/manage/groups/{group}/add-asset"),
                    ("asset_uuids", asset.as_str()),
                )
            } else {
                (
                    format!("/assets/manage/groups/{group}/delete"),
                    ("confirm", "yes"),
                )
            };
            let r = server
                .post(&path)
                .add_header(header::COOKIE, cookie(&t.admin, &csrf))
                .form(&[("csrf_token", csrf.as_str()), field])
                .await;
            format!("{}{}", flash_of(&r), toast(&r))
        };
        let said = losing_the_database(app, &state, table, send).await;
        let want = if action == "connect" {
            "Database unavailable"
        } else {
            "Database connection error"
        };
        assert!(said.contains(want), "{action}: {said}");
        assert_eq!(members().await, 0, "{action}");
        let opened = proxy.received().await;
        assert!(
            !opened
                .iter()
                .any(|m| matches!(m, Message::McpSessionOpen { .. })),
            "{action}"
        );
        test_db::cleanup(&mut conn).await;
    }
}

/// An MCP asset is deleted and the database then refuses to close what
/// waits on it: the asset stays deleted, its visits ended. The visits end
/// in no given order: those left when the database was lost are ended by
/// the check, once the deletion no longer tries to.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn e2e_an_asset_deleted_during_an_outage_stays_deleted() {
    let app = TestApp::spawn().await;
    for lost in [None, Some(0), Some(1), Some(2)] {
        let t = three_visits(app, "rs_del").await;
        let mut conn = app.get_conn().await;
        let (asked, waiting) = create_test_session_with_uuid(
            &mut conn,
            t.users[0].user.id,
            t.asset.id,
            "mcp",
            "pending",
        )
        .await;
        let state = own_pool(app.app_state.clone()).await;
        let server = TestServer::new(build_test_router(state.clone())).unwrap();
        let path = format!("/assets/manage/{}/delete", t.asset.uuid);
        let send = post(app, &server, &t.admin, &path, &[]);
        let status = if let Some(held) = lost {
            let mut hold = RowHold::take(app, "proxy_sessions", t.visits[held].0).await;
            let pool = state.db_pool.clone();
            let lose = async {
                hold.wait_for_waiter(END).await;
                pool.close();
                hold.commit().await;
            };
            tokio::join!(send, lose).0
        } else {
            refusing_visit(app, asked, 1, send).await
        };
        assert!(matches!(status, 200 | 302 | 303), "{status}");
        let gone: bool = assets::table
            .filter(assets::id.eq(t.asset.id))
            .select(assets::is_deleted)
            .first(&mut conn)
            .await
            .unwrap();
        assert!(gone, "lost: {lost:?}");
        assert_eq!(row(app, waiting).await.status, "pending");
        if let Some(held) = lost {
            let under_way = row(app, t.visits[held].1).await;
            assert_eq!(under_way.status, "terminated");
            // The check leaves them to the deletion, still trying, and looks
            // again once it gave up.
            let proxy = MockProxy::spawn(None, None);
            run_once(&proxy.state(app)).await;
            let limit = vauban_web::services::mcp_change::PATIENCE + Duration::from_secs(5);
            let ended = async {
                for (_, visit) in &t.visits {
                    while row(app, *visit).await.status != "terminated" {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
            };
            let in_time = tokio::time::timeout(limit, ended).await;
            assert!(in_time.is_ok(), "a visit is still open, lost: {lost:?}");
        }
        for (_, visit) in &t.visits {
            assert_eq!(row(app, *visit).await.status, "terminated", "{lost:?}");
        }
        test_db::cleanup(&mut conn).await;
    }
}

/// The server of an MCP asset is moved over the API from a page: the page
/// is sent to the asset, and the visits of the old server end.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn e2e_a_server_moved_over_the_api_answers_a_page_with_its_address() {
    let app = TestApp::spawn().await;
    let t = three_visits(app, "rs_hx").await;
    let mut conn = app.get_conn().await;
    let (_, key) =
        create_real_api_key(&mut conn, t.admin.user.id, &[ApiKeyScope::Admin], None).await;
    let server = TestServer::new(build_test_router(app.app_state.clone())).unwrap();
    let resp = server
        .put(&format!("/api/v1/assets/manage/{}", t.asset.uuid))
        .add_header(header::AUTHORIZATION, app.api_key_header(&key))
        .add_header("HX-Request", "true")
        .json(&json!({ "port": t.asset.port + 1 }))
        .await;
    assert_eq!(resp.status_code().as_u16(), 200, "{}", resp.text());
    assert_eq!(
        resp.headers()["HX-Redirect"],
        format!("/assets/manage/{}", t.asset.uuid).as_str()
    );
    all_end(app, &t.visits).await;
    test_db::cleanup(&mut conn).await;
}

/// The SSH gateway of an SQL asset is given another address: the route of
/// the SQL asset moves one step, as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn e2e_a_moved_gateway_moves_the_route_of_its_sql_assets_as_before() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("rs_gw")).await;
    let gateway = create_test_ssh_asset(&mut conn, &unique_name("rs-gw"))
        .await
        .asset;
    // A sealed password: the form keeps it.
    diesel::update(assets::table.filter(assets::id.eq(gateway.id)))
        .set(
            assets::connection_config.eq(json!({ "auth_type": "password", "password": "v1:kept" })),
        )
        .execute(&mut conn)
        .await
        .unwrap();
    let sql = create_test_ssh_asset(&mut conn, &unique_name("rs-sql"))
        .await
        .asset;
    diesel::update(assets::table.filter(assets::id.eq(sql.id)))
        .set((
            assets::asset_type.eq(vauban_web::models::asset::AssetType::Postgres),
            assets::connection_username.eq("app"),
            assets::db_route_mode.eq("ssh_tls"),
            assets::ssh_gateway_asset_id.eq(gateway.id),
            assets::db_tls_server_name.eq("db.example.test"),
            assets::db_route_revision.eq(1),
        ))
        .execute(&mut conn)
        .await
        .unwrap();
    let server = TestServer::new(build_test_router(app.app_state.clone())).unwrap();
    let port = (gateway.port + 1).to_string();
    let host = gateway.hostname.to_string();
    let form = [
        ("name", gateway.name.as_str()),
        ("hostname", host.as_str()),
        ("port", port.as_str()),
        ("status", "online"),
        ("ssh_username", "ops"),
        ("ssh_auth_type", "password"),
    ];
    let path = format!("/assets/manage/{}/edit", gateway.uuid);
    let csrf = app.generate_csrf_token();
    let mut sent = vec![("csrf_token", csrf.as_str())];
    sent.extend(form);
    let resp = server
        .post(&path)
        .add_header(header::COOKIE, cookie(&admin, &csrf))
        .form(&sent)
        .await;
    let said = flash_of(&resp);
    assert!(said.contains("success"), "{said}{}", resp.text());
    let step: Option<i32> = assets::table
        .filter(assets::id.eq(sql.id))
        .select(assets::db_route_revision)
        .first(&mut conn)
        .await
        .unwrap();
    assert_eq!(step, Some(2));
    test_db::cleanup(&mut conn).await;
}

/// An SSH session whose recording is off ends without claiming one, as
/// before; an MCP visit always has its recording.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn e2e_only_an_mcp_visit_is_always_recorded() {
    let app = TestApp::spawn().await;
    let t = three_visits(app, "rs_rec").await;
    let mut conn = app.get_conn().await;
    let ssh = create_test_ssh_asset(&mut conn, &unique_name("rs-ssh"))
        .await
        .asset;
    let (_, shell) =
        create_test_session_with_uuid(&mut conn, t.admin.user.id, ssh.id, "ssh", "active").await;
    let mut state = app.app_state.clone();
    state.config.recording.enabled = false;
    for (visit, recorded) in [(shell, false), (t.visits[0].1, true)] {
        let open = row(app, visit).await;
        vauban_web::services::session_termination::terminate_live_session(
            &state,
            &open,
            "user_terminated",
            None,
        )
        .await
        .unwrap();
        let ended = row(app, visit).await;
        assert_eq!(ended.status, "terminated");
        assert_eq!(
            (ended.is_recorded, ended.recording_path.is_some()),
            (recorded, recorded)
        );
    }
    test_db::cleanup(&mut conn).await;
}

/// The layer that carries an MCP action to its end: with no database the
/// action still goes to its handler, which refuses on its own; a body over
/// the limit never reaches an MCP handler; one announced over the limit on
/// a shared route is left to that route.
#[tokio::test]
#[serial]
async fn limit_the_layer_that_carries_an_action_bounds_its_body() {
    use vauban_web::middleware::run_to_end::run_to_end;
    let app = TestApp::spawn().await;
    let small = "a=b".to_string();
    let large = "a".repeat((2 << 20) + 1);
    let id = Uuid::new_v4();
    for (path, body, announced, status, read) in [
        (format!("/assets/manage/{id}/edit"), &small, true, 200, 3),
        ("/sessions/mcp/access/new".into(), &large, true, 413, 0),
        ("/sessions/mcp/access/new".into(), &large, false, 413, 0),
        (
            "/api/v1/access-rules".into(),
            &large,
            true,
            200,
            large.len(),
        ),
    ] {
        let seen = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = std::sync::Arc::clone(&seen);
        let router = Router::new()
            .fallback(move |req: Request<Body>| async move {
                let got = axum::body::to_bytes(req.into_body(), usize::MAX)
                    .await
                    .unwrap();
                count.store(got.len(), std::sync::atomic::Ordering::Relaxed);
                StatusCode::OK
            })
            .layer(axum::middleware::from_fn_with_state(
                dead_pool(app),
                run_to_end,
            ))
            .layer(axum::middleware::from_fn(
                crate::common::as_an_administrator,
            ));
        let mut req = Request::builder().method("POST").uri(&path);
        if announced {
            req = req.header(header::CONTENT_LENGTH, body.len());
        }
        let resp = router
            .oneshot(req.body(Body::from(body.clone())).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), status, "{path}");
        assert_eq!(
            seen.fetch_add(0, std::sync::atomic::Ordering::Relaxed),
            read,
            "{path}"
        );
    }
}

/// Attack: the database is away when the layer asks what the action is about,
/// and the browser leaves: the action still goes to its end, for its audit
/// line may already be announced.
#[tokio::test]
#[serial]
async fn attack_an_action_nobody_can_name_still_goes_to_its_end() {
    use std::sync::Arc;
    use tokio::sync::Notify;
    let app = TestApp::spawn().await;
    let id = Uuid::new_v4();
    for path in [
        format!("/assets/manage/{id}/edit"),
        format!("/assets/access/{id}/edit"),
        format!("/sessions/{id}/terminate"),
    ] {
        let (began, go, ended) = <(Arc<Notify>, Arc<Notify>, Arc<Notify>)>::default();
        let (b, g, e) = (began.clone(), go.clone(), ended.clone());
        let router = Router::new()
            .fallback(move || async move {
                b.notify_one();
                g.notified().await;
                e.notify_one();
            })
            .layer(axum::middleware::from_fn_with_state(
                dead_pool(app),
                vauban_web::middleware::run_to_end::run_to_end,
            ))
            .layer(axum::middleware::from_fn(
                crate::common::as_an_administrator,
            ));
        let req = Request::builder().method("POST").uri(&path);
        let browser = tokio::spawn(router.oneshot(req.body(Body::empty()).unwrap()));
        began.notified().await;
        browser.abort();
        let _ = browser.await;
        go.notify_one();
        tokio::time::timeout(std::time::Duration::from_secs(5), ended.notified())
            .await
            .unwrap_or_else(|_| panic!("{path}: left before its end"));
    }
}

/// The link to the proxy is dated when it is made: the visits left over by
/// the proxy before are the ones older than it.
#[tokio::test]
#[serial]
async fn e2e_the_link_to_the_proxy_dates_the_visits_left_over() {
    let app = TestApp::spawn().await;
    let t = three_visits(app, "rs_link").await;
    let before = Utc::now();
    let proxy = MockProxy::spawn(None, None);
    let state = proxy.state(app);
    let since = state.proxy_mcp.as_ref().unwrap().linked_at();
    assert!(before <= since && since <= Utc::now());
    let mut conn = app.get_conn().await;
    let (_, fresh) =
        create_test_session_with_uuid(&mut conn, t.users[0].user.id, t.asset.id, "mcp", "active")
            .await;
    for (visit, at) in [
        (t.visits[0].1, since - chrono::Duration::seconds(5)),
        (fresh, since + chrono::Duration::seconds(5)),
    ] {
        diesel::update(proxy_sessions::table.filter(proxy_sessions::uuid.eq(visit)))
            .set((
                proxy_sessions::connected_at.eq(at),
                proxy_sessions::created_at.eq(at),
            ))
            .execute(&mut conn)
            .await
            .unwrap();
    }
    vauban_web::services::mcp_recheck::reap_left_over_visits(&state, since).await;
    assert_eq!(row(app, t.visits[0].1).await.status, "terminated");
    assert_eq!(row(app, fresh).await.status, "active");
    test_db::cleanup(&mut conn).await;
}

/// A correction the audit refuses every time is given up after a bounded
/// number of tries, and the log keeps what it said.
#[tokio::test]
#[serial]
async fn limit_a_correction_refused_every_time_is_given_up_in_the_log() {
    let app = TestApp::spawn().await;
    let mut state = app.app_state.clone();
    let log: AuditLog = fake_audit(&mut state, false);
    let (said, _guard) = crate::web::mcp_recheck_paths_e2e_test::capture();
    let line = vauban_web::ipc::AuditEvent::new(AuditEventType::McpHitlDecided, "{\"lost\":1}");
    vauban_web::services::audit::correct(&state, line).await;
    for (tries, wait) in [(2, 5), (3, 30), (4, 120), (5, 600)] {
        tokio::task::yield_now().await;
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(wait)).await;
        tokio::time::resume();
        for _ in 0..200 {
            if log.lock().unwrap().len() == tries {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(log.lock().unwrap().len(), tries);
        // The refusal reaches web before the next wait starts.
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let said = said.text();
    assert!(said.contains("correction given up"), "{said}");
    assert!(said.contains("lost"), "{said}");
}
