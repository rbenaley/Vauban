//! E2E -- an audit that answers too late, and one refusal among many.
//!
//! An action whose audit line is not confirmed in time is not done, and a
//! line correcting it follows. A contestation the database refuses to
//! release holds back no other. The lists reload after the last of a burst
//! of events.
use std::time::Duration;

use axum::http::header::COOKIE;
use axum_test::TestServer;
use chrono::Utc;
use diesel::{ExpressionMethods, QueryDsl};
use diesel_async::RunQueryDsl;
use serde_json::Value;
use serial_test::serial;
use shared::messages::AuditEventType;
use vauban_web::models::access_contestation::{STATUS_OPEN, STATUS_UNDER_REVIEW};
use vauban_web::schema::access_contestations;
use vauban_web::services::access_contestation as svc;

use crate::common::{
    AuditLog, RowHold, TestApp, build_test_router, config_of, fake_audit, fake_audit_deciding,
    flash_of, test_db,
};
use crate::fixtures::{create_admin_user, create_test_user, unique_name};
use crate::web::mcp_contestation_claims_e2e_test::contested;
use crate::web::mcp_contestation_user_zone_e2e_test::seed_terminated_mcp;
use crate::web::mcp_gaps_e2e_test::MockProxy;
use crate::web::mcp_rule_prune_e2e_test::{catalogue, cookie, fixture, mcp_asset};

/// An audit that confirms its first line after the 5 s web waits for it.
pub(crate) fn late_audit(state: &mut vauban_web::AppState) -> AuditLog {
    let first = std::sync::atomic::AtomicBool::new(true);
    fake_audit_deciding(state, move |_, _| {
        if first.swap(false, std::sync::atomic::Ordering::Relaxed) {
            std::thread::sleep(vauban_web::waits::wait(Duration::from_millis(5500)));
        }
        true
    })
}

/// The line, then its correction.
pub(crate) async fn two_lines(log: &AuditLog) -> Vec<Value> {
    for _ in 0..500 {
        let got = log.lock().unwrap().clone();
        if got.len() >= 2 {
            return got
                .iter()
                .map(|(_, d)| serde_json::from_str(d).unwrap())
                .collect();
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("no correction followed: {:?}", log.lock().unwrap());
}

/// The audit confirms too late: the tool is not approved, the contestation
/// is not opened, both say so, and the log is corrected.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_an_audit_answering_too_late_does_nothing_and_is_corrected() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let f = fixture(app, "late").await;
    let asset = mcp_asset(app, f.ag_id, catalogue(&["read"], false)).await;
    let before = config_of(app, &asset).await;
    let approve = async {
        let mut state = app.app_state.clone();
        let log = late_audit(&mut state);
        let server = TestServer::new(build_test_router(state)).unwrap();
        let csrf = app.generate_csrf_token();
        let shown = vauban_web::services::mcp_discover::approve_all_digest(&before);
        let r = server
            .post(&format!("/assets/manage/{}/approve-mcp-tools", asset.uuid))
            .add_header(COOKIE, cookie(&f.admin, &csrf))
            .form(&[("csrf_token", csrf.as_str()), ("shown", shown.as_str())])
            .await;
        assert!(
            flash_of(&r).contains("Nothing was saved"),
            "{}",
            flash_of(&r)
        );
        two_lines(&log).await
    };
    let subject = create_test_user(&mut conn, &app.auth_service, &unique_name("late_s")).await;
    let (visit, _) = seed_terminated_mcp(&mut conn, subject.user.id, f.admin.user.id).await;
    let contest = async {
        let mut state = app.app_state.clone();
        let log = late_audit(&mut state);
        let session = svc::load_session_by_uuid(&state, visit).await.unwrap();
        svc::open_contestation(&state, &session, subject.user.id, "I needed this access")
            .await
            .expect_err("not confirmed, not opened");
        two_lines(&log).await
    };
    let (approved, contested) = tokio::join!(approve, contest);
    assert_eq!(config_of(app, &asset).await, before, "nothing approved");
    assert_eq!(approved[1]["action"], "mcp_approve_tools_not_applied");
    assert_eq!(approved[1]["reason"], "audit_not_confirmed");
    assert_ne!(contested[0], contested[1], "{contested:?}");
    assert_eq!(contested[1]["applied"], false, "{contested:?}");
    let opened: i64 = access_contestations::table
        .filter(access_contestations::session_uuid.eq(visit))
        .count()
        .get_result(&mut conn)
        .await
        .unwrap();
    assert_eq!(opened, 0);
    test_db::cleanup(&mut conn).await;
}

/// The same for a supervisor's decision on a call and for a change of the
/// identity setting: not confirmed in time, not done, and corrected.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_a_late_audit_corrects_a_decision_and_an_identity_change() {
    let app = TestApp::spawn().await;
    let decision = async {
        let mut state = app.app_state.clone();
        let log = late_audit(&mut state);
        let details = serde_json::json!({
            "event": "hitl_decided", "session_id": "s", "actor_user_id": "u", "decision": "allow",
        });
        vauban_web::services::mcp_control::audit_hitl_decision(&state, &details)
            .await
            .expect_err("not confirmed");
        two_lines(&log).await
    };
    let forwarding = async {
        let mut state = app.app_state.clone();
        let log = late_audit(&mut state);
        let details = serde_json::json!({"action": "x", "asset": "a", "forward_identity": true});
        vauban_web::services::mcp_identity_key::audit_forwarding_first(&state, "u", &details)
            .await
            .expect_err("not confirmed");
        two_lines(&log).await
    };
    for lines in <[_; 2]>::from(tokio::join!(decision, forwarding)) {
        assert_ne!(lines[0], lines[1]);
        assert_eq!(lines[1]["reason"], "audit_not_confirmed", "{lines:?}");
    }
}

/// A visit needs the asset's signing key made: the audit confirms it too
/// late, so no key is kept, and the line is corrected.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_a_signing_key_confirmed_too_late_is_not_kept() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let f = fixture(app, "late_key").await;
    let mut config = catalogue(&["read"], true);
    config["forward_identity_headers"] = serde_json::json!(true);
    let asset = mcp_asset(app, f.ag_id, config.clone()).await;
    let mut state = app.app_state.clone();
    state.vault_client = Some(crate::web::mcp_gaps_e2e_test::fake_vault());
    let log = late_audit(&mut state);
    let used = vauban_web::services::mcp_identity_key::seal_missing_identity_key(
        &state,
        asset.id,
        &asset.uuid,
        &config,
    )
    .await
    .unwrap();
    assert_eq!(used, config, "the visit gets no key either");
    let lines = two_lines(&log).await;
    assert_eq!(lines[1]["reason"], "audit_not_confirmed", "{lines:?}");
    assert_eq!(config_of(app, &asset).await, config);
    test_db::cleanup(&mut conn).await;
}

/// Attack: the caller leaves while the key of its first visit is announced.
/// The log never names a key the asset does not have.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_a_caller_that_leaves_during_the_seal_leaves_no_false_line() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let f = fixture(app, "late_left").await;
    let mut config = catalogue(&["read"], true);
    config["forward_identity_headers"] = serde_json::json!(true);
    let asset = mcp_asset(app, f.ag_id, config.clone()).await;
    let mut state = app.app_state.clone();
    state.vault_client = Some(crate::web::mcp_gaps_e2e_test::fake_vault());
    let (announced, seen) = std::sync::mpsc::channel::<()>();
    let (answer, go) = std::sync::mpsc::channel::<()>();
    let log = fake_audit_deciding(&mut state, move |_, _| {
        announced.send(()).unwrap();
        go.recv().is_ok()
    });
    let (id, uuid) = (asset.id, asset.uuid);
    let open = tokio::spawn(async move {
        vauban_web::services::mcp_identity_key::seal_missing_identity_key(
            &state, id, &uuid, &config,
        )
        .await
    });
    tokio::task::spawn_blocking(move || seen.recv().unwrap())
        .await
        .unwrap();
    open.abort();
    assert!(open.await.unwrap_err().is_cancelled());
    answer.send(()).unwrap();
    let mut kept = Value::Null;
    for _ in 0..500 {
        kept = config_of(app, &asset).await;
        if kept["identity_public_key"].is_string() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let said: Value = serde_json::from_str(&log.lock().unwrap()[0].1).unwrap();
    let kept = vauban_web::services::mcp_identity_key::identity_key_fingerprint(&kept);
    assert!(kept.is_some(), "announced, and not made: {said}");
    assert_eq!(
        said["identity_public_key_sha256"],
        serde_json::json!(kept),
        "{said}"
    );
    test_db::cleanup(&mut conn).await;
}

/// The audit refuses a correction: it is sent again by itself, once
/// confirmed no more.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn battle_a_refused_correction_is_sent_again_until_it_is_confirmed() {
    let app = TestApp::spawn().await;
    let mut state = app.app_state.clone();
    let first = std::sync::atomic::AtomicBool::new(true);
    let log = fake_audit_deciding(&mut state, move |_, _| {
        !first.swap(false, std::sync::atomic::Ordering::Relaxed)
    });
    let line = vauban_web::ipc::AuditEvent::new(AuditEventType::McpHitlDecided, "{}".to_string());
    vauban_web::services::audit::correct(&state, line).await;
    assert_eq!(log.lock().unwrap().len(), 1, "refused once");
    // The next try comes after 5 s, the one after it 30 s later.
    let lines = two_lines(&log).await;
    assert_eq!(lines[0], lines[1]);
}

/// The database is lost right after the audit confirmed that an asset
/// forwards identity: the asset is neither created nor changed, and the
/// line is corrected.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_an_identity_change_the_database_loses_is_corrected() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let f = fixture(app, "late_db").await;
    let asset = mcp_asset(app, f.ag_id, catalogue(&["read"], true)).await;
    let before = config_of(app, &asset).await;
    let fresh = format!("{}.late.test", unique_name("new"));
    let port = asset.port.to_string();
    for (path, name, host, reason) in [
        (
            "/assets/manage/new".to_string(),
            unique_name("late-new"),
            fresh.as_str(),
            "not_created",
        ),
        (
            format!("/assets/manage/{}/edit", asset.uuid),
            asset.name.clone(),
            asset.hostname.as_str(),
            "database_error",
        ),
    ] {
        let mut state = app.app_state.clone();
        state.vault_client = Some(crate::web::mcp_gaps_e2e_test::fake_vault());
        state.db_pool = vauban_web::db::create_pool(&state.config).await.unwrap();
        let pool = state.db_pool.clone();
        let log = fake_audit_deciding(&mut state, move |_, _| {
            pool.close();
            true
        });
        let server = TestServer::new(build_test_router(state)).unwrap();
        let csrf = app.generate_csrf_token();
        let r = server
            .post(&path)
            .add_header(COOKIE, cookie(&f.admin, &csrf))
            .form(&[
                ("csrf_token", csrf.as_str()),
                ("name", name.as_str()),
                ("hostname", host),
                ("port", port.as_str()),
                ("asset_type", "mcp"),
                ("status", "online"),
                ("mcp_forward_identity", "on"),
            ])
            .await;
        let said = flash_of(&r);
        assert!(said.contains("Database connection error"), "{path}: {said}");
        // Its identity, and the server when it got that far: each corrected.
        let announced = 1 + usize::from(reason == "not_created");
        let lines: Vec<Value> = {
            let log = log.lock().unwrap();
            let lines = log.iter().map(|(_, d)| serde_json::from_str(d).unwrap());
            lines.collect()
        };
        assert_eq!(lines.len(), 2 * announced, "{lines:?}");
        assert_eq!(lines[lines.len() - 1]["reason"], reason, "{lines:?}");
        if announced == 2 {
            assert_eq!(lines[2]["reason"], "not_written", "{lines:?}");
        }
    }
    assert_eq!(config_of(app, &asset).await, before);
    let created: i64 = vauban_web::schema::assets::table
        .filter(vauban_web::schema::assets::hostname.eq(&fresh))
        .count()
        .get_result(&mut conn)
        .await
        .unwrap();
    assert_eq!(created, 0);
    test_db::cleanup(&mut conn).await;
}

/// Three claims have expired and the database refuses to release the
/// first: the two others go back to the queue, the refused one is
/// corrected and released by the next pass.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn battle_a_claim_the_database_refuses_to_release_holds_back_no_other() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let author = create_admin_user(&mut conn, &app.auth_service, &unique_name("rel_a")).await;
    let away = create_admin_user(&mut conn, &app.auth_service, &unique_name("rel_b")).await;
    let mut ids = Vec::new();
    for _ in 0..3 {
        let (row, _) = contested(app, &mut conn, author.user.id).await;
        svc::claim_contestation(&app.app_state, row.uuid, away.user.id)
            .await
            .unwrap();
        ids.push(row.id);
    }
    let now = Utc::now();
    diesel::update(access_contestations::table.filter(access_contestations::id.eq_any(&ids)))
        .set(access_contestations::claimed_at.eq(now - chrono::Duration::hours(25)))
        .execute(&mut conn)
        .await
        .unwrap();
    let statuses = async |conn: &mut vauban_web::db::DbConnection| -> Vec<String> {
        access_contestations::table
            .filter(access_contestations::id.eq_any(&ids))
            .order(access_contestations::id)
            .select(access_contestations::status)
            .load(conn)
            .await
            .unwrap()
    };
    let mut state = app.app_state.clone();
    let log = fake_audit(&mut state, true);
    let mut hold = RowHold::take(app, "access_contestations", ids[0]).await;
    let refuse = async {
        hold.cancel_waiter("UPDATE \"access_contestations\"").await;
        hold.commit().await;
    };
    let release = || vauban_web::handlers::web::release_expired_contestation_claims(&state, now);
    let (released, ()) = tokio::join!(release(), refuse);
    assert_eq!(released.unwrap(), 2);
    assert_eq!(
        statuses(&mut conn).await,
        [STATUS_UNDER_REVIEW, STATUS_OPEN, STATUS_OPEN]
    );
    let corrected = log
        .lock()
        .unwrap()
        .iter()
        .filter(|(t, d)| {
            *t == AuditEventType::McpContestationClaimChanged && d.contains("expired_not_applied")
        })
        .count();
    assert_eq!(corrected, 1);
    assert_eq!(release().await.unwrap(), 1, "the next pass");
    assert_eq!(statuses(&mut conn).await, vec![STATUS_OPEN; 3]);
    test_db::cleanup(&mut conn).await;
}

/// Each MCP list reloads during a burst of events and once more after the
/// last one, on two elements: htmx gives one element one timer.
#[tokio::test]
#[serial]
async fn e2e_the_mcp_lists_reload_after_the_last_of_two_close_events() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("rel_ws")).await;
    let csrf = app.generate_csrf_token();
    let proxy = MockProxy::spawn(None, None);
    let server = TestServer::new(build_test_router(proxy.state(app))).unwrap();
    for (path, id) in [
        ("/sessions/mcp", "mcp-hitl-ws-trigger"),
        ("/sessions/active", "mcp-session-state-ws-trigger"),
        ("/sessions/mcp/contestations", "contestation-ws-trigger"),
    ] {
        let html = server
            .get(path)
            .add_header(COOKIE, cookie(&admin, &csrf))
            .await
            .text();
        let trigger = |id: &str| -> String {
            let at = html
                .find(&format!("id=\"{id}\""))
                .unwrap_or_else(|| panic!("{path}: no {id}"));
            // The value holds a `>`: the tag is not cut at the first one.
            let tag = &html[at..];
            let from = tag.find("hx-trigger=\"").unwrap() + 12;
            tag[from..].split('"').next().unwrap().to_string()
        };
        let (during, after) = (trigger(id), trigger(&format!("{id}-last")));
        let events = during.strip_suffix(" throttle:500ms").expect("a throttle");
        assert_eq!(after, format!("{events} delay:700ms"), "{path}");
    }
    test_db::cleanup(&mut conn).await;
}
