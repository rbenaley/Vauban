//! Failure paths of the MCP catalogue, contestation and drift services
//! that a happy-path test never reaches (MCP Arch §13.5): a database that
//! cannot hand out a connection (a pool on a dead address), a query the
//! database fails (a table held by the test, the waiting statement
//! cancelled), and a catalogue handler mounted without the router's
//! permission layer so its own re-check is what refuses.
use axum::Extension;
use axum::Router;
use axum::http::header::COOKIE;
use axum::routing::post;
use axum_test::TestServer;
use diesel::{ExpressionMethods, QueryDsl};
use diesel_async::AsyncPgConnection;
use diesel_async::RunQueryDsl;
use diesel_async::pooled_connection::AsyncDieselConnectionManager;
use diesel_async::pooled_connection::deadpool::Pool;
use serial_test::serial;
use vauban_web::AppState;
use vauban_web::auth::PermissionContext;
use vauban_web::middleware::auth::AuthUser;
use vauban_web::schema::assets;
use vauban_web::services::access_contestation as svc;

use super::mcp_rule_prune_e2e_test::{catalogue, fixture, mcp_asset};
use crate::common::{RowHold, TestApp, flash_of, test_db};
use crate::fixtures::{create_admin_user, create_test_session_with_uuid, unique_name};

/// `state` on a pool whose database cannot be reached.
pub(crate) fn dead_pool(app: &TestApp) -> AppState {
    let mut state = app.app_state.clone();
    state.db_pool = Pool::builder(AsyncDieselConnectionManager::<AsyncPgConnection>::new(
        "postgresql://nobody:none@127.0.0.1:1/none",
    ))
    .max_size(1)
    .build()
    .unwrap();
    state
}

/// The three catalogue handlers alone, behind a signed-in administrator
/// and, when `manage`, the `assets:manage` permission; no router
/// permission layer in front.
fn bare_catalogue(state: AppState, admin: &crate::fixtures::TestUser, manage: bool) -> TestServer {
    use vauban_web::handlers::web::{
        approve_mcp_tools_web, disapprove_mcp_tool_web, discover_mcp_tools_web,
    };
    let perms = PermissionContext {
        assets_manage: manage,
        ..PermissionContext::default()
    };
    let user = AuthUser {
        uuid: admin.user.uuid.to_string(),
        username: admin.user.username.clone(),
        mfa_verified: true,
        is_superuser: true,
        is_staff: true,
    };
    let router = Router::new()
        .route(
            "/assets/manage/{uuid}/discover-mcp-tools",
            post(discover_mcp_tools_web),
        )
        .route(
            "/assets/manage/{uuid}/approve-mcp-tools",
            post(approve_mcp_tools_web),
        )
        .route(
            "/assets/manage/{uuid}/disapprove-mcp-tool",
            post(disapprove_mcp_tool_web),
        )
        .layer(Extension(perms))
        .layer(Extension(user))
        .with_state(state);
    TestServer::new(router).unwrap()
}

async fn post_form(
    app: &TestApp,
    server: &TestServer,
    path: &str,
    extra: &[(&str, &str)],
) -> axum_test::TestResponse {
    let csrf = app.generate_csrf_token();
    let mut form: Vec<(&str, &str)> = vec![("csrf_token", csrf.as_str())];
    form.extend_from_slice(extra);
    server
        .post(path)
        .add_header(COOKIE, format!("__vauban_csrf={csrf}"))
        .form(&form)
        .await
}

/// Without `assets:manage`, the disapproval handler's own re-check refuses
/// (frozen sentence) and sends the browser back to the asset list; the
/// catalogue is untouched.
#[tokio::test]
#[serial]
async fn attack_mcp_disapprove_handler_refuses_without_assets_manage_on_its_own() {
    let app = TestApp::spawn().await;
    let f = fixture(app, "bare_perm").await;
    let asset = mcp_asset(app, f.ag_id, catalogue(&["echo"], true)).await;
    let server = bare_catalogue(app.app_state.clone(), &f.admin, false);
    let r = post_form(
        app,
        &server,
        &format!("/assets/manage/{}/disapprove-mcp-tool", asset.uuid),
        &[("tool_name", "echo")],
    )
    .await;
    assert_eq!(r.status_code().as_u16(), 303, "{}", r.text());
    assert_eq!(
        r.headers().get("location").and_then(|v| v.to_str().ok()),
        Some("/assets/manage")
    );
    assert!(flash_of(&r).contains("Only administrators can disapprove MCP tools"));
    assert_eq!(
        crate::common::config_of(app, &asset).await,
        asset.connection_config
    );
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

/// A database that cannot hand out a connection: discovery, approval and
/// disapproval each answer "Database connection error" and write nothing.
#[tokio::test]
#[serial]
async fn mcp_catalogue_handlers_answer_a_dead_database_with_a_connection_error() {
    let app = TestApp::spawn().await;
    let f = fixture(app, "bare_dead").await;
    let asset = mcp_asset(app, f.ag_id, catalogue(&["echo"], true)).await;
    let server = bare_catalogue(dead_pool(app), &f.admin, true);
    for (action, extra) in [
        ("discover-mcp-tools", vec![]),
        ("approve-mcp-tools", vec![("shown", "x")]),
        ("disapprove-mcp-tool", vec![("tool_name", "echo")]),
    ] {
        let r = post_form(
            app,
            &server,
            &format!("/assets/manage/{}/{action}", asset.uuid),
            &extra,
        )
        .await;
        assert!(
            flash_of(&r).contains("Database connection error"),
            "{action}: {}",
            flash_of(&r)
        );
    }
    assert_eq!(
        crate::common::config_of(app, &asset).await,
        asset.connection_config
    );
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

/// The asset cannot be read (the database fails the query): each handler
/// answers "Database error" before anything is audited or written.
#[tokio::test]
#[serial]
async fn mcp_catalogue_handlers_answer_a_failed_asset_read_with_a_database_error() {
    let app = TestApp::spawn().await;
    let f = fixture(app, "bare_read").await;
    let asset = mcp_asset(app, f.ag_id, catalogue(&["echo"], true)).await;
    let mut state = app.app_state.clone();
    let log = crate::common::fake_audit(&mut state, true);
    let server = bare_catalogue(state, &f.admin, true);
    for (action, extra) in [
        ("discover-mcp-tools", vec![]),
        ("approve-mcp-tools", vec![("shown", "x")]),
        ("disapprove-mcp-tool", vec![("tool_name", "echo")]),
    ] {
        let mut lock = RowHold::lock_table(app, "assets").await;
        let path = format!("/assets/manage/{}/{action}", asset.uuid);
        let request = post_form(app, &server, &path, &extra);
        let cancel = async {
            lock.cancel_waiter("SELECT \"assets\"").await;
            lock.commit().await;
        };
        let (r, ()) = tokio::join!(request, cancel);
        assert!(
            flash_of(&r).contains("Database error"),
            "{action}: {}",
            flash_of(&r)
        );
    }
    assert!(log.lock().unwrap().is_empty(), "nothing announced");
    assert_eq!(
        crate::common::config_of(app, &asset).await,
        asset.connection_config
    );
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

/// Courtesy lookups (who to signal, who to show as authors, whose visits
/// to notify) answer empty on a dead database instead of failing.
#[tokio::test]
#[serial]
async fn mcp_courtesy_lookups_answer_empty_on_a_dead_database() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("dead_look")).await;
    let asset = mcp_asset(
        app,
        fixture(app, "dead_look_f").await.ag_id,
        catalogue(&["echo"], true),
    )
    .await;
    let (_, visit) =
        create_test_session_with_uuid(&mut conn, admin.user.id, asset.id, "mcp", "active").await;
    let session = svc::load_session_by_uuid(&app.app_state, visit)
        .await
        .unwrap();
    let dead = dead_pool(app);
    assert!(svc::user_uuids_of(&dead, &[admin.user.id]).await.is_empty());
    assert!(svc::decision_authors_of(&dead, visit).await.is_empty());
    assert!(
        vauban_web::services::mcp_tool_drift::owners_of(&dead, &[session])
            .await
            .is_empty()
    );
    test_db::cleanup(&mut conn).await;
}

/// The take-over cannot read its contestation (the database fails the
/// query): a database error, and the claim is unchanged.
#[tokio::test]
#[serial]
async fn mcp_a_take_over_whose_contestation_cannot_be_read_is_a_database_error() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let author = create_admin_user(&mut conn, &app.auth_service, &unique_name("to_read_a")).await;
    let (row, _) =
        crate::web::mcp_contestation_claims_e2e_test::contested(app, &mut conn, author.user.id)
            .await;
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("to_read_b")).await;
    let mut lock = RowHold::lock_table(app, "access_contestations").await;
    let take = svc::take_over_contestation(&app.app_state, row.uuid, admin.user.id);
    let cancel = async {
        lock.cancel_waiter("SELECT \"access_contestations\"").await;
        lock.commit().await;
    };
    let (got, ()) = tokio::join!(take, cancel);
    assert!(
        matches!(got, Err(vauban_web::error::AppError::Database(_))),
        "{got:?}"
    );
    let claimed: Option<i32> = vauban_web::schema::access_contestations::table
        .filter(vauban_web::schema::access_contestations::id.eq(row.id))
        .select(vauban_web::schema::access_contestations::claimed_by_id)
        .first(&mut conn)
        .await
        .unwrap();
    assert_eq!(claimed, None);
    test_db::cleanup(&mut conn).await;
}

/// A due drift mail the sweep cannot queue (the approver lookup fails):
/// nothing sent, the mail stays due for the next sweep.
#[tokio::test]
#[serial]
async fn mcp_a_due_drift_mail_the_sweep_cannot_queue_stays_due() {
    use vauban_web::services::mcp_drift_mail::{DriftChange, note, send_all_due};
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let f = fixture(app, "sweep_fail").await;
    let asset = mcp_asset(app, f.ag_id, catalogue(&["echo"], true)).await;
    let (cfg, _) = note(
        asset.connection_config.clone(),
        &DriftChange {
            tool: "echo".into(),
            fields: "description".into(),
        },
        None,
        chrono::Utc::now().timestamp() - 3600,
    );
    diesel::update(assets::table.filter(assets::id.eq(asset.id)))
        .set(assets::connection_config.eq(&cfg))
        .execute(&mut conn)
        .await
        .unwrap();
    let mut state = app.app_state.clone();
    state.mailer = vauban_web::services::mailer::Mailer::new(
        std::sync::Arc::new(tokio::sync::Notify::new()),
        true,
        5,
    );
    let mut lock = RowHold::lock_table(app, "users").await;
    let sweep = send_all_due(&state);
    let cancel = async {
        lock.cancel_waiter("SELECT \"users\".\"email\"").await;
        lock.commit().await;
    };
    let (sent, ()) = tokio::join!(sweep, cancel);
    assert_eq!(sent, 0);
    let kept: serde_json::Value = assets::table
        .filter(assets::id.eq(asset.id))
        .select(assets::connection_config)
        .first(&mut conn)
        .await
        .unwrap();
    assert_eq!(kept, cfg, "the mail stays due");
    test_db::cleanup(&mut conn).await;
}

/// The proxy-restart reap cannot cut one visit (the database fails its
/// conditional cut): that visit stays live with no decision, the decision
/// announced for it first is corrected (`mcp_access_decision_not_applied`,
/// `database_error`), and the reap goes on to cut the next one.
#[tokio::test]
#[serial]
async fn mcp_a_reap_cut_the_database_fails_leaves_the_visit_undecided() {
    use shared::messages::AuditEventType;
    use vauban_web::schema::proxy_sessions;
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let mut state = app.app_state.clone();
    let audit = crate::common::fake_audit_deciding(&mut state, |_, _| true);
    let user = create_admin_user(&mut conn, &app.auth_service, &unique_name("reap_fail")).await;
    let asset = mcp_asset(
        app,
        fixture(app, "reap_fail_f").await.ag_id,
        catalogue(&["echo"], true),
    )
    .await;
    let (stuck_id, stuck) =
        create_test_session_with_uuid(&mut conn, user.user.id, asset.id, "mcp", "active").await;
    let (_, cut) =
        create_test_session_with_uuid(&mut conn, user.user.id, asset.id, "mcp", "active").await;

    let mut hold = RowHold::take(app, "proxy_sessions", stuck_id).await;
    let reap = vauban_web::services::mcp_recheck::terminate_live_mcp_on_proxy_restart(&state);
    let cancel = async {
        hold.cancel_waiter("UPDATE \"proxy_sessions\"").await;
        hold.commit().await;
    };
    tokio::join!(reap, cancel);

    let row = |uuid| {
        proxy_sessions::table
            .filter(proxy_sessions::uuid.eq(uuid))
            .select((
                proxy_sessions::status,
                proxy_sessions::decision_id,
                proxy_sessions::termination_reason,
            ))
    };
    let (status, decision, reason): (String, Option<String>, Option<String>) =
        row(stuck).first(&mut conn).await.unwrap();
    assert_eq!((status.as_str(), decision, reason), ("active", None, None));
    let (status, decision, reason): (String, Option<String>, Option<String>) =
        row(cut).first(&mut conn).await.unwrap();
    assert_eq!(status, "terminated", "the reap went on");
    assert!(decision.is_some());
    assert_eq!(reason.as_deref(), Some("mcp_proxy_restart"));
    let decided: Vec<String> = audit
        .lock()
        .unwrap()
        .iter()
        .filter(|(t, _)| *t == AuditEventType::McpAccessDecision)
        .map(|(_, d)| d.clone())
        .collect();
    assert!(
        decided.iter().any(|d| d.contains(&cut.to_string())),
        "{decided:?}"
    );
    let stuck_lines: Vec<serde_json::Value> = decided
        .iter()
        .filter(|d| d.contains(&stuck.to_string()))
        .map(|d| serde_json::from_str(d).unwrap())
        .collect();
    assert!(
        stuck_lines.is_empty(),
        "a cut that did not happen is not announced: {stuck_lines:?}"
    );
    test_db::cleanup(&mut conn).await;
}

/// The decision line of an MCP visit's row as stored now: (status,
/// decision_id, decision_actor, termination_reason).
async fn cut_of(
    conn: &mut AsyncPgConnection,
    uuid: uuid::Uuid,
) -> (String, Option<String>, Option<String>, Option<String>) {
    use vauban_web::schema::proxy_sessions;
    proxy_sessions::table
        .filter(proxy_sessions::uuid.eq(uuid))
        .select((
            proxy_sessions::status,
            proxy_sessions::decision_id,
            proxy_sessions::decision_actor,
            proxy_sessions::termination_reason,
        ))
        .first(conn)
        .await
        .unwrap()
}

/// The `McpAccessDecision` lines the audit was asked for, as JSON.
fn decision_lines(log: &crate::common::AuditLog) -> Vec<serde_json::Value> {
    log.lock()
        .unwrap()
        .iter()
        .filter(|(t, _)| *t == shared::messages::AuditEventType::McpAccessDecision)
        .map(|(_, d)| serde_json::from_str(d).unwrap())
        .collect()
}

/// Attack: an MCP cut whose decision line the audit refuses still cuts
/// the visit (the access is gone) but writes no decision: the visit is
/// undecided, its actor and reason kept, and cannot be contested yet. The
/// deferred pass decides it once the audit confirms (one line, the
/// decision written with it), and a second pass has nothing left.
#[tokio::test]
#[serial]
async fn attack_an_mcp_cut_the_audit_refuses_is_cut_undecided_then_decided() {
    use vauban_web::services::mcp_recheck::{
        decide_undecided_cuts, terminate_live_mcp_on_proxy_restart,
    };
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let user = create_admin_user(&mut conn, &app.auth_service, &unique_name("cut_undec")).await;
    let asset = mcp_asset(
        app,
        fixture(app, "cut_undec_f").await.ag_id,
        catalogue(&["echo"], true),
    )
    .await;
    let (_, visit) =
        create_test_session_with_uuid(&mut conn, user.user.id, asset.id, "mcp", "active").await;

    let mut refusing = app.app_state.clone();
    let refused = crate::common::fake_audit_deciding(&mut refusing, |t, _| {
        *t != shared::messages::AuditEventType::McpAccessDecision
    });
    terminate_live_mcp_on_proxy_restart(&refusing).await;
    assert_eq!(
        cut_of(&mut conn, visit).await,
        (
            "terminated".to_string(),
            None,
            Some("system:mcp_proxy_restart".to_string()),
            Some("mcp_proxy_restart".to_string())
        ),
        "cut, undecided"
    );
    assert_eq!(
        decision_lines(&refused).len(),
        1,
        "the decision was asked for"
    );
    // Still refused: nothing decided, the pass stops.
    assert_eq!(decide_undecided_cuts(&refusing).await, 0);
    assert!(cut_of(&mut conn, visit).await.1.is_none());

    let mut accepting = app.app_state.clone();
    let log = crate::common::fake_audit(&mut accepting, true);
    assert_eq!(decide_undecided_cuts(&accepting).await, 1);
    let (_, decision, _, _) = cut_of(&mut conn, visit).await;
    let decision = decision.expect("decided once the audit confirmed");
    let lines = decision_lines(&log);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(lines[0]["decision_id"], decision);
    assert_eq!(lines[0]["session_id"], visit.to_string());
    assert_eq!(lines[0]["actor"], "system:mcp_proxy_restart");
    assert_eq!(lines[0]["reason"], "mcp_proxy_restart");
    assert_eq!(decide_undecided_cuts(&accepting).await, 0, "nothing left");
    // Without a database the pass decides nothing and waits for the next.
    assert_eq!(decide_undecided_cuts(&dead_pool(app)).await, 0);
    test_db::cleanup(&mut conn).await;
}

/// Attack: a pass of the background meets a drift whose group is not removed
/// yet. Decided there, the visit would keep that group although its removal is
/// refused, and an overturn would give it back. It waits for the sanction,
/// also when the drift comes after the pass has listed the cut.
#[tokio::test]
#[serial]
async fn attack_a_drift_is_not_decided_before_its_sanction_is_over() {
    use vauban_web::schema::proxy_sessions;
    use vauban_web::services::mcp_drift::META_DRIFT_SANCTIONED;
    use vauban_web::services::mcp_recheck::decide_undecided_cuts;
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let user = create_admin_user(&mut conn, &app.auth_service, &unique_name("drift_run")).await;
    let asset = mcp_asset(
        app,
        fixture(app, "drift_run_f").await.ag_id,
        catalogue(&["echo"], true),
    )
    .await;
    let (id, visit) =
        create_test_session_with_uuid(&mut conn, user.user.id, asset.id, "mcp", "terminated").await;
    let mut state = app.app_state.clone();
    let log = crate::common::fake_audit(&mut state, true);
    let running = serde_json::json!({"run": uuid::Uuid::new_v4(), "tool": "purge",
        "reason": "binding", "mandate_id": "m", "groups": [], "iam": "suspend_group"});
    for (sanction, decided) in [(running, 0), (serde_json::json!(true), 1)] {
        diesel::update(proxy_sessions::table.filter(proxy_sessions::id.eq(id)))
            .set((
                proxy_sessions::termination_reason.eq("mandate_drift"),
                proxy_sessions::decision_actor.eq("system:mandate_drift"),
                proxy_sessions::metadata.eq(serde_json::json!({ META_DRIFT_SANCTIONED: sanction })),
            ))
            .execute(&mut conn)
            .await
            .unwrap();
        assert_eq!(decide_undecided_cuts(&state).await, decided);
        assert_eq!(decision_lines(&log).len(), decided);
        assert_eq!(
            cut_of(&mut conn, visit).await.1.is_some(),
            decided == 1,
            "decided once the sanction is over"
        );
    }

    // Two cuts the proxy made: the audit is slow on the first, and the
    // second is found to be a drift meanwhile.
    let mut cuts = Vec::new();
    for ago in [20, 10] {
        let (id, visit) =
            create_test_session_with_uuid(&mut conn, user.user.id, asset.id, "mcp", "terminated")
                .await;
        diesel::update(proxy_sessions::table.filter(proxy_sessions::id.eq(id)))
            .set((
                proxy_sessions::termination_reason.eq("mcp_proxy_restart"),
                proxy_sessions::decision_actor.eq("system:mcp_proxy_restart"),
                proxy_sessions::disconnected_at
                    .eq(chrono::Utc::now() - chrono::Duration::seconds(ago)),
            ))
            .execute(&mut conn)
            .await
            .unwrap();
        cuts.push((id, visit));
    }
    let mut hold = RowHold::take(app, "proxy_sessions", cuts[0].0).await;
    let pass = {
        let state = state.clone();
        tokio::spawn(async move { decide_undecided_cuts(&state).await })
    };
    hold.wait_for_waiter("UPDATE \"proxy_sessions\"").await;
    diesel::update(proxy_sessions::table.filter(proxy_sessions::id.eq(cuts[1].0)))
        .set((
            proxy_sessions::termination_reason.eq("mandate_drift"),
            proxy_sessions::decision_actor.eq("system:mandate_drift"),
            proxy_sessions::metadata.eq(serde_json::json!({ META_DRIFT_SANCTIONED: {} })),
        ))
        .execute(&mut conn)
        .await
        .unwrap();
    hold.commit().await;
    assert_eq!(pass.await.unwrap(), 1);
    assert!(cut_of(&mut conn, cuts[0].1).await.1.is_some());
    assert!(cut_of(&mut conn, cuts[1].1).await.1.is_none(), "left to it");
    test_db::cleanup(&mut conn).await;
}

/// Battle: a visit ended by another cut while this cut waits for its row.
/// The first decision stays, and this cut, which did nothing, announces
/// nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn battle_an_mcp_cut_overtaken_by_another_announces_nothing() {
    use vauban_web::schema::proxy_sessions;
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let mut state = app.app_state.clone();
    let log = crate::common::fake_audit(&mut state, true);
    let user = create_admin_user(&mut conn, &app.auth_service, &unique_name("cut_race")).await;
    let asset = mcp_asset(
        app,
        fixture(app, "cut_race_f").await.ag_id,
        catalogue(&["echo"], true),
    )
    .await;
    let (id, visit) =
        create_test_session_with_uuid(&mut conn, user.user.id, asset.id, "mcp", "active").await;
    let mut hold = RowHold::take(app, "proxy_sessions", id).await;
    let reap = vauban_web::services::mcp_recheck::terminate_live_mcp_on_proxy_restart(&state);
    let other = async {
        hold.wait_for_waiter("UPDATE \"proxy_sessions\"").await;
        diesel::update(proxy_sessions::table.filter(proxy_sessions::id.eq(id)))
            .set((
                proxy_sessions::status.eq("terminated"),
                proxy_sessions::decision_id.eq(Some("D-first")),
            ))
            .execute(hold.conn())
            .await
            .unwrap();
        hold.commit().await;
    };
    tokio::join!(reap, other);
    assert_eq!(cut_of(&mut conn, visit).await.1.as_deref(), Some("D-first"));
    let lines = decision_lines(&log);
    assert!(lines.is_empty(), "{lines:?}");
    test_db::cleanup(&mut conn).await;
}

/// The deferred decision of an undecided cut that does not land: decided
/// meanwhile (`already_decided`), or a database error (`database_error`);
/// each announced line is corrected, the correction refused only logged.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_deferred_cut_decision_that_does_not_land_is_corrected() {
    use vauban_web::schema::proxy_sessions;
    use vauban_web::services::mcp_recheck::decide_undecided_cuts;
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let user = create_admin_user(&mut conn, &app.auth_service, &unique_name("cut_def")).await;
    let asset = mcp_asset(
        app,
        fixture(app, "cut_def_f").await.ag_id,
        catalogue(&["echo"], true),
    )
    .await;
    for (tag, race) in [("decided", true), ("db", false)] {
        let (id, visit) =
            create_test_session_with_uuid(&mut conn, user.user.id, asset.id, "mcp", "active").await;
        diesel::update(proxy_sessions::table.filter(proxy_sessions::id.eq(id)))
            .set((
                proxy_sessions::status.eq("terminated"),
                proxy_sessions::decision_id.eq(None::<String>),
                proxy_sessions::decision_actor.eq(Some("system:mcp_recheck")),
                proxy_sessions::termination_reason.eq(Some("access_revoked")),
            ))
            .execute(&mut conn)
            .await
            .unwrap();
        let mut state = app.app_state.clone();
        let log = crate::common::fake_audit_deciding(&mut state, |_, d| {
            !d.contains("\"not_applied\":\"database_error\"")
        });
        let mut hold = RowHold::take(app, "proxy_sessions", id).await;
        let pass = decide_undecided_cuts(&state);
        let other = async {
            if race {
                hold.wait_for_waiter("UPDATE \"proxy_sessions\"").await;
                diesel::update(proxy_sessions::table.filter(proxy_sessions::id.eq(id)))
                    .set(proxy_sessions::decision_id.eq(Some("D-other")))
                    .execute(hold.conn())
                    .await
                    .unwrap();
            } else {
                hold.cancel_waiter("UPDATE \"proxy_sessions\"").await;
            }
            hold.commit().await;
        };
        let (decided, ()) = tokio::join!(pass, other);
        assert_eq!(decided, 0, "{tag}");
        let lines = decision_lines(&log);
        assert_eq!(lines.len(), 2, "{tag}: {lines:?}");
        assert_eq!(lines[1]["event"], "mcp_access_decision_not_applied");
        let why = if race {
            "already_decided"
        } else {
            "database_error"
        };
        assert_eq!(lines[1]["not_applied"], why, "{tag}");
        let stored = cut_of(&mut conn, visit).await.1;
        assert_eq!(stored.as_deref(), race.then_some("D-other"), "{tag}");
        // Leave nothing undecided for the next round.
        diesel::update(proxy_sessions::table.filter(proxy_sessions::id.eq(id)))
            .set(proxy_sessions::decision_id.eq(Some("D-done")))
            .execute(&mut conn)
            .await
            .unwrap();
    }
    test_db::cleanup(&mut conn).await;
}

/// The take-over cannot read its reviewer's id (the database fails the
/// lookup after the sign-in check passed): the form answers "User not
/// found" and the claim stays where it was.
#[tokio::test]
#[serial]
async fn mcp_a_take_over_whose_reviewer_cannot_be_read_changes_nothing() {
    use vauban_web::schema::{access_contestations, auth_sessions};
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let author = create_admin_user(&mut conn, &app.auth_service, &unique_name("to_user_a")).await;
    let (row, _) =
        crate::web::mcp_contestation_claims_e2e_test::contested(app, &mut conn, author.user.id)
            .await;
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("to_user_b")).await;
    // Already known to `run_to_end`: the read cancelled below is the page's own.
    let uuid = admin.user.uuid.to_string();
    let known = vauban_web::services::session_termination::decided_by(&app.app_state, &uuid).await;
    assert_eq!(known, Some(admin.user.id));
    let login: i32 = auth_sessions::table
        .filter(auth_sessions::user_id.eq(admin.user.id))
        .select(auth_sessions::id)
        .first(&mut conn)
        .await
        .unwrap();
    // The sign-in check reads the user, then renews the login row: held
    // there, the request has passed the check; the users table is then
    // locked and the handler's own lookup of the reviewer is cancelled.
    let mut renewal = RowHold::take(app, "auth_sessions", login).await;
    let csrf = app.generate_csrf_token();
    let request = app
        .server
        .post(&format!(
            "/sessions/mcp/contestations/{}/take-over",
            row.uuid
        ))
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={csrf}", admin.token),
        )
        .form(&[("csrf_token", csrf.as_str())]);
    let drive = async {
        renewal.wait_for_waiter("UPDATE \"auth_sessions\"").await;
        let mut users = RowHold::lock_table(app, "users").await;
        renewal.commit().await;
        users
            .cancel_waiter("SELECT \"users\".\"id\" FROM \"users\"")
            .await;
        users.commit().await;
    };
    let (r, ()) = tokio::join!(request, drive);
    let said = flash_of(&r);
    assert!(said.contains("The database did not answer"), "{said}");
    let claimed: Option<i32> = access_contestations::table
        .filter(access_contestations::id.eq(row.id))
        .select(access_contestations::claimed_by_id)
        .first(&mut conn)
        .await
        .unwrap();
    assert_eq!(claimed, None, "the claim did not move");
    test_db::cleanup(&mut conn).await;
}

/// Without `assets:manage`, discovery and approval refuse on their own
/// (frozen sentences) and send the browser back to the asset list; the
/// catalogue is untouched.
#[tokio::test]
#[serial]
async fn attack_mcp_discover_and_approve_refuse_without_assets_manage_on_their_own() {
    let app = TestApp::spawn().await;
    let f = fixture(app, "bare_perm2").await;
    let asset = mcp_asset(app, f.ag_id, catalogue(&["echo"], false)).await;
    let server = bare_catalogue(app.app_state.clone(), &f.admin, false);
    for (action, sentence) in [
        (
            "discover-mcp-tools",
            "Only administrators can discover MCP tools",
        ),
        (
            "approve-mcp-tools",
            "Only administrators can approve MCP tools",
        ),
    ] {
        let r = post_form(
            app,
            &server,
            &format!("/assets/manage/{}/{action}", asset.uuid),
            &[],
        )
        .await;
        assert_eq!(r.status_code().as_u16(), 303, "{}", r.text());
        assert_eq!(
            r.headers().get("location").and_then(|v| v.to_str().ok()),
            Some("/assets/manage")
        );
        assert!(flash_of(&r).contains(sentence), "{action}");
    }
    assert_eq!(
        crate::common::config_of(app, &asset).await,
        asset.connection_config
    );
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}
