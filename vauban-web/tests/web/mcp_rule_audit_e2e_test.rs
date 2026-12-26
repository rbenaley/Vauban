//! E2E -- the change of an MCP access rule is in the audit log before it is
//! made, and a refused contestation step says nothing of its cause.
use axum::http::header::{AUTHORIZATION, COOKIE};
use axum_test::{TestResponse, TestServer};
use diesel::{ExpressionMethods, QueryDsl};
use diesel_async::RunQueryDsl;
use serde_json::{Value, json};
use serial_test::serial;
use shared::messages::{AccessRequest, AuditEventType};
use uuid::Uuid;
use vauban_web::schema::{access_contestations, access_rules, vauban_groups};
use vauban_web::services::access_contestation::{RESOLUTION_NOTE_MAX, claim_contestation};

use crate::common::{AuditLog, RowHold, TestApp, build_test_router, fake_audit, flash_of, test_db};
use crate::fixtures::{TestUser, create_admin_user, unique_name};
use crate::web::mcp_contestation_claims_e2e_test::contested;
use crate::web::mcp_handler_paths_e2e_test::access_failing;
use crate::web::mcp_rule_prune_e2e_test::{
    Fixture, catalogue, cols_of, cookie, fixture, mcp_asset, pg, rule,
};

async fn post(
    app: &TestApp,
    server: &TestServer,
    who: &TestUser,
    path: &str,
    extra: &[(&str, &str)],
) -> TestResponse {
    let csrf = app.generate_csrf_token();
    let mut form = vec![("csrf_token", csrf.as_str())];
    form.extend_from_slice(extra);
    server
        .post(path)
        .add_header(COOKIE, cookie(who, &csrf))
        .form(&form)
        .await
}

/// The rule form of the pages, which allows `echo`.
async fn save(app: &TestApp, server: &TestServer, f: &Fixture, path: &str) -> String {
    let (ug, ag) = (f.ug_id.to_string(), f.ag_id.to_string());
    let form = [
        ("name", "audited rule"),
        ("user_group_id", ug.as_str()),
        ("asset_group_id", ag.as_str()),
        ("is_active", "true"),
        ("mcp_drift_iam", "suspend_group"),
        ("mcp_tool_mode[echo]", "allow"),
    ];
    flash_of(&post(app, server, &f.admin, path, &form).await)
}

async fn rules_of(app: &TestApp, f: &Fixture) -> i64 {
    let mut conn = app.get_conn().await;
    access_rules::table
        .filter(access_rules::user_group_id.eq(f.ug_id))
        .count()
        .get_result(&mut conn)
        .await
        .unwrap()
}

async fn api_create(app: &TestApp, server: &TestServer, f: &Fixture, protocol: &str) -> u16 {
    let mut conn = app.get_conn().await;
    let ug: Uuid = vauban_groups::table
        .filter(vauban_groups::id.eq(f.ug_id))
        .select(vauban_groups::uuid)
        .first(&mut conn)
        .await
        .unwrap();
    server
        .post("/api/v1/access-rules")
        .add_header(AUTHORIZATION, app.api_key_header(&f.admin.api_key))
        .json(&json!({"name": "api", "user_group_uuid": ug,
            "asset_group_uuid": f.ag_uuid, "allowed_protocols": [protocol]}))
        .await
        .status_code()
        .as_u16()
}

fn lines(log: &AuditLog, of: AuditEventType) -> Vec<Value> {
    log.lock()
        .unwrap()
        .iter()
        .filter(|(t, _)| *t == of)
        .map(|(_, d)| serde_json::from_str(d).unwrap())
        .collect()
}

/// The audit refuses: no MCP rule is created nor changed, on the pages and
/// over the API, so no tool is given that the log does not know. A rule can
/// still be deleted: that only takes away.
#[tokio::test]
#[serial]
async fn attack_no_mcp_rule_is_saved_without_its_audit_line() {
    let app = TestApp::spawn().await;
    let f = fixture(app, "ra_refused").await;
    mcp_asset(app, f.ag_id, catalogue(&["echo"], true)).await;
    let mut state = app.app_state.clone();
    fake_audit(&mut state, false);
    let server = TestServer::new(build_test_router(state)).unwrap();

    let said = save(app, &server, &f, "/sessions/mcp/access").await;
    assert!(said.contains("Nothing was saved: the audit log"), "{said}");
    assert_eq!(api_create(app, &server, &f, "mcp").await, 503);
    assert_eq!(rules_of(app, &f).await, 0);

    let r = rule(app, &f, (pg(&[]), None, None)).await;
    let page = format!("/sessions/mcp/access/{r}");
    let said = save(app, &server, &f, &format!("{page}/edit")).await;
    assert!(said.contains("Nothing was saved: the audit log"), "{said}");
    assert_eq!(cols_of(app, r).await.0, pg(&[]), "no tool given");
    let edited = server
        .put(&format!("/api/v1/access-rules/{r}"))
        .add_header(AUTHORIZATION, app.api_key_header(&f.admin.api_key))
        .json(&json!({"require_approval": false, "name": "quiet"}))
        .await;
    assert_eq!(edited.status_code().as_u16(), 503, "{}", edited.text());

    post(app, &server, &f.admin, &format!("{page}/delete"), &[]).await;
    assert_eq!(rules_of(app, &f).await, 0, "a deletion waits for nobody");
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

/// vauban-access refuses a change the audit confirmed: the log says it was
/// not made.
#[tokio::test]
#[serial]
async fn e2e_an_mcp_rule_change_that_fails_is_corrected_in_the_audit() {
    let app = TestApp::spawn().await;
    let f = fixture(app, "ra_failed").await;
    mcp_asset(app, f.ag_id, catalogue(&["echo"], true)).await;
    let mut state = app.app_state.clone();
    let log = fake_audit(&mut state, true);
    state.access_client = access_failing(app, |r| {
        matches!(
            r,
            AccessRequest::CreateAccessRule { .. } | AccessRequest::UpdateAccessRule { .. }
        )
    });
    let server = TestServer::new(build_test_router(state)).unwrap();
    save(app, &server, &f, "/sessions/mcp/access").await;
    assert_ne!(api_create(app, &server, &f, "mcp").await, 200);
    let r = rule(app, &f, (pg(&[]), None, None)).await;
    save(app, &server, &f, &format!("/sessions/mcp/access/{r}/edit")).await;

    let created = lines(&log, AuditEventType::AccessRuleCreated);
    assert_eq!(created.len(), 4, "{created:?}");
    let updated = lines(&log, AuditEventType::AccessRuleUpdated);
    assert_eq!(updated.len(), 2, "{updated:?}");
    assert_eq!(updated[0]["rule"], r.to_string());
    for pair in created.chunks(2).chain(updated.chunks(2)) {
        assert_eq!(pair[0].get("applied"), None, "{pair:?}");
        assert_eq!(pair[1]["applied"], false, "{pair:?}");
        assert_eq!(pair[1]["reason"], "not_written");
        assert_eq!(pair[1]["name"], pair[0]["name"]);
    }
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

/// The note of a decision is kept for ever: it has a length. One character
/// too many is refused and decides nothing; and when the database refuses,
/// the person reads a sentence of Vauban's, not the database's words.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn limit_the_note_of_a_decision_is_bounded_and_a_failure_names_no_cause() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let author = create_admin_user(&mut conn, &app.auth_service, &unique_name("ra_author")).await;
    let judge = create_admin_user(&mut conn, &app.auth_service, &unique_name("ra_judge")).await;
    let (row, _) = contested(app, &mut conn, author.user.id).await;
    claim_contestation(&app.app_state, row.uuid, judge.user.id)
        .await
        .unwrap();
    let base = format!("/sessions/mcp/contestations/{}", row.uuid);
    let status = async |conn: &mut vauban_web::db::DbConnection| -> String {
        access_contestations::table
            .filter(access_contestations::uuid.eq(row.uuid))
            .select(access_contestations::status)
            .first(conn)
            .await
            .unwrap()
    };
    let note = |n: usize| "é".repeat(n);
    for step in ["uphold", "overturn"] {
        let long = note(RESOLUTION_NOTE_MAX + 1);
        let extra = [("resolution_note", long.as_str())];
        let r = post(app, &app.server, &judge, &format!("{base}/{step}"), &extra).await;
        assert!(flash_of(&r).contains("at most 1000"), "{}", flash_of(&r));
        assert_eq!(status(&mut conn).await, "under_review", "{step}");
    }

    let most = note(RESOLUTION_NOTE_MAX);
    let extra = [("resolution_note", most.as_str())];
    let path = format!("{base}/uphold");
    let mut hold = RowHold::take(app, "access_contestations", row.id).await;
    let refused = async {
        hold.cancel_waiter("UPDATE \"access_contestations\"").await;
        hold.commit().await;
    };
    let (r, ()) = tokio::join!(post(app, &app.server, &judge, &path, &extra), refused);
    let said = flash_of(&r);
    assert!(said.contains("could not be saved"), "{said}");
    assert!(
        !said.contains("canceling") && !said.contains("Database"),
        "{said}"
    );
    assert_eq!(status(&mut conn).await, "under_review");

    post(app, &app.server, &judge, &path, &extra).await;
    assert_eq!(status(&mut conn).await, "upheld");
    test_db::cleanup(&mut conn).await;
}
