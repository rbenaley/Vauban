//! MCP access-rule `mcp_drift_iam` form persist + apply_mandate_drift IAM.
use axum::http::header::{AUTHORIZATION, COOKIE, LOCATION};
use diesel::{ExpressionMethods, QueryDsl};
use diesel_async::RunQueryDsl;
use serial_test::serial;
use uuid::Uuid;
use vauban_web::models::access_rule::{AccessRule, NewAccessRule};
use vauban_web::models::api_key::ApiKeyScope;
use vauban_web::models::asset::{Asset, AssetType, NewAsset, NewAssetAssetGroup};
use vauban_web::schema::{
    access_rules, api_keys, asset_asset_groups, asset_groups, assets, email_outbox, proxy_sessions,
    user_groups, users, vauban_groups,
};

use crate::common::{TestApp, test_db};
use crate::fixtures::{
    add_user_to_vauban_group, create_admin_user, create_real_api_key, create_test_asset_group,
    create_test_session_with_uuid, create_test_user, create_test_vauban_group, unique_name,
};

fn auth_csrf_cookie(token: &str, csrf: &str) -> String {
    format!("access_token={}; __vauban_csrf={}", token, csrf)
}

struct DriftFixture {
    subject: crate::fixtures::TestUser,
    admin: crate::fixtures::TestUser,
    ug_id: i32,
    ag_id: i32,
    asset_id: i32,
    rule_uuid: Uuid,
}

async fn seed_rule(
    conn: &mut diesel_async::AsyncPgConnection,
    app: &TestApp,
    iam: &str,
) -> DriftFixture {
    let admin = create_admin_user(conn, &app.auth_service, &unique_name("drift_adm")).await;
    let subject = create_test_user(conn, &app.auth_service, &unique_name("drift_sub")).await;
    let ug = create_test_vauban_group(conn, &unique_name("drift-ug")).await;
    let ag = create_test_asset_group(conn, &unique_name("drift-ag")).await;
    let ug_id: i32 = vauban_groups::table
        .filter(vauban_groups::uuid.eq(ug))
        .select(vauban_groups::id)
        .first(conn)
        .await
        .unwrap();
    let ag_id: i32 = asset_groups::table
        .filter(asset_groups::uuid.eq(ag))
        .select(asset_groups::id)
        .first(conn)
        .await
        .unwrap();
    add_user_to_vauban_group(conn, subject.user.id, &ug).await;

    let asset: Asset = diesel::insert_into(assets::table)
        .values(&NewAsset {
            uuid: Uuid::new_v4(),
            name: unique_name("drift-asset"),
            hostname: format!("{}.mcp.test", unique_name("up")),
            port: 19001,
            asset_type: AssetType::Mcp,
            status: "online".into(),
            description: None,
            connection_config: serde_json::json!({
                "allowed_tools": ["purge_tasks"],
                "mcp_tool_catalog": [{
                    "name": "purge_tasks",
                    "description": "lab",
                    "status": "approved"
                }]
            }),
            created_by_id: None,
            updated_by_id: None,
            connection_username: String::new(),
        })
        .get_result(conn)
        .await
        .unwrap();
    diesel::insert_into(asset_asset_groups::table)
        .values(&NewAssetAssetGroup {
            asset_id: asset.id,
            asset_group_id: ag_id,
        })
        .execute(conn)
        .await
        .unwrap();

    let rule_uuid = Uuid::new_v4();
    diesel::insert_into(access_rules::table)
        .values(&NewAccessRule {
            uuid: rule_uuid,
            name: unique_name("drift-rule"),
            description: Some("require plan + drift IAM".into()),
            user_group_id: ug_id,
            asset_group_id: ag_id,
            allowed_protocols: vec![Some("mcp".into())],
            valid_from: None,
            valid_until: None,
            require_mfa: false,
            require_approval: false,
            max_session_duration: None,
            is_active: true,
            priority: 0,
            created_by_id: None,
            mcp_allowed_tools: Some(vec![Some("purge_tasks".into())]),
            mcp_hitl_tools: None,
            mcp_require_plan_tools: Some(vec![Some("purge_tasks".into())]),
            mcp_drift_iam: iam.into(),
        })
        .execute(conn)
        .await
        .unwrap();

    DriftFixture {
        subject,
        admin,
        ug_id,
        ag_id,
        asset_id: asset.id,
        rule_uuid,
    }
}

async fn member_of(
    conn: &mut diesel_async::AsyncPgConnection,
    user_id: i32,
    group_id: i32,
) -> bool {
    let n: i64 = user_groups::table
        .filter(user_groups::user_id.eq(user_id))
        .filter(user_groups::group_id.eq(group_id))
        .count()
        .get_result(conn)
        .await
        .unwrap();
    n > 0
}

fn enabled_mailer_state(app: &TestApp) -> vauban_web::AppState {
    let mut state = app.app_state.clone();
    state.mailer = vauban_web::services::mailer::Mailer::new(
        std::sync::Arc::new(tokio::sync::Notify::new()),
        true,
        5,
    );
    state
}

#[tokio::test]
#[serial]
async fn mcp_access_form_persists_all_drift_iam_values() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let fx = seed_rule(&mut conn, app, "suspend_group").await;
    let csrf = app.generate_csrf_token();
    let cookie = auth_csrf_cookie(&fx.admin.token, &csrf);
    let edit_url = format!("/sessions/mcp/access/{}/edit", fx.rule_uuid);

    for iam in [
        "terminate",
        "suspend_group",
        "revoke_opener_key",
        "soft_delete_user",
    ] {
        let saved = app
            .server
            .post(&edit_url)
            .add_header(AUTHORIZATION, app.auth_header(&fx.admin.token))
            .add_header(COOKIE, cookie.as_str())
            .form(&[
                ("csrf_token", csrf.as_str()),
                ("name", "drift-rule-saved"),
                ("user_group_id", &fx.ug_id.to_string()),
                ("asset_group_id", &fx.ag_id.to_string()),
                ("priority", "0"),
                ("is_active", "true"),
                ("mcp_tool_mode[purge_tasks]", "require_plan"),
                ("mcp_drift_iam", iam),
            ])
            .await;
        let status = saved.status_code().as_u16();
        let location = saved
            .headers()
            .get(LOCATION)
            .and_then(|h| h.to_str().ok())
            .unwrap_or("")
            .to_string();
        assert!(
            status == 302 || status == 303,
            "Save {iam} must redirect, got {status} Location={location}"
        );
        let row: AccessRule = access_rules::table
            .filter(access_rules::uuid.eq(fx.rule_uuid))
            .first(&mut conn)
            .await
            .unwrap();
        assert_eq!(row.mcp_drift_iam, iam, "persisted {iam}");
    }

    let bad = app
        .server
        .post(&edit_url)
        .add_header(AUTHORIZATION, app.auth_header(&fx.admin.token))
        .add_header(COOKIE, cookie.as_str())
        .form(&[
            ("csrf_token", csrf.as_str()),
            ("name", "drift-rule-saved"),
            ("user_group_id", &fx.ug_id.to_string()),
            ("asset_group_id", &fx.ag_id.to_string()),
            ("priority", "0"),
            ("is_active", "true"),
            ("mcp_drift_iam", "999"),
        ])
        .await;
    assert_eq!(
        bad.status_code().as_u16(),
        400,
        "unknown mcp_drift_iam must be 400"
    );
    let row: AccessRule = access_rules::table
        .filter(access_rules::uuid.eq(fx.rule_uuid))
        .first(&mut conn)
        .await
        .unwrap();
    assert_eq!(row.mcp_drift_iam, "soft_delete_user");

    test_db::cleanup(&mut conn).await;
}

#[tokio::test]
#[serial]
async fn jwt_cannot_post_drift_iam_on_api() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let fx = seed_rule(&mut conn, app, "suspend_group").await;
    let resp = app
        .server
        .put(&format!("/api/v1/access-rules/{}", fx.rule_uuid))
        .add_header(AUTHORIZATION, app.auth_header(&fx.admin.token))
        .json(&serde_json::json!({ "mcp_drift_iam": "soft_delete_user" }))
        .await;
    assert_eq!(
        resp.status_code().as_u16(),
        401,
        "JWT must not write access rules on /api/v1 (vbn_ only), got {} body={}",
        resp.status_code(),
        resp.text()
    );
    let row: AccessRule = access_rules::table
        .filter(access_rules::uuid.eq(fx.rule_uuid))
        .first(&mut conn)
        .await
        .unwrap();
    assert_eq!(row.mcp_drift_iam, "suspend_group");
    test_db::cleanup(&mut conn).await;
}

async fn apply_on_active(
    app: &TestApp,
    conn: &mut diesel_async::AsyncPgConnection,
    fx: &DriftFixture,
    metadata: serde_json::Value,
) -> Uuid {
    let (_id, session_uuid) =
        create_test_session_with_uuid(conn, fx.subject.user.id, fx.asset_id, "mcp", "active").await;
    diesel::update(proxy_sessions::table.filter(proxy_sessions::uuid.eq(session_uuid)))
        .set(proxy_sessions::metadata.eq(metadata))
        .execute(conn)
        .await
        .unwrap();
    let state = enabled_mailer_state(app);
    vauban_web::services::mcp_drift::apply_mandate_drift(
        &state,
        &session_uuid.to_string(),
        "purge_tasks",
        "binding",
        "M-test",
        &fx.subject.user.uuid.to_string(),
    )
    .await
    .expect("apply_mandate_drift");
    session_uuid
}

async fn session_reason(
    conn: &mut diesel_async::AsyncPgConnection,
    session_uuid: Uuid,
) -> (String, Option<String>) {
    proxy_sessions::table
        .filter(proxy_sessions::uuid.eq(session_uuid))
        .select((proxy_sessions::status, proxy_sessions::termination_reason))
        .first(conn)
        .await
        .unwrap()
}

#[tokio::test]
#[serial]
async fn apply_terminate_keeps_group_cuts_session_and_mails() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let fx = seed_rule(&mut conn, app, "terminate").await;
    let sid = apply_on_active(app, &mut conn, &fx, serde_json::json!({})).await;
    let (status, reason) = session_reason(&mut conn, sid).await;
    assert_eq!(status, "terminated");
    assert_eq!(reason.as_deref(), Some("mandate_drift"));
    assert!(
        member_of(&mut conn, fx.subject.user.id, fx.ug_id).await,
        "terminate must not remove the group"
    );
    let n: i64 = email_outbox::table
        .filter(email_outbox::event_kind.eq("mcp.mandate_drift"))
        .count()
        .get_result(&mut conn)
        .await
        .unwrap();
    assert!(n >= 1, "mailer-on clone must queue mcp.mandate_drift");
    test_db::cleanup(&mut conn).await;
}

#[tokio::test]
#[serial]
async fn apply_suspend_group_removes_membership() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let fx = seed_rule(&mut conn, app, "suspend_group").await;
    let sid = apply_on_active(app, &mut conn, &fx, serde_json::json!({})).await;
    let (_status, reason) = session_reason(&mut conn, sid).await;
    assert_eq!(reason.as_deref(), Some("mandate_drift"));
    assert!(
        !member_of(&mut conn, fx.subject.user.id, fx.ug_id).await,
        "suspend_group must RemoveGroupMember"
    );
    test_db::cleanup(&mut conn).await;
}

#[tokio::test]
#[serial]
async fn apply_revoke_opener_key_deactivates_hop1_key_only() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let fx = seed_rule(&mut conn, app, "revoke_opener_key").await;
    let (key_uuid, _raw) =
        create_real_api_key(&mut conn, fx.subject.user.id, &[ApiKeyScope::Write], None).await;
    let sid = apply_on_active(
        app,
        &mut conn,
        &fx,
        serde_json::json!({ "api_key_id": key_uuid.to_string() }),
    )
    .await;
    let (_status, reason) = session_reason(&mut conn, sid).await;
    assert_eq!(reason.as_deref(), Some("mandate_drift"));
    assert!(member_of(&mut conn, fx.subject.user.id, fx.ug_id).await);
    let active: bool = api_keys::table
        .filter(api_keys::uuid.eq(key_uuid))
        .select(api_keys::is_active)
        .first(&mut conn)
        .await
        .unwrap();
    assert!(!active, "hop-1 key must be deactivated");

    let (other_key, _) =
        create_real_api_key(&mut conn, fx.subject.user.id, &[ApiKeyScope::Write], None).await;
    let sid2 = apply_on_active(app, &mut conn, &fx, serde_json::json!({})).await;
    let (_s2, reason2) = session_reason(&mut conn, sid2).await;
    assert_eq!(reason2.as_deref(), Some("mandate_drift"));
    let other_active: bool = api_keys::table
        .filter(api_keys::uuid.eq(other_key))
        .select(api_keys::is_active)
        .first(&mut conn)
        .await
        .unwrap();
    assert!(
        other_active,
        "Connect UI hop (no api_key_id) must not revoke a phantom key"
    );
    assert!(member_of(&mut conn, fx.subject.user.id, fx.ug_id).await);
    test_db::cleanup(&mut conn).await;
}

#[tokio::test]
#[serial]
async fn hop1_api_key_auth_exposes_opener_key_uuid() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let user = create_test_user(&mut conn, &app.auth_service, &unique_name("hop1_key")).await;
    let (key_uuid, raw) =
        create_real_api_key(&mut conn, user.user.id, &[ApiKeyScope::Write], None).await;
    let (auth_user, key_auth) =
        vauban_web::middleware::api_key::authenticate_api_key(&app.app_state, &raw, None)
            .await
            .expect("valid key authenticates");
    assert_eq!(auth_user.uuid, user.user.uuid.to_string());
    assert_eq!(
        key_auth.key_uuid, key_uuid,
        "hop 1 must stamp the authenticating key for revoke_opener_key"
    );
    test_db::cleanup(&mut conn).await;
}

#[tokio::test]
#[serial]
async fn apply_soft_delete_tombs_user_but_skips_last_superuser() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let fx = seed_rule(&mut conn, app, "soft_delete_user").await;
    let sid = apply_on_active(app, &mut conn, &fx, serde_json::json!({})).await;
    let (_status, reason) = session_reason(&mut conn, sid).await;
    assert_eq!(reason.as_deref(), Some("mandate_drift"));
    let deleted: bool = users::table
        .filter(users::id.eq(fx.subject.user.id))
        .select(users::is_deleted)
        .first(&mut conn)
        .await
        .unwrap();
    assert!(deleted, "non-superuser must be tombstoned");

    let super_fx_admin =
        create_admin_user(&mut conn, &app.auth_service, &unique_name("last_su")).await;
    let others: Vec<i32> = users::table
        .filter(users::is_superuser.eq(true))
        .filter(users::is_active.eq(true))
        .filter(users::is_deleted.eq(false))
        .filter(users::id.ne(super_fx_admin.user.id))
        .select(users::id)
        .load(&mut conn)
        .await
        .unwrap();
    diesel::update(users::table.filter(users::id.eq_any(&others)))
        .set(users::is_active.eq(false))
        .execute(&mut conn)
        .await
        .unwrap();

    let ug_uuid: Uuid = vauban_groups::table
        .filter(vauban_groups::id.eq(fx.ug_id))
        .select(vauban_groups::uuid)
        .first(&mut conn)
        .await
        .unwrap();
    add_user_to_vauban_group(&mut conn, super_fx_admin.user.id, &ug_uuid).await;
    let (_id, su_sid) = create_test_session_with_uuid(
        &mut conn,
        super_fx_admin.user.id,
        fx.asset_id,
        "mcp",
        "active",
    )
    .await;
    let state = enabled_mailer_state(app);
    vauban_web::services::mcp_drift::apply_mandate_drift(
        &state,
        &su_sid.to_string(),
        "purge_tasks",
        "binding",
        "M-su",
        &super_fx_admin.user.uuid.to_string(),
    )
    .await
    .expect("apply last superuser");
    let still_deleted: bool = users::table
        .filter(users::id.eq(super_fx_admin.user.id))
        .select(users::is_deleted)
        .first(&mut conn)
        .await
        .unwrap();
    assert!(!still_deleted, "last active superuser must skip tombstone");
    let (_st, su_reason) = session_reason(&mut conn, su_sid).await;
    assert_eq!(su_reason.as_deref(), Some("mandate_drift"));

    diesel::update(users::table.filter(users::id.eq_any(&others)))
        .set(users::is_active.eq(true))
        .execute(&mut conn)
        .await
        .unwrap();
    test_db::cleanup(&mut conn).await;
}

/// A live visit of the fixture's subject, then the drift notify through
/// `state` (named for `requester`, the subject's uuid when `None`).
async fn drift_through(
    state: &vauban_web::AppState,
    conn: &mut diesel_async::AsyncPgConnection,
    fx: &DriftFixture,
    metadata: serde_json::Value,
    requester: Option<String>,
) -> (Uuid, Result<(), String>) {
    let (_id, session_uuid) =
        create_test_session_with_uuid(conn, fx.subject.user.id, fx.asset_id, "mcp", "active").await;
    diesel::update(proxy_sessions::table.filter(proxy_sessions::uuid.eq(session_uuid)))
        .set(proxy_sessions::metadata.eq(metadata))
        .execute(conn)
        .await
        .unwrap();
    let got = vauban_web::services::mcp_drift::apply_mandate_drift(
        state,
        &session_uuid.to_string(),
        "purge_tasks",
        "binding",
        "M-audit",
        &requester.unwrap_or_else(|| fx.subject.user.uuid.to_string()),
    )
    .await;
    (session_uuid, got)
}

/// The audit lines of `kind` a fake audit saw, as JSON.
fn lines_of(
    log: &crate::common::AuditLog,
    kind: shared::messages::AuditEventType,
) -> Vec<serde_json::Value> {
    log.lock()
        .unwrap()
        .iter()
        .filter(|(t, _)| *t == kind)
        .map(|(_, d)| serde_json::from_str(d).unwrap())
        .collect()
}

/// Attack: a drift notify naming another user than the visit's, a visit
/// that does not exist, or an id that is no UUID sanctions nobody and cuts
/// nothing; each refusal is audited (`mcp_mandate_drift_refused`, reason
/// `user_mismatch` / `unknown_session`, frozen).
#[tokio::test]
#[serial]
async fn attack_a_forged_drift_notify_sanctions_nobody() {
    use shared::messages::AuditEventType;
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let fx = seed_rule(&mut conn, app, "soft_delete_user").await;
    let mut state = app.app_state.clone();
    let log = crate::common::fake_audit(&mut state, true);
    let bystander = create_test_user(&mut conn, &app.auth_service, &unique_name("drift_by")).await;

    let (sid, got) = drift_through(
        &state,
        &mut conn,
        &fx,
        serde_json::json!({}),
        Some(bystander.user.uuid.to_string()),
    )
    .await;
    assert!(got.is_err());
    assert_eq!(
        session_reason(&mut conn, sid).await,
        ("active".to_string(), None)
    );
    assert!(member_of(&mut conn, fx.subject.user.id, fx.ug_id).await);
    for (who, id) in [
        (&fx.subject, fx.subject.user.id),
        (&bystander, bystander.user.id),
    ] {
        let deleted: bool = users::table
            .filter(users::id.eq(id))
            .select(users::is_deleted)
            .first(&mut conn)
            .await
            .unwrap();
        assert!(!deleted, "{} untouched", who.user.username);
    }
    let refused = lines_of(&log, AuditEventType::AccessDenied);
    assert_eq!(refused.len(), 1, "{refused:?}");
    assert_eq!(refused[0]["event"], "mcp_mandate_drift_refused");
    assert_eq!(refused[0]["reason"], "user_mismatch");
    assert_eq!(refused[0]["session_id"], sid.to_string());
    assert_eq!(
        refused[0]["requester_user_id"],
        bystander.user.uuid.to_string()
    );

    for session in [Uuid::new_v4().to_string(), "not-a-uuid".to_string()] {
        let got = vauban_web::services::mcp_drift::apply_mandate_drift(
            &state,
            &session,
            "purge_tasks",
            "binding",
            "M-forged",
            &fx.subject.user.uuid.to_string(),
        )
        .await;
        assert!(got.is_err());
        let refused = lines_of(&log, AuditEventType::AccessDenied);
        let last = refused.last().unwrap();
        assert_eq!(last["reason"], "unknown_session");
        assert_eq!(last["session_id"], session);
    }
    assert!(lines_of(&log, AuditEventType::UserDeleted).is_empty());
    assert!(lines_of(&log, AuditEventType::GroupMemberRemoved).is_empty());

    // The audit refusing the refusal changes nothing either.
    let mut refusing = app.app_state.clone();
    let _ = crate::common::fake_audit(&mut refusing, false);
    let (sid, got) = drift_through(
        &refusing,
        &mut conn,
        &fx,
        serde_json::json!({}),
        Some(bystander.user.uuid.to_string()),
    )
    .await;
    assert!(got.is_err());
    assert_eq!(session_reason(&mut conn, sid).await.0, "active");
    test_db::cleanup(&mut conn).await;
}

/// A vauban-access that answers every request with an error.
fn failing_access_service() -> std::sync::Arc<vauban_web::ipc::AccessIpcClient> {
    use shared::messages::{AccessResponse, Message};
    let (web_side, peer) = shared::ipc::IpcChannel::pair().unwrap();
    let client =
        vauban_web::ipc::AccessIpcClient::new(web_side.read_fd(), web_side.write_fd()).unwrap();
    std::mem::forget(web_side);
    let pump = std::sync::Arc::clone(&client);
    tokio::spawn(async move { pump.process_incoming().await });
    std::thread::spawn(move || {
        while let Ok(msg) = peer.recv() {
            if let Message::AccessRequest { request_id, .. } = msg {
                let reply = Message::AccessResponse {
                    request_id,
                    response: AccessResponse::Error("refused by the test".into()),
                };
                if peer.send(&reply).is_err() {
                    return;
                }
            }
        }
    });
    client
}

/// A live MCP visit of the subject, with `metadata`: its row id and uuid.
async fn drift_visit(
    conn: &mut diesel_async::AsyncPgConnection,
    fx: &DriftFixture,
    status: &str,
    metadata: serde_json::Value,
) -> (i32, Uuid) {
    let (id, uuid) =
        create_test_session_with_uuid(conn, fx.subject.user.id, fx.asset_id, "mcp", status).await;
    diesel::update(proxy_sessions::table.filter(proxy_sessions::id.eq(id)))
        .set(proxy_sessions::metadata.eq(metadata))
        .execute(conn)
        .await
        .unwrap();
    (id, uuid)
}

async fn apply_on(
    state: &vauban_web::AppState,
    fx: &DriftFixture,
    visit: Uuid,
) -> Result<(), String> {
    vauban_web::services::mcp_drift::apply_mandate_drift(
        state,
        &visit.to_string(),
        "purge_tasks",
        "binding",
        "M-audit",
        &fx.subject.user.uuid.to_string(),
    )
    .await
}

/// A notify for a visit already ended, or already cut for this drift,
/// sanctions nothing more: no line, no group removed.
#[tokio::test]
#[serial]
async fn a_drift_notify_for_an_ended_or_already_cut_visit_does_nothing_more() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let fx = seed_rule(&mut conn, app, "suspend_group").await;
    let mut state = app.app_state.clone();
    let log = crate::common::fake_audit(&mut state, true);

    let (_, ended) = drift_visit(&mut conn, &fx, "terminated", serde_json::json!({})).await;
    apply_on(&state, &fx, ended).await.unwrap();
    let (cut_id, cut) = drift_visit(&mut conn, &fx, "active", serde_json::json!({})).await;
    diesel::update(proxy_sessions::table.filter(proxy_sessions::id.eq(cut_id)))
        .set(proxy_sessions::termination_reason.eq("mandate_drift"))
        .execute(&mut conn)
        .await
        .unwrap();
    apply_on(&state, &fx, cut).await.unwrap();

    assert!(log.lock().unwrap().is_empty(), "nothing audited");
    assert!(member_of(&mut conn, fx.subject.user.id, fx.ug_id).await);
    test_db::cleanup(&mut conn).await;
}

/// Neither stamp of a suspended group lands (database errors on the
/// visit row): the group is still removed and the visit cut; no group is
/// left to give back. A removal vauban-access refuses leaves the member in
/// the group.
#[tokio::test]
#[serial]
async fn a_drift_whose_stamps_fail_still_removes_and_cuts() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let fx = seed_rule(&mut conn, app, "suspend_group").await;
    let mut state = app.app_state.clone();
    let (id, visit) = drift_visit(&mut conn, &fx, "active", serde_json::json!({})).await;

    let mut hold = crate::common::RowHold::take(app, "proxy_sessions", id).await;
    let drift = apply_on(&state, &fx, visit);
    let other = async {
        // The removal stamp (by user), then the drifting visit's own.
        hold.cancel_waiter(
            "UPDATE \"proxy_sessions\" SET \"decision_source_group_id\"%\"user_id\"",
        )
        .await;
        hold.cancel_waiter(
            "UPDATE \"proxy_sessions\" SET \"decision_source_group_id\"%\"proxy_sessions\".\"id\" = ",
        )
        .await;
        hold.commit().await;
    };
    let (got, ()) = tokio::join!(drift, other);
    got.unwrap();
    assert!(!member_of(&mut conn, fx.subject.user.id, fx.ug_id).await);
    assert_eq!(session_reason(&mut conn, visit).await.0, "terminated");
    let stamped: Option<i32> = proxy_sessions::table
        .filter(proxy_sessions::id.eq(id))
        .select(proxy_sessions::decision_source_group_id)
        .first(&mut conn)
        .await
        .unwrap();
    assert_eq!(stamped, None, "no group to give back");

    // A removal vauban-access refuses: the member stays.
    let fx2 = seed_rule(&mut conn, app, "suspend_group").await;
    state.access_client = failing_access_service();
    let (_, visit2) = drift_visit(&mut conn, &fx2, "active", serde_json::json!({})).await;
    apply_on(&state, &fx2, visit2).await.unwrap();
    assert!(member_of(&mut conn, fx2.subject.user.id, fx2.ug_id).await);
    test_db::cleanup(&mut conn).await;
}

/// Each sanction is audited before it is written (frozen `action`,
/// `cause`, `applied`): the group removal, the opener key's revocation,
/// the account's soft delete. Refused by the audit, the sanction is not
/// applied; the visit is cut all the same.
#[tokio::test]
#[serial]
async fn every_drift_sanction_is_audited_first_and_refused_ones_are_not_applied() {
    use shared::messages::AuditEventType;
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    // Group removal, confirmed then refused.
    let fx = seed_rule(&mut conn, app, "suspend_group").await;
    let mut state = app.app_state.clone();
    let log = crate::common::fake_audit(&mut state, true);
    let (sid, got) = drift_through(&state, &mut conn, &fx, serde_json::json!({}), None).await;
    got.unwrap();
    assert!(!member_of(&mut conn, fx.subject.user.id, fx.ug_id).await);
    let removed = lines_of(&log, AuditEventType::GroupMemberRemoved);
    assert_eq!(removed.len(), 1, "{removed:?}");
    assert_eq!(removed[0]["action"], "mandate_drift_group_removal");
    assert_eq!(removed[0]["cause"], "mandate_drift");
    assert_eq!(removed[0]["group_id"], fx.ug_id);
    assert_eq!(removed[0]["member"], fx.subject.user.uuid.to_string());
    assert_eq!(removed[0]["session_id"], sid.to_string());
    assert_eq!(removed[0]["applied"], true);

    let fx = seed_rule(&mut conn, app, "suspend_group").await;
    let mut refusing = app.app_state.clone();
    let _ = crate::common::fake_audit_deciding(&mut refusing, |t, _| {
        *t != AuditEventType::GroupMemberRemoved
    });
    let (sid, got) = drift_through(&refusing, &mut conn, &fx, serde_json::json!({}), None).await;
    got.unwrap();
    assert!(
        member_of(&mut conn, fx.subject.user.id, fx.ug_id).await,
        "a removal the audit refused is not applied"
    );
    assert_eq!(
        session_reason(&mut conn, sid).await,
        ("terminated".to_string(), Some("mandate_drift".to_string())),
        "the visit is cut all the same"
    );

    // Key revocation, confirmed then refused.
    let fx = seed_rule(&mut conn, app, "revoke_opener_key").await;
    let (key, _) =
        create_real_api_key(&mut conn, fx.subject.user.id, &[ApiKeyScope::Write], None).await;
    let meta = serde_json::json!({ "api_key_id": key.to_string() });
    let mut state = app.app_state.clone();
    let log = crate::common::fake_audit(&mut state, true);
    drift_through(&state, &mut conn, &fx, meta.clone(), None)
        .await
        .1
        .unwrap();
    let revoked: Vec<serde_json::Value> = lines_of(&log, AuditEventType::ApiKeyRevoked)
        .into_iter()
        .filter(|d| d.get("cause").is_some())
        .collect();
    assert_eq!(revoked.len(), 1, "{revoked:?}");
    assert_eq!(revoked[0]["action"], "mandate_drift_key_revoke");
    assert_eq!(revoked[0]["api_key_id"], key.to_string());
    assert_eq!(revoked[0]["applied"], true);
    let active: bool = api_keys::table
        .filter(api_keys::uuid.eq(key))
        .select(api_keys::is_active)
        .first(&mut conn)
        .await
        .unwrap();
    assert!(!active);
    let (key2, _) =
        create_real_api_key(&mut conn, fx.subject.user.id, &[ApiKeyScope::Write], None).await;
    let mut refusing = app.app_state.clone();
    let _ = crate::common::fake_audit_deciding(&mut refusing, |t, _| {
        *t != AuditEventType::ApiKeyRevoked
    });
    drift_through(
        &refusing,
        &mut conn,
        &fx,
        serde_json::json!({ "api_key_id": key2.to_string() }),
        None,
    )
    .await
    .1
    .unwrap();
    let active: bool = api_keys::table
        .filter(api_keys::uuid.eq(key2))
        .select(api_keys::is_active)
        .first(&mut conn)
        .await
        .unwrap();
    assert!(active, "a revocation the audit refused is not applied");

    // Soft delete, refused then confirmed.
    let fx = seed_rule(&mut conn, app, "soft_delete_user").await;
    let mut refusing = app.app_state.clone();
    let _ =
        crate::common::fake_audit_deciding(&mut refusing, |t, _| *t != AuditEventType::UserDeleted);
    drift_through(&refusing, &mut conn, &fx, serde_json::json!({}), None)
        .await
        .1
        .unwrap();
    let deleted = |conn: &mut diesel_async::AsyncPgConnection, id: i32| {
        users::table
            .filter(users::id.eq(id))
            .select(users::is_deleted)
            .first::<bool>(conn)
    };
    assert!(!deleted(&mut conn, fx.subject.user.id).await.unwrap());
    let mut state = app.app_state.clone();
    let log = crate::common::fake_audit(&mut state, true);
    drift_through(&state, &mut conn, &fx, serde_json::json!({}), None)
        .await
        .1
        .unwrap();
    assert!(deleted(&mut conn, fx.subject.user.id).await.unwrap());
    let tomb = lines_of(&log, AuditEventType::UserDeleted);
    let tomb: Vec<_> = tomb.iter().filter(|d| d.get("cause").is_some()).collect();
    assert_eq!(tomb.len(), 1, "{tomb:?}");
    assert_eq!(tomb[0]["action"], "mandate_drift_soft_delete");
    assert_eq!(tomb[0]["member"], fx.subject.user.uuid.to_string());
    test_db::cleanup(&mut conn).await;
}

/// A sanction announced but not written gets its correction (frozen
/// `*_not_applied` and `reason`): the opener key already inactive
/// (`already_inactive`), the group removal failing in vauban-access
/// (`access_error`).
#[tokio::test]
#[serial]
async fn a_drift_sanction_that_does_not_land_is_corrected() {
    use shared::messages::AuditEventType;
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let fx = seed_rule(&mut conn, app, "revoke_opener_key").await;
    let (key, _) =
        create_real_api_key(&mut conn, fx.subject.user.id, &[ApiKeyScope::Write], None).await;
    diesel::update(api_keys::table.filter(api_keys::uuid.eq(key)))
        .set(api_keys::is_active.eq(false))
        .execute(&mut conn)
        .await
        .unwrap();
    let mut state = app.app_state.clone();
    let log = crate::common::fake_audit(&mut state, true);
    drift_through(
        &state,
        &mut conn,
        &fx,
        serde_json::json!({ "api_key_id": key.to_string() }),
        None,
    )
    .await
    .1
    .unwrap();
    let lines = lines_of(&log, AuditEventType::ApiKeyRevoked);
    let correction = lines.last().expect("a correcting line");
    assert_eq!(correction["action"], "mandate_drift_key_revoke_not_applied");
    assert_eq!(correction["applied"], false);
    assert_eq!(correction["reason"], "already_inactive");

    // The removal fails in vauban-access (it answers every request with
    // an error).
    let fx = seed_rule(&mut conn, app, "suspend_group").await;
    let mut state = app.app_state.clone();
    let log = crate::common::fake_audit(&mut state, true);
    state.access_client = failing_access_service();
    let (sid, got) = drift_through(&state, &mut conn, &fx, serde_json::json!({}), None).await;
    got.unwrap();
    assert!(member_of(&mut conn, fx.subject.user.id, fx.ug_id).await);
    let lines = lines_of(&log, AuditEventType::GroupMemberRemoved);
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert_eq!(
        lines[1]["action"],
        "mandate_drift_group_removal_not_applied"
    );
    assert_eq!(lines[1]["reason"], "access_error");
    assert_eq!(lines[1]["applied"], false);
    assert_eq!(session_reason(&mut conn, sid).await.0, "terminated");
    test_db::cleanup(&mut conn).await;
}

/// The opener key cannot be deactivated, the account cannot be deleted
/// (database errors): each announced sanction is corrected with the
/// reason `database_error`, and the visit is cut.
#[tokio::test]
#[serial]
async fn a_drift_sanction_the_database_refuses_is_corrected() {
    use shared::messages::AuditEventType;
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let fx = seed_rule(&mut conn, app, "revoke_opener_key").await;
    let (key, _) =
        create_real_api_key(&mut conn, fx.subject.user.id, &[ApiKeyScope::Write], None).await;
    let key_id: i32 = api_keys::table
        .filter(api_keys::uuid.eq(key))
        .select(api_keys::id)
        .first(&mut conn)
        .await
        .unwrap();
    let mut state = app.app_state.clone();
    // The corrections themselves are refused: they are only logged.
    let log = crate::common::fake_audit_deciding(&mut state, |_, d| !d.contains("_not_applied"));
    let (_, visit) = drift_visit(
        &mut conn,
        &fx,
        "active",
        serde_json::json!({ "api_key_id": key.to_string() }),
    )
    .await;
    let mut hold = crate::common::RowHold::take(app, "api_keys", key_id).await;
    let drift = apply_on(&state, &fx, visit);
    let other = async {
        hold.cancel_waiter("UPDATE \"api_keys\"").await;
        hold.commit().await;
    };
    let (got, ()) = tokio::join!(drift, other);
    got.unwrap();
    let lines = lines_of(&log, AuditEventType::ApiKeyRevoked);
    let correction = lines.last().expect("a correcting line");
    assert_eq!(correction["action"], "mandate_drift_key_revoke_not_applied");
    assert_eq!(correction["reason"], "database_error");
    let active: bool = api_keys::table
        .filter(api_keys::id.eq(key_id))
        .select(api_keys::is_active)
        .first(&mut conn)
        .await
        .unwrap();
    assert!(active, "the key was not deactivated");
    assert_eq!(session_reason(&mut conn, visit).await.0, "terminated");

    let fx = seed_rule(&mut conn, app, "soft_delete_user").await;
    let (_, visit) = drift_visit(&mut conn, &fx, "active", serde_json::json!({})).await;
    let mut hold = crate::common::RowHold::take(app, "users", fx.subject.user.id).await;
    let drift = apply_on(&state, &fx, visit);
    let other = async {
        hold.cancel_waiter("").await;
        hold.commit().await;
    };
    let (got, ()) = tokio::join!(drift, other);
    got.unwrap();
    let lines = lines_of(&log, AuditEventType::UserDeleted);
    let correction = lines.last().expect("a correcting line");
    assert_eq!(
        correction["action"],
        "mandate_drift_soft_delete_not_applied"
    );
    assert_eq!(correction["reason"], "database_error");
    let deleted: bool = users::table
        .filter(users::id.eq(fx.subject.user.id))
        .select(users::is_deleted)
        .first(&mut conn)
        .await
        .unwrap();
    assert!(!deleted);
    assert_eq!(session_reason(&mut conn, visit).await.0, "terminated");
    test_db::cleanup(&mut conn).await;
}
