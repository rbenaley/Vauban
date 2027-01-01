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

pub(crate) struct DriftFixture {
    pub(crate) subject: crate::fixtures::TestUser,
    pub(crate) admin: crate::fixtures::TestUser,
    pub(crate) ug_id: i32,
    pub(crate) ag_id: i32,
    pub(crate) asset_id: i32,
    pub(crate) rule_uuid: Uuid,
}

pub(crate) async fn seed_rule(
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

pub(crate) async fn member_of(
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
    let body: String = email_outbox::table
        .filter(email_outbox::event_kind.eq("mcp.mandate_drift"))
        .select(email_outbox::body_text)
        .first(&mut conn)
        .await
        .unwrap();
    let sanction = shared::mcp_drift_iam::McpDriftIam::Terminate.mail_consequence();
    for told in [
        "Reason: binding\n",
        sanction,
        "audit log holds what was applied",
    ] {
        assert!(body.contains(told), "{told}: {body}");
    }
    test_db::cleanup(&mut conn).await;
}

/// Attack: vauban-web stops between the claim of a drift and its sanction.
/// The notice does not come again: the next start goes on, once, and not
/// with a drift that is done, that this run is dealing with, or that was
/// overturned since.
#[tokio::test]
#[serial]
async fn attack_a_sanction_vauban_web_left_halfway_is_finished_at_its_next_start() {
    use vauban_web::services::mcp_drift::{META_DRIFT_SANCTIONED, finish_left_over_sanctions};
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let state = enabled_mailer_state(app);
    let claim = |fx: &DriftFixture, run: Uuid| {
        serde_json::json!({ META_DRIFT_SANCTIONED: {
            "run": run, "tool": "purge_tasks", "reason": "binding",
            "mandate_id": "M-left", "groups": [fx.ug_id], "iam": "suspend_group",
        }})
    };
    // Done: the claim is closed.
    let done = seed_rule(&mut conn, app, "suspend_group").await;
    let sid = apply_on_active(app, &mut conn, &done, serde_json::json!({})).await;
    let kept = |sid: Uuid| {
        proxy_sessions::table
            .filter(proxy_sessions::uuid.eq(sid))
            .select(proxy_sessions::metadata)
    };
    let metadata: serde_json::Value = kept(sid).first(&mut conn).await.unwrap();
    assert_eq!(metadata[META_DRIFT_SANCTIONED], true);
    assert_eq!(finish_left_over_sanctions(&state).await, 0);

    // Left halfway: the visit is still open, or was just cut.
    for status in ["active", "terminated"] {
        let fx = seed_rule(&mut conn, app, "suspend_group").await;
        let (id, sid) = create_test_session_with_uuid(
            &mut conn,
            fx.subject.user.id,
            fx.asset_id,
            "mcp",
            status,
        )
        .await;
        diesel::update(proxy_sessions::table.filter(proxy_sessions::id.eq(id)))
            .set(proxy_sessions::metadata.eq(claim(&fx, Uuid::new_v4())))
            .execute(&mut conn)
            .await
            .unwrap();
        assert_eq!(finish_left_over_sanctions(&state).await, 1, "{status}");
        assert!(!member_of(&mut conn, fx.subject.user.id, fx.ug_id).await);
        if status == "active" {
            let (now, reason) = session_reason(&mut conn, sid).await;
            assert_eq!(
                (now.as_str(), reason.as_deref()),
                ("terminated", Some("mandate_drift"))
            );
        }
        let metadata: serde_json::Value = kept(sid).first(&mut conn).await.unwrap();
        assert_eq!(metadata[META_DRIFT_SANCTIONED], true);
        assert_eq!(finish_left_over_sanctions(&state).await, 0, "once");
    }
    test_db::cleanup(&mut conn).await;
}

/// Attack: the proxy restarts before a sanction left halfway is taken up,
/// and its restart ends the visit first. The visit still ends for its drift:
/// the user can contest what took their group, and a directory login does
/// not give it back meanwhile.
#[tokio::test]
#[serial]
async fn attack_a_restart_of_the_proxy_does_not_hide_a_drift() {
    use vauban_web::services::mcp_drift::{META_DRIFT_SANCTIONED, finish_left_over_sanctions};
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let state = enabled_mailer_state(app);
    let fx = seed_rule(&mut conn, app, "suspend_group").await;
    let user_id = fx.subject.user.id;
    let (id, sid) =
        create_test_session_with_uuid(&mut conn, user_id, fx.asset_id, "mcp", "active").await;
    diesel::update(proxy_sessions::table.filter(proxy_sessions::id.eq(id)))
        .set(
            proxy_sessions::metadata.eq(serde_json::json!({ META_DRIFT_SANCTIONED: {
                "run": Uuid::new_v4(), "tool": "purge_tasks", "reason": "binding",
                "mandate_id": "M-left", "groups": [fx.ug_id], "iam": "suspend_group",
            }})),
        )
        .execute(&mut conn)
        .await
        .unwrap();
    vauban_web::services::mcp_recheck::terminate_live_mcp_on_proxy_restart(&state).await;
    let decided = proxy_sessions::table
        .filter(proxy_sessions::uuid.eq(sid))
        .select((
            proxy_sessions::termination_reason,
            proxy_sessions::decision_actor,
            proxy_sessions::decision_id,
            proxy_sessions::decision_source_group_ids,
        ));
    type Decided = (
        Option<String>,
        Option<String>,
        Option<String>,
        Option<serde_json::Value>,
    );
    let before: Decided = decided.first(&mut conn).await.unwrap();
    assert_eq!(before.0.as_deref(), Some("mcp_proxy_restart"));

    assert_eq!(finish_left_over_sanctions(&state).await, 1);
    let after: Decided = decided.first(&mut conn).await.unwrap();
    assert_eq!(after.0.as_deref(), Some("mandate_drift"));
    assert_eq!(after.1.as_deref(), Some("system:mandate_drift"));
    assert!(after.2.is_some() && after.2 != before.2, "its own decision");
    assert_eq!(after.3, Some(serde_json::json!([fx.ug_id])));
    assert!(!member_of(&mut conn, user_id, fx.ug_id).await);
    test_db::cleanup(&mut conn).await;
}

/// Attack: a drift deleted an account, or revoked a key, and vauban-web never
/// heard it (the answer was lost, or it stopped). Done again, the sanction is
/// found applied: the audit log never says it was not, and what follows it is
/// done. One somebody else applied before is still said not to be the drift's.
#[tokio::test]
#[serial]
async fn attack_a_sanction_whose_answer_was_lost_is_not_said_refused() {
    use shared::messages::AuditEventType;
    use vauban_web::services::mcp_drift::{META_DRIFT_SANCTIONED, finish_left_over_sanctions};
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    for (iam, kind, by_the_drift) in [
        ("soft_delete_user", AuditEventType::UserDeleted, true),
        ("revoke_opener_key", AuditEventType::ApiKeyRevoked, true),
        ("revoke_opener_key", AuditEventType::ApiKeyRevoked, false),
    ] {
        let fx = seed_rule(&mut conn, app, iam).await;
        let user_id = fx.subject.user.id;
        let (key, _raw) =
            create_real_api_key(&mut conn, user_id, &[ApiKeyScope::Write], None).await;
        let key_id = serde_json::json!({ "api_key_id": key.to_string() });
        if !by_the_drift {
            diesel::update(api_keys::table.filter(api_keys::uuid.eq(key)))
                .set(api_keys::is_active.eq(false))
                .execute(&mut conn)
                .await
                .unwrap();
        }
        let mut state = enabled_mailer_state(app);
        let log = crate::common::fake_audit(&mut state, true);
        let (sid, done) = drift_through(&state, &mut conn, &fx, key_id, None).await;
        done.unwrap();
        // As a run that stopped before it could say the sanction was done.
        let row = proxy_sessions::table.filter(proxy_sessions::uuid.eq(sid));
        let mut metadata: serde_json::Value = row
            .select(proxy_sessions::metadata)
            .first(&mut conn)
            .await
            .unwrap();
        metadata[META_DRIFT_SANCTIONED] = serde_json::json!({
            "run": Uuid::new_v4(), "tool": "purge_tasks", "reason": "binding",
            "mandate_id": "M-lost", "groups": [], "iam": iam,
        });
        diesel::update(row)
            .set(proxy_sessions::metadata.eq(metadata))
            .execute(&mut conn)
            .await
            .unwrap();
        // Another visit of the same key or user, opened since.
        let (_, since) =
            create_test_session_with_uuid(&mut conn, user_id, fx.asset_id, "mcp", "active").await;
        diesel::update(proxy_sessions::table.filter(proxy_sessions::uuid.eq(since)))
            .set(proxy_sessions::metadata.eq(serde_json::json!({ "api_key_id": key.to_string() })))
            .execute(&mut conn)
            .await
            .unwrap();
        log.lock().unwrap().clear();
        assert_eq!(finish_left_over_sanctions(&state).await, 1, "{iam}");
        let lines = lines_of(&log, kind);
        assert_eq!(
            lines.iter().all(|l| l["applied"] != false),
            by_the_drift,
            "{iam}: {lines:?}"
        );
        if by_the_drift {
            assert_eq!(session_reason(&mut conn, since).await.0, "terminated");
        }
    }
    test_db::cleanup(&mut conn).await;
}

/// Battle: two sanctions were left halfway and the oldest cannot be read. It
/// is left as it is, and does not hold back the other.
#[tokio::test]
#[serial]
async fn battle_a_sanction_that_cannot_be_read_holds_back_no_other() {
    use vauban_web::services::mcp_drift::{META_DRIFT_SANCTIONED, finish_left_over_sanctions};
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let fx = seed_rule(&mut conn, app, "revoke_opener_key").await;
    let user_id = fx.subject.user.id;
    let (key, _raw) = create_real_api_key(&mut conn, user_id, &[ApiKeyScope::Write], None).await;
    let mut visits = Vec::new();
    for claim in [
        serde_json::json!({ "run": "not a run" }),
        serde_json::json!({
            "run": Uuid::new_v4(), "tool": "purge_tasks", "reason": "binding",
            "mandate_id": "M-left", "groups": [], "iam": "revoke_opener_key",
        }),
    ] {
        let (_, visit) =
            create_test_session_with_uuid(&mut conn, user_id, fx.asset_id, "mcp", "terminated")
                .await;
        let metadata = serde_json::json!({
            "api_key_id": key.to_string(), (META_DRIFT_SANCTIONED): claim.clone(),
        });
        diesel::update(proxy_sessions::table.filter(proxy_sessions::uuid.eq(visit)))
            .set(proxy_sessions::metadata.eq(metadata))
            .execute(&mut conn)
            .await
            .unwrap();
        visits.push((visit, claim));
    }
    let mut state = enabled_mailer_state(app);
    let _log = crate::common::fake_audit(&mut state, true);
    assert_eq!(finish_left_over_sanctions(&state).await, 1);
    let active: bool = api_keys::table
        .filter(api_keys::uuid.eq(key))
        .select(api_keys::is_active)
        .first(&mut conn)
        .await
        .unwrap();
    assert!(!active, "the other one is applied");
    let kept: serde_json::Value = proxy_sessions::table
        .filter(proxy_sessions::uuid.eq(visits[0].0))
        .select(proxy_sessions::metadata)
        .first(&mut conn)
        .await
        .unwrap();
    assert_eq!(kept[META_DRIFT_SANCTIONED], visits[0].1);
    test_db::cleanup(&mut conn).await;
}

/// A sanction that is done is never applied again: vauban-web says so for as
/// long as it takes, not for the few minutes of the other retries.
#[test]
fn attack_the_end_of_a_sanction_is_never_given_up() {
    let src = include_str!("../../src/services/mcp_drift.rs");
    let body = src.split("async fn sanction_claimed(").nth(1).unwrap();
    let body = body.split("\n}\n").next().unwrap();
    assert!(body.contains("until_it_is(\"end of a drift\""));
    let left = src.split("fn finish_left_over_sanctions(").nth(1).unwrap();
    let left = left.split("\n}\n").next().unwrap();
    assert!(left.contains("until_it_is(\"drifts left over\""));
    assert!(!left.contains("until_done("));
}

/// Attack: the database is away for longer than the retries of a refusal. A
/// drift is not forgotten, and no group goes before the visit keeps it: one
/// taken and not kept would come back at the next directory login.
#[test]
fn attack_a_group_removed_after_a_long_outage_is_still_withheld_from_the_directory() {
    let src = include_str!("../../src/services/mcp_drift.rs");
    let of = |name: &str| {
        let body = src.split(name).nth(1).unwrap();
        body.split("\n}\n").next().unwrap()
    };
    let sanction = of("async fn cut_and_sanction(");
    for body in [of("pub async fn apply_mandate_drift("), sanction] {
        assert!(!body.contains("until_done("), "given up after a while");
    }
    let at = |what: &str| sanction.find(what).unwrap_or_else(|| panic!("{what}"));
    assert!(at("until_it_is(\"cut of a drift\"") < at("mcp_drift_hold::keep_groups("));
    assert!(at("mcp_drift_hold::keep_groups(") < at("remove_group_audited("));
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
pub(crate) async fn drift_through(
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
pub(crate) fn lines_of(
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

/// The stamps of a suspended group are refused once by the database: the
/// visit's own is written again with its cut, the group is removed and an
/// overturn can give it back. A removal vauban-access refuses leaves the member in
/// the group.
#[tokio::test]
#[serial]
async fn a_drift_whose_stamps_fail_once_still_removes_and_cuts() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let fx = seed_rule(&mut conn, app, "suspend_group").await;
    let mut state = app.app_state.clone();
    let (id, visit) = drift_visit(&mut conn, &fx, "active", serde_json::json!({})).await;

    let mut hold = crate::common::RowHold::take(app, "proxy_sessions", id).await;
    let drift = apply_on(&state, &fx, visit);
    let other = async {
        hold.wait_for_waiter("UPDATE proxy_sessions SET metadata")
            .await;
        let mut hold = hold.pass_on(app, "proxy_sessions", id).await;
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
    assert_eq!(stamped, Some(fx.ug_id), "the group an overturn gives back");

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

/// The audit confirms the sanction of a key too late: the key is kept, the
/// line is corrected, and the visit is cut all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_a_drift_sanction_confirmed_too_late_is_corrected() {
    use shared::messages::AuditEventType;
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let fx = seed_rule(&mut conn, app, "revoke_opener_key").await;
    let (key, _) =
        create_real_api_key(&mut conn, fx.subject.user.id, &[ApiKeyScope::Write], None).await;
    let mut state = app.app_state.clone();
    let first = std::sync::atomic::AtomicBool::new(true);
    let log = crate::common::fake_audit_deciding(&mut state, move |t, _| {
        if *t == AuditEventType::ApiKeyRevoked
            && first.swap(false, std::sync::atomic::Ordering::Relaxed)
        {
            std::thread::sleep(vauban_web::waits::wait(std::time::Duration::from_millis(
                5500,
            )));
        }
        true
    });
    let meta = serde_json::json!({ "api_key_id": key.to_string() });
    let (_, visit) = drift_visit(&mut conn, &fx, "active", meta).await;
    apply_on(&state, &fx, visit).await.unwrap();
    let mut lines = Vec::new();
    for _ in 0..500 {
        lines = lines_of(&log, AuditEventType::ApiKeyRevoked);
        if lines.len() >= 2 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let correction = lines.get(1).expect("a correcting line");
    assert_eq!(correction["action"], "mandate_drift_key_revoke_not_applied");
    assert_eq!(correction["reason"], "audit_not_confirmed");
    let active: bool = api_keys::table
        .filter(api_keys::uuid.eq(key))
        .select(api_keys::is_active)
        .first(&mut conn)
        .await
        .unwrap();
    assert!(active);
    assert_eq!(session_reason(&mut conn, visit).await.0, "terminated");
    test_db::cleanup(&mut conn).await;
}

/// The opener key cannot be deactivated, the account cannot be deleted
/// (database errors, at every try): each announced sanction is corrected with
/// the reason `database_error`, and the visit is cut.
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
        // The first try and the three that follow it.
        for _ in 0..4 {
            hold.cancel_waiter("UPDATE \"api_keys\"").await;
        }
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
        for _ in 0..4 {
            hold.cancel_waiter("").await;
        }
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

/// A second rule of the fixture's user group on the fixture's asset
/// (through a second asset group), listing `plan` as require-plan tools,
/// with drift IAM `iam`.
async fn second_rule(
    conn: &mut diesel_async::AsyncPgConnection,
    fx: &DriftFixture,
    plan: Option<&[&str]>,
    iam: &str,
) {
    let ag = create_test_asset_group(conn, &unique_name("drift-ag2")).await;
    let ag_id: i32 = asset_groups::table
        .filter(asset_groups::uuid.eq(ag))
        .select(asset_groups::id)
        .first(conn)
        .await
        .unwrap();
    diesel::insert_into(asset_asset_groups::table)
        .values(&NewAssetAssetGroup {
            asset_id: fx.asset_id,
            asset_group_id: ag_id,
        })
        .execute(conn)
        .await
        .unwrap();
    diesel::insert_into(access_rules::table)
        .values(&NewAccessRule {
            uuid: Uuid::new_v4(),
            name: unique_name("drift-rule2"),
            description: None,
            user_group_id: fx.ug_id,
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
            mcp_require_plan_tools: plan.map(|p| p.iter().map(|t| Some(t.to_string())).collect()),
            mcp_drift_iam: iam.into(),
        })
        .execute(conn)
        .await
        .unwrap();
}

async fn drift_tool(
    state: &vauban_web::AppState,
    fx: &DriftFixture,
    visit: Uuid,
    tool: &str,
) -> Result<(), String> {
    vauban_web::services::mcp_drift::apply_mandate_drift(
        state,
        &visit.to_string(),
        tool,
        "binding",
        "M-iam",
        &fx.subject.user.uuid.to_string(),
    )
    .await
}

/// Two rules of one group grant the asset, one with a harsher drift IAM:
/// the harsher one is applied, whether the drifting tool is a require-plan
/// tool of both rules or of none (then every granting rule counts). Here
/// it is `revoke_opener_key` on a visit opened without a key: the visit is
/// cut, the membership kept, and the missing key logged.
#[tokio::test]
#[serial]
async fn a_drift_applies_the_harshest_iam_of_the_rules_that_grant_the_asset() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let fx = seed_rule(&mut conn, app, "suspend_group").await;
    second_rule(&mut conn, &fx, Some(&["purge_tasks"]), "revoke_opener_key").await;
    let state = app.app_state.clone();
    let (logs, _guard) = super::mcp_recheck_paths_e2e_test::capture();

    for tool in ["purge_tasks", "not_a_plan_tool"] {
        let (_, visit) = drift_visit(&mut conn, &fx, "active", serde_json::json!({})).await;
        drift_tool(&state, &fx, visit, tool).await.unwrap();
        assert_eq!(
            session_reason(&mut conn, visit).await,
            ("terminated".into(), Some("mandate_drift".into())),
            "{tool}"
        );
        assert!(
            member_of(&mut conn, fx.subject.user.id, fx.ug_id).await,
            "{tool}: the key revoke removes no group"
        );
    }
    assert_eq!(
        logs.text()
            .matches("revoke_opener_key without metadata.api_key_id")
            .count(),
        2
    );
    // A key id that is not a UUID revokes nothing either: cut and logged.
    let (_, visit) = drift_visit(
        &mut conn,
        &fx,
        "active",
        serde_json::json!({"api_key_id": "not-a-uuid"}),
    )
    .await;
    drift_tool(&state, &fx, visit, "purge_tasks").await.unwrap();
    assert_eq!(session_reason(&mut conn, visit).await.0, "terminated");
    assert!(
        logs.text()
            .contains("revoke_opener_key: invalid api_key_id")
    );
    test_db::cleanup(&mut conn).await;
}

/// Audit: a rule that is over, or not valid yet, chose the sanction too: an
/// account could be deleted for a stale rule. Only the rules in force count.
#[tokio::test]
#[serial]
async fn attack_a_rule_out_of_its_dates_sanctions_nobody() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let now = chrono::Utc::now();
    let day = chrono::Duration::days(1);
    for (from, until, applies) in [
        (None, Some(now - day), false),
        (Some(now + day), None, false),
        (Some(now - day), Some(now + day), true),
    ] {
        test_db::cleanup(&mut conn).await;
        let fx = seed_rule(&mut conn, app, "terminate").await;
        second_rule(&mut conn, &fx, Some(&["purge_tasks"]), "suspend_group").await;
        diesel::update(
            access_rules::table
                .filter(access_rules::user_group_id.eq(fx.ug_id))
                .filter(access_rules::uuid.ne(fx.rule_uuid)),
        )
        .set((
            access_rules::valid_from.eq(from),
            access_rules::valid_until.eq(until),
        ))
        .execute(&mut conn)
        .await
        .unwrap();
        let (_, visit) = drift_visit(&mut conn, &fx, "active", serde_json::json!({})).await;
        drift_tool(&app.app_state, &fx, visit, "purge_tasks")
            .await
            .unwrap();
        assert_eq!(session_reason(&mut conn, visit).await.0, "terminated");
        assert_eq!(
            member_of(&mut conn, fx.subject.user.id, fx.ug_id).await,
            !applies,
            "{from:?} {until:?}"
        );
    }
    test_db::cleanup(&mut conn).await;
}

/// Audit: a user who ended their own visit right after a drift escaped its
/// sanction, and so did one whose visit the proxy ended while access was
/// finding the drift. The drift takes the visit over, once; a visit ended
/// long ago, or by someone else, is left as it is.
#[tokio::test]
#[serial]
async fn attack_leaving_right_after_a_drift_does_not_escape_the_sanction() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    for (left_as, ago, by_owner, applies) in [
        ("owner_ended", 1, true, true),
        ("user_terminated", 1, true, true),
        ("owner_ended", 3600, true, false),
        ("user_terminated", 1, false, false),
        ("session_expired", 1, false, true),
        ("refusal_flood", 1, false, true),
        ("recording_limit", 3600, false, false),
        ("session_expired", 1, true, false),
        ("access_revoked", 1, false, false),
    ] {
        test_db::cleanup(&mut conn).await;
        let fx = seed_rule(&mut conn, app, "suspend_group").await;
        let mut state = enabled_mailer_state(app);
        let log = crate::common::fake_audit(&mut state, true);
        let (id, visit) = drift_visit(&mut conn, &fx, "active", serde_json::json!({})).await;
        let row = proxy_sessions::table
            .filter(proxy_sessions::id.eq(id))
            .first::<vauban_web::models::session::ProxySession>(&mut conn)
            .await
            .unwrap();
        vauban_web::services::session_termination::terminate_live_session(
            &state,
            &row,
            left_as,
            by_owner.then_some(fx.subject.user.id),
        )
        .await
        .unwrap();
        diesel::update(proxy_sessions::table.filter(proxy_sessions::id.eq(id)))
            .set(
                proxy_sessions::disconnected_at
                    .eq(chrono::Utc::now() - chrono::Duration::seconds(ago)),
            )
            .execute(&mut conn)
            .await
            .unwrap();

        // Twice: the second notify finds the drift already applied.
        for _ in 0..2 {
            drift_tool(&state, &fx, visit, "purge_tasks").await.unwrap();
        }
        let removals = lines_of(&log, shared::messages::AuditEventType::GroupMemberRemoved);
        assert_eq!(removals.len(), usize::from(applies), "{ago} {by_owner}");
        assert_eq!(
            member_of(&mut conn, fx.subject.user.id, fx.ug_id).await,
            !applies
        );
        let reason = if applies { "mandate_drift" } else { left_as };
        assert_eq!(
            session_reason(&mut conn, visit).await,
            ("terminated".into(), Some(reason.into()))
        );
        if applies {
            // Its decision is written on the next pass, by the drift.
            vauban_web::services::mcp_recheck::decide_undecided_cuts(&state).await;
            let (decision, actor): (Option<String>, Option<String>) = proxy_sessions::table
                .filter(proxy_sessions::id.eq(id))
                .select((proxy_sessions::decision_id, proxy_sessions::decision_actor))
                .first(&mut conn)
                .await
                .unwrap();
            assert!(decision.is_some());
            assert_eq!(actor.as_deref(), Some("system:mandate_drift"));
            // The group it took is on the visit, for an overturn.
            assert_eq!(
                source_groups(&mut conn, id).await,
                (Some(fx.ug_id), Some(serde_json::json!([fx.ug_id]))),
                "{left_as}"
            );
        }
    }
    test_db::cleanup(&mut conn).await;
}

async fn source_groups(
    conn: &mut diesel_async::AsyncPgConnection,
    id: i32,
) -> (Option<i32>, Option<serde_json::Value>) {
    proxy_sessions::table
        .filter(proxy_sessions::id.eq(id))
        .select((
            proxy_sessions::decision_source_group_id,
            proxy_sessions::decision_source_group_ids,
        ))
        .first(conn)
        .await
        .unwrap()
}

/// An administrator took two groups away and cut the visit while the drift
/// was on its way: the visit, not decided yet, keeps both, so an overturn
/// can give them back, whatever the sanction of the drift.
#[tokio::test]
#[serial]
async fn attack_a_drift_after_another_cut_keeps_the_groups_of_that_cut() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    for iam in ["suspend_group", "terminate"] {
        test_db::cleanup(&mut conn).await;
        let fx = seed_rule(&mut conn, app, iam).await;
        let (id, visit) = drift_visit(&mut conn, &fx, "terminated", serde_json::json!({})).await;
        diesel::delete(user_groups::table.filter(user_groups::user_id.eq(fx.subject.user.id)))
            .execute(&mut conn)
            .await
            .unwrap();
        let both = [fx.ug_id, fx.ug_id + 1_000_000];
        // Ended after the notify came: the drift may still sanction it.
        let ended = chrono::Utc::now() + chrono::Duration::seconds(30);
        diesel::update(proxy_sessions::table.filter(proxy_sessions::id.eq(id)))
            .set((
                proxy_sessions::disconnected_at.eq(ended),
                proxy_sessions::termination_reason.eq("access_revoked"),
                proxy_sessions::decision_actor.eq("system:terminate_live_session"),
                proxy_sessions::decision_source_group_id.eq(fx.ug_id),
                proxy_sessions::decision_source_group_ids.eq(serde_json::json!(both)),
            ))
            .execute(&mut conn)
            .await
            .unwrap();
        drift_tool(&app.app_state, &fx, visit, "purge_tasks")
            .await
            .unwrap();
        let claimed: serde_json::Value = proxy_sessions::table
            .filter(proxy_sessions::id.eq(id))
            .select(proxy_sessions::metadata)
            .first(&mut conn)
            .await
            .unwrap();
        assert_eq!(
            claimed[vauban_web::services::mcp_drift::META_DRIFT_SANCTIONED],
            true,
            "the drift was handled"
        );
        assert_eq!(
            session_reason(&mut conn, visit).await.1.as_deref(),
            Some("access_revoked")
        );
        assert_eq!(
            source_groups(&mut conn, id).await,
            (Some(fx.ug_id), Some(serde_json::json!(both))),
            "{iam}"
        );
    }
    test_db::cleanup(&mut conn).await;
}

/// No rule grants the visit any more (the rule is off, then the user is in
/// no group at all): a drift still cuts the visit and removes no group.
#[tokio::test]
#[serial]
async fn a_drift_on_a_visit_no_rule_grants_cuts_it_and_removes_no_group() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let fx = seed_rule(&mut conn, app, "suspend_group").await;
    let mut state = app.app_state.clone();
    let log = crate::common::fake_audit(&mut state, true);
    diesel::update(access_rules::table.filter(access_rules::uuid.eq(fx.rule_uuid)))
        .set(access_rules::is_active.eq(false))
        .execute(&mut conn)
        .await
        .unwrap();
    let (_, visit) = drift_visit(&mut conn, &fx, "active", serde_json::json!({})).await;
    drift_tool(&state, &fx, visit, "purge_tasks").await.unwrap();
    assert_eq!(session_reason(&mut conn, visit).await.0, "terminated");
    assert!(member_of(&mut conn, fx.subject.user.id, fx.ug_id).await);

    diesel::delete(user_groups::table.filter(user_groups::user_id.eq(fx.subject.user.id)))
        .execute(&mut conn)
        .await
        .unwrap();
    let (_, visit) = drift_visit(&mut conn, &fx, "active", serde_json::json!({})).await;
    drift_tool(&state, &fx, visit, "purge_tasks").await.unwrap();
    assert_eq!(session_reason(&mut conn, visit).await.0, "terminated");
    assert!(
        lines_of(&log, shared::messages::AuditEventType::GroupMemberRemoved).is_empty(),
        "no group removal was announced"
    );
    test_db::cleanup(&mut conn).await;
}

/// Audit: the audit log refused the group removals of a drift; the other
/// visit kept the mark of the first group, and its own drift then took that
/// group alone: the user could come back at once through the second.
#[tokio::test]
#[serial]
async fn attack_a_second_drift_takes_every_group_the_first_could_not() {
    use shared::messages::AuditEventType::GroupMemberRemoved;
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let fx = seed_rule(&mut conn, app, "suspend_group").await;
    let user = fx.subject.user.id;
    let group = create_test_vauban_group(&mut conn, &unique_name("drift-ug2")).await;
    add_user_to_vauban_group(&mut conn, user, &group).await;
    let second: i32 = vauban_groups::table
        .filter(vauban_groups::uuid.eq(group))
        .select(vauban_groups::id)
        .first(&mut conn)
        .await
        .unwrap();
    second_rule(&mut conn, &fx, Some(&["purge_tasks"]), "suspend_group").await;
    diesel::update(
        access_rules::table
            .filter(access_rules::user_group_id.eq(fx.ug_id))
            .filter(access_rules::uuid.ne(fx.rule_uuid)),
    )
    .set(access_rules::user_group_id.eq(second))
    .execute(&mut conn)
    .await
    .unwrap();
    let (_, one) = drift_visit(&mut conn, &fx, "active", serde_json::json!({})).await;
    let (id, two) = drift_visit(&mut conn, &fx, "active", serde_json::json!({})).await;

    let mut refusing = app.app_state.clone();
    let _log = crate::common::fake_audit_deciding(&mut refusing, |t, _| *t != GroupMemberRemoved);
    drift_tool(&refusing, &fx, one, "purge_tasks")
        .await
        .unwrap();
    for gid in [fx.ug_id, second] {
        assert!(member_of(&mut conn, user, gid).await, "refused");
    }
    // The other visit goes on, or was cut with the policy: its drift counts.
    diesel::update(proxy_sessions::table.filter(proxy_sessions::id.eq(id)))
        .set((
            proxy_sessions::status.eq("active"),
            proxy_sessions::decision_id.eq(None::<String>),
            proxy_sessions::decision_source_group_id.eq(fx.ug_id),
        ))
        .execute(&mut conn)
        .await
        .unwrap();
    drift_tool(&app.app_state, &fx, two, "purge_tasks")
        .await
        .unwrap();
    for gid in [fx.ug_id, second] {
        assert!(!member_of(&mut conn, user, gid).await, "taken");
    }
    test_db::cleanup(&mut conn).await;
}

/// Audit: an administrator took the group while the drift was on its way,
/// before it was read or just after. The drift does not take the credit: its
/// overturn would undo a removal decided for another reason.
#[tokio::test]
#[serial]
async fn attack_a_drift_never_claims_the_group_an_administrator_took() {
    use shared::messages::AuditEventType::GroupMemberRemoved;
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    for just_after in [false, true] {
        test_db::cleanup(&mut conn).await;
        let fx = seed_rule(&mut conn, app, "suspend_group").await;
        let mut state = app.app_state.clone();
        let log = crate::common::fake_audit(&mut state, true);
        let (id, visit) = drift_visit(&mut conn, &fx, "active", serde_json::json!({})).await;
        diesel::update(proxy_sessions::table.filter(proxy_sessions::id.eq(id)))
            .set((
                proxy_sessions::decision_source_group_id.eq(fx.ug_id),
                proxy_sessions::decision_source_group_ids.eq(serde_json::json!([fx.ug_id])),
            ))
            .execute(&mut conn)
            .await
            .unwrap();
        let left = user_groups::table.filter(user_groups::user_id.eq(fx.subject.user.id));
        if just_after {
            let mut hold = crate::common::RowHold::take(app, "proxy_sessions", id).await;
            let drift = drift_tool(&state, &fx, visit, "purge_tasks");
            let administrator = async {
                // The groups of the drift are read, its claim waits.
                hold.wait_for_waiter("UPDATE proxy_sessions SET metadata")
                    .await;
                diesel::delete(left).execute(&mut conn).await.unwrap();
                hold.commit().await;
            };
            let (got, ()) = tokio::join!(drift, administrator);
            got.unwrap();
        } else {
            diesel::delete(left).execute(&mut conn).await.unwrap();
            drift_tool(&state, &fx, visit, "purge_tasks").await.unwrap();
        }
        assert_eq!(
            session_reason(&mut conn, visit).await,
            ("terminated".into(), Some("mandate_drift".into()))
        );
        let (first, all) = source_groups(&mut conn, id).await;
        assert_eq!(first, None, "{just_after}");
        let none = all.is_none_or(|groups| groups == serde_json::json!([]));
        assert!(none, "{just_after}");
        assert!(
            lines_of(&log, GroupMemberRemoved).is_empty(),
            "{just_after}"
        );
    }
    test_db::cleanup(&mut conn).await;
}

/// Wait until a query starting with `prefix`, sent after `since`, is done.
async fn seen_since(
    conn: &mut vauban_web::db::DbConnection,
    prefix: &str,
    since: chrono::DateTime<chrono::Utc>,
) {
    #[derive(diesel::QueryableByName)]
    struct Done {
        #[diesel(sql_type = diesel::sql_types::Bool)]
        done: bool,
    }
    for _ in 0..400 {
        let look: Done = diesel::sql_query(
            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity
              WHERE datname = current_database() AND pid <> pg_backend_pid()
                AND state = 'idle' AND query ILIKE $1 AND query_start > $2) AS done",
        )
        .bind::<diesel::sql_types::Text, _>(format!("{prefix}%"))
        .bind::<diesel::sql_types::Timestamptz, _>(since)
        .get_result(conn)
        .await
        .unwrap();
        if look.done {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    panic!("`{prefix}` never came");
}

/// Audit: an administrator takes the group after the drift named it, while
/// the audit log takes its time, then between two tries vauban-access refused.
/// The log says that the drift did not remove it, and it does not come back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_a_group_taken_while_a_drift_waits_is_not_the_drifts() {
    use shared::messages::AccessRequest;
    use shared::messages::AuditEventType::GroupMemberRemoved;
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let mut look = app.get_conn().await;
    for refused in [false, true] {
        test_db::cleanup(&mut conn).await;
        let fx = seed_rule(&mut conn, app, "suspend_group").await;
        let mut state = app.app_state.clone();
        let (asked, mut asking) = tokio::sync::mpsc::unbounded_channel();
        let (go, held) = std::sync::mpsc::channel::<()>();
        let log = if refused {
            // Refused three times: the next try waits three seconds.
            let tries = std::sync::atomic::AtomicUsize::new(0);
            state.access_client =
                super::mcp_handler_paths_e2e_test::access_failing(app, move |request| {
                    if !matches!(request, AccessRequest::RemoveGroupMember { .. }) {
                        return false;
                    }
                    let before = tries.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    if before == 2 {
                        let _ = asked.send(chrono::Utc::now());
                    }
                    before < 3
                });
            crate::common::fake_audit(&mut state, true)
        } else {
            crate::common::fake_audit_deciding(&mut state, move |kind, details| {
                if *kind == GroupMemberRemoved && !details.contains("not_applied") {
                    let _ = asked.send(chrono::Utc::now());
                    let _ = held.recv_timeout(std::time::Duration::from_secs(4));
                }
                true
            })
        };
        let (id, visit) = drift_visit(&mut conn, &fx, "active", serde_json::json!({})).await;
        let left = user_groups::table.filter(user_groups::user_id.eq(fx.subject.user.id));
        let (got, ()) = tokio::join!(drift_tool(&state, &fx, visit, "purge_tasks"), async {
            let since = asking.recv().await.unwrap();
            if refused {
                // The drift looks once more, and still sees the user in.
                seen_since(&mut look, "SELECT EXISTS", since).await;
            }
            diesel::delete(left).execute(&mut conn).await.unwrap();
            drop(go);
        });
        got.unwrap();
        let (first, all) = source_groups(&mut conn, id).await;
        assert_eq!(first, None, "{refused}");
        let none = all.is_none_or(|groups| groups == serde_json::json!([]));
        assert!(none, "{refused}");
        let said = lines_of(&log, GroupMemberRemoved);
        assert_eq!(said.len(), 2, "{refused}: {said:?}");
        assert_eq!(said[1]["applied"], false);
        assert_eq!(said[1]["reason"], "already_removed");
    }
    test_db::cleanup(&mut conn).await;
}

/// The claim of a sanction an earlier run of vauban-web left halfway.
/// `removing`: the groups it had asked to remove, `None` when its version
/// did not keep them.
fn left_halfway(groups: &[i32], removing: Option<&[i32]>) -> serde_json::Value {
    let mut claim = serde_json::json!({
        "run": Uuid::new_v4(), "tool": "purge_tasks", "reason": "binding",
        "mandate_id": "M-left", "groups": groups, "iam": "suspend_group",
    });
    if let Some(removing) = removing {
        claim["removing"] = serde_json::json!(removing);
    }
    serde_json::json!({ vauban_web::services::mcp_drift::META_DRIFT_SANCTIONED: claim })
}

/// The groups the open claim of a visit names as asked for.
async fn asked_for(conn: &mut diesel_async::AsyncPgConnection, id: i32) -> serde_json::Value {
    on_claim(conn, id, "removing").await
}

async fn on_claim(
    conn: &mut diesel_async::AsyncPgConnection,
    id: i32,
    list: &str,
) -> serde_json::Value {
    let kept: serde_json::Value = proxy_sessions::table
        .find(id)
        .select(proxy_sessions::metadata)
        .first(conn)
        .await
        .unwrap();
    kept[vauban_web::services::mcp_drift::META_DRIFT_SANCTIONED][list].clone()
}

/// Attack: vauban-web stops in the middle of a sanction, and its next start
/// goes on. A group the user is no longer in is the drift's only when its
/// removal was asked; else an administrator took it. What the first run said
/// is not said again, so an audit log that is down changes nothing, and a
/// claim that does not name what was asked spares nobody.
#[tokio::test]
#[serial]
async fn attack_a_sanction_taken_up_never_claims_the_group_an_administrator_took() {
    use shared::messages::AuditEventType::GroupMemberRemoved;
    use vauban_web::services::mcp_drift::finish_left_over_sanctions;
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    for (asked, unknown, audit) in [
        (false, false, true),
        (true, false, true),
        (true, false, false),
        (true, true, true),
    ] {
        let case = format!("asked {asked}, unknown {unknown}, audit {audit}");
        test_db::cleanup(&mut conn).await;
        let fx = seed_rule(&mut conn, app, "suspend_group").await;
        let mut state = app.app_state.clone();
        let log = crate::common::fake_audit(&mut state, audit);
        let named: &[i32] = if asked { &[fx.ug_id] } else { &[] };
        let claim = left_halfway(&[fx.ug_id], (!unknown).then_some(named));
        let (id, visit) = drift_visit(&mut conn, &fx, "active", claim).await;
        diesel::delete(user_groups::table.filter(user_groups::user_id.eq(fx.subject.user.id)))
            .execute(&mut conn)
            .await
            .unwrap();
        assert_eq!(finish_left_over_sanctions(&state).await, 1);
        assert_eq!(
            session_reason(&mut conn, visit).await,
            ("terminated".into(), Some("mandate_drift".into()))
        );
        let (first, all) = source_groups(&mut conn, id).await;
        assert_eq!(first, asked.then_some(fx.ug_id), "{case}");
        let kept = all.filter(|groups| *groups != serde_json::json!([]));
        assert_eq!(kept, asked.then(|| serde_json::json!([fx.ug_id])), "{case}");
        assert!(lines_of(&log, GroupMemberRemoved).is_empty(), "{case}");
    }
    test_db::cleanup(&mut conn).await;
}

/// The drift removed the group, an administrator gave it back, and vauban-web
/// stopped before the end of the sanction: the next start does not take it
/// again, and an overturn still knows the drift took it.
#[tokio::test]
#[serial]
async fn a_group_given_back_during_a_sanction_is_not_taken_again() {
    use shared::messages::AuditEventType::GroupMemberRemoved;
    use vauban_web::services::mcp_drift::{META_DRIFT_SANCTIONED, finish_left_over_sanctions};
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let fx = seed_rule(&mut conn, app, "suspend_group").await;
    let mut state = app.app_state.clone();
    let log = crate::common::fake_audit(&mut state, true);
    let asked = [fx.ug_id];
    let mut claim = left_halfway(&asked, Some(&asked));
    claim[META_DRIFT_SANCTIONED]["removed"] = serde_json::json!(asked);
    let (id, visit) = drift_visit(&mut conn, &fx, "active", claim).await;
    assert_eq!(finish_left_over_sanctions(&state).await, 1);
    assert_eq!(session_reason(&mut conn, visit).await.0, "terminated");
    assert!(member_of(&mut conn, fx.subject.user.id, fx.ug_id).await);
    assert_eq!(source_groups(&mut conn, id).await.0, Some(fx.ug_id));
    assert!(lines_of(&log, GroupMemberRemoved).is_empty());
    test_db::cleanup(&mut conn).await;
}

/// The claim keeps a group as removed as soon as it is, by this run or by the
/// one before (`found`): the sanction then waits for the audit log on the next
/// group.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_drift_keeps_each_group_it_removed_before_the_next() {
    use shared::messages::AuditEventType::GroupMemberRemoved;
    use vauban_web::services::mcp_drift::finish_left_over_sanctions;
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    for found in [false, true] {
        test_db::cleanup(&mut conn).await;
        let fx = seed_rule(&mut conn, app, "suspend_group").await;
        let next = create_test_vauban_group(&mut conn, &unique_name("drift-next")).await;
        add_user_to_vauban_group(&mut conn, fx.subject.user.id, &next).await;
        let next: i32 = vauban_groups::table
            .filter(vauban_groups::uuid.eq(next))
            .select(vauban_groups::id)
            .first(&mut conn)
            .await
            .unwrap();
        let mut state = app.app_state.clone();
        let (at, mut reached) = tokio::sync::mpsc::unbounded_channel();
        let (go, held) = std::sync::mpsc::channel::<()>();
        let said = std::sync::atomic::AtomicUsize::new(0);
        let _log = crate::common::fake_audit_deciding(&mut state, move |kind, _| {
            if *kind == GroupMemberRemoved
                && said.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == usize::from(!found)
            {
                let _ = at.send(());
                let _ = held.recv_timeout(std::time::Duration::from_secs(4));
            }
            true
        });
        let asked: &[i32] = if found { &[fx.ug_id] } else { &[] };
        let claim = left_halfway(&[fx.ug_id, next], Some(asked));
        if found {
            let of_user = user_groups::table
                .filter(user_groups::user_id.eq(fx.subject.user.id))
                .filter(user_groups::group_id.eq(fx.ug_id));
            diesel::delete(of_user).execute(&mut conn).await.unwrap();
        }
        let (id, _) = drift_visit(&mut conn, &fx, "active", claim).await;
        let (done, ()) = tokio::join!(finish_left_over_sanctions(&state), async {
            reached.recv().await.unwrap();
            let removed = on_claim(&mut conn, id, "removed").await;
            assert_eq!(removed, serde_json::json!([fx.ug_id]));
            drop(go);
        });
        assert_eq!(done, 1);
        assert!(!member_of(&mut conn, fx.subject.user.id, next).await);
    }
    test_db::cleanup(&mut conn).await;
}

/// Attack: an administrator takes the group while the drift waits for the
/// audit log, and the reading of its members fails once: that is no answer,
/// and the group is not the drift's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_a_failed_reading_of_the_members_is_no_answer() {
    use crate::common::RowHold;
    use shared::messages::AuditEventType::GroupMemberRemoved;
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let fx = seed_rule(&mut conn, app, "suspend_group").await;
    let mut state = app.app_state.clone();
    let (at, mut reached) = tokio::sync::mpsc::unbounded_channel();
    let (go, held) = std::sync::mpsc::channel::<()>();
    let log = crate::common::fake_audit_deciding(&mut state, move |kind, details| {
        if *kind == GroupMemberRemoved && !details.contains("not_applied") {
            let _ = at.send(());
            let _ = held.recv_timeout(std::time::Duration::from_secs(4));
        }
        true
    });
    let (id, visit) = drift_visit(&mut conn, &fx, "active", serde_json::json!({})).await;
    let left = user_groups::table.filter(user_groups::user_id.eq(fx.subject.user.id));
    let (got, ()) = tokio::join!(drift_tool(&state, &fx, visit, "purge_tasks"), async {
        reached.recv().await.unwrap();
        diesel::delete(left).execute(&mut conn).await.unwrap();
        let mut hold = RowHold::lock_table(app, "user_groups").await;
        drop(go);
        hold.cancel_waiter("SELECT EXISTS").await;
        hold.commit().await;
    });
    got.unwrap();
    assert_eq!(source_groups(&mut conn, id).await.0, None);
    let said = lines_of(&log, GroupMemberRemoved);
    assert_eq!(said.len(), 2, "{said:?}");
    assert_eq!(said[1]["reason"], "already_removed");
    test_db::cleanup(&mut conn).await;
}

/// Attack: the earlier run told the audit log it removes a group, and stopped
/// before it asked. An administrator took it since: the log is told, and is
/// told nothing of a group that run never announced.
#[tokio::test]
#[serial]
async fn attack_a_removal_announced_and_never_asked_is_corrected() {
    use shared::messages::AuditEventType::GroupMemberRemoved;
    use vauban_web::services::mcp_drift::{META_DRIFT_SANCTIONED, finish_left_over_sanctions};
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let fx = seed_rule(&mut conn, app, "suspend_group").await;
    let mut state = app.app_state.clone();
    let log = crate::common::fake_audit(&mut state, true);
    let never = create_test_vauban_group(&mut conn, &unique_name("drift-never")).await;
    let never: i32 = vauban_groups::table
        .filter(vauban_groups::uuid.eq(never))
        .select(vauban_groups::id)
        .first(&mut conn)
        .await
        .unwrap();
    let mut claim = left_halfway(&[fx.ug_id, never], Some(&[]));
    claim[META_DRIFT_SANCTIONED]["announced"] = serde_json::json!([fx.ug_id]);
    let (id, _) = drift_visit(&mut conn, &fx, "active", claim).await;
    diesel::delete(user_groups::table.filter(user_groups::user_id.eq(fx.subject.user.id)))
        .execute(&mut conn)
        .await
        .unwrap();
    assert_eq!(finish_left_over_sanctions(&state).await, 1);
    assert_eq!(source_groups(&mut conn, id).await.0, None);
    let said = lines_of(&log, GroupMemberRemoved);
    assert_eq!(said.len(), 1, "{said:?}");
    assert_eq!(said[0]["group_id"], fx.ug_id);
    assert_eq!(said[0]["applied"], false);
    assert_eq!(said[0]["reason"], "already_removed");
    test_db::cleanup(&mut conn).await;
}

/// Attack: the earlier run asked for a group and did not get it: the user is
/// still in when the sanction goes on. An administrator who takes it while
/// the audit log is awaited is not the drift. The other group of a claim that
/// does not say what was asked stays the drift's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_a_group_an_earlier_run_did_not_get_is_not_the_drifts() {
    use shared::messages::AuditEventType::GroupMemberRemoved;
    use vauban_web::services::mcp_drift::finish_left_over_sanctions;
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    for unknown in [false, true] {
        test_db::cleanup(&mut conn).await;
        let fx = seed_rule(&mut conn, app, "suspend_group").await;
        let other = create_test_vauban_group(&mut conn, &unique_name("drift-other")).await;
        let other: i32 = vauban_groups::table
            .filter(vauban_groups::uuid.eq(other))
            .select(vauban_groups::id)
            .first(&mut conn)
            .await
            .unwrap();
        let mut state = app.app_state.clone();
        let (asked, mut asking) = tokio::sync::mpsc::unbounded_channel();
        let (go, held) = std::sync::mpsc::channel::<()>();
        let log = crate::common::fake_audit_deciding(&mut state, move |kind, details| {
            if *kind == GroupMemberRemoved && !details.contains("not_applied") {
                let _ = asked.send(());
                let _ = held.recv_timeout(std::time::Duration::from_secs(4));
            }
            true
        });
        let groups = [fx.ug_id, other];
        let claim = left_halfway(&groups, (!unknown).then_some(&groups));
        let (id, _) = drift_visit(&mut conn, &fx, "active", claim).await;
        let left = user_groups::table.filter(user_groups::user_id.eq(fx.subject.user.id));
        let (done, ()) = tokio::join!(finish_left_over_sanctions(&state), async {
            asking.recv().await.unwrap();
            let named = asked_for(&mut conn, id).await;
            assert_eq!(named, serde_json::json!([other]), "{unknown}");
            diesel::delete(left).execute(&mut conn).await.unwrap();
            drop(go);
        });
        assert_eq!(done, 1);
        let (first, all) = source_groups(&mut conn, id).await;
        assert_eq!(first, Some(other), "{unknown}");
        assert_eq!(all, Some(serde_json::json!([other])), "{unknown}");
        let said = lines_of(&log, GroupMemberRemoved);
        assert_eq!(said.len(), 2, "{unknown}: {said:?}");
        assert_eq!(said[1]["reason"], "already_removed");
    }
    test_db::cleanup(&mut conn).await;
}

/// The claim names a group just when its removal is asked: not while the
/// audit log is awaited, and no more once vauban-access refused. A start that
/// finds the group gone knows who took it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_drift_names_a_group_only_while_its_removal_is_asked() {
    use shared::messages::AccessRequest;
    use shared::messages::AuditEventType::GroupMemberRemoved;
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let fx = seed_rule(&mut conn, app, "suspend_group").await;
    let mut state = app.app_state.clone();
    let (at, mut reached) = tokio::sync::mpsc::unbounded_channel();
    let (audit_go, audit_held) = std::sync::mpsc::channel::<()>();
    let (access_go, access_held) = std::sync::mpsc::channel::<()>();
    let wait = std::time::Duration::from_secs(4);
    let audited = at.clone();
    let _log = crate::common::fake_audit_deciding(&mut state, move |kind, _| {
        if *kind == GroupMemberRemoved {
            let _ = audited.send("audit");
            let _ = audit_held.recv_timeout(wait);
        }
        true
    });
    let tries = std::sync::atomic::AtomicUsize::new(0);
    state.access_client = super::mcp_handler_paths_e2e_test::access_failing(app, move |request| {
        if !matches!(request, AccessRequest::RemoveGroupMember { .. }) {
            return false;
        }
        let before = tries.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if before == 2 {
            let _ = at.send("access");
            let _ = access_held.recv_timeout(wait);
        }
        before < 3
    });
    let (id, visit) = drift_visit(&mut conn, &fx, "active", serde_json::json!({})).await;
    let (got, ()) = tokio::join!(drift_tool(&state, &fx, visit, "purge_tasks"), async {
        let none = serde_json::json!([]);
        assert_eq!(reached.recv().await, Some("audit"));
        assert_eq!(asked_for(&mut conn, id).await, none);
        let announced = on_claim(&mut conn, id, "announced").await;
        assert_eq!(announced, serde_json::json!([fx.ug_id]));
        drop(audit_go);
        assert_eq!(reached.recv().await, Some("access"));
        let named = asked_for(&mut conn, id).await;
        assert_eq!(named, serde_json::json!([fx.ug_id]));
        drop(access_go);
        // The next try waits three seconds.
        let mut named = named;
        for _ in 0..200 {
            named = asked_for(&mut conn, id).await;
            if named == none {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(named, none);
    });
    got.unwrap();
    assert!(!member_of(&mut conn, fx.subject.user.id, fx.ug_id).await);
    test_db::cleanup(&mut conn).await;
}

/// A visit stamped with the group it came from (a group removal was
/// announced, not made): the drift suspends that group.
#[tokio::test]
#[serial]
async fn a_drift_on_a_stamped_visit_suspends_the_group_it_came_from() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let fx = seed_rule(&mut conn, app, "suspend_group").await;
    let (id, visit) = drift_visit(&mut conn, &fx, "active", serde_json::json!({})).await;
    diesel::update(proxy_sessions::table.filter(proxy_sessions::id.eq(id)))
        .set(proxy_sessions::decision_source_group_id.eq(Some(fx.ug_id)))
        .execute(&mut conn)
        .await
        .unwrap();
    drift_tool(&app.app_state, &fx, visit, "purge_tasks")
        .await
        .unwrap();
    assert_eq!(session_reason(&mut conn, visit).await.0, "terminated");
    assert!(!member_of(&mut conn, fx.subject.user.id, fx.ug_id).await);
    test_db::cleanup(&mut conn).await;
}

/// The database refuses the drift's cut once (no group to remove: IAM
/// `terminate`): the cut is tried again, the visit ends, its decision is
/// announced once and the mail follows.
#[tokio::test]
#[serial]
async fn a_drift_whose_cut_the_database_refuses_once_still_ends_the_visit_and_mails() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let fx = seed_rule(&mut conn, app, "terminate").await;
    let mut state = enabled_mailer_state(app);
    let log = crate::common::fake_audit(&mut state, true);
    let (id, visit) = drift_visit(&mut conn, &fx, "active", serde_json::json!({})).await;

    let mut hold = crate::common::RowHold::take(app, "proxy_sessions", id).await;
    let drift = drift_tool(&state, &fx, visit, "purge_tasks");
    let other = async {
        // The claim goes through, the cut is refused.
        hold.wait_for_waiter("UPDATE proxy_sessions SET metadata")
            .await;
        let mut hold = hold.pass_on(app, "proxy_sessions", id).await;
        hold.cancel_waiter("UPDATE \"proxy_sessions\"").await;
        hold.commit().await;
    };
    let (got, ()) = tokio::join!(drift, other);
    got.unwrap();

    assert_eq!(
        session_reason(&mut conn, visit).await,
        ("terminated".into(), Some("mandate_drift".into()))
    );
    let decisions = lines_of(&log, shared::messages::AuditEventType::McpAccessDecision);
    assert_eq!(decisions.len(), 1, "{decisions:?}");
    assert_eq!(decisions[0]["reason"], "mandate_drift");
    let mails: i64 = email_outbox::table
        .count()
        .get_result(&mut conn)
        .await
        .unwrap();
    assert!(mails > 0, "the mail of the drift follows");
    test_db::cleanup(&mut conn).await;
}

/// The subject's stored address would inject a mail header: the mailer
/// refuses that mail (the approvers' mails still go), the visit is still
/// cut, and the refused mail is logged.
#[tokio::test]
#[serial]
async fn a_drift_whose_mail_cannot_be_queued_still_cuts_and_logs() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let fx = seed_rule(&mut conn, app, "terminate").await;
    diesel::update(users::table.filter(users::id.eq(fx.subject.user.id)))
        .set(users::email.eq("drift@test.vauban.io\r\nBcc: x@evil.test"))
        .execute(&mut conn)
        .await
        .unwrap();
    let state = enabled_mailer_state(app);
    let (logs, _guard) = super::mcp_recheck_paths_e2e_test::capture();
    let (_, visit) = drift_visit(&mut conn, &fx, "active", serde_json::json!({})).await;
    drift_tool(&state, &fx, visit, "purge_tasks").await.unwrap();
    assert_eq!(session_reason(&mut conn, visit).await.0, "terminated");
    assert!(
        logs.text()
            .contains("Failed to queue mcp.mandate_drift emails"),
        "{}",
        logs.text()
    );
    let to_approvers: i64 = email_outbox::table
        .filter(email_outbox::recipient.eq(&fx.admin.user.email))
        .count()
        .get_result(&mut conn)
        .await
        .unwrap();
    assert_eq!(to_approvers, 1, "the approvers are still mailed");
    test_db::cleanup(&mut conn).await;
}

/// The account is already soft-deleted when its drift asks for the
/// account's deletion: it is not deleted twice (its name keeps one
/// suffix), the announced deletion is corrected (`not_deletable`), and the
/// visit is cut.
#[tokio::test]
#[serial]
async fn a_drift_never_deletes_an_account_twice() {
    use shared::messages::AuditEventType;
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let fx = seed_rule(&mut conn, app, "soft_delete_user").await;
    let mut state = app.app_state.clone();
    let log = crate::common::fake_audit(&mut state, true);
    diesel::update(users::table.filter(users::id.eq(fx.subject.user.id)))
        .set((users::is_deleted.eq(true), users::is_active.eq(false)))
        .execute(&mut conn)
        .await
        .unwrap();
    let (_, visit) = drift_visit(&mut conn, &fx, "active", serde_json::json!({})).await;
    drift_tool(&state, &fx, visit, "purge_tasks").await.unwrap();

    assert_eq!(session_reason(&mut conn, visit).await.0, "terminated");
    let name: String = users::table
        .filter(users::id.eq(fx.subject.user.id))
        .select(users::username)
        .first(&mut conn)
        .await
        .unwrap();
    assert_eq!(name, fx.subject.user.username, "not renamed a second time");
    let lines = lines_of(&log, AuditEventType::UserDeleted);
    let correction = lines.last().expect("a correcting line");
    assert_eq!(
        correction["action"],
        "mandate_drift_soft_delete_not_applied"
    );
    assert_eq!(correction["reason"], "not_deletable");
    test_db::cleanup(&mut conn).await;
}

/// The drift notify as proxy-mcp sends it, over the IPC link: the visit is
/// cut (`mandate_drift`). A notify for a visit web does not know is
/// refused by the drift service, and the link logs it.
#[tokio::test]
#[serial]
async fn a_drift_notify_over_the_proxy_link_cuts_the_visit() {
    use shared::messages::Message;
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let fx = seed_rule(&mut conn, app, "terminate").await;
    let (logs, _guard) = super::mcp_recheck_paths_e2e_test::capture();
    let (web_side, peer) = shared::ipc::IpcChannel::pair().unwrap();
    let client =
        vauban_web::ipc::ProxyMcpClient::new(web_side.read_fd(), web_side.write_fd()).unwrap();
    std::mem::forget(web_side);
    let pump = std::sync::Arc::clone(&client);
    tokio::spawn(async move { pump.process_incoming().await });
    let mut state = app.app_state.clone();
    state.proxy_mcp = Some(std::sync::Arc::clone(&client));
    client.set_runtime(state);

    let (_, visit) = drift_visit(&mut conn, &fx, "active", serde_json::json!({})).await;
    let notify = |session_id: String| Message::McpMandateDriftNotify {
        session_id,
        tool: "purge_tasks".into(),
        reason: "binding".into(),
        mandate_id: "M-ipc".into(),
        sealed_digest: String::new(),
        requester_user_id: fx.subject.user.uuid.to_string(),
    };
    peer.send(&notify(Uuid::new_v4().to_string())).unwrap();
    super::mcp_recheck_paths_e2e_test::logged(&logs, "failed to apply MCP mandate drift").await;
    peer.send(&notify(visit.to_string())).unwrap();
    let mut got = (String::new(), None);
    for _ in 0..500 {
        got = session_reason(&mut conn, visit).await;
        if got.0 == "terminated" {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(got, ("terminated".into(), Some("mandate_drift".into())));
    test_db::cleanup(&mut conn).await;
}

/// The account a drift deletes is renamed; the mail still names the person
/// by the name the approvers know.
#[tokio::test]
#[serial]
async fn the_drift_mail_keeps_the_real_name_of_the_account_it_deletes() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let approver =
        create_admin_user(&mut conn, &app.auth_service, &unique_name("drift_reader")).await;
    let fx = seed_rule(&mut conn, app, "soft_delete_user").await;
    let state = enabled_mailer_state(app);
    let (_, visit) = drift_visit(&mut conn, &fx, "active", serde_json::json!({})).await;
    drift_tool(&state, &fx, visit, "purge_tasks").await.unwrap();
    let now: String = users::table
        .filter(users::id.eq(fx.subject.user.id))
        .select(users::username)
        .first(&mut conn)
        .await
        .unwrap();
    assert!(now.contains("_deleted_"), "{now}");
    let bodies: Vec<String> = email_outbox::table
        .filter(email_outbox::recipient.eq(&approver.user.email))
        .select(email_outbox::body_text)
        .load(&mut conn)
        .await
        .unwrap();
    assert_eq!(bodies.len(), 1, "{bodies:?}");
    assert!(bodies[0].contains(&fx.subject.user.username));
    assert!(!bodies[0].contains("_deleted_"), "{}", bodies[0]);
    test_db::cleanup(&mut conn).await;
}
