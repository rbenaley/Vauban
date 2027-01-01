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
use vauban_web::schema::{access_contestations, access_rules, asset_asset_groups, vauban_groups};
use vauban_web::services::access_contestation::{RESOLUTION_NOTE_MAX, claim_contestation};

use crate::common::{
    AuditLog, RowHold, TestApp, build_test_router, fake_audit, fake_audit_deciding, flash_of,
    test_db,
};
use crate::fixtures::{TestUser, create_admin_user, unique_name};
use crate::web::mcp_contestation_claims_e2e_test::contested;
use crate::web::mcp_gaps_e2e_test::MockProxy;
use crate::web::mcp_handler_paths_e2e_test::{access_failing, access_losing};
use crate::web::mcp_refused_steps_e2e_test::own_pool;
use crate::web::mcp_rule_prune_e2e_test::{
    Fixture, catalogue, cols_of, cookie, fixture, mcp_asset, pg, rule,
};
use crate::web::mcp_visits_end_e2e_test::{row, three_visits};

pub(crate) async fn post(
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

pub(crate) async fn rules_of(app: &TestApp, f: &Fixture) -> i64 {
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

pub(crate) fn lines(log: &AuditLog, of: AuditEventType) -> Vec<Value> {
    log.lock()
        .unwrap()
        .iter()
        .filter(|(t, _)| *t == of)
        .map(|(_, d)| serde_json::from_str(d).unwrap())
        .collect()
}

/// The lines of type `of`, once there are `wanted` (or time is up).
pub(crate) async fn lines_once(log: &AuditLog, of: AuditEventType, wanted: usize) -> Vec<Value> {
    let limit = std::time::Instant::now() + std::time::Duration::from_secs(3);
    while lines(log, of).len() < wanted && std::time::Instant::now() < limit {
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    lines(log, of)
}

/// The audit refuses: no MCP rule is created nor changed, on the pages and
/// over the API, so no tool is given that the log does not know.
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

    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

pub(crate) async fn api_delete(app: &TestApp, server: &TestServer, f: &Fixture, rule: Uuid) -> u16 {
    server
        .delete(&format!("/api/v1/access-rules/{rule}"))
        .add_header(AUTHORIZATION, app.api_key_header(&f.admin.api_key))
        .await
        .status_code()
        .as_u16()
}

/// Rules add up: without the strictest one an agent may get more tools, or
/// need no approval. The audit refuses: no MCP rule is deleted, from its
/// page, from the page of all the rules nor over the API. Confirmed, the
/// deletion is announced once, with all the rule said.
#[tokio::test]
#[serial]
async fn attack_no_mcp_rule_is_deleted_without_its_audit_line() {
    let app = TestApp::spawn().await;
    let f = fixture(app, "ra_del").await;
    mcp_asset(app, f.ag_id, catalogue(&["echo"], true)).await;
    let r = rule(app, &f, (pg(&["echo"]), pg(&["echo"]), None)).await;
    let mut state = app.app_state.clone();
    fake_audit(&mut state, false);
    let server = TestServer::new(build_test_router(state)).unwrap();
    for page in ["/sessions/mcp/access", "/assets/access"] {
        let path = format!("{page}/{r}/delete");
        let said = flash_of(&post(app, &server, &f.admin, &path, &[]).await);
        assert!(said.contains("Nothing was saved: the audit log"), "{said}");
        assert_eq!(rules_of(app, &f).await, 1, "{page}");
    }
    assert_eq!(api_delete(app, &server, &f, r).await, 503);
    assert_eq!(rules_of(app, &f).await, 1);

    let mut state = app.app_state.clone();
    let log = fake_audit(&mut state, true);
    let server = TestServer::new(build_test_router(state)).unwrap();
    let mut done = Vec::new();
    for page in ["/sessions/mcp/access", "/assets/access", "/api"] {
        let r = if done.is_empty() {
            r
        } else {
            rule(app, &f, (pg(&["echo"]), pg(&["echo"]), None)).await
        };
        done.push(r.to_string());
        if page == "/api" {
            api_delete(app, &server, &f, r).await;
        } else {
            post(app, &server, &f.admin, &format!("{page}/{r}/delete"), &[]).await;
        }
        assert_eq!(rules_of(app, &f).await, 0, "{page}");
    }
    let said = lines(&log, AuditEventType::AccessRuleDeleted);
    assert_eq!(said.len(), 3, "{said:?}");
    for (line, r) in said.iter().zip(&done) {
        assert_eq!(line["rule"], *r);
        assert_eq!(line["mcp_hitl_tools"], json!(["echo"]));
    }
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

/// A rule without MCP is deleted as before: one line, sent after the
/// delete, that an audit which refuses does not stop.
#[tokio::test]
#[serial]
async fn e2e_a_rule_without_mcp_is_deleted_from_its_page_as_before() {
    let app = TestApp::spawn().await;
    let f = fixture(app, "ra_ssh").await;
    for accepts in [true, false] {
        let r = rule(app, &f, (None, None, None)).await;
        let mut conn = app.get_conn().await;
        diesel::sql_query("UPDATE access_rules SET allowed_protocols = '{ssh}' WHERE uuid = $1")
            .bind::<diesel::sql_types::Uuid, _>(r)
            .execute(&mut conn)
            .await
            .unwrap();
        let mut state = app.app_state.clone();
        let log = fake_audit(&mut state, accepts);
        let server = TestServer::new(build_test_router(state)).unwrap();
        let path = format!("/assets/access/{r}/delete");
        let said = flash_of(&post(app, &server, &f.admin, &path, &[]).await);
        assert!(said.contains("Access rule deleted"), "{said}");
        assert_eq!(rules_of(app, &f).await, 0);
        let mut said = Vec::new();
        for _ in 0..200 {
            said = lines(&log, AuditEventType::AccessRuleDeleted);
            if !said.is_empty() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(said, [json!({ "rule": r.to_string() })]);
    }
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

/// A rule that cannot be read may grant MCP: the page of the other rules
/// deletes nothing.
#[tokio::test]
#[serial]
async fn attack_a_rule_that_cannot_be_read_is_not_deleted() {
    let app = TestApp::spawn().await;
    let f = fixture(app, "ra_blind").await;
    let r = rule(app, &f, (pg(&[]), None, None)).await;
    let mut state = app.app_state.clone();
    state.access_client = access_failing(app, |r| matches!(r, AccessRequest::GetAccessRule { .. }));
    let server = TestServer::new(build_test_router(state)).unwrap();
    let path = format!("/assets/access/{r}/delete");
    let said = flash_of(&post(app, &server, &f.admin, &path, &[]).await);
    assert!(said.contains("nothing was deleted"), "{said}");
    for step in ["delete", "edit"] {
        let path = format!("/sessions/mcp/access/{r}/{step}");
        let form = [("name", "renamed"), ("mcp_drift_iam", "suspend_group")];
        let said = flash_of(&post(app, &server, &f.admin, &path, &form).await);
        assert!(said.contains("could not be read"), "{step}: {said}");
    }
    assert_eq!(rules_of(app, &f).await, 1);
    // One that does not exist is said so.
    let path = format!("/assets/access/{}/delete", Uuid::new_v4());
    let said = flash_of(&post(app, &app.server, &f.admin, &path, &[]).await);
    assert!(said.contains("not found"), "{said}");
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

/// Two administrators save the same version: the one whose write comes
/// second, both checks passed, changes nothing and is told so; the log says
/// its change was not made. On the page and over the API.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn battle_an_edit_overtaken_by_another_writes_nothing() {
    let app = TestApp::spawn().await;
    for over_api in [false, true] {
        let f = fixture(app, "ra_race").await;
        mcp_asset(app, f.ag_id, catalogue(&["echo"], true)).await;
        let r = rule(app, &f, (pg(&[]), None, None)).await;
        let mut state = app.app_state.clone();
        let log = fake_audit(&mut state, true);
        let server = TestServer::new(build_test_router(state)).unwrap();
        let mut conn = app.get_conn().await;
        let id: i32 = access_rules::table
            .filter(access_rules::uuid.eq(r))
            .select(access_rules::id)
            .first(&mut conn)
            .await
            .unwrap();
        let mut hold = RowHold::take(app, "access_rules", id).await;
        let late = async {
            if over_api {
                let answer = server
                    .put(&format!("/api/v1/access-rules/{r}"))
                    .add_header(AUTHORIZATION, app.api_key_header(&f.admin.api_key))
                    .json(&json!({"name": "late"}))
                    .await;
                assert_eq!(answer.status_code().as_u16(), 409, "{}", answer.text());
            } else {
                let path = format!("/sessions/mcp/access/{r}/edit");
                let said = save(app, &server, &f, &path).await;
                assert!(said.contains("changed since"), "{said}");
            }
        };
        let first = async {
            hold.wait_for_waiter("SELECT \"access_rules\".\"updated_at\"")
                .await;
            diesel::update(access_rules::table.filter(access_rules::id.eq(id)))
                .set((
                    access_rules::name.eq("first"),
                    access_rules::updated_at.eq(chrono::Utc::now()),
                ))
                .execute(hold.conn())
                .await
                .unwrap();
            hold.commit().await;
        };
        tokio::join!(late, first);
        let name: String = access_rules::table
            .filter(access_rules::id.eq(id))
            .select(access_rules::name)
            .first(&mut conn)
            .await
            .unwrap();
        assert_eq!(name, "first");
        assert_eq!(cols_of(app, r).await.0, pg(&[]), "no tool given");
        let said = lines(&log, AuditEventType::AccessRuleUpdated);
        assert_eq!(said.len(), 2, "{said:?}");
        assert_eq!(said[1]["applied"], false);
        test_db::cleanup(&mut conn).await;
    }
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
            AccessRequest::CreateAccessRule { .. }
                | AccessRequest::UpdateAccessRule { .. }
                | AccessRequest::DeleteAccessRule { .. }
        )
    });
    let server = TestServer::new(build_test_router(state)).unwrap();
    save(app, &server, &f, "/sessions/mcp/access").await;
    assert_ne!(api_create(app, &server, &f, "mcp").await, 200);
    let r = rule(app, &f, (pg(&[]), None, None)).await;
    save(app, &server, &f, &format!("/sessions/mcp/access/{r}/edit")).await;
    for page in ["/sessions/mcp/access", "/assets/access"] {
        post(app, &server, &f.admin, &format!("{page}/{r}/delete"), &[]).await;
    }
    assert_ne!(api_delete(app, &server, &f, r).await, 200);
    assert_eq!(rules_of(app, &f).await, 1);

    let created = lines(&log, AuditEventType::AccessRuleCreated);
    assert_eq!(created.len(), 4, "{created:?}");
    let updated = lines(&log, AuditEventType::AccessRuleUpdated);
    assert_eq!(updated.len(), 2, "{updated:?}");
    assert_eq!(updated[0]["rule"], r.to_string());
    let deleted = lines(&log, AuditEventType::AccessRuleDeleted);
    assert_eq!(deleted.len(), 6, "{deleted:?}");
    let all = created.chunks(2).chain(updated.chunks(2));
    for pair in all.chain(deleted.chunks(2)) {
        assert_eq!(pair[0].get("applied"), None, "{pair:?}");
        assert_eq!(pair[1]["applied"], false, "{pair:?}");
        assert_eq!(pair[1]["reason"], "not_written");
        assert_eq!(pair[1]["name"], pair[0]["name"]);
    }
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

async fn ug_uuid(app: &TestApp, f: &Fixture) -> Uuid {
    let mut conn = app.get_conn().await;
    vauban_groups::table
        .filter(vauban_groups::id.eq(f.ug_id))
        .select(vauban_groups::uuid)
        .first(&mut conn)
        .await
        .unwrap()
}

/// A group deleted takes its rules with it, the strictest one included. The
/// audit refuses, or the rules cannot be read: the group and its rules
/// stay, however its identifier is written. Confirmed, each rule is
/// announced whole before the group goes.
#[tokio::test]
#[serial]
async fn attack_no_group_takes_its_mcp_rules_away_without_an_audit_line() {
    let app = TestApp::spawn().await;
    for of_users in [false, true] {
        let f = fixture(app, "ra_group").await;
        mcp_asset(app, f.ag_id, catalogue(&["echo"], true)).await;
        let r = rule(app, &f, (pg(&["echo"]), pg(&["echo"]), None)).await;
        let path = |id: String| {
            if of_users {
                format!("/accounts/groups/{id}/delete")
            } else {
                format!("/assets/manage/groups/{id}/delete")
            }
        };
        let id = if of_users {
            ug_uuid(app, &f).await
        } else {
            f.ag_uuid
        };
        let mut refusing = app.app_state.clone();
        fake_audit(&mut refusing, false);
        let mut blind = app.app_state.clone();
        blind.access_client =
            access_failing(app, |r| matches!(r, AccessRequest::ListAccessRules { .. }));
        for (state, sentence) in [
            (refusing, "Nothing was saved: the audit log"),
            (blind, "nothing was changed"),
        ] {
            let server = TestServer::new(build_test_router(state)).unwrap();
            for spelling in [id.to_string(), id.to_string().to_uppercase()] {
                let answer = post(app, &server, &f.admin, &path(spelling), &[]).await;
                let said = flash_of(&answer);
                assert!(said.contains(sentence), "{of_users}: {said}");
                assert_eq!(rules_of(app, &f).await, 1);
            }
        }

        // vauban-access refuses the deletion: each line is corrected.
        let mut state = app.app_state.clone();
        let log = fake_audit(&mut state, true);
        state.access_client = access_failing(app, |r| {
            matches!(
                r,
                AccessRequest::DeleteAssetGroup { .. } | AccessRequest::DeleteVaubanGroup { .. }
            )
        });
        let server = TestServer::new(build_test_router(state)).unwrap();
        post(app, &server, &f.admin, &path(id.to_string()), &[]).await;
        assert_eq!(rules_of(app, &f).await, 1);
        let said = lines(&log, AuditEventType::AccessRuleDeleted);
        assert_eq!(said.len(), 2, "{said:?}");
        assert_eq!(said[1]["applied"], false);

        let mut state = app.app_state.clone();
        let log = fake_audit(&mut state, true);
        let server = TestServer::new(build_test_router(state)).unwrap();
        post(app, &server, &f.admin, &path(id.to_string()), &[]).await;
        assert_eq!(rules_of(app, &f).await, 0, "{of_users}");
        let said = lines(&log, AuditEventType::AccessRuleDeleted);
        assert_eq!(said.len(), 1, "{said:?}");
        assert_eq!(said[0]["rule"], r.to_string());
        assert_eq!(said[0]["mcp_hitl_tools"], json!(["echo"]));
    }
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

/// An MCP server that joins or leaves a group is covered by other rules.
/// The audit refuses: it stays where it is. Confirmed, one line names it.
#[tokio::test]
#[serial]
async fn attack_no_mcp_server_changes_group_without_an_audit_line() {
    let app = TestApp::spawn().await;
    let f = fixture(app, "ra_join").await;
    let away = fixture(app, "ra_away").await;
    let asset = mcp_asset(app, f.ag_id, catalogue(&["echo"], true)).await;
    let members = async |group: i32| -> i64 {
        let mut conn = app.get_conn().await;
        asset_asset_groups::table
            .filter(asset_asset_groups::asset_group_id.eq(group))
            .count()
            .get_result(&mut conn)
            .await
            .unwrap()
    };
    let id = asset.uuid.to_string();
    let leave = format!("/assets/manage/groups/{}/remove-asset", f.ag_uuid);
    let join = format!("/assets/manage/groups/{}/add-asset", away.ag_uuid);
    let leaves = [("asset_uuid", id.as_str())];
    let joins = [("asset_uuids", id.as_str())];

    let mut state = app.app_state.clone();
    state.config.assets.allow_multiple_groups_per_asset = true;
    let mut refusing = state.clone();
    fake_audit(&mut refusing, false);
    let server = TestServer::new(build_test_router(refusing)).unwrap();
    for (path, form) in [(&leave, &leaves), (&join, &joins)] {
        let said = flash_of(&post(app, &server, &f.admin, path, form).await);
        assert!(said.contains("Nothing was saved: the audit log"), "{said}");
    }
    assert_eq!((members(f.ag_id).await, members(away.ag_id).await), (1, 0));

    let log = fake_audit(&mut state, true);
    let server = TestServer::new(build_test_router(state)).unwrap();
    // Twice: the second time there is nothing to do, and the log says so.
    for _ in 0..2 {
        post(app, &server, &f.admin, &join, &joins).await;
        post(app, &server, &f.admin, &leave, &leaves).await;
    }
    assert_eq!((members(f.ag_id).await, members(away.ag_id).await), (0, 1));
    let named = |of| -> Vec<Value> {
        let all = lines(&log, of);
        all.into_iter().filter(|d| d["asset"] == id).collect()
    };
    let joined = named(AuditEventType::AssetGroupMemberAdded);
    assert_eq!(joined.len(), 1, "{joined:?}");
    assert_eq!(joined[0]["asset_group"], away.ag_uuid.to_string());
    let left = named(AuditEventType::AssetGroupMemberRemoved);
    assert_eq!(left.len(), 3, "{left:?}");
    assert_eq!(left[0]["asset_group"], f.ag_uuid.to_string());
    assert_eq!(left[0].get("applied"), None);
    assert_eq!(left[2]["applied"], false);
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

/// The administrator leaves while the group's deletion waits: it was
/// announced, so it is made.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_a_browser_that_leaves_never_makes_an_announced_change_false() {
    let app = TestApp::spawn().await;
    let f = fixture(app, "ra_leave").await;
    mcp_asset(app, f.ag_id, catalogue(&["echo"], true)).await;
    rule(app, &f, (pg(&["echo"]), None, None)).await;
    let mut state = app.app_state.clone();
    let log = fake_audit(&mut state, true);
    let server = TestServer::new(build_test_router(state)).unwrap();
    let mut hold = RowHold::take(app, "asset_groups", f.ag_id).await;
    let path = format!("/assets/manage/groups/{}/delete", f.ag_uuid);
    tokio::select! {
        _ = post(app, &server, &f.admin, &path, &[]) => panic!("answered too soon"),
        () = hold.wait_for_waiter("DELETE FROM \"asset_groups\"") => {}
    }
    hold.commit().await;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while rules_of(app, &f).await != 0 || lines(&log, AuditEventType::AssetGroupDeleted).is_empty()
    {
        assert!(std::time::Instant::now() < deadline, "the group stayed");
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let said = lines(&log, AuditEventType::AccessRuleDeleted);
    assert_eq!(said.len(), 1, "{said:?}");
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

/// An MCP server made over the API joins its groups as on their page:
/// announced first, and made with its groups or not at all.
#[tokio::test]
#[serial]
async fn attack_no_mcp_server_is_made_in_a_group_without_an_audit_line() {
    use vauban_web::schema::assets;
    let app = TestApp::spawn().await;
    let f = fixture(app, "ra_made").await;
    let make = async |state, kind: &str, name: &str, groups: &[i32]| {
        TestServer::new(build_test_router(state))
            .unwrap()
            .post("/api/v1/assets/manage")
            .add_header(AUTHORIZATION, app.api_key_header(&f.admin.api_key))
            .json(
                &json!({"name": name, "hostname": format!("{name}.example.test"),
                "port": 19003, "asset_type": kind, "group_ids": groups}),
            )
            .await
            .status_code()
            .as_u16()
    };
    let made = async |name: &str| -> i64 {
        let mut conn = app.get_conn().await;
        assets::table
            .filter(assets::name.eq(name.to_string()))
            .count()
            .get_result(&mut conn)
            .await
            .unwrap()
    };
    let name = unique_name("ra-made");
    let mut state = app.app_state.clone();
    fake_audit(&mut state, false);
    assert_eq!(make(state, "mcp", &name, &[f.ag_id]).await, 503);
    assert_eq!(made(&name).await, 0);

    // A name already taken: the join is corrected, and nothing is left.
    let mut state = app.app_state.clone();
    let log = fake_audit(&mut state, true);
    let taken = mcp_asset(app, f.ag_id, catalogue(&[], true)).await.name;
    assert_eq!(make(state.clone(), "mcp", &taken, &[f.ag_id]).await, 409);
    let said = lines(&log, AuditEventType::AssetGroupMemberAdded);
    assert_eq!(said.len(), 2, "{said:?}");
    assert_eq!(said[1]["applied"], false);

    assert_eq!(make(state.clone(), "mcp", &name, &[f.ag_id]).await, 200);
    assert_eq!(made(&name).await, 1);
    let said = lines(&log, AuditEventType::AssetGroupMemberAdded);
    assert_eq!(said.len(), 3, "{said:?}");
    assert_eq!(said[2]["asset_group"], f.ag_uuid.to_string());

    // Neither a server in no group nor an asset of another kind has a rule
    // of MCP to announce.
    for (kind, groups) in [("mcp", &[][..]), ("ssh", &[f.ag_id][..])] {
        let name = unique_name("ra-made-quiet");
        assert_eq!(
            make(state.clone(), kind, &name, groups).await,
            200,
            "{kind}"
        );
        assert_eq!(made(&name).await, 1, "{kind}");
        assert_eq!(lines(&log, AuditEventType::AssetGroupMemberAdded).len(), 3);
    }

    // The rules of the group cannot be cleaned: nothing is announced.
    let name = unique_name("ra-made-unclean");
    state.access_client = access_failing(app, |r| {
        matches!(r, AccessRequest::PruneMcpRuleTools { .. })
    });
    assert_eq!(make(state, "mcp", &name, &[f.ag_id]).await, 503);
    assert_eq!(made(&name).await, 0);
    assert_eq!(lines(&log, AuditEventType::AssetGroupMemberAdded).len(), 3);

    // The database is lost once the join is announced: it is corrected.
    let mut state = own_pool(app.app_state.clone()).await;
    let pool = state.db_pool.clone();
    let log = fake_audit_deciding(&mut state, move |_, _| {
        pool.close();
        true
    });
    assert_eq!(make(state, "mcp", &name, &[f.ag_id]).await, 500);
    assert_eq!(made(&name).await, 0);
    let group = f.ag_uuid.to_string();
    announced_then_corrected(
        &log,
        AuditEventType::AssetGroupMemberAdded,
        "asset_group",
        &group,
    );
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

/// A rule is given MCP while the general form, which knows nothing of MCP,
/// is being saved: the form changes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn battle_the_general_form_never_takes_mcp_from_a_rule_just_given_it() {
    let app = TestApp::spawn().await;
    let f = fixture(app, "ra_given").await;
    let r = rule(app, &f, (pg(&["echo"]), None, None)).await;
    let mut conn = app.get_conn().await;
    let id: i32 = access_rules::table
        .filter(access_rules::uuid.eq(r))
        .select(access_rules::id)
        .first(&mut conn)
        .await
        .unwrap();
    let give = |p: &'static str| {
        diesel::update(access_rules::table.filter(access_rules::id.eq(id)))
            .set(access_rules::allowed_protocols.eq(vec![Some(p)]))
    };
    give("ssh").execute(&mut conn).await.unwrap();
    let mut hold = RowHold::take(app, "access_rules", id).await;
    let (ug, ag) = (f.ug_id.to_string(), f.ag_id.to_string());
    let form = [
        ("name", "late"),
        ("user_group_id", ug.as_str()),
        ("asset_group_id", ag.as_str()),
        ("allowed_ssh", "true"),
        ("is_active", "true"),
    ];
    let path = format!("/assets/access/{r}/edit");
    let late = post(app, &app.server, &f.admin, &path, &form);
    let given = async {
        hold.wait_for_waiter("SELECT \"access_rules\".\"updated_at\"")
            .await;
        give("mcp").execute(hold.conn()).await.unwrap();
        hold.commit().await;
    };
    let (answer, ()) = tokio::join!(late, given);
    let said = flash_of(&answer);
    assert!(said.contains("changed since it was read"), "{said}");
    let kept: Vec<Option<String>> = access_rules::table
        .filter(access_rules::id.eq(id))
        .select(access_rules::allowed_protocols)
        .first(&mut conn)
        .await
        .unwrap();
    assert_eq!(kept, [Some("mcp".to_string())]);
    assert_eq!(cols_of(app, r).await.0, pg(&["echo"]));
    test_db::cleanup(&mut conn).await;
}

/// Attack: an MCP server is given another address, and the database is lost
/// right after the audit confirmed it, or right after it refused the write.
/// The address stays and the line is corrected, over the API and on the page,
/// where the identity forwarding asked for with it is corrected too.
#[tokio::test]
#[serial]
async fn attack_a_database_lost_while_a_server_moves_leaves_its_address() {
    use crate::fixtures::create_real_api_key;
    use vauban_web::models::api_key::ApiKeyScope;
    use vauban_web::schema::assets;
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let f = fixture(app, "ra_move").await;
    let asset = mcp_asset(app, f.ag_id, catalogue(&["echo"], true)).await;
    let taken = mcp_asset(app, f.ag_id, catalogue(&["echo"], true)).await;
    let id = asset.uuid.to_string();
    let port = asset.port + 1;
    let (_, key) =
        create_real_api_key(&mut conn, f.admin.user.id, &[ApiKeyScope::Admin], None).await;
    // `at`: the line of the move at which the database is lost; at none, the
    // audit refuses the first.
    for (by_page, at) in [(false, 0), (false, 1), (false, 2), (true, 1)] {
        let mut state = own_pool(app.app_state.clone()).await;
        state.vault_client = Some(crate::web::mcp_gaps_e2e_test::fake_vault());
        let pool = state.db_pool.clone();
        let moves = std::sync::atomic::AtomicUsize::new(0);
        let log = fake_audit_deciding(&mut state, move |_, d| {
            if !d.contains("mcp_upstream") {
                return true;
            }
            let line = moves.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
            if line == at {
                pool.close();
            }
            at > 0 || line > 1
        });
        let server = TestServer::new(build_test_router(state)).unwrap();
        if by_page {
            let port = port.to_string();
            let form = [
                ("name", asset.name.as_str()),
                ("hostname", asset.hostname.as_str()),
                ("port", port.as_str()),
                ("status", "online"),
                ("mcp_forward_identity", "on"),
            ];
            let path = format!("/assets/manage/{id}/edit");
            let said = flash_of(&post(app, &server, &f.admin, &path, &form).await);
            assert!(said.contains("Database connection error"), "{said}");
        } else {
            // A name already taken: the database refuses the write.
            let name = if at == 2 { &taken.name } else { &asset.name };
            let resp = server
                .put(&format!("/api/v1/assets/manage/{id}"))
                .add_header(AUTHORIZATION, app.api_key_header(&key))
                .json(&json!({ "port": port, "name": name }))
                .await;
            assert_eq!(resp.status_code().as_u16(), 503, "{}", resp.text());
        }
        let said: Vec<Value> = log
            .lock()
            .unwrap()
            .iter()
            .map(|(_, d)| serde_json::from_str(d).unwrap())
            .collect();
        let moved: Vec<&Value> = said
            .iter()
            .filter(|d| d["changes"].get("mcp_upstream").is_some())
            .collect();
        // A line the audit refused is not in the log: nothing to correct.
        assert_eq!(moved.len(), if at == 0 { 1 } else { 2 }, "{said:?}");
        assert_eq!(moved[0].get("applied"), None);
        assert!(moved.iter().skip(1).all(|d| d["applied"] == false));
        let identity: Vec<&Value> = said
            .iter()
            .filter(|d| d["action"] == "mcp_forward_identity_not_applied")
            .collect();
        assert_eq!(identity.len(), usize::from(by_page), "{said:?}");
        assert!(identity.iter().all(|d| d["reason"] == "database_error"));
        let (kept, name): (i32, String) = assets::table
            .filter(assets::uuid.eq(asset.uuid))
            .select((assets::port, assets::name))
            .first(&mut conn)
            .await
            .unwrap();
        assert_eq!((kept, &name), (asset.port, &asset.name));
    }
    test_db::cleanup(&mut conn).await;
}

/// vauban-access made the change and its answer was lost: the log never
/// says that it was not made. When the rule cannot be read again, it says
/// that nobody knows.
#[tokio::test]
#[serial]
async fn e2e_a_change_whose_answer_is_lost_is_never_called_not_applied() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    fn writes(r: &AccessRequest) -> bool {
        matches!(
            r,
            AccessRequest::CreateAccessRule { .. }
                | AccessRequest::UpdateAccessRule { .. }
                | AccessRequest::DeleteAccessRule { .. }
        )
    }
    let app = TestApp::spawn().await;
    for blind_after in [false, true] {
        let f = fixture(app, "ra_lost").await;
        mcp_asset(app, f.ag_id, catalogue(&["echo"], true)).await;
        let mut state = app.app_state.clone();
        let log = fake_audit(&mut state, true);
        let written = Arc::new(AtomicBool::new(false));
        let (set, seen) = (Arc::clone(&written), Arc::clone(&written));
        state.access_client = access_losing(
            app,
            move |r| {
                let lost = writes(r);
                set.fetch_or(lost, Ordering::SeqCst);
                lost
            },
            move |r| blind_after && !writes(r) && AtomicBool::load(&seen, Ordering::SeqCst),
        );
        let server = TestServer::new(build_test_router(state)).unwrap();
        let again = || written.store(false, Ordering::SeqCst);

        save(app, &server, &f, "/sessions/mcp/access").await;
        assert_eq!(rules_of(app, &f).await, 1, "made all the same");
        again();
        let mut conn = app.get_conn().await;
        let r: Uuid = access_rules::table
            .filter(access_rules::user_group_id.eq(f.ug_id))
            .select(access_rules::uuid)
            .first(&mut conn)
            .await
            .unwrap();
        let (ug, ag) = (f.ug_id.to_string(), f.ag_id.to_string());
        let form = [
            ("name", "renamed"),
            ("user_group_id", ug.as_str()),
            ("asset_group_id", ag.as_str()),
            ("is_active", "true"),
            ("mcp_drift_iam", "suspend_group"),
        ];
        let path = format!("/sessions/mcp/access/{r}/edit");
        post(app, &server, &f.admin, &path, &form).await;
        again();
        assert_ne!(api_delete(app, &server, &f, r).await, 200);
        again();
        assert_eq!(rules_of(app, &f).await, 0, "made all the same");

        for of in [
            AuditEventType::AccessRuleCreated,
            AuditEventType::AccessRuleUpdated,
            AuditEventType::AccessRuleDeleted,
        ] {
            let wanted = 1 + usize::from(blind_after);
            let said = lines_once(&log, of, wanted).await;
            assert_eq!(said.len(), wanted, "{said:?}");
            assert_eq!(said[0].get("applied"), None);
            if blind_after {
                assert_eq!(said[1]["applied"], Value::Null, "{said:?}");
                assert_eq!(said[1]["reason"], "outcome_unknown");
            }
        }
    }
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

/// Limit: over the API too, the name of an MCP rule is measured as it is
/// stored, before anything is announced. A rule of other protocols is as it
/// was.
#[tokio::test]
#[serial]
async fn limit_an_api_rule_name_is_measured_as_stored() {
    use vauban_web::handlers::web::RULE_NAME_MAX;
    let app = TestApp::spawn().await;
    let f = fixture(app, "ra_name").await;
    let r = rule(app, &f, (pg(&[]), None, None)).await;
    let mut state = app.app_state.clone();
    let log = fake_audit(&mut state, true);
    let server = TestServer::new(build_test_router(state)).unwrap();
    let put = async |name: &str| {
        server
            .put(&format!("/api/v1/access-rules/{r}"))
            .add_header(AUTHORIZATION, app.api_key_header(&f.admin.api_key))
            .json(&json!({ "name": name }))
            .await
            .status_code()
            .as_u16()
    };
    // `&` is stored as `&amp;`: five characters.
    let (fits, over) = ("a".repeat(RULE_NAME_MAX - 5), "a".repeat(RULE_NAME_MAX - 4));
    assert_eq!(put(&format!("{over}&")).await, 400);
    assert_eq!(put("   ").await, 400);
    let ug: Uuid = vauban_groups::table
        .filter(vauban_groups::id.eq(f.ug_id))
        .select(vauban_groups::uuid)
        .first(&mut app.get_conn().await)
        .await
        .unwrap();
    let made = server
        .post("/api/v1/access-rules")
        .add_header(AUTHORIZATION, app.api_key_header(&f.admin.api_key))
        .json(&json!({"name": format!("{over}&"), "user_group_uuid": ug,
            "asset_group_uuid": f.ag_uuid, "allowed_protocols": ["mcp"]}))
        .await;
    assert_eq!(made.status_code().as_u16(), 400, "{}", made.text());
    assert!(log.lock().unwrap().is_empty(), "nothing is announced");
    assert_eq!(put(&format!("{fits}&")).await, 200);
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

/// Limit: an MCP rule too long for a message could be shown by no list and
/// deleted by no page. Its description is refused before the audit, on the
/// pages and over the API; the one a rule already has can stay.
#[tokio::test]
#[serial]
async fn limit_the_description_of_an_mcp_rule_is_bounded() {
    use vauban_web::handlers::web::{RULE_DESCRIPTION_MAX, rule_description_refusal};
    let (fits, over) = (
        "d".repeat(RULE_DESCRIPTION_MAX),
        "d".repeat(RULE_DESCRIPTION_MAX + 1),
    );
    let refused = |new: Option<&str>, held| rule_description_refusal(new, held).is_some();
    assert!(!refused(None, None) && !refused(Some(&fits), None));
    assert!(refused(Some(&over), None) && refused(Some(&over), Some(&fits)));
    assert!(!refused(Some(&over), Some(&over)));

    let app = TestApp::spawn().await;
    let f = fixture(app, "ra_desc").await;
    mcp_asset(app, f.ag_id, catalogue(&["echo"], true)).await;
    let r = rule(app, &f, (pg(&[]), None, None)).await;
    let mut state = app.app_state.clone();
    let log = fake_audit(&mut state, true);
    let server = TestServer::new(build_test_router(state)).unwrap();
    let (ug, ag) = (f.ug_id.to_string(), f.ag_id.to_string());
    let form = [
        ("name", "described"),
        ("description", over.as_str()),
        ("user_group_id", ug.as_str()),
        ("asset_group_id", ag.as_str()),
        ("mcp_drift_iam", "suspend_group"),
    ];
    for path in [
        "/sessions/mcp/access".to_string(),
        format!("/sessions/mcp/access/{r}/edit"),
    ] {
        let said = flash_of(&post(app, &server, &f.admin, &path, &form).await);
        assert!(said.contains("at most 2000 characters"), "{path}: {said}");
    }
    let auth = app.api_key_header(&f.admin.api_key);
    let put = async |text: &str| {
        let sent = server
            .put(&format!("/api/v1/access-rules/{r}"))
            .add_header(AUTHORIZATION, auth.clone())
            .json(&json!({ "description": text }))
            .await;
        sent.status_code().as_u16()
    };
    let group = ug_uuid(app, &f).await;
    let create = async |protocol: &str| {
        let sent = server
            .post("/api/v1/access-rules")
            .add_header(AUTHORIZATION, auth.clone())
            .json(
                &json!({"name": "api", "description": over, "user_group_uuid": group,
                "asset_group_uuid": f.ag_uuid, "allowed_protocols": [protocol]}),
            )
            .await;
        sent.status_code().as_u16()
    };
    assert_eq!(put(&over).await, 400);
    assert_eq!(create("mcp").await, 400);
    assert_eq!(rules_of(app, &f).await, 1);
    assert!(log.lock().unwrap().is_empty(), "nothing is announced");
    assert_eq!(put(&fits).await, 200);
    // A rule of other protocols is as it was; its pair takes one rule.
    api_delete(app, &server, &f, r).await;
    let made = create("ssh").await;
    assert!(matches!(made, 200 | 201), "{made}");
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

/// The rule is gone although the answer was lost: the visits it covered end
/// with the request, from its page and from the page of all the rules.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_a_deletion_whose_answer_is_lost_leaves_no_visit_open() {
    let app = TestApp::spawn().await;
    for page in ["/sessions/mcp/access", "/assets/access"] {
        let t = three_visits(app, "ra_lost_end").await;
        let proxy = MockProxy::spawn(None, None);
        let mut state = proxy.state(app);
        let log = fake_audit(&mut state, true);
        state.access_client = access_losing(
            app,
            |r| matches!(r, AccessRequest::DeleteAccessRule { .. }),
            |_| false,
        );
        let server = TestServer::new(build_test_router(state)).unwrap();
        let path = format!("{page}/{}/delete", t.rule);
        let said = flash_of(&post(app, &server, &t.admin, &path, &[]).await);
        assert!(said.contains("may have been saved"), "{page}: {said}");
        for (_, visit) in &t.visits {
            assert_eq!(row(app, *visit).await.status, "terminated", "{page}");
        }
        let said = lines(&log, AuditEventType::AccessRuleDeleted);
        assert_eq!(said.len(), 1, "{said:?}");
    }
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

async fn groups_of(app: &TestApp, asset: i32) -> Vec<i32> {
    let mut conn = app.get_conn().await;
    asset_asset_groups::table
        .filter(asset_asset_groups::asset_id.eq(asset))
        .select(asset_asset_groups::asset_group_id)
        .load(&mut conn)
        .await
        .unwrap()
}

/// The two lines of a change that was announced and not made.
fn announced_then_corrected(log: &AuditLog, of: AuditEventType, key: &str, id: &str) {
    let mut said = lines(log, of);
    said.retain(|d| d[key] == id);
    assert_eq!(said.len(), 2, "{said:?}");
    assert_eq!(said[0].get("applied"), None);
    assert_eq!(said[1]["applied"], false);
    assert_eq!(said[1]["reason"], "not_written");
}

/// The database refuses a step after the audit confirmed that a server
/// joins: the server stays out and its line is corrected. Refused before
/// the announcement, nothing is announced.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_a_server_the_database_keeps_out_is_corrected_in_the_audit() {
    const HELD: &str = "SELECT \"asset_asset_groups\"";
    const JOIN: &str = "INSERT INTO \"asset_asset_groups\"";
    let app = TestApp::spawn().await;
    for (several_groups, refused) in [(false, HELD), (true, HELD), (true, JOIN)] {
        let f = fixture(app, "ra_kept_out").await;
        let asset = mcp_asset(app, f.ag_id, catalogue(&["echo"], true)).await;
        let mut conn = app.get_conn().await;
        diesel::delete(asset_asset_groups::table)
            .filter(asset_asset_groups::asset_id.eq(asset.id))
            .execute(&mut conn)
            .await
            .unwrap();
        let mut state = app.app_state.clone();
        state.config.assets.allow_multiple_groups_per_asset = several_groups;
        // The audit answers once the test holds the table.
        let (reached, mut announced) = tokio::sync::mpsc::unbounded_channel();
        let (go, wait) = std::sync::mpsc::channel::<()>();
        let log = fake_audit_deciding(&mut state, move |of, details| {
            if *of != AuditEventType::AssetGroupMemberAdded || details.contains("applied") {
                return true;
            }
            reached.send(()).is_ok() && wait.recv().is_ok()
        });
        let server = TestServer::new(build_test_router(state)).unwrap();
        let path = format!("/assets/manage/groups/{}/add-asset", f.ag_uuid);
        let id = asset.uuid.to_string();
        let form = [("asset_uuids", id.as_str())];

        if refused == HELD {
            let mut hold = RowHold::lock_table(app, "asset_asset_groups").await;
            let refuse = async {
                // Whether the group is one of MCP is asked first.
                hold.cancel_waiter("SELECT (EXISTS").await;
                hold.cancel_waiter(HELD).await;
                hold.commit().await;
            };
            let (r, ()) = tokio::join!(post(app, &server, &f.admin, &path, &form), refuse);
            assert!(flash_of(&r).contains("Database error"), "{}", flash_of(&r));
            assert!(lines(&log, AuditEventType::AssetGroupMemberAdded).is_empty());
        }

        let refuse = async {
            announced.recv().await.unwrap();
            let mut hold = if refused == HELD {
                RowHold::lock_table(app, "asset_asset_groups").await
            } else {
                let mut hold = RowHold::take(app, "asset_groups", f.ag_id).await;
                diesel::sql_query("LOCK TABLE asset_asset_groups IN SHARE MODE")
                    .execute(hold.conn())
                    .await
                    .unwrap();
                hold
            };
            go.send(()).unwrap();
            hold.cancel_waiter(refused).await;
            hold.commit().await;
        };
        let (r, ()) = tokio::join!(post(app, &server, &f.admin, &path, &form), refuse);
        assert!(flash_of(&r).contains("try again"), "{}", flash_of(&r));
        assert!(groups_of(app, asset.id).await.is_empty());
        announced_then_corrected(&log, AuditEventType::AssetGroupMemberAdded, "asset", &id);
    }
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

/// The database is lost right after the audit confirmed: nothing moves, and
/// the line of each change is corrected.
#[tokio::test]
#[serial]
async fn attack_a_database_lost_after_the_announcement_changes_no_group() {
    let app = TestApp::spawn().await;
    for (action, of) in [
        ("add-asset", AuditEventType::AssetGroupMemberAdded),
        ("remove-asset", AuditEventType::AssetGroupMemberRemoved),
        ("delete", AuditEventType::AccessRuleDeleted),
    ] {
        let f = fixture(app, "ra_db_lost").await;
        let away = fixture(app, "ra_db_away").await;
        let asset = mcp_asset(app, f.ag_id, catalogue(&["echo"], true)).await;
        let r = rule(app, &f, (pg(&["echo"]), None, None)).await;
        let mut state = own_pool(app.app_state.clone()).await;
        state.config.assets.allow_multiple_groups_per_asset = true;
        let pool = state.db_pool.clone();
        let log = fake_audit_deciding(&mut state, move |_, _| {
            pool.close();
            true
        });
        let server = TestServer::new(build_test_router(state)).unwrap();
        let group = if action == "add-asset" { &away } else { &f };
        let path = format!("/assets/manage/groups/{}/{action}", group.ag_uuid);
        let id = asset.uuid.to_string();
        let form = [("asset_uuids", id.as_str()), ("asset_uuid", id.as_str())];
        let said = flash_of(&post(app, &server, &f.admin, &path, &form).await);
        assert!(
            said.contains("Database connection error"),
            "{action}: {said}"
        );
        assert_eq!(groups_of(app, asset.id).await, [f.ag_id], "{action}");
        assert_eq!(rules_of(app, &f).await, 1, "{action}");
        if action == "delete" {
            announced_then_corrected(&log, of, "rule", &r.to_string());
        } else {
            announced_then_corrected(&log, of, "asset", &id);
        }
    }
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

/// The audit confirms the first change of a request and refuses the second:
/// none is made, and the first line is corrected. A group whose identifier
/// is no uuid has no rule to announce.
#[tokio::test]
#[serial]
async fn attack_a_second_line_refused_takes_the_first_one_back() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let app = TestApp::spawn().await;
    let f = fixture(app, "ra_second").await;
    let other = Fixture {
        ag_id: f.ag_id,
        ..fixture(app, "ra_second_too").await
    };
    let away = fixture(app, "ra_second_away").await;
    let mut servers = String::new();
    for _ in 0..2 {
        let asset = mcp_asset(app, f.ag_id, catalogue(&["echo"], true)).await;
        servers.push_str(&format!("{} ", asset.uuid));
    }
    for g in [&f, &other] {
        rule(app, g, (pg(&["echo"]), None, None)).await;
    }
    let chosen: Vec<(&str, &str)> = servers
        .split_whitespace()
        .map(|id| ("asset_uuids", id))
        .collect();
    let join = format!("/assets/manage/groups/{}/add-asset", away.ag_uuid);
    let delete = format!("/assets/manage/groups/{}/delete", f.ag_uuid);
    for (path, form, of, key) in [
        (
            join,
            chosen.as_slice(),
            AuditEventType::AssetGroupMemberAdded,
            "asset",
        ),
        (delete, &[], AuditEventType::AccessRuleDeleted, "rule"),
    ] {
        let mut state = app.app_state.clone();
        state.config.assets.allow_multiple_groups_per_asset = true;
        let asked = AtomicUsize::new(0);
        let log = fake_audit_deciding(&mut state, move |_, details| {
            details.contains("applied") || asked.fetch_add(1, Ordering::SeqCst) == 0
        });
        let server = TestServer::new(build_test_router(state)).unwrap();
        let said = flash_of(&post(app, &server, &f.admin, &path, form).await);
        assert!(said.contains("Nothing was saved: the audit log"), "{said}");
        let first = lines(&log, of)[0][key].as_str().unwrap().to_string();
        announced_then_corrected(&log, of, key, &first);
    }
    assert_eq!(rules_of(app, &f).await + rules_of(app, &other).await, 2);
    let mut conn = app.get_conn().await;
    let joined: i64 = asset_asset_groups::table
        .filter(asset_asset_groups::asset_group_id.eq(away.ag_id))
        .count()
        .get_result(&mut conn)
        .await
        .unwrap();
    assert_eq!(joined, 0);

    let mut state = app.app_state.clone();
    let log = fake_audit(&mut state, true);
    let server = TestServer::new(build_test_router(state)).unwrap();
    let path = "/accounts/groups/no-uuid/delete";
    let said = flash_of(&post(app, &server, &f.admin, path, &[]).await);
    assert!(said.contains("Failed to delete group"), "{said}");
    assert!(log.lock().unwrap().is_empty());
    assert_eq!(rules_of(app, &f).await, 1);
    test_db::cleanup(&mut conn).await;
}

/// An error that is no refusal of vauban-access: the rule is read again
/// before the log says it was not deleted, and so is the group before it
/// says a server did not join.
#[tokio::test]
#[serial]
async fn e2e_an_unknown_error_is_checked_before_the_log_says_not_applied() {
    use vauban_web::error::AppError;
    use vauban_web::services::mcp_rule_audit::{GroupJoin, RuleChange, announce_group_join};
    let app = TestApp::spawn().await;
    let f = fixture(app, "ra_unknown").await;
    let r = rule(app, &f, (pg(&["echo"]), None, None)).await;
    let mut state = app.app_state.clone();
    let log = fake_audit(&mut state, true);
    let access = &state.access_client;
    let held = access.get_access_rule(&r.to_string()).await.unwrap();
    let error = AppError::Validation("unreadable answer".into());
    let deletion = RuleChange::deletion(&held, "admin");
    assert!(!deletion.failed(&state, &error).await, "still there");
    let away = fixture(app, "ra_unknown_away").await;
    let asset = mcp_asset(app, away.ag_id, catalogue(&["echo"], true)).await;
    let (group, server) = (f.ag_uuid.to_string(), asset.uuid.to_string());
    let moved = RuleChange::server_group(true, &group, &server, "admin");
    let lost = AppError::Ipc("no answer".into());
    assert!(!moved.failed(&state, &lost).await);
    let join = GroupJoin {
        group_id: f.ug_id,
        group_uuid: "group",
        member_uuid: "member",
        member_id: f.admin.user.id,
        cause: None,
        actor: "admin",
    };
    let joined = announce_group_join(&state, &join).await.unwrap().unwrap();
    assert!(
        joined.announced_rule().is_none(),
        "only a deletion names it"
    );
    for of in [
        AuditEventType::AccessRuleDeleted,
        AuditEventType::AssetGroupMemberAdded,
    ] {
        let said = lines(&log, of);
        assert_eq!(said.len(), 1, "{said:?}");
        assert_eq!(said[0]["applied"], false);
        assert_eq!(said[0]["reason"], "not_written");
    }
    access
        .delete_access_rule(&r.to_string(), deletion.announced_rule())
        .await
        .unwrap();
    assert!(deletion.failed(&state, &error).await, "gone");
    assert_eq!(lines(&log, AuditEventType::AccessRuleDeleted).len(), 1);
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

/// Attack: vauban-access answers with an error, and its write lands a moment
/// later. The log does not deny it and the administrator is not told that it
/// failed: they would leave a tool given, or give it twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_a_rule_change_that_lands_after_its_error_is_not_denied() {
    use vauban_web::handlers::web::RULE_CHANGE_UNKNOWN;
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let f = fixture(app, "ra_late").await;
    mcp_asset(app, f.ag_id, catalogue(&["echo"], true)).await;
    let mut state = app.app_state.clone();
    let log = fake_audit(&mut state, true);
    state.access_client = access_failing(app, |r| {
        matches!(
            r,
            AccessRequest::CreateAccessRule { .. }
                | AccessRequest::UpdateAccessRule { .. }
                | AccessRequest::DeleteAccessRule { .. }
        )
    });
    let server = TestServer::new(build_test_router(state)).unwrap();
    let whole = TestServer::new(build_test_router(app.app_state.clone())).unwrap();
    let the_rule = async || -> Uuid {
        let mut conn = app.get_conn().await;
        let of_it = access_rules::table.filter(access_rules::user_group_id.eq(f.ug_id));
        of_it
            .select(access_rules::uuid)
            .first(&mut conn)
            .await
            .unwrap()
    };
    // The same request, done by a vauban-access that answers: the late write.
    let late = async |of: AuditEventType, path: &str, saves: bool| {
        while lines(&log, of).is_empty() {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        // After the first look, which finds nothing.
        tokio::time::sleep(vauban_web::waits::wait(std::time::Duration::from_millis(
            500,
        )))
        .await;
        if saves {
            save(app, &whole, &f, path).await;
        } else {
            post(app, &whole, &f.admin, path, &[]).await;
        }
    };
    for of in [
        AuditEventType::AccessRuleCreated,
        AuditEventType::AccessRuleUpdated,
        AuditEventType::AccessRuleDeleted,
    ] {
        let path = match of {
            AuditEventType::AccessRuleCreated => "/sessions/mcp/access".to_string(),
            AuditEventType::AccessRuleUpdated => {
                let r = the_rule().await;
                let old = access_rules::table.filter(access_rules::uuid.eq(r));
                diesel::update(old)
                    .set(access_rules::name.eq("another name"))
                    .execute(&mut conn)
                    .await
                    .unwrap();
                format!("/sessions/mcp/access/{r}/edit")
            }
            _ => format!("/sessions/mcp/access/{}/delete", the_rule().await),
        };
        let saves = of != AuditEventType::AccessRuleDeleted;
        let asked = async {
            if saves {
                save(app, &server, &f, &path).await
            } else {
                flash_of(&post(app, &server, &f.admin, &path, &[]).await)
            }
        };
        let (said, ()) = tokio::join!(asked, late(of, &path, saves));
        assert!(said.contains(RULE_CHANGE_UNKNOWN), "{of:?}: {said}");
        let told = lines(&log, of);
        assert_eq!(told.len(), 1, "{told:?}");
        assert_eq!(rules_of(app, &f).await, i64::from(saves), "{of:?}");
    }
    test_db::cleanup(&mut conn).await;
}

/// Battle: an edit gets an error and another administrator edits the same
/// rule before it is read again. Nobody can tell what the first one did: the
/// log says so, and never that it was not made.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn battle_an_edit_overtaken_before_it_is_read_again_is_in_doubt() {
    use vauban_web::handlers::web::RULE_CHANGE_UNKNOWN;
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let f = fixture(app, "ra_over").await;
    mcp_asset(app, f.ag_id, catalogue(&["echo"], true)).await;
    save(app, &app.server, &f, "/sessions/mcp/access").await;
    let of_it = access_rules::table.filter(access_rules::user_group_id.eq(f.ug_id));
    let r: Uuid = of_it
        .select(access_rules::uuid)
        .first(&mut conn)
        .await
        .unwrap();
    let mut state = app.app_state.clone();
    let log = fake_audit(&mut state, true);
    state.access_client =
        access_failing(app, |r| matches!(r, AccessRequest::UpdateAccessRule { .. }));
    let server = TestServer::new(build_test_router(state)).unwrap();
    let (ug, ag) = (f.ug_id.to_string(), f.ag_id.to_string());
    let form = [
        ("name", "the first one"),
        ("user_group_id", ug.as_str()),
        ("asset_group_id", ag.as_str()),
        ("is_active", "true"),
    ];
    let path = format!("/sessions/mcp/access/{r}/edit");
    let asked = async { flash_of(&post(app, &server, &f.admin, &path, &form).await) };
    let other = async {
        while lines(&log, AuditEventType::AccessRuleUpdated).is_empty() {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        diesel::update(access_rules::table.filter(access_rules::uuid.eq(r)))
            .set((
                access_rules::name.eq("the other one"),
                access_rules::updated_at.eq(chrono::Utc::now()),
            ))
            .execute(&mut app.get_conn().await)
            .await
            .unwrap();
    };
    let (said, ()) = tokio::join!(asked, other);
    assert!(said.contains(RULE_CHANGE_UNKNOWN), "{said}");
    let told = lines_once(&log, AuditEventType::AccessRuleUpdated, 2).await;
    assert_eq!(told.len(), 2, "{told:?}");
    assert_eq!(told[1]["applied"], Value::Null, "{told:?}");
    assert_eq!(told[1]["reason"], "outcome_unknown", "{told:?}");
    test_db::cleanup(&mut conn).await;
}

/// The name of a rule fits its column, in characters: one too many is refused
/// with the reason, before anything is announced.
#[tokio::test]
#[serial]
async fn limit_the_name_of_an_mcp_rule_is_refused_before_the_audit() {
    let app = TestApp::spawn().await;
    let f = fixture(app, "ra_name").await;
    mcp_asset(app, f.ag_id, catalogue(&["echo"], true)).await;
    let mut state = app.app_state.clone();
    let log = fake_audit(&mut state, true);
    let server = TestServer::new(build_test_router(state)).unwrap();
    let (ug, ag) = (f.ug_id.to_string(), f.ag_id.to_string());
    let named = async |path: &str, name: &str| {
        let form = [
            ("name", name),
            ("user_group_id", ug.as_str()),
            ("asset_group_id", ag.as_str()),
            ("is_active", "true"),
        ];
        flash_of(&post(app, &server, &f.admin, path, &form).await)
    };
    let (most, over) = ("é".repeat(100), "é".repeat(101));
    // Stored escaped, it would not fit either.
    let escaped = "&".repeat(100);
    let refused = async |path: &str| {
        for name in [&over, &escaped] {
            log.lock().unwrap().clear();
            let said = named(path, name).await;
            assert!(said.contains("at most 100 characters"), "{path}: {said}");
            assert!(log.lock().unwrap().is_empty(), "{path}");
        }
    };
    refused("/sessions/mcp/access").await;
    assert_eq!(rules_of(app, &f).await, 0);
    let said = named("/sessions/mcp/access", &most).await;
    assert!(said.contains("created"), "{said}");
    let mut conn = app.get_conn().await;
    let (r, name): (Uuid, String) = access_rules::table
        .filter(access_rules::user_group_id.eq(f.ug_id))
        .select((access_rules::uuid, access_rules::name))
        .first(&mut conn)
        .await
        .unwrap();
    assert_eq!(name, most);
    let edit = format!("/sessions/mcp/access/{r}/edit");
    refused(&edit).await;
    let said = named(&edit, &"è".repeat(100)).await;
    assert!(said.contains("updated"), "{said}");
    test_db::cleanup(&mut conn).await;
}

/// The API takes dates to the nanosecond and PostgreSQL keeps microseconds:
/// a rule made with such dates is recognised when its answer is lost, and
/// the log does not say that an agent got nothing.
#[tokio::test]
#[serial]
async fn attack_a_rule_with_nanosecond_dates_is_not_denied_after_a_lost_answer() {
    let app = TestApp::spawn().await;
    let f = fixture(app, "ra_nano").await;
    let mut conn = app.get_conn().await;
    let ug: Uuid = vauban_groups::table
        .filter(vauban_groups::id.eq(f.ug_id))
        .select(vauban_groups::uuid)
        .first(&mut conn)
        .await
        .unwrap();
    let mut state = app.app_state.clone();
    let log = fake_audit(&mut state, true);
    state.access_client = access_losing(
        app,
        |r| {
            matches!(
                r,
                AccessRequest::CreateAccessRule { .. } | AccessRequest::UpdateAccessRule { .. }
            )
        },
        |_| false,
    );
    let server = TestServer::new(build_test_router(state)).unwrap();
    let auth = app.api_key_header(&f.admin.api_key);
    server
        .post("/api/v1/access-rules")
        .add_header(AUTHORIZATION, auth.clone())
        .json(&json!({"name": "nano", "user_group_uuid": ug,
            "asset_group_uuid": f.ag_uuid, "allowed_protocols": ["mcp"],
            "valid_from": "2026-01-02T03:04:05.123456789Z",
            "valid_until": "2036-01-02T03:04:05.000000999Z"}))
        .await;
    assert_eq!(rules_of(app, &f).await, 1, "made all the same");
    let rule: Uuid = access_rules::table
        .filter(access_rules::user_group_id.eq(f.ug_id))
        .select(access_rules::uuid)
        .first(&mut conn)
        .await
        .unwrap();
    server
        .put(&format!("/api/v1/access-rules/{rule}"))
        .add_header(AUTHORIZATION, auth)
        .json(&json!({"valid_until": "2037-01-02T03:04:05.123456789Z"}))
        .await;
    for of in [
        AuditEventType::AccessRuleCreated,
        AuditEventType::AccessRuleUpdated,
    ] {
        let said = lines(&log, of);
        assert!(!said.is_empty(), "{of:?}");
        assert!(said.iter().all(|d| d.get("applied").is_none()), "{said:?}");
    }
    test_db::cleanup(&mut conn).await;
}
