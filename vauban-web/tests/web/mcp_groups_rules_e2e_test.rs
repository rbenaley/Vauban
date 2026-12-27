//! E2E -- MCP access rules, their groups and their tools.
//!
//! A group whose removal cut a visit can be deleted, and the pages say it
//! is gone; a server joining a group receives no forgotten right; tools
//! that cannot be read are never shown as none; a rule changed through the
//! API is audited whole; an old page overwrites nothing.
use axum::http::header::{AUTHORIZATION, COOKIE};
use axum_test::{TestResponse, TestServer};
use diesel::{ExpressionMethods, QueryDsl};
use diesel_async::RunQueryDsl;
use serde_json::{Value, json};
use serial_test::serial;
use shared::messages::{AccessRequest, AuditEventType};
use uuid::Uuid;
use vauban_web::schema::{
    access_contestations, access_rules, asset_asset_groups, asset_groups, proxy_sessions,
    vauban_groups,
};
use vauban_web::services::access_contestation as svc;

use crate::common::{TestApp, build_test_router, fake_audit, flash_of, test_db};
use crate::fixtures::{
    TestUser, add_user_to_vauban_group, create_admin_user, create_simple_ssh_asset,
    create_test_session_with_uuid, create_test_user, create_test_vauban_group, unique_name,
};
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

async fn page(app: &TestApp, server: &TestServer, who: &TestUser, path: &str) -> String {
    let csrf = app.generate_csrf_token();
    let r = server
        .get(path)
        .add_header(COOKIE, cookie(who, &csrf))
        .await;
    assert_eq!(r.status_code().as_u16(), 200, "{path}: {}", r.text());
    r.text()
}

// ================================================================ groups

/// An administrator takes a member out of a group, which cuts the visit.
/// The group is then deleted: the visit keeps its number, the review page
/// says the group no longer exists, and so does the overturn.
#[tokio::test]
#[serial]
async fn e2e_a_group_that_cut_a_visit_is_deleted_and_the_pages_say_so() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let author = create_admin_user(&mut conn, &app.auth_service, &unique_name("gr_auth")).await;
    let judge = create_admin_user(&mut conn, &app.auth_service, &unique_name("gr_judge")).await;
    let (row, _) = contested(app, &mut conn, author.user.id).await;
    let kept = create_test_vauban_group(&mut conn, &unique_name("gr-kept")).await;
    let gone = create_test_vauban_group(&mut conn, &unique_name("gr-gone")).await;
    let mut ids = Vec::new();
    for g in [gone, kept] {
        ids.push(
            vauban_groups::table
                .filter(vauban_groups::uuid.eq(g))
                .select(vauban_groups::id)
                .first::<i32>(&mut conn)
                .await
                .unwrap(),
        );
    }
    diesel::update(proxy_sessions::table.filter(proxy_sessions::uuid.eq(row.session_uuid)))
        .set((
            proxy_sessions::decision_source_group_id.eq(ids[0]),
            proxy_sessions::decision_source_group_ids.eq(json!(ids)),
        ))
        .execute(&mut conn)
        .await
        .unwrap();

    let path = format!("/accounts/groups/{gone}/delete");
    let r = post(app, &app.server, &author, &path, &[]).await;
    assert!(matches!(r.status_code().as_u16(), 200 | 302 | 303));
    let left: i64 = vauban_groups::table
        .filter(vauban_groups::uuid.eq(gone))
        .count()
        .get_result(&mut conn)
        .await
        .unwrap();
    assert_eq!(left, 0, "the group is deleted: {}", flash_of(&r));

    let path = format!("/sessions/mcp/contestations/{}", row.uuid);
    svc::claim_contestation(&app.app_state, row.uuid, judge.user.id)
        .await
        .unwrap();
    let html = page(app, &app.server, &judge, &path).await;
    assert!(html.contains("data-testid=\"contestation-group-gone\""));
    assert!(html.contains("A group this cut took away no longer exists"));

    let r = post(
        app,
        &app.server,
        &judge,
        &format!("{path}/overturn"),
        &[("resolution_note", "the access was justified")],
    )
    .await;
    let said = flash_of(&r);
    assert!(
        said.contains("One of the groups this cut took away no longer exists"),
        "{said}"
    );
    let status: String = access_contestations::table
        .filter(access_contestations::uuid.eq(row.uuid))
        .select(access_contestations::status)
        .first(&mut conn)
        .await
        .unwrap();
    assert_eq!(status, "overturned");
    // The group it did give back, deleted in its turn.
    diesel::update(access_contestations::table.filter(access_contestations::uuid.eq(row.uuid)))
        .set(access_contestations::restore_group_id.eq(ids[0]))
        .execute(&mut conn)
        .await
        .unwrap();
    let html = page(app, &app.server, &judge, &path).await;
    assert!(html.contains(svc::GROUP_GONE), "a record, not a number");
    test_db::cleanup(&mut conn).await;
}

/// A name a failed cleaning left on a rule never becomes a right: a server
/// that joins the group with that tool approved finds it erased. When the
/// rules cannot be cleaned, the server is not added.
#[tokio::test]
#[serial]
async fn attack_a_server_joining_a_group_receives_no_forgotten_right() {
    let app = TestApp::spawn().await;
    let f = fixture(app, "gr_join").await;
    let elsewhere = fixture(app, "gr_from").await;
    let server_asset = mcp_asset(app, elsewhere.ag_id, catalogue(&["purge"], true)).await;
    let forgotten = rule(app, &f, (pg(&["purge"]), None, None)).await;
    let mut conn = app.get_conn().await;
    // In no group: an asset has only one here.
    diesel::delete(
        asset_asset_groups::table.filter(asset_asset_groups::asset_id.eq(server_asset.id)),
    )
    .execute(&mut conn)
    .await
    .unwrap();
    let joined = async |conn: &mut vauban_web::db::DbConnection| -> i64 {
        asset_asset_groups::table
            .filter(asset_asset_groups::asset_group_id.eq(f.ag_id))
            .filter(asset_asset_groups::asset_id.eq(server_asset.id))
            .count()
            .get_result(conn)
            .await
            .unwrap()
    };
    let path = format!("/assets/manage/groups/{}/add-asset", f.ag_uuid);
    let chosen = server_asset.uuid.to_string();
    let chosen = [("asset_uuids", chosen.as_str())];

    let mut state = app.app_state.clone();
    state.access_client = access_failing(app, |r| {
        matches!(r, AccessRequest::PruneMcpRuleTools { .. })
    });
    let refusing = TestServer::new(build_test_router(state)).unwrap();
    let r = post(app, &refusing, &f.admin, &path, &chosen).await;
    let said = flash_of(&r);
    assert!(said.contains("the MCP server was not added"), "{said}");
    assert_eq!(joined(&mut conn).await, 0);

    post(app, &app.server, &f.admin, &path, &chosen).await;
    assert_eq!(joined(&mut conn).await, 1);
    let (allowed, _, _) = cols_of(app, forgotten).await;
    assert!(
        allowed.unwrap_or_default().is_empty(),
        "the forgotten name was erased before the server came"
    );
    test_db::cleanup(&mut conn).await;
}

/// The deletion of an asset group vauban-access refuses leaves its servers
/// and the tools of its rules as they were.
#[tokio::test]
#[serial]
async fn attack_a_refused_group_deletion_takes_no_tool_away() {
    let app = TestApp::spawn().await;
    let f = fixture(app, "gr_keep").await;
    mcp_asset(app, f.ag_id, catalogue(&["echo"], true)).await;
    let kept = rule(app, &f, (pg(&["echo"]), pg(&["echo"]), None)).await;
    let mut state = app.app_state.clone();
    state.access_client =
        access_failing(app, |r| matches!(r, AccessRequest::DeleteAssetGroup { .. }));
    let server = TestServer::new(build_test_router(state)).unwrap();
    let path = format!("/assets/manage/groups/{}/delete", f.ag_uuid);
    post(app, &server, &f.admin, &path, &[]).await;
    let mut conn = app.get_conn().await;
    let count = async |conn: &mut vauban_web::db::DbConnection| -> (i64, i64) {
        let groups = asset_groups::table
            .filter(asset_groups::id.eq(f.ag_id))
            .count()
            .get_result(conn)
            .await
            .unwrap();
        let members = asset_asset_groups::table
            .filter(asset_asset_groups::asset_group_id.eq(f.ag_id))
            .count()
            .get_result(conn)
            .await
            .unwrap();
        (groups, members)
    };
    assert_eq!(count(&mut conn).await, (1, 1));
    assert_eq!(
        cols_of(app, kept).await,
        (pg(&["echo"]), pg(&["echo"]), None)
    );

    post(app, &app.server, &f.admin, &path, &[]).await;
    assert_eq!(count(&mut conn).await, (0, 0), "accepted, all of it goes");
    test_db::cleanup(&mut conn).await;
}

/// A group without an MCP server is not concerned: it is emptied first, as
/// it always was, whatever becomes of the deletion.
#[tokio::test]
#[serial]
async fn e2e_a_group_without_an_mcp_server_is_deleted_as_before() {
    let app = TestApp::spawn().await;
    let f = fixture(app, "gr_ssh").await;
    let mut conn = app.get_conn().await;
    let ssh = create_simple_ssh_asset(&mut conn, "gr-ssh-only", f.admin.user.id).await;
    diesel::insert_into(asset_asset_groups::table)
        .values((
            asset_asset_groups::asset_group_id.eq(f.ag_id),
            asset_asset_groups::asset_id.eq(ssh),
        ))
        .execute(&mut conn)
        .await
        .unwrap();
    let mut state = app.app_state.clone();
    state.access_client =
        access_failing(app, |r| matches!(r, AccessRequest::DeleteAssetGroup { .. }));
    let server = TestServer::new(build_test_router(state)).unwrap();
    let path = format!("/assets/manage/groups/{}/delete", f.ag_uuid);
    post(app, &server, &f.admin, &path, &[]).await;
    let members: i64 = asset_asset_groups::table
        .filter(asset_asset_groups::asset_group_id.eq(f.ag_id))
        .count()
        .get_result(&mut conn)
        .await
        .unwrap();
    assert_eq!(members, 0);
    test_db::cleanup(&mut conn).await;
}

// ================================================================= pages

/// The tools or the rule cannot be read: the pages say so, never "no
/// tool", and never every tool Off.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn e2e_tools_that_cannot_be_read_are_not_shown_as_none() {
    let app = TestApp::spawn().await;
    let f = fixture(app, "gr_read").await;
    mcp_asset(app, f.ag_id, catalogue(&["echo"], true)).await;
    let r = rule(app, &f, (pg(&["echo"]), None, None)).await;
    let unreadable = "data-testid=\"mcp-tools-unreadable\"";
    let tool = "mcp_tool_mode[echo]";
    let matrix = format!(
        "/sessions/mcp/access/matrix?asset_group_id={}&rule={r}",
        f.ag_id
    );
    let html = page(app, &app.server, &f.admin, &matrix).await;
    assert!(html.contains(tool) && !html.contains(unreadable));

    // The rule cannot be read.
    let mut state = app.app_state.clone();
    state.access_client = access_failing(app, |r| matches!(r, AccessRequest::GetAccessRule { .. }));
    let blind = TestServer::new(build_test_router(state)).unwrap();
    let html = page(app, &blind, &f.admin, &matrix).await;
    assert!(html.contains(unreadable) && !html.contains(tool), "{html}");

    // The catalogue of the group cannot be read.
    for path in [
        matrix.clone(),
        format!("/sessions/mcp/access/{r}"),
        format!("/sessions/mcp/access/{r}/edit"),
    ] {
        let mut hold = crate::common::RowHold::lock_table(app, "asset_asset_groups").await;
        let refused = async {
            // The page's own query, not a background pass over the table.
            hold.cancel_waiter("SELECT \"assets\".").await;
            hold.commit().await;
        };
        let (html, ()) = tokio::join!(page(app, &app.server, &f.admin, &path), refused);
        assert!(html.contains(unreadable), "{path}");
        assert!(!html.contains(tool), "{path}");
    }
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

fn hidden_version(html: &str) -> String {
    let at = html.find("name=\"version\" value=\"").unwrap() + 22;
    html[at..].split('"').next().unwrap().to_string()
}

/// A rule page left open while somebody takes a tool away: saved, it would
/// give the tool back. It is refused, and the page read again saves.
#[tokio::test]
#[serial]
async fn attack_an_old_rule_page_gives_no_tool_back() {
    let app = TestApp::spawn().await;
    let f = fixture(app, "gr_stale").await;
    mcp_asset(app, f.ag_id, catalogue(&["echo", "purge"], true)).await;
    let r = rule(app, &f, (pg(&["echo", "purge"]), None, None)).await;
    let edit = format!("/sessions/mcp/access/{r}/edit");
    let (ug, ag) = (f.ug_id.to_string(), f.ag_id.to_string());
    let save = async |version: &str, purge: &str| {
        let extra = [
            ("name", "stale rule"),
            ("user_group_id", ug.as_str()),
            ("asset_group_id", ag.as_str()),
            ("is_active", "true"),
            ("version", version),
            ("mcp_tool_mode[echo]", "allow"),
            ("mcp_tool_mode[purge]", purge),
        ];
        flash_of(&post(app, &app.server, &f.admin, &edit, &extra).await)
    };
    let old = hidden_version(&page(app, &app.server, &f.admin, &edit).await);
    let first = save(&old, "off").await;
    assert!(!first.contains("changed since"), "{first}");
    assert_eq!(cols_of(app, r).await.0, pg(&["echo"]));

    let late = save(&old, "allow").await;
    assert!(late.contains("changed since the page was loaded"), "{late}");
    assert_eq!(cols_of(app, r).await.0, pg(&["echo"]), "nothing given back");

    let now = hidden_version(&page(app, &app.server, &f.admin, &edit).await);
    assert_ne!(now, old);
    save(&now, "allow").await;
    assert_eq!(cols_of(app, r).await.0, pg(&["echo", "purge"]));
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

// =================================================================== API

struct Api {
    server: TestServer,
    log: crate::common::AuditLog,
    key: String,
}

impl Api {
    fn new(app: &TestApp, f: &Fixture) -> Self {
        let mut state = app.app_state.clone();
        let log = fake_audit(&mut state, true);
        Self {
            server: TestServer::new(build_test_router(state)).unwrap(),
            log,
            key: f.admin.api_key.clone(),
        }
    }

    async fn put(&self, app: &TestApp, rule: &str, body: Value) -> TestResponse {
        self.server
            .put(&format!("/api/v1/access-rules/{rule}"))
            .add_header(AUTHORIZATION, app.api_key_header(&self.key))
            .json(&body)
            .await
    }

    /// The details of the lines of one type, once there are `n` of them.
    async fn lines(&self, of: AuditEventType, n: usize) -> Vec<Value> {
        for _ in 0..500 {
            let got: Vec<Value> = self
                .log
                .lock()
                .unwrap()
                .iter()
                .filter(|(t, _)| *t == of)
                .map(|(_, d)| serde_json::from_str(d).unwrap())
                .collect();
            if got.len() >= n {
                return got;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("{n} line(s) {of:?} never came");
    }
}

/// A rule written through the API leaves a line for its creation, one with
/// every setting an edit changed (before and after), one for its deletion.
#[tokio::test]
#[serial]
async fn e2e_a_rule_changed_over_the_api_is_audited_whole() {
    let app = TestApp::spawn().await;
    let f = fixture(app, "gr_api").await;
    mcp_asset(app, f.ag_id, catalogue(&["echo", "purge"], true)).await;
    let api = Api::new(app, &f);
    let mut conn = app.get_conn().await;
    let ug: Uuid = vauban_groups::table
        .filter(vauban_groups::id.eq(f.ug_id))
        .select(vauban_groups::uuid)
        .first(&mut conn)
        .await
        .unwrap();
    let made = api
        .server
        .post("/api/v1/access-rules")
        .add_header(AUTHORIZATION, app.api_key_header(&api.key))
        .json(
            &json!({"name": "api rule", "user_group_uuid": ug, "asset_group_uuid": f.ag_uuid,
            "allowed_protocols": ["mcp"], "max_session_duration": 3600}),
        )
        .await;
    assert_eq!(made.status_code().as_u16(), 200, "{}", made.text());
    let id = made.json::<Value>()["uuid"].as_str().unwrap().to_string();
    // Announced before it exists, then named.
    let created = api.lines(AuditEventType::AccessRuleCreated, 2).await;
    assert_eq!(created[0]["requested"], true);
    assert_eq!(created[1]["rule"], id);
    for line in &created {
        assert_eq!(line["max_session_duration"], 3600, "{line}");
    }

    let r = api
        .put(
            app,
            &id,
            json!({"name": "api rule 2", "require_mfa": true, "require_approval": true,
                "max_session_duration": 60, "priority": 7, "is_active": false}),
        )
        .await;
    assert_eq!(r.status_code().as_u16(), 200, "{}", r.text());
    let line = api
        .lines(AuditEventType::AccessRuleUpdated, 1)
        .await
        .remove(0);
    let changes = &line["changes"];
    for (setting, before, after) in [
        ("name", json!("api rule"), json!("api rule 2")),
        ("require_mfa", json!(false), json!(true)),
        ("require_approval", json!(false), json!(true)),
        ("max_session_duration", json!(3600), json!(60)),
        ("priority", json!(0), json!(7)),
        ("is_active", json!(true), json!(false)),
    ] {
        assert_eq!(
            changes[setting],
            json!({"before": before, "after": after}),
            "{setting} in {line}"
        );
    }

    let r = api
        .server
        .delete(&format!("/api/v1/access-rules/{id}"))
        .add_header(AUTHORIZATION, app.api_key_header(&api.key))
        .await;
    assert!(r.status_code().is_success());
    let deleted = api.lines(AuditEventType::AccessRuleDeleted, 1).await;
    assert_eq!(deleted[0]["rule"], id);
    assert_eq!(deleted[0]["name"], "api rule 2");
    test_db::cleanup(&mut conn).await;
}

/// A rule of another protocol changed through the API is answered as it was
/// and leaves no new line: only the MCP rule made last is in the log.
#[tokio::test]
#[serial]
async fn e2e_a_rule_without_mcp_is_changed_over_the_api_as_before() {
    let app = TestApp::spawn().await;
    let f = fixture(app, "gr_api_ssh").await;
    let api = Api::new(app, &f);
    let mut conn = app.get_conn().await;
    let ug: Uuid = vauban_groups::table
        .filter(vauban_groups::id.eq(f.ug_id))
        .select(vauban_groups::uuid)
        .first(&mut conn)
        .await
        .unwrap();
    let make = async |protocol: &str, secs: i32| {
        let made = api
            .server
            .post("/api/v1/access-rules")
            .add_header(AUTHORIZATION, app.api_key_header(&api.key))
            .json(
                &json!({"name": format!("{protocol} rule"), "user_group_uuid": ug,
                "asset_group_uuid": f.ag_uuid, "allowed_protocols": [protocol],
                "max_session_duration": secs}),
            )
            .await;
        assert_eq!(made.status_code().as_u16(), 200, "{}", made.text());
        made.json::<Value>()["uuid"].as_str().unwrap().to_string()
    };
    let id = make("ssh", 0).await;
    let r = api
        .put(
            app,
            &id,
            json!({"name": "ssh 2", "max_session_duration": 0}),
        )
        .await;
    assert_eq!(r.status_code().as_u16(), 200, "{}", r.text());
    let r = api
        .server
        .delete(&format!("/api/v1/access-rules/{id}"))
        .add_header(AUTHORIZATION, app.api_key_header(&api.key))
        .await;
    assert!(r.status_code().is_success());

    make("mcp", 60).await;
    let made = api.lines(AuditEventType::AccessRuleCreated, 2).await;
    assert!(made.iter().all(|l| l["name"] == "mcp rule"), "{made:?}");
    let of_rules = api
        .log
        .lock()
        .unwrap()
        .iter()
        .filter(|(t, _)| {
            matches!(
                t,
                AuditEventType::AccessRuleUpdated | AuditEventType::AccessRuleDeleted
            )
        })
        .count();
    assert_eq!(of_rules, 0);
    test_db::cleanup(&mut conn).await;
}

/// A visit of zero seconds is refused on an MCP rule, on creation and on
/// edit; nothing is written.
#[tokio::test]
#[serial]
async fn limit_the_api_refuses_an_mcp_rule_of_zero_seconds() {
    let app = TestApp::spawn().await;
    let f = fixture(app, "gr_zero").await;
    mcp_asset(app, f.ag_id, catalogue(&["echo"], true)).await;
    let r = rule(app, &f, (pg(&["echo"]), None, None)).await;
    let api = Api::new(app, &f);
    let mut conn = app.get_conn().await;
    let duration = async |conn: &mut vauban_web::db::DbConnection| -> Option<i32> {
        access_rules::table
            .filter(access_rules::uuid.eq(r))
            .select(access_rules::max_session_duration)
            .first(conn)
            .await
            .unwrap()
    };
    let refused = api
        .put(app, &r.to_string(), json!({"max_session_duration": 0}))
        .await;
    assert_eq!(refused.status_code().as_u16(), 400, "{}", refused.text());
    assert!(refused.text().contains("at least 1 second"));
    assert_eq!(duration(&mut conn).await, None);
    let one = api
        .put(app, &r.to_string(), json!({"max_session_duration": 1}))
        .await;
    assert_eq!(one.status_code().as_u16(), 200, "{}", one.text());
    assert_eq!(duration(&mut conn).await, Some(1));

    let g = fixture(app, "gr_zero_new").await;
    let ug: Uuid = vauban_groups::table
        .filter(vauban_groups::id.eq(g.ug_id))
        .select(vauban_groups::uuid)
        .first(&mut conn)
        .await
        .unwrap();
    let made = api
        .server
        .post("/api/v1/access-rules")
        .add_header(AUTHORIZATION, app.api_key_header(&api.key))
        .json(
            &json!({"name": "zero", "user_group_uuid": ug, "asset_group_uuid": g.ag_uuid,
            "allowed_protocols": ["mcp"], "max_session_duration": 0}),
        )
        .await;
    assert_eq!(made.status_code().as_u16(), 400, "{}", made.text());
    let rules: i64 = access_rules::table
        .filter(access_rules::user_group_id.eq(g.ug_id))
        .count()
        .get_result(&mut conn)
        .await
        .unwrap();
    assert_eq!(rules, 0);
    test_db::cleanup(&mut conn).await;
}

/// A zero written before it was refused: it ends no visit, and does not
/// hide the limit of another rule on the same server.
#[tokio::test]
#[serial]
async fn attack_an_old_zero_duration_neither_cuts_nor_hides_a_limit() {
    use vauban_web::services::policy_recheck::{FailureTracker, recheck_tick};
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let f = fixture(app, "gr_old0").await;
    let asset = mcp_asset(app, f.ag_id, catalogue(&["echo"], true)).await;
    let zero = rule(app, &f, (pg(&["echo"]), None, None)).await;
    let user = create_test_user(&mut conn, &app.auth_service, &unique_name("gr_old0u")).await;
    let first: Uuid = vauban_groups::table
        .filter(vauban_groups::id.eq(f.ug_id))
        .select(vauban_groups::uuid)
        .first(&mut conn)
        .await
        .unwrap();
    add_user_to_vauban_group(&mut conn, user.user.id, &first).await;
    diesel::update(access_rules::table.filter(access_rules::uuid.eq(zero)))
        .set(access_rules::max_session_duration.eq(0))
        .execute(&mut conn)
        .await
        .unwrap();
    let (_, visit) =
        create_test_session_with_uuid(&mut conn, user.user.id, asset.id, "mcp", "active").await;
    let state_of = async |conn: &mut vauban_web::db::DbConnection| {
        proxy_sessions::table
            .filter(proxy_sessions::uuid.eq(visit))
            .select((proxy_sessions::status, proxy_sessions::expires_at))
            .first::<(String, Option<chrono::DateTime<chrono::Utc>>)>(conn)
            .await
            .unwrap()
    };
    recheck_tick(&app.app_state, &mut FailureTracker::default()).await;
    assert_eq!(state_of(&mut conn).await, ("active".into(), None));

    // Another group of the same user limits the visit to ten minutes.
    let second = create_test_vauban_group(&mut conn, &unique_name("gr-old0-2")).await;
    add_user_to_vauban_group(&mut conn, user.user.id, &second).await;
    let ug_id = vauban_groups::table
        .filter(vauban_groups::uuid.eq(second))
        .select(vauban_groups::id)
        .first(&mut conn)
        .await
        .unwrap();
    let g = Fixture { ug_id, ..f };
    let limited = rule(app, &g, (pg(&["echo"]), None, None)).await;
    diesel::update(access_rules::table.filter(access_rules::uuid.eq(limited)))
        .set(access_rules::max_session_duration.eq(600))
        .execute(&mut conn)
        .await
        .unwrap();
    recheck_tick(&app.app_state, &mut FailureTracker::default()).await;
    let (status, end) = state_of(&mut conn).await;
    assert_eq!(status, "active");
    let left = end.expect("the ten minutes apply") - chrono::Utc::now();
    assert!(left.num_seconds() <= 600 && left.num_seconds() > 500);
    test_db::cleanup(&mut conn).await;
}

/// An SSH rule may have a duration of zero; made an MCP rule, it would have
/// no limit. The API asks for one, and an old MCP rule without a limit can
/// still be switched off.
#[tokio::test]
#[serial]
async fn limit_a_rule_that_becomes_an_mcp_rule_never_keeps_no_limit() {
    let app = TestApp::spawn().await;
    let f = fixture(app, "gr_zero").await;
    let api = Api::new(app, &f);
    let mut conn = app.get_conn().await;
    let ug: Uuid = vauban_groups::table
        .filter(vauban_groups::id.eq(f.ug_id))
        .select(vauban_groups::uuid)
        .first(&mut conn)
        .await
        .unwrap();
    let made = api
        .server
        .post("/api/v1/access-rules")
        .add_header(AUTHORIZATION, app.api_key_header(&api.key))
        .json(
            &json!({"name": "was ssh", "user_group_uuid": ug, "asset_group_uuid": f.ag_uuid,
            "allowed_protocols": ["ssh"], "max_session_duration": 0}),
        )
        .await;
    assert_eq!(made.status_code().as_u16(), 200, "{}", made.text());
    let id = made.json::<Value>()["uuid"].as_str().unwrap().to_string();
    let mcp = json!({"allowed_protocols": ["mcp"]});
    let r = api.put(app, &id, mcp).await;
    assert_eq!(r.status_code().as_u16(), 400, "{}", r.text());
    let r = api
        .put(
            app,
            &id,
            json!({"allowed_protocols": ["mcp"], "max_session_duration": 600}),
        )
        .await;
    assert_eq!(r.status_code().as_u16(), 200, "{}", r.text());

    use vauban_web::schema::access_rules;
    diesel::update(
        access_rules::table.filter(access_rules::uuid.eq(Uuid::parse_str(&id).unwrap())),
    )
    .set(access_rules::max_session_duration.eq(0))
    .execute(&mut conn)
    .await
    .unwrap();
    let r = api.put(app, &id, json!({"is_active": false})).await;
    assert_eq!(r.status_code().as_u16(), 200, "{}", r.text());
}
