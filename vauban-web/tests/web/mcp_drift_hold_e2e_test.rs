//! E2E -- what a drift took is not given back by a directory login, and no
//! path gives an MCP rule, or deletes one, that the audit log does not know.
use axum::http::{
    HeaderName,
    header::{AUTHORIZATION, COOKIE},
};
use axum_test::TestServer;
use diesel::{ExpressionMethods, OptionalExtension, QueryDsl};
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl};
use secrecy::ExposeSecret;
use serde_json::json;
use serial_test::serial;
use shared::messages::{AccessRequest, AuditEventType};
use uuid::Uuid;
use vauban_web::AppState;
use vauban_web::models::api_key::ApiKeyScope;
use vauban_web::models::user::AuthSource;
use vauban_web::schema::{
    access_contestations, access_rules, api_keys, proxy_sessions, users, vauban_groups,
};

use crate::common::auth_ipc_test_service::{
    LDAP_GOOD_PASSWORD, StubSearchMode, reset_stub_search, set_stub_search,
};
use crate::common::{
    RowHold, TestApp, build_test_router, fake_audit, fake_audit_deciding, flash_of,
    test_aggregation_group_key, test_db,
};
use crate::fixtures::{
    add_user_to_vauban_group, create_real_api_key, create_test_session_with_uuid, create_test_user,
    unique_name,
};
use crate::web::mcp_drift_iam_e2e_test::{
    DriftFixture, drift_through, lines_of, member_of, seed_rule,
};
use crate::web::mcp_gaps_e2e_test::MockProxy;
use crate::web::mcp_handler_paths_e2e_test::{access_dying, access_losing};
use crate::web::mcp_refused_steps_e2e_test::own_pool;
use crate::web::mcp_rule_audit_e2e_test::{api_delete, post, rules_of};
use crate::web::mcp_rule_prune_e2e_test::{Fixture, catalogue, fixture, mcp_asset, pg, rule};

/// The subject of the fixture becomes a directory account whose directory
/// names the group of its MCP rule.
async fn from_directory(conn: &mut AsyncPgConnection, fx: &DriftFixture) {
    let name = &fx.subject.user.username;
    diesel::update(users::table.filter(users::id.eq(fx.subject.user.id)))
        .set((
            users::auth_source.eq(AuthSource::Ldap),
            users::external_id.eq(name.to_uppercase()),
        ))
        .execute(conn)
        .await
        .unwrap();
    let group: String = vauban_groups::table
        .filter(vauban_groups::id.eq(fx.ug_id))
        .select(vauban_groups::name)
        .first(conn)
        .await
        .unwrap();
    set_stub_search(
        StubSearchMode::Complete,
        vec![test_aggregation_group_key(&group)],
    );
}

async fn login(app: &TestApp, state: &AppState, username: &str) -> bool {
    let csrf = app.generate_csrf_token();
    TestServer::new(build_test_router(state.clone()))
        .unwrap()
        .post("/auth/login")
        .add_header(COOKIE, format!("__vauban_csrf={csrf}"))
        .add_header(HeaderName::from_static("hx-request"), "true")
        .json(&json!({"username": username, "password": LDAP_GOOD_PASSWORD, "csrf_token": csrf}))
        .await
        .headers()
        .contains_key("HX-Redirect")
}

async fn group_uuid(conn: &mut AsyncPgConnection, id: i32) -> Uuid {
    vauban_groups::table
        .filter(vauban_groups::id.eq(id))
        .select(vauban_groups::uuid)
        .first(conn)
        .await
        .unwrap()
}

/// Attack: the user signs in again after a drift. The directory still names
/// the group: it is not given back, until an administrator does it.
#[tokio::test]
#[serial]
async fn attack_a_directory_login_does_not_give_back_a_group_a_drift_took() {
    let app = TestApp::spawn_ldap_aggregation().await;
    let mut conn = app.get_conn().await;
    let fx = seed_rule(&mut conn, app, "suspend_group").await;
    let (id, name) = (fx.subject.user.id, fx.subject.user.username.clone());
    from_directory(&mut conn, &fx).await;
    let mut state = app.app_state.clone();
    let log = fake_audit(&mut state, true);
    assert!(login(app, &state, &name).await);
    assert!(member_of(&mut conn, id, fx.ug_id).await, "before the drift");

    let (_, done) = drift_through(&state, &mut conn, &fx, json!({}), None).await;
    done.unwrap();
    for _ in 0..2 {
        assert!(login(app, &state, &name).await, "the account stays");
        assert!(!member_of(&mut conn, id, fx.ug_id).await);
    }
    let said = lines_of(&log, AuditEventType::LdapAggregationReplaced);
    assert_eq!(
        said.last().unwrap()["withheld"].as_array().unwrap().len(),
        1
    );

    // Given back by an administrator: the next login leaves it.
    let group = group_uuid(&mut conn, fx.ug_id).await;
    let server = TestServer::new(build_test_router(state.clone())).unwrap();
    let user = fx.subject.user.uuid.to_string();
    let path = format!("/accounts/groups/{group}/members");
    post(app, &server, &fx.admin, &path, &[("user_uuid", &user)]).await;
    assert!(login(app, &state, &name).await);
    assert!(member_of(&mut conn, id, fx.ug_id).await);

    reset_stub_search();
    test_db::cleanup(&mut conn).await;
}

/// An overturned drift no longer holds its groups; an upheld one does, and
/// so does a drift whose visit ended for another reason.
#[tokio::test]
#[serial]
async fn only_an_overturned_drift_lets_the_directory_give_the_group_back() {
    let app = TestApp::spawn_ldap_aggregation().await;
    let mut conn = app.get_conn().await;
    for (status, reason, back) in [
        ("upheld", "mandate_drift", false),
        ("overturned", "admin_terminated", false),
        ("overturned", "mandate_drift", true),
    ] {
        let fx = seed_rule(&mut conn, app, "suspend_group").await;
        from_directory(&mut conn, &fx).await;
        let (visit, done) = drift_through(&app.app_state, &mut conn, &fx, json!({}), None).await;
        done.unwrap();
        diesel::update(proxy_sessions::table.filter(proxy_sessions::uuid.eq(visit)))
            .set(proxy_sessions::termination_reason.eq(reason))
            .execute(&mut conn)
            .await
            .unwrap();
        diesel::insert_into(access_contestations::table)
            .values((
                access_contestations::uuid.eq(Uuid::new_v4()),
                access_contestations::decision_id.eq(Uuid::new_v4().to_string()),
                access_contestations::session_uuid.eq(visit),
                access_contestations::subject_user_id.eq(fx.subject.user.id),
                access_contestations::status.eq(status),
                access_contestations::opened_by_id.eq(fx.subject.user.id),
                access_contestations::opened_at.eq(chrono::Utc::now()),
                access_contestations::open_reason.eq("not me"),
                access_contestations::resolved_by_id.eq(fx.admin.user.id),
                access_contestations::resolved_at.eq(chrono::Utc::now()),
                access_contestations::resolution_note.eq("seen"),
            ))
            .execute(&mut conn)
            .await
            .unwrap();
        assert!(login(app, &app.app_state, &fx.subject.user.username).await);
        let is = member_of(&mut conn, fx.subject.user.id, fx.ug_id).await;
        assert_eq!(is, back, "{status} {reason}");
    }
    reset_stub_search();
    test_db::cleanup(&mut conn).await;
}

/// Attack: the drift deleted the account; signing in again with the same
/// directory name, in any case, creates no new one.
#[tokio::test]
#[serial]
async fn attack_a_directory_login_does_not_recreate_an_account_a_drift_deleted() {
    let app = TestApp::spawn_ldap_aggregation().await;
    let mut conn = app.get_conn().await;
    let fx = seed_rule(&mut conn, app, "soft_delete_user").await;
    let name = fx.subject.user.username.clone();
    from_directory(&mut conn, &fx).await;
    let mut state = app.app_state.clone();
    let log = fake_audit(&mut state, true);
    let (_, done) = drift_through(&state, &mut conn, &fx, json!({}), None).await;
    done.unwrap();
    for spelling in [name.clone(), name.to_uppercase()] {
        assert!(!login(app, &state, &spelling).await, "{spelling}");
    }
    let again: Option<i32> = users::table
        .filter(users::username.eq(&name))
        .select(users::id)
        .first(&mut conn)
        .await
        .optional()
        .unwrap();
    assert_eq!(again, None);
    let said = lines_of(&log, AuditEventType::AuthFailure);
    assert!(
        said.iter()
            .any(|d| d["reason"] == "account_deleted_by_mandate_drift"),
        "{said:?}"
    );
    reset_stub_search();
    test_db::cleanup(&mut conn).await;
}

/// A group an MCP rule names is given, by a login or by a page, only once
/// the audit log has it.
#[tokio::test]
#[serial]
async fn attack_no_group_with_an_mcp_rule_is_joined_without_an_audit_line() {
    let app = TestApp::spawn_ldap_aggregation().await;
    let mut conn = app.get_conn().await;
    let fx = seed_rule(&mut conn, app, "suspend_group").await;
    from_directory(&mut conn, &fx).await;
    let (id, group) = (fx.subject.user.id, group_uuid(&mut conn, fx.ug_id).await);
    let path = format!("/accounts/groups/{group}/members");
    let user = fx.subject.user.uuid.to_string();
    let out = async |conn: &mut AsyncPgConnection| {
        use vauban_web::schema::user_groups;
        diesel::delete(user_groups::table.filter(user_groups::user_id.eq(id)))
            .execute(conn)
            .await
            .unwrap();
    };
    for accepts in [false, true] {
        for by_page in [false, true] {
            out(&mut conn).await;
            let mut state = app.app_state.clone();
            let log = fake_audit_deciding(&mut state, move |t, _| {
                accepts || *t != AuditEventType::GroupMemberAdded
            });
            if by_page {
                let server = TestServer::new(build_test_router(state)).unwrap();
                let form = [("user_uuid", user.as_str())];
                let said = flash_of(&post(app, &server, &fx.admin, &path, &form).await);
                assert_eq!(said.contains("Nothing was saved"), !accepts, "{said}");
            } else {
                assert!(login(app, &state, &fx.subject.user.username).await);
            }
            assert_eq!(member_of(&mut conn, id, fx.ug_id).await, accepts);
            let mut said = lines_of(&log, AuditEventType::GroupMemberAdded);
            said.retain(|d| d.get("applied").is_none());
            assert_eq!(said.len(), 1, "{said:?}");
            assert_eq!(said[0]["group"], group.to_string());
            assert_eq!(said[0]["member"], user);
        }
    }
    reset_stub_search();
    test_db::cleanup(&mut conn).await;
}

/// A person joins a group, by a page or by a login, and vauban-access answers
/// badly. The answer to the join is lost: it was made, and the log never says
/// it was not. That the rules cannot be read changes nothing: every join is
/// announced, whatever they grant.
#[tokio::test]
#[serial]
async fn e2e_a_group_joined_while_access_answers_badly_is_told_as_it_is() {
    use vauban_web::schema::user_groups;
    let app = TestApp::spawn_ldap_aggregation().await;
    let mut conn = app.get_conn().await;
    let fx = seed_rule(&mut conn, app, "suspend_group").await;
    from_directory(&mut conn, &fx).await;
    let (id, group) = (fx.subject.user.id, group_uuid(&mut conn, fx.ug_id).await);
    let path = format!("/accounts/groups/{group}/members");
    let user = fx.subject.user.uuid.to_string();
    for unreadable in [false, true] {
        for by_page in [false, true] {
            diesel::delete(user_groups::table.filter(user_groups::user_id.eq(id)))
                .execute(&mut conn)
                .await
                .unwrap();
            let mut state = app.app_state.clone();
            let log = fake_audit(&mut state, true);
            state.access_client = access_losing(
                app,
                |r| matches!(r, AccessRequest::AddGroupMember { .. }),
                move |r| unreadable && matches!(r, AccessRequest::ListAccessRules { .. }),
            );
            if by_page {
                let server = TestServer::new(build_test_router(state)).unwrap();
                let form = [("user_uuid", user.as_str())];
                post(app, &server, &fx.admin, &path, &form).await;
            } else {
                assert!(login(app, &state, &fx.subject.user.username).await);
            }
            assert!(member_of(&mut conn, id, fx.ug_id).await);
            let said = lines_of(&log, AuditEventType::GroupMemberAdded);
            assert!(said.iter().all(|d| d.get("applied").is_none()), "{said:?}");
            assert!(!said.is_empty());
        }
    }
    reset_stub_search();
    test_db::cleanup(&mut conn).await;
}

/// Attack: the database is lost while the directory's groups are written.
/// The login is refused: no session opens on what could not be read again.
#[tokio::test]
#[serial]
async fn attack_a_database_lost_during_the_directory_sync_opens_no_session() {
    let app = TestApp::spawn_ldap_aggregation().await;
    let mut conn = app.get_conn().await;
    let fx = seed_rule(&mut conn, app, "suspend_group").await;
    from_directory(&mut conn, &fx).await;
    {
        use vauban_web::schema::user_groups;
        diesel::delete(user_groups::table.filter(user_groups::user_id.eq(fx.subject.user.id)))
            .execute(&mut conn)
            .await
            .unwrap();
    }
    let mut state = own_pool(app.app_state.clone()).await;
    let pool = state.db_pool.clone();
    let log = fake_audit_deciding(&mut state, move |t, _| {
        if *t == AuditEventType::GroupMemberAdded {
            pool.close();
        }
        true
    });
    assert!(!login(app, &state, &fx.subject.user.username).await);
    assert_eq!(lines_of(&log, AuditEventType::GroupMemberAdded).len(), 1);
    reset_stub_search();
    test_db::cleanup(&mut conn).await;
}

/// The directory takes the group away: the MCP visit it carried ends with
/// the login, not at the next pass.
#[tokio::test]
#[serial]
async fn attack_a_group_the_directory_took_leaves_no_mcp_visit_open() {
    let app = TestApp::spawn_ldap_aggregation().await;
    let mut conn = app.get_conn().await;
    let fx = seed_rule(&mut conn, app, "suspend_group").await;
    from_directory(&mut conn, &fx).await;
    let (_, visit) =
        create_test_session_with_uuid(&mut conn, fx.subject.user.id, fx.asset_id, "mcp", "active")
            .await;
    set_stub_search(StubSearchMode::Complete, Vec::new());
    assert!(login(app, &app.app_state, &fx.subject.user.username).await);
    assert!(!member_of(&mut conn, fx.subject.user.id, fx.ug_id).await);
    let status: String = proxy_sessions::table
        .filter(proxy_sessions::uuid.eq(visit))
        .select(proxy_sessions::status)
        .first(&mut conn)
        .await
        .unwrap();
    assert_eq!(status, "terminated");
    reset_stub_search();
    test_db::cleanup(&mut conn).await;
}

/// The key a drift revokes: one line, and nobody named as the author of
/// the visits it ends (least of all the user the drift sanctions).
#[tokio::test]
#[serial]
async fn a_key_revoked_by_a_drift_names_nobody_and_is_said_once() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let fx = seed_rule(&mut conn, app, "revoke_opener_key").await;
    let id = fx.subject.user.id;
    let (key, _) = create_real_api_key(&mut conn, id, &[ApiKeyScope::Write], None).await;
    let (_, other) =
        create_test_session_with_uuid(&mut conn, id, fx.asset_id, "mcp", "active").await;
    let opened = json!({ "api_key_id": key.to_string() });
    diesel::update(proxy_sessions::table.filter(proxy_sessions::uuid.eq(other)))
        .set(proxy_sessions::metadata.eq(&opened))
        .execute(&mut conn)
        .await
        .unwrap();
    let mut state = app.app_state.clone();
    let log = fake_audit(&mut state, true);
    drift_through(&state, &mut conn, &fx, opened, None)
        .await
        .1
        .unwrap();
    let said = lines_of(&log, AuditEventType::ApiKeyRevoked);
    assert_eq!(said.len(), 1, "{said:?}");
    assert_eq!(said[0]["cause"], "mandate_drift");
    let (status, author): (String, Option<i32>) = proxy_sessions::table
        .filter(proxy_sessions::uuid.eq(other))
        .select((proxy_sessions::status, proxy_sessions::decision_by_id))
        .first(&mut conn)
        .await
        .unwrap();
    assert_eq!((status.as_str(), author), ("terminated", None));
    test_db::cleanup(&mut conn).await;
}

/// An expired key is kept while the MCP visit it opened is open, so the
/// visit ends as expired; then it goes.
#[tokio::test]
#[serial]
async fn an_expired_key_is_kept_until_its_mcp_visit_has_ended() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let fx = seed_rule(&mut conn, app, "terminate").await;
    let id = fx.subject.user.id;
    let (used, _) = create_real_api_key(&mut conn, id, &[ApiKeyScope::Write], None).await;
    let (unused, _) = create_real_api_key(&mut conn, id, &[ApiKeyScope::Write], None).await;
    diesel::update(api_keys::table.filter(api_keys::user_id.eq(id)))
        .set(api_keys::expires_at.eq(Some(chrono::Utc::now() - chrono::Duration::days(91))))
        .execute(&mut conn)
        .await
        .unwrap();
    let (_, visit) =
        create_test_session_with_uuid(&mut conn, id, fx.asset_id, "mcp", "active").await;
    diesel::update(proxy_sessions::table.filter(proxy_sessions::uuid.eq(visit)))
        .set(proxy_sessions::metadata.eq(json!({ "api_key_id": used.to_string() })))
        .execute(&mut conn)
        .await
        .unwrap();
    let kept = async |conn: &mut AsyncPgConnection| -> Vec<Uuid> {
        api_keys::table
            .filter(api_keys::uuid.eq_any([used, unused]))
            .select(api_keys::uuid)
            .load(conn)
            .await
            .unwrap()
    };
    vauban_web::tasks::cleanup::run_cleanup_pass(&app.app_state, 3_600).await;
    assert_eq!(kept(&mut conn).await, vec![used]);
    vauban_web::services::mcp_recheck::run_once(&app.app_state).await;
    let reason: Option<String> = proxy_sessions::table
        .filter(proxy_sessions::uuid.eq(visit))
        .select(proxy_sessions::termination_reason)
        .first(&mut conn)
        .await
        .unwrap();
    assert_eq!(reason.as_deref(), Some("api_key_expired"));
    vauban_web::tasks::cleanup::run_cleanup_pass(&app.app_state, 3_600).await;
    assert!(kept(&mut conn).await.is_empty());
    test_db::cleanup(&mut conn).await;
}

/// Another administrator changes the rule once its deletion is announced.
fn change_rule(url: String, rule: Uuid) {
    std::thread::spawn(move || {
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let mut conn = AsyncPgConnection::establish(&url).await.unwrap();
            diesel::update(access_rules::table.filter(access_rules::uuid.eq(rule)))
                .set((
                    access_rules::priority.eq(7),
                    access_rules::updated_at.eq(chrono::Utc::now()),
                ))
                .execute(&mut conn)
                .await
                .unwrap();
        });
    })
    .join()
    .unwrap();
}

/// Attack: the rule changes between the line that announces its deletion and
/// the deletion. Neither the rule nor its group goes, and the line is
/// corrected: from every page and over the API.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_an_mcp_rule_changed_once_announced_is_not_deleted() {
    let app = TestApp::spawn().await;
    for from in ["mcp page", "page", "api", "user group", "asset group"] {
        let f: Fixture = fixture(app, "dh_race").await;
        mcp_asset(app, f.ag_id, catalogue(&["echo"], true)).await;
        let r = rule(app, &f, (pg(&["echo"]), None, None)).await;
        let mut conn = app.get_conn().await;
        let ug = group_uuid(&mut conn, f.ug_id).await;
        drop(conn);
        let mut state = app.app_state.clone();
        let url = app.config.database.url.expose_secret().to_string();
        let log = fake_audit_deciding(&mut state, move |t, d| {
            if *t == AuditEventType::AccessRuleDeleted && !d.contains("applied") {
                change_rule(url.clone(), r);
            }
            true
        });
        let server = TestServer::new(build_test_router(state)).unwrap();
        let path = match from {
            "mcp page" => format!("/sessions/mcp/access/{r}/delete"),
            "page" => format!("/assets/access/{r}/delete"),
            "user group" => format!("/accounts/groups/{ug}/delete"),
            _ => format!("/assets/manage/groups/{}/delete", f.ag_uuid),
        };
        if from == "api" {
            assert_eq!(api_delete(app, &server, &f, r).await, 409);
        } else {
            let said = flash_of(&post(app, &server, &f.admin, &path, &[]).await);
            assert!(said.contains("was changed since"), "{from}: {said}");
        }
        assert_eq!(rules_of(app, &f).await, 1, "{from}");
        let said = lines_of(&log, AuditEventType::AccessRuleDeleted);
        assert_eq!(said.len(), 2, "{from}: {said:?}");
        assert_eq!(said[1]["applied"], false);
        assert_eq!(said[1]["reason"], "not_written");
    }
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

/// The server behind an MCP asset is changed, by the page or over the API,
/// only once the audit log has it; a change that is not written is corrected.
#[tokio::test]
#[serial]
async fn attack_no_mcp_server_moves_without_an_audit_line() {
    use vauban_web::schema::assets;
    let app = TestApp::spawn().await;
    for by_api in [false, true] {
        let f = fixture(app, "dh_move").await;
        let asset = mcp_asset(app, f.ag_id, catalogue(&["echo"], true)).await;
        let taken = mcp_asset(app, f.ag_id, catalogue(&["echo"], true)).await;
        let change = async |state: AppState, name: &str, host: &str| {
            let server = TestServer::new(build_test_router(state)).unwrap();
            if by_api {
                server
                    .put(&format!("/api/v1/assets/manage/{}", asset.uuid))
                    .add_header(AUTHORIZATION, app.api_key_header(&f.admin.api_key))
                    .json(&json!({"name": name, "hostname": host}))
                    .await;
            } else {
                let port = asset.port.to_string();
                let form = [
                    ("name", name),
                    ("hostname", host),
                    ("port", port.as_str()),
                    ("status", "online"),
                ];
                let path = format!("/assets/manage/{}/edit", asset.uuid);
                post(app, &server, &f.admin, &path, &form).await;
            }
        };
        let host = async || -> String {
            let mut conn = app.get_conn().await;
            assets::table
                .filter(assets::id.eq(asset.id))
                .select(assets::hostname)
                .first(&mut conn)
                .await
                .unwrap()
        };
        let mut refusing = app.app_state.clone();
        fake_audit(&mut refusing, false);
        change(refusing, &asset.name, "evil.example.test").await;
        assert_eq!(host().await, asset.hostname, "by_api {by_api}");

        // The name is taken: announced, not written, corrected.
        let mut state = app.app_state.clone();
        let log = fake_audit(&mut state, true);
        change(state.clone(), &taken.name, "other.example.test").await;
        assert_eq!(host().await, asset.hostname);
        change(state, &asset.name, "other.example.test").await;
        assert_eq!(host().await, "other.example.test");
        let said = lines_of(&log, AuditEventType::AssetUpdated);
        let applied: Vec<_> = said.iter().map(|d| d.get("applied").cloned()).collect();
        assert_eq!(applied, [None, Some(json!(false)), None], "{said:?}");
        assert_eq!(
            said[2]["changes"]["mcp_upstream"]["after"]["host"],
            "other.example.test"
        );
    }
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
}

/// Two servers join a group and the database refuses the second: none joins,
/// and both lines are corrected. Nothing is left half done, under rules
/// nobody chose.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_a_join_refused_halfway_joins_nothing() {
    use vauban_web::schema::{asset_asset_groups, assets};
    let app = TestApp::spawn().await;
    let (from, to) = (fixture(app, "dh_from").await, fixture(app, "dh_to").await);
    let made = [
        mcp_asset(app, from.ag_id, catalogue(&["echo", "ping"], true)).await,
        mcp_asset(app, from.ag_id, catalogue(&["echo", "ping"], true)).await,
    ];
    rule(app, &from, (pg(&["echo"]), None, None)).await;
    rule(app, &to, (pg(&["ping"]), None, None)).await;
    let mut conn = app.get_conn().await;
    let user = create_test_user(&mut conn, &app.auth_service, &unique_name("dh_half")).await;
    for ug in [from.ug_id, to.ug_id] {
        let group = group_uuid(&mut conn, ug).await;
        add_user_to_vauban_group(&mut conn, user.user.id, &group).await;
    }
    // In the order the handler takes them.
    let order: Vec<(i32, Uuid)> = assets::table
        .filter(assets::uuid.eq_any(made.iter().map(|a| a.uuid).collect::<Vec<_>>()))
        .filter(assets::is_deleted.eq(false))
        .select((assets::id, assets::uuid))
        .load(&mut conn)
        .await
        .unwrap();
    let mut visits = Vec::new();
    for (id, _) in &order {
        visits.push(
            create_test_session_with_uuid(&mut conn, user.user.id, *id, "mcp", "active").await,
        );
    }
    let proxy = MockProxy::spawn(None, None);
    let mut state = proxy.state(app);
    state.config.assets.allow_multiple_groups_per_asset = true;
    let log = fake_audit(&mut state, true);
    let server = TestServer::new(build_test_router(state)).unwrap();
    // The same pair, not committed: the second insert waits, and is refused.
    let mut other = app.get_conn().await;
    diesel::sql_query("BEGIN")
        .execute(&mut other)
        .await
        .unwrap();
    diesel::insert_into(asset_asset_groups::table)
        .values((
            asset_asset_groups::asset_id.eq(order[1].0),
            asset_asset_groups::asset_group_id.eq(to.ag_id),
        ))
        .execute(&mut other)
        .await
        .unwrap();
    let mut hold = RowHold::take(app, "vauban_groups", to.ug_id).await;
    let path = format!("/assets/manage/groups/{}/add-asset", to.ag_uuid);
    let ids: Vec<String> = order.iter().map(|(_, u)| u.to_string()).collect();
    let form = [("asset_uuids", ids[0].as_str()), ("asset_uuids", &ids[1])];
    let (answer, ()) = tokio::join!(post(app, &server, &to.admin, &path, &form), async {
        hold.cancel_waiter("INSERT INTO \"asset_asset_groups\"")
            .await;
        diesel::sql_query("ROLLBACK")
            .execute(&mut other)
            .await
            .unwrap();
        hold.commit().await;
    });
    assert!(flash_of(&answer).contains("Failed to add assets"));
    let status = async |visit: Uuid| -> String {
        let mut conn = app.get_conn().await;
        proxy_sessions::table
            .filter(proxy_sessions::uuid.eq(visit))
            .select(proxy_sessions::status)
            .first(&mut conn)
            .await
            .unwrap()
    };
    for (_, visit) in &visits {
        assert_eq!(status(*visit).await, "active");
    }
    let joined: i64 = asset_asset_groups::table
        .filter(asset_asset_groups::asset_group_id.eq(to.ag_id))
        .count()
        .get_result(&mut conn)
        .await
        .unwrap();
    assert_eq!(joined, 0);
    let mut said = lines_of(&log, AuditEventType::AssetGroupMemberAdded);
    said.retain(|d| d["applied"] == false);
    assert_eq!(said.len(), 2, "{said:?}");
    test_db::cleanup(&mut conn).await;
}

/// Attack: the account a drift deleted was made by an administrator, so it
/// has no directory name. The person signs in with their directory password:
/// the account does not come back.
#[tokio::test]
#[serial]
async fn attack_a_directory_login_does_not_recreate_a_local_account_a_drift_deleted() {
    let app = TestApp::spawn_ldap_aggregation().await;
    let mut conn = app.get_conn().await;
    let fx = seed_rule(&mut conn, app, "soft_delete_user").await;
    let name = fx.subject.user.username.clone();
    set_stub_search(StubSearchMode::Complete, Vec::new());
    let (_, done) = drift_through(&app.app_state, &mut conn, &fx, json!({}), None).await;
    done.unwrap();
    for spelling in [name.clone(), name.to_uppercase()] {
        assert!(!login(app, &app.app_state, &spelling).await, "{spelling}");
    }
    let again: Option<i32> = users::table
        .filter(users::username.eq(&name))
        .select(users::id)
        .first(&mut conn)
        .await
        .optional()
        .unwrap();
    assert_eq!(again, None);
    // Another name the directory accepts is another person.
    assert!(login(app, &app.app_state, &unique_name("dh_other")).await);
    reset_stub_search();
    test_db::cleanup(&mut conn).await;
}

/// Attack: the browser leaves while the directory's groups are written. The
/// group the directory took goes all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_a_login_left_midway_still_takes_the_group_away() {
    let app = TestApp::spawn_ldap_aggregation().await;
    let mut conn = app.get_conn().await;
    let fx = seed_rule(&mut conn, app, "suspend_group").await;
    from_directory(&mut conn, &fx).await;
    set_stub_search(StubSearchMode::Complete, Vec::new());
    let mut hold = RowHold::lock_table(app, "user_groups").await;
    tokio::select! {
        _ = login(app, &app.app_state, &fx.subject.user.username) => panic!("answered too soon"),
        () = hold.wait_for_waiter("SELECT") => {}
    }
    hold.commit().await;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while member_of(&mut conn, fx.subject.user.id, fx.ug_id).await {
        assert!(std::time::Instant::now() < deadline, "still in the group");
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    reset_stub_search();
    test_db::cleanup(&mut conn).await;
}

/// Attack: as many directory logins as the pool has connections, and a slow
/// vauban-access. A login holds none while its groups are written: the last
/// one of the pool is free.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_a_directory_login_holds_no_connection_during_its_sync() {
    let app = TestApp::spawn_ldap_aggregation().await;
    let mut conn = app.get_conn().await;
    let fx = seed_rule(&mut conn, app, "suspend_group").await;
    from_directory(&mut conn, &fx).await;
    set_stub_search(StubSearchMode::Complete, Vec::new());
    let mut state = app.app_state.clone();
    state.config.database.max_connections = 4;
    state.db_pool = vauban_web::db::create_pool(&state.config).await.unwrap();
    let pool = state.db_pool.clone();
    let mut held = Vec::new();
    while held.len() + 1 < pool.status().max_size {
        held.push(pool.get().await.unwrap());
    }
    let (asked, mut asking) = tokio::sync::mpsc::unbounded_channel();
    let (go, wait) = std::sync::mpsc::channel::<()>();
    state.access_client = access_losing(
        app,
        move |r| {
            if matches!(r, AccessRequest::RemoveGroupMember { .. }) {
                asked.send(()).unwrap();
                wait.recv_timeout(std::time::Duration::from_secs(10)).ok();
            }
            false
        },
        |_| false,
    );
    let wait_for_it = async {
        let limit = std::time::Duration::from_secs(5);
        let asked = tokio::time::timeout(limit, asking.recv()).await;
        let last = tokio::time::timeout(std::time::Duration::from_secs(2), pool.get()).await;
        drop(held);
        go.send(()).unwrap();
        asked.is_ok() && last.is_ok()
    };
    let (done, free) = tokio::join!(login(app, &state, &fx.subject.user.username), wait_for_it);
    assert!(free, "the login keeps the last connection");
    assert!(done);
    assert!(!member_of(&mut conn, fx.subject.user.id, fx.ug_id).await);
    reset_stub_search();
    test_db::cleanup(&mut conn).await;
}

/// Attack: one group vauban-access refuses to give, or to take away, keeps
/// neither the others nor the visits they carried.
#[tokio::test]
#[serial]
async fn attack_a_group_that_fails_spares_none_of_the_others() {
    let app = TestApp::spawn_ldap_aggregation().await;
    let mut conn = app.get_conn().await;
    for purge in [false, true] {
        let fx = seed_rule(&mut conn, app, "suspend_group").await;
        from_directory(&mut conn, &fx).await;
        let id = fx.subject.user.id;
        let (_, visit) =
            create_test_session_with_uuid(&mut conn, id, fx.asset_id, "mcp", "active").await;
        // A group that cannot be left, listed before or after the other.
        let mut stuck = Vec::new();
        for _ in 0..2 {
            let group =
                crate::fixtures::create_test_vauban_group(&mut conn, &unique_name("dh_stuck"))
                    .await;
            add_user_to_vauban_group(&mut conn, id, &group).await;
            stuck.push(
                vauban_groups::table
                    .filter(vauban_groups::uuid.eq(group))
                    .select((vauban_groups::id, vauban_groups::name))
                    .first::<(i32, String)>(&mut conn)
                    .await
                    .unwrap(),
            );
        }
        let wanted =
            crate::fixtures::create_test_vauban_group(&mut conn, &unique_name("dh_wanted")).await;
        let wanted: String = vauban_groups::table
            .filter(vauban_groups::uuid.eq(wanted))
            .select(vauban_groups::name)
            .first(&mut conn)
            .await
            .unwrap();
        let ids: Vec<i32> = stuck.iter().map(|(id, _)| *id).collect();
        let mut state = app.app_state.clone();
        let log = fake_audit(&mut state, true);
        state.access_client = access_losing(
            app,
            |_| false,
            move |r| match r {
                AccessRequest::AddGroupMember { .. } => true,
                AccessRequest::RemoveGroupMember { group_id, .. } => ids.contains(group_id),
                _ => false,
            },
        );
        let line = if purge {
            let runtime = state.ldap_mapping.as_ref().unwrap();
            runtime.reset_counters();
            for _ in 1..runtime.fail_closed_threshold {
                runtime.record_incomplete(id);
            }
            set_stub_search(StubSearchMode::IncompleteNotFound, Vec::new());
            AuditEventType::LdapAggregationPurgedFailsafe
        } else {
            set_stub_search(
                StubSearchMode::Complete,
                vec![test_aggregation_group_key(&wanted)],
            );
            AuditEventType::LdapAggregationReplaced
        };
        assert!(login(app, &state, &fx.subject.user.username).await);
        assert!(!member_of(&mut conn, id, fx.ug_id).await, "purge: {purge}");
        for (group, _) in &stuck {
            assert!(member_of(&mut conn, id, *group).await);
        }
        let status: String = proxy_sessions::table
            .filter(proxy_sessions::uuid.eq(visit))
            .select(proxy_sessions::status)
            .first(&mut conn)
            .await
            .unwrap();
        assert_eq!(status, "terminated", "purge: {purge}");
        // The line says what was done, not what was asked.
        let said = lines_of(&log, line).pop().unwrap();
        assert_eq!(said["added"], json!([]), "{said}");
        let removed = said["removed"].as_array().unwrap();
        assert_eq!(removed.len(), 1, "{said}");
        assert!(stuck.iter().all(|(_, name)| removed[0] != name.as_str()));
        app.app_state
            .ldap_mapping
            .as_ref()
            .unwrap()
            .reset_counters();
    }
    reset_stub_search();
    test_db::cleanup(&mut conn).await;
}

/// Audit: vauban-access is killed while it removes the group, then while it
/// checks the visits left, and started again on the same pipes. The sanction
/// waited for that answer until vauban-web restarted: the user kept the group,
/// or their other visit, and every later cut waited behind it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_a_drift_goes_on_when_access_dies_in_the_middle() {
    let app = TestApp::spawn_ldap_aggregation().await;
    let mut conn = app.get_conn().await;
    let fx = seed_rule(&mut conn, app, "suspend_group").await;
    let id = fx.subject.user.id;
    let mut state = app.app_state.clone();
    let log = fake_audit(&mut state, true);
    let asked = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let seen = std::sync::Arc::clone(&asked);
    let mut check_lost = false;
    let dies = std::sync::Mutex::new(move |r: &AccessRequest| match r {
        AccessRequest::RemoveGroupMember { .. } => {
            seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0
        }
        AccessRequest::CheckAccessByUuid { .. } => !std::mem::replace(&mut check_lost, true),
        _ => false,
    });
    state.access_client = access_dying(app, move |r| (dies.lock().unwrap())(r));
    let other = create_test_session_with_uuid(&mut conn, id, fx.asset_id, "mcp", "active").await;
    let (visit, done) = drift_through(&state, &mut conn, &fx, json!({}), None).await;
    done.unwrap();
    let times = asked.fetch_add(0, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(times, 2);
    assert!(!member_of(&mut conn, id, fx.ug_id).await);
    let said = lines_of(&log, AuditEventType::GroupMemberRemoved);
    assert_eq!(said.len(), 1, "announced once, never denied: {said:?}");
    let kept: serde_json::Value = proxy_sessions::table
        .filter(proxy_sessions::uuid.eq(visit))
        .select(proxy_sessions::metadata)
        .first(&mut conn)
        .await
        .unwrap();
    assert_eq!(kept["mandate_drift_groups"], json!([fx.ug_id]));
    let left: String = proxy_sessions::table
        .filter(proxy_sessions::uuid.eq(other.1))
        .select(proxy_sessions::status)
        .first(&mut conn)
        .await
        .unwrap();
    assert_eq!(left, "terminated", "their other visit goes too");
    test_db::cleanup(&mut conn).await;
}

/// A drift removes the group and the answer is lost: the log does not deny
/// it, and the directory does not give the group back. A row that cannot be
/// read is asked for again: the log says "not applied" only once it was read
/// and still holds the group, which an overturn then has not to give back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_drift_removal_whose_answer_is_lost_is_not_denied() {
    let app = TestApp::spawn_ldap_aggregation().await;
    let mut conn = app.get_conn().await;
    for readable in [true, false] {
        let fx = seed_rule(&mut conn, app, "suspend_group").await;
        from_directory(&mut conn, &fx).await;
        let (id, name) = (fx.subject.user.id, fx.subject.user.username.clone());
        let mut state = app.app_state.clone();
        let log = fake_audit(&mut state, true);
        let leaves = |r: &AccessRequest| matches!(r, AccessRequest::RemoveGroupMember { .. });
        state.access_client = if readable {
            access_losing(app, leaves, |_| false)
        } else {
            access_losing(app, |_| false, leaves)
        };
        let removed = async || {
            while lines_of(&log, AuditEventType::GroupMemberRemoved).is_empty() {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
            if !readable {
                // More often than a refusal is tried.
                let mut hold = RowHold::lock_table(app, "user_groups").await;
                for _ in 0..5 {
                    hold.cancel_waiter("SELECT EXISTS").await;
                }
                hold.commit().await;
            }
        };
        let ((visit, done), ()) = tokio::join!(
            drift_through(&state, &mut conn, &fx, json!({}), None),
            removed()
        );
        done.unwrap();
        assert_eq!(member_of(&mut conn, id, fx.ug_id).await, !readable);
        let said = lines_of(&log, AuditEventType::GroupMemberRemoved);
        if readable {
            assert_eq!(said.len(), 1, "{said:?}");
        } else {
            assert_eq!(said.len(), 2, "{said:?}");
            assert_eq!(said[1]["applied"], false);
            assert_eq!(said[1]["reason"], "access_error");
        }
        let kept: serde_json::Value = proxy_sessions::table
            .filter(proxy_sessions::uuid.eq(visit))
            .select(proxy_sessions::metadata)
            .first(&mut conn)
            .await
            .unwrap();
        let held = if readable { vec![fx.ug_id] } else { vec![] };
        assert_eq!(kept["mandate_drift_groups"], json!(held));
        if readable {
            assert!(login(app, &app.app_state, &name).await);
            assert!(!member_of(&mut conn, id, fx.ug_id).await);
        }
    }
    reset_stub_search();
    test_db::cleanup(&mut conn).await;
}
