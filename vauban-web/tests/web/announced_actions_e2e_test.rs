//! E2E: an administrator's action is in the audit log before it is done,
//! whatever it is about. Refused by the log, it changes nothing; done, its
//! line came first.

use axum::http::header::AUTHORIZATION;
use axum_test::TestServer;
use diesel::{ExpressionMethods, QueryDsl, QueryableByName};
use diesel_async::RunQueryDsl;
use serde_json::{Value, json};
use serial_test::serial;
use shared::messages::AuditEventType;
use uuid::Uuid;

use crate::common::{
    TestApp, build_test_router, fake_audit, fake_audit_deciding, flash_of, test_db,
};
use crate::fixtures::{
    TestUser, create_admin_user, create_simple_ssh_asset, create_test_access_rule,
    create_test_asset_group, create_test_secret_group, create_test_user, create_test_vauban_group,
    unique_name,
};
use crate::web::mcp_rule_audit_e2e_test::{lines_once, post};

/// Everything an administrator can change: one digest of these tables.
const TABLES: [&str; 13] = [
    "users",
    "vauban_groups",
    "user_groups",
    "assets",
    "asset_groups",
    "asset_asset_groups",
    "access_rules",
    "vault_secrets",
    "secret_groups",
    "secret_access_rules",
    "api_keys",
    "directory_account_holds",
    "directory_group_holds",
];

#[derive(QueryableByName)]
struct Digest {
    #[diesel(sql_type = diesel::sql_types::Text)]
    said: String,
}

async fn everything(app: &TestApp) -> Vec<String> {
    let mut conn = app.get_conn().await;
    let mut all = Vec::new();
    for table in TABLES {
        let sql = format!(
            "SELECT coalesce(md5(string_agg(x, '' ORDER BY x)), '') AS said \
             FROM (SELECT (to_jsonb(t) - 'last_used_at')::text AS x FROM {table} t) s"
        );
        let row: Digest = diesel::sql_query(sql).get_result(&mut conn).await.unwrap();
        all.push(format!("{table} {}", row.said));
    }
    all
}

enum By {
    Page(Vec<(&'static str, String)>),
    Api(&'static str, Value),
}

/// Every action tried here: its name, its path, what it sends and its line.
async fn actions(app: &TestApp) -> Vec<(&'static str, String, By, AuditEventType)> {
    use vauban_web::schema::{asset_groups, assets, users, vauban_groups};
    let mut conn = app.get_conn().await;
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("ann_own")).await;
    let person = create_test_user(&mut conn, &app.auth_service, &unique_name("ann_p")).await;
    let group = create_test_vauban_group(&mut conn, &unique_name("ann")).await;
    let empty = create_test_vauban_group(&mut conn, &unique_name("ann-e")).await;
    let asset_group = create_test_asset_group(&mut conn, &unique_name("ann-ag")).await;
    let other = create_test_asset_group(&mut conn, &unique_name("ann-ag2")).await;
    let rule = create_test_access_rule(&mut conn, &group, &asset_group, &["ssh"]).await;
    let (_, secrets) = create_test_secret_group(&mut conn, "ann").await;
    let asset = create_simple_ssh_asset(&mut conn, "ann", admin.user.id).await;
    let asset: Uuid = assets::table
        .filter(assets::id.eq(asset))
        .select(assets::uuid)
        .first(&mut conn)
        .await
        .unwrap();
    let person: Uuid = users::table
        .filter(users::id.eq(person.user.id))
        .select(users::uuid)
        .first(&mut conn)
        .await
        .unwrap();
    let group_id: i32 = vauban_groups::table
        .filter(vauban_groups::uuid.eq(empty))
        .select(vauban_groups::id)
        .first(&mut conn)
        .await
        .unwrap();
    let other_id: i32 = asset_groups::table
        .filter(asset_groups::uuid.eq(other))
        .select(asset_groups::id)
        .first(&mut conn)
        .await
        .unwrap();
    let hold = Uuid::new_v4();
    let other_group = create_test_vauban_group(&mut conn, &unique_name("ann-held")).await;
    diesel::sql_query(format!(
        "UPDATE users SET locked_until = now() + interval '1 hour' WHERE id = {id}",
        id = admin.user.id
    ))
    .execute(&mut conn)
    .await
    .unwrap();
    diesel::sql_query(format!(
        "INSERT INTO directory_account_holds (uuid, username, login_name, held_by) \
         VALUES ('{hold}', 'x', 'x', 'x')"
    ))
    .execute(&mut conn)
    .await
    .unwrap();
    diesel::sql_query(format!(
        "INSERT INTO directory_group_holds (user_id, group_id, held_by) \
         SELECT {}, id, 'x' FROM vauban_groups WHERE uuid = '{other_group}'",
        admin.user.id
    ))
    .execute(&mut conn)
    .await
    .unwrap();
    let name = |n: &str| unique_name(n);
    let page = |fields: &[(&'static str, &str)]| {
        By::Page(fields.iter().map(|(k, v)| (*k, v.to_string())).collect())
    };
    use AuditEventType as T;
    vec![
        (
            "group created",
            "/accounts/groups".into(),
            page(&[("name", &name("ann-new"))]),
            T::GroupCreated,
        ),
        (
            "group edited",
            format!("/accounts/groups/{empty}"),
            page(&[("name", &name("ann-ed"))]),
            T::GroupUpdated,
        ),
        (
            "member added",
            format!("/accounts/groups/{group}/members"),
            page(&[("user_uuid", &person.to_string())]),
            T::GroupMemberAdded,
        ),
        (
            "member removed",
            format!("/accounts/groups/{group}/members/{person}/remove"),
            page(&[]),
            T::GroupMemberRemoved,
        ),
        (
            "rule created",
            "/assets/access".into(),
            page(&[
                ("name", "announced"),
                ("user_group_id", &group_id.to_string()),
                ("asset_group_id", &other_id.to_string()),
                ("allowed_ssh", "true"),
            ]),
            T::AccessRuleCreated,
        ),
        (
            "rule edited over the API",
            format!("/api/v1/access-rules/{rule}"),
            By::Api("put", json!({"name": "renamed"})),
            T::AccessRuleUpdated,
        ),
        (
            "asset joins a group",
            format!("/assets/manage/groups/{other}/add-asset"),
            page(&[("asset_uuids", &asset.to_string())]),
            T::AssetGroupMemberAdded,
        ),
        (
            "asset leaves a group",
            format!("/assets/manage/groups/{other}/remove-asset"),
            page(&[("asset_uuid", &asset.to_string())]),
            T::AssetGroupMemberRemoved,
        ),
        (
            "asset edited over the API",
            format!("/api/v1/assets/manage/{asset}"),
            By::Api("put", json!({"description": "said first"})),
            T::AssetUpdated,
        ),
        (
            "asset deleted",
            format!("/assets/manage/{asset}/delete"),
            page(&[]),
            T::AssetDeleted,
        ),
        (
            "asset group deleted with its rule",
            format!("/assets/manage/groups/{asset_group}/delete"),
            page(&[]),
            T::AssetGroupDeleted,
        ),
        (
            "secret group deleted",
            format!("/vault/secrets/groups/{secrets}/delete"),
            page(&[]),
            T::SecretGroupDeleted,
        ),
        (
            "account created over the API",
            "/api/v1/accounts".into(),
            By::Api(
                "post",
                json!({"username": name("ann_api"), "email": "ann@example.com",
                    "password": "Announced-First-2027!"}),
            ),
            T::UserCreated,
        ),
        (
            "account edited over the API",
            format!("/api/v1/accounts/{person}"),
            By::Api("put", json!({"first_name": "Ann"})),
            T::UserUpdated,
        ),
        (
            "API key issued",
            "/accounts/apikeys/create".into(),
            page(&[
                ("name", "announced"),
                ("scopes", "read"),
                ("expires_in_days", "30"),
            ]),
            T::ApiKeyIssued,
        ),
        (
            "account unlocked",
            format!("/accounts/users/{}/unlock", admin.user.uuid),
            page(&[]),
            T::AccountUnlocked,
        ),
        (
            "account allowed to the directory again",
            format!("/accounts/users/directory/accounts/{hold}/allow"),
            page(&[]),
            T::DirectoryHoldReleased,
        ),
        (
            "group allowed to the directory again",
            format!(
                "/accounts/users/directory/groups/{}/{other_group}/allow",
                admin.user.uuid
            ),
            page(&[]),
            T::DirectoryHoldReleased,
        ),
    ]
}

/// Send an action; its status and what the page says.
async fn send(
    app: &TestApp,
    server: &TestServer,
    who: &TestUser,
    path: &str,
    by: &By,
) -> (u16, String) {
    match by {
        By::Page(fields) => {
            let fields: Vec<(&str, &str)> = fields.iter().map(|(k, v)| (*k, v.as_str())).collect();
            let answer = post(app, server, who, path, &fields).await;
            let said = format!("{} {}", flash_of(&answer), answer.text());
            (answer.status_code().as_u16(), said)
        }
        By::Api(method, body) => {
            let request = match *method {
                "post" => server.post(path),
                _ => server.put(path),
            };
            let answer = request
                .add_header(AUTHORIZATION, app.api_key_header(&who.api_key))
                .json(body)
                .await;
            (answer.status_code().as_u16(), answer.text())
        }
    }
}

/// The audit refuses: nothing an administrator can change is changed. It
/// accepts: everything is, and the line was there before.
#[tokio::test]
#[serial]
async fn attack_no_action_is_done_without_its_audit_line() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("ann_adm")).await;
    let all = actions(app).await;

    let mut refusing = app.app_state.clone();
    fake_audit(&mut refusing, false);
    let refusing = TestServer::new(build_test_router(refusing)).unwrap();
    let mut accepting = app.app_state.clone();
    let log = fake_audit(&mut accepting, true);
    let accepting = TestServer::new(build_test_router(accepting)).unwrap();

    for (what, path, by, line) in &all {
        let before = everything(app).await;
        let (status, said) = send(app, &refusing, &admin, path, by).await;
        assert!(
            status == 503 || said.contains("the audit log did not confirm"),
            "{what}: {status} {said}"
        );
        assert_eq!(everything(app).await, before, "{what}: nothing may change");

        log.lock().unwrap().clear();
        let (status, said) = send(app, &accepting, &admin, path, by).await;
        assert!(status < 400, "{what}: {status} {said}");
        assert_ne!(everything(app).await, before, "{what}: {said}");
        let lines = lines_once(&log, *line, 1).await;
        assert!(!lines.is_empty(), "{what}: no line");
        assert!(
            lines.iter().all(|l| l.get("applied").is_none()),
            "{what}: {lines:?}"
        );
    }
    test_db::cleanup(&mut conn).await;
}

/// An operator's command is announced too: refused by the log, it changes
/// nothing; done, its line names the account and the way it came.
#[tokio::test]
#[serial]
async fn attack_an_operator_command_is_not_done_without_its_line() {
    use shared::messages::{AdminCommand, AdminResponse};
    use vauban_web::ipc::admin::handle_announced;
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let who = create_test_user(&mut conn, &app.auth_service, &unique_name("ann_cli")).await;
    for accept in [false, true] {
        let mut state = app.app_state.clone();
        let log = fake_audit(&mut state, accept);
        let audit = state.audit_client.clone().unwrap();
        let before = everything(app).await;
        let reset = AdminCommand::ResetMfa {
            username: who.user.username.clone(),
        };
        let answer = handle_announced(&state.db_pool, &audit, reset).await;
        assert_eq!(matches!(answer, AdminResponse::Ok), accept, "{answer:?}");
        assert_eq!(everything(app).await == before, !accept);
        let lines = lines_once(&log, AuditEventType::MfaReset, 1).await;
        assert_eq!(lines[0]["username"], who.user.username);
        assert_eq!(lines[0]["via"], "cli");
        // Nobody by that name: the line is corrected.
        let gone = AdminCommand::ResetMfa {
            username: "nobody-by-that-name".into(),
        };
        let answer = handle_announced(&state.db_pool, &audit, gone).await;
        assert!(matches!(answer, AdminResponse::Error(_)));
        if accept {
            let lines = lines_once(&log, AuditEventType::MfaReset, 3).await;
            assert_eq!(lines[2]["applied"], false);
        }
    }
    test_db::cleanup(&mut conn).await;
}

/// An account is promoted while its edit waits for the audit: who may not
/// edit a superuser does not, and takes nothing back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn attack_an_account_promoted_during_its_edit_is_left_alone() {
    use vauban_web::schema::users;
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("ann_ed")).await;
    let who = create_test_user(&mut conn, &app.auth_service, &unique_name("ann_up")).await;
    let id = who.user.id;
    let pool = app.app_state.db_pool.clone();
    let runtime = tokio::runtime::Handle::current();
    let mut state = app.app_state.clone();
    let log = fake_audit_deciding(&mut state, move |of, _| {
        if *of == AuditEventType::UserUpdated {
            // Somebody promotes the account right now.
            runtime.block_on(async {
                let mut conn = pool.get().await.unwrap();
                diesel::update(users::table.filter(users::id.eq(id)))
                    .set((users::is_superuser.eq(true), users::is_staff.eq(true)))
                    .execute(&mut conn)
                    .await
                    .unwrap();
            });
        }
        true
    });
    let server = TestServer::new(build_test_router(state)).unwrap();
    let path = format!("/accounts/users/{}", who.user.uuid);
    let form = [
        ("username", who.user.username.as_str()),
        ("email", "changed@example.com"),
        ("is_active", "on"),
    ];
    let said = flash_of(&post(app, &server, &admin, &path, &form).await);
    assert!(said.contains("changed or deleted meanwhile"), "{said}");
    let now: (bool, String) = users::table
        .filter(users::id.eq(id))
        .select((users::is_superuser, users::email))
        .first(&mut conn)
        .await
        .unwrap();
    assert!(now.0 && now.1 != "changed@example.com", "{now:?}");
    let lines = lines_once(&log, AuditEventType::UserUpdated, 2).await;
    assert_eq!(lines[1]["applied"], false);
    test_db::cleanup(&mut conn).await;
}

/// What was announced and not done gets a line that says so.
#[tokio::test]
#[serial]
async fn e2e_an_action_announced_and_refused_is_corrected() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("ann_no")).await;
    let mut state = app.app_state.clone();
    let log = fake_audit(&mut state, true);
    let server = TestServer::new(build_test_router(state)).unwrap();
    let gone = Uuid::new_v4();
    let path = format!("/vault/secrets/{gone}/delete");
    let said = flash_of(&post(app, &server, &admin, &path, &[]).await);
    assert!(said.contains("Secret not found"), "{said}");
    let lines = lines_once(&log, AuditEventType::VaultSecretDeleted, 2).await;
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(lines[0].get("applied").is_none());
    assert_eq!(lines[1]["applied"], false);
    assert_eq!(lines[1]["secret"], gone.to_string());
    test_db::cleanup(&mut conn).await;
}

/// A name that holds quotes stays one value of its line.
#[tokio::test]
#[serial]
async fn attack_a_name_never_adds_a_field_to_its_audit_line() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("ann_q")).await;
    let mut state = app.app_state.clone();
    let log = fake_audit(&mut state, true);
    let server = TestServer::new(build_test_router(state)).unwrap();
    let name = r#"x","group":"forged"#;
    post(app, &server, &admin, "/accounts/groups", &[("name", name)]).await;
    for line in lines_once(&log, AuditEventType::GroupCreated, 2).await {
        assert_ne!(line["group"], "forged");
        assert!(line["name"].as_str().unwrap().contains("forged"));
    }
    test_db::cleanup(&mut conn).await;
}

/// Ten administrators at once while the audit refuses every other line: what
/// is written is exactly what was confirmed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn battle_only_confirmed_groups_exist() {
    use vauban_web::schema::vauban_groups;
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("ann_b")).await;
    let mut state = app.app_state.clone();
    fake_audit_deciding(&mut state, |_, details| !details.contains("refused"));
    let server = TestServer::new(build_test_router(state)).unwrap();
    let names: Vec<String> = (0..10)
        .map(|n| unique_name(if n % 2 == 0 { "ann-ok" } else { "ann-refused" }))
        .collect();
    let sent = names.iter().map(|name| {
        let (server, admin) = (&server, &admin);
        async move { post(app, server, admin, "/accounts/groups", &[("name", name)]).await }
    });
    futures_util::future::join_all(sent).await;
    let made: Vec<String> = vauban_groups::table
        .filter(vauban_groups::name.eq_any(&names))
        .select(vauban_groups::name)
        .load(&mut conn)
        .await
        .unwrap();
    assert_eq!(made.len(), 5, "{made:?}");
    assert!(made.iter().all(|n| n.contains("ann-ok")));
    test_db::cleanup(&mut conn).await;
}

/// The lines sent after the fact, without waiting: what nobody decided, what
/// was refused, and the name of what was just created. An administrator's
/// action is not among them.
#[test]
fn no_handler_audits_an_action_after_it_is_done() {
    const AFTER: [&str; 18] = [
        "AccessDenied",
        "AccessRuleCreated",
        "ApprovalCancelled",
        "ApprovalRequested",
        "AssetGroupCreated",
        "AuthFailure",
        "AuthSuccess",
        "GroupCreated",
        "Logout",
        "MfaChallengeFailed",
        "MfaSecretGenerated",
        "RdpAuthFailed",
        "SecretAccessRuleCreated",
        "SecretGroupCreated",
        "SessionRequested",
        "SessionTerminated",
        "AssetConnectionTested",
        "VaultProvenanceDenied",
    ];
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/handlers");
    let call =
        regex::Regex::new(r"emit_audit\(\s*&?\w+,[\s\S]{0,160}?AuditEventType::(\w+)").unwrap();
    let json = regex::Regex::new(r#"format!\(\s*r#"\{\{""#).unwrap();
    let mut seen = 0;
    let mut files = vec![];
    for dir in ["", "web", "api"] {
        files.extend(std::fs::read_dir(root.join(dir)).unwrap().flatten());
    }
    for entry in files {
        if entry.path().extension().is_none_or(|e| e != "rs") {
            continue;
        }
        let source = std::fs::read_to_string(entry.path()).unwrap();
        for found in call.captures_iter(&source) {
            seen += 1;
            assert!(
                AFTER.contains(&&found[1]),
                "{}: {} is sent after the action: announce it first",
                entry.path().display(),
                &found[1]
            );
        }
        for found in json.find_iter(&source) {
            let line = source[..found.start()].matches('\n').count() + 1;
            let around = &source[found.start().saturating_sub(300)..found.start()];
            assert!(
                !around.contains("AuditEvent"),
                "{}:{line}: an audit line is built with serde_json, never format!",
                entry.path().display()
            );
        }
    }
    assert!(seen > 10, "{seen}");
}
