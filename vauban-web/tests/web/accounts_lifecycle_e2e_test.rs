//! E2E of an account: locked and unlocked, its keys, its connections to the
//! database, and what an administrator takes from a directory user.

use std::sync::Arc;

use axum::http::header;
use axum_test::{TestResponse, TestServer};
use chrono::{DateTime, Duration, Utc};
use diesel::{ExpressionMethods, QueryDsl, SelectableHelper};
use diesel_async::{AsyncPgConnection, RunQueryDsl};
use serde_json::json;
use serial_test::serial;
use shared::messages::AuditEventType;
use uuid::Uuid;
use vauban_web::AppState;
use vauban_web::models::user::{AuthSource, NewUser, User};
use vauban_web::schema::{
    api_keys, directory_account_holds, directory_group_holds, users, vauban_groups,
};

use crate::common::auth_ipc_test_service::{
    LDAP_GOOD_PASSWORD, StubSearchMode, reset_stub_search, set_stub_directory_id, set_stub_search,
};
use crate::common::{
    TestApp, build_test_router, fake_audit, flash_of, test_aggregation_group_key, test_db,
};
use crate::fixtures::{
    TestUser, create_admin_user, create_test_user, create_test_vauban_group, unique_name,
};
use crate::web::mcp_rule_audit_e2e_test::{lines_once, post};

async fn login(app: &TestApp, server: &TestServer, name: &str, password: &str) -> TestResponse {
    let csrf = app.generate_csrf_token();
    server
        .post("/auth/login")
        .add_header(header::COOKIE, format!("__vauban_csrf={csrf}"))
        .add_header("HX-Request", "true")
        .json(&json!({"username": name, "password": password, "csrf_token": csrf}))
        .await
}

/// Where a login that succeeds sends the browser.
fn admitted(response: &TestResponse) -> bool {
    response.headers().get("HX-Redirect").is_some()
}

fn server(state: AppState) -> TestServer {
    TestServer::new(build_test_router(state)).unwrap()
}

async fn account(conn: &mut AsyncPgConnection, name: &str) -> Option<User> {
    users::table
        .filter(users::username.eq(name))
        .filter(users::is_deleted.eq(false))
        .select(User::as_select())
        .first(conn)
        .await
        .ok()
}

/// Give the user a second factor: its secret.
async fn enroll(conn: &mut AsyncPgConnection, who: &TestUser) -> String {
    use vauban_web::services::auth::AuthService;
    let (secret, _) = AuthService::generate_totp_secret("jdoe", "VAUBAN").unwrap();
    diesel::update(users::table.filter(users::id.eq(who.user.id)))
        .set((
            users::mfa_enabled.eq(true),
            users::mfa_secret.eq(Some(&secret)),
        ))
        .execute(conn)
        .await
        .unwrap();
    secret
}

/// An administrator, and the code that confirms one of their actions.
async fn admin_with_a_code(
    app: &TestApp,
    conn: &mut AsyncPgConnection,
    name: &str,
) -> (TestUser, String) {
    use vauban_web::services::auth::AuthService;
    let admin = create_admin_user(conn, &app.auth_service, name).await;
    let secret = enroll(conn, &admin).await;
    (admin, AuthService::get_current_totp(&secret).unwrap())
}

/// From the last wrong password to the unlock: who knows the password is
/// told of the lock and for how long, nobody else is; the pages show it; the
/// unlock is announced, and the login works again.
#[tokio::test]
#[serial]
async fn e2e_a_locked_account_is_told_seen_and_unlocked() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("lock_adm")).await;
    let owner = create_test_user(&mut conn, &app.auth_service, &unique_name("lock_own")).await;
    let name = &owner.user.username;
    let mut state = app.app_state.clone();
    let log = fake_audit(&mut state, true);
    let server = server(state);

    let threshold = app.app_state.config.security.max_failed_login_attempts;
    for _ in 0..threshold {
        let refused = login(app, &server, name, "Wrong-Password-9!").await.text();
        assert!(!refused.contains("locked"), "{refused}");
    }
    let said = lines_once(&log, AuditEventType::AccountLocked, 1).await;
    assert_eq!(said.len(), 1, "{said:?}");
    assert_eq!(said[0]["target"], json!(owner.user.uuid));
    assert_eq!(said[0]["last_failure"], "password");

    let refused = login(app, &server, name, &owner.password).await;
    assert!(!admitted(&refused));
    let refused = refused.text();
    assert!(
        refused.contains("locked") && refused.contains("5 minutes"),
        "{refused}"
    );

    let page = format!("/accounts/users/{}", owner.user.uuid);
    for path in ["/accounts/users?status=locked", &page] {
        let shown = server
            .get(path)
            .add_header(header::COOKIE, format!("access_token={}", admin.token))
            .await
            .text();
        assert!(
            shown.contains(name.as_str()) && shown.contains("Locked until"),
            "{path}"
        );
    }

    let unlocked = post(app, &server, &admin, &format!("{page}/unlock"), &[]).await;
    assert!(flash_of(&unlocked).contains("Account unlocked"));
    let said = lines_once(&log, AuditEventType::AccountUnlocked, 1).await;
    assert_eq!(said[0]["target"], json!(owner.user.uuid));
    assert!(admitted(&login(app, &server, name, &owner.password).await));
    // Once more: nothing to unlock, and the log says it was not done.
    let again = post(app, &server, &admin, &format!("{page}/unlock"), &[]).await;
    assert!(flash_of(&again).contains("not locked"));
    test_db::cleanup(&mut conn).await;
}

/// Nobody unlocks without the right to edit accounts, and staff do not
/// unlock a superuser.
#[tokio::test]
#[serial]
async fn attack_an_unlock_without_its_permission_is_rejected() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let root = create_admin_user(&mut conn, &app.auth_service, &unique_name("unl_root")).await;
    let plain = create_test_user(&mut conn, &app.auth_service, &unique_name("unl_plain")).await;
    let staff = create_test_user(&mut conn, &app.auth_service, &unique_name("unl_staff")).await;
    diesel::update(users::table.filter(users::id.eq(staff.user.id)))
        .set(users::is_staff.eq(true))
        .execute(&mut conn)
        .await
        .unwrap();
    let staff = TestUser {
        token: app
            .generate_test_token(
                &staff.user.uuid.to_string(),
                &staff.user.username,
                false,
                true,
            )
            .await,
        ..staff
    };
    let until = Utc::now() + Duration::hours(1);
    diesel::update(users::table.filter(users::id.eq(root.user.id)))
        .set(users::locked_until.eq(Some(until)))
        .execute(&mut conn)
        .await
        .unwrap();
    let server = server(app.app_state.clone());
    let path = format!("/accounts/users/{}/unlock", root.user.uuid);
    for (who, by) in [("nobody", &plain), ("staff", &staff)] {
        let answer = post(app, &server, by, &path, &[]).await;
        assert!(
            answer.status_code().as_u16() >= 400 || answer.status_code() == 303,
            "{who}"
        );
        assert!(!flash_of(&answer).contains("unlocked"), "{who}");
        let still: Option<DateTime<Utc>> = users::table
            .filter(users::id.eq(root.user.id))
            .select(users::locked_until)
            .first(&mut conn)
            .await
            .unwrap();
        assert!(still.is_some(), "{who} unlocked a superuser");
    }
    test_db::cleanup(&mut conn).await;
}

/// Wrong passwords at the same time each count: as many as the threshold
/// lock the account, whatever their order.
#[tokio::test]
#[serial]
async fn battle_failures_at_the_same_time_all_count() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let owner = create_test_user(&mut conn, &app.auth_service, &unique_name("cnt")).await;
    let barrier = Arc::new(tokio::sync::Barrier::new(8));
    let mut tries = tokio::task::JoinSet::new();
    for _ in 0..8 {
        let (state, user, barrier) = (app.app_state.clone(), owner.user.clone(), barrier.clone());
        tries.spawn(async move {
            use vauban_web::services::accounts::{Factor, record_failed_login};
            barrier.wait().await;
            record_failed_login(&state, &user, Factor::Password)
                .await
                .unwrap()
        });
    }
    let locks = tries.join_all().await.into_iter().flatten().count();
    let after = account(&mut conn, &owner.user.username).await.unwrap();
    assert_eq!(after.failed_login_attempts, 8);
    assert!(after.is_locked());
    let threshold = app.app_state.config.security.max_failed_login_attempts as usize;
    assert_eq!(locks, 9 - threshold);
    test_db::cleanup(&mut conn).await;
}

/// A code of the 30 seconds before is refused, and called expired; the same
/// code twice is called used.
#[tokio::test]
#[serial]
async fn forged_or_late_codes_are_rejected_with_their_reason() {
    use totp_rs::{Algorithm, Secret, TOTP};
    use vauban_web::auth::{StepUpError, enforce_totp_step_up};
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let owner = create_test_user(&mut conn, &app.auth_service, &unique_name("late")).await;
    let (uuid, secret) = (owner.user.uuid, enroll(&mut conn, &owner).await);
    let bytes = Secret::Encoded(secret).to_bytes().unwrap();
    let totp = TOTP::new(Algorithm::SHA1, 6, 0, 30, bytes, None, String::new()).unwrap();
    // Away from the end of a window: what follows happens within one.
    let now = loop {
        let now = u64::try_from(Utc::now().timestamp()).unwrap();
        if now % 30 < 25 {
            break now;
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    };
    let uuid = uuid.to_string();
    let step_up = async |code: String| enforce_totp_step_up(&app.app_state, &uuid, &code).await;
    let (late, current) = (totp.generate(now - 30), totp.generate(now));
    if late != current {
        assert_eq!(step_up(late).await, Err(StepUpError::CodeExpired));
    }
    assert!(StepUpError::CodeExpired.flash_message().contains("expired"));
    // Two requests bring it together: one passes.
    let (one, two) = tokio::join!(step_up(current.clone()), step_up(current));
    assert!(one.is_ok() ^ two.is_ok(), "{one:?} {two:?}");
    assert!([one, two].contains(&Err(StepUpError::CodeReplayed)));
    test_db::cleanup(&mut conn).await;
}

/// The form refuses a key without a scope or without a lifetime, and keeps
/// the lifetime that was chosen.
#[tokio::test]
#[serial]
async fn e2e_a_key_is_what_was_chosen() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let owner = create_test_user(&mut conn, &app.auth_service, &unique_name("key_own")).await;
    let server = server(app.app_state.clone());
    for (fields, said) in [
        (
            vec![("name", "k"), ("expires_in_days", "90")],
            "at least one scope",
        ),
        (
            vec![("name", "k"), ("scopes", "read")],
            "how long the key works",
        ),
        (
            vec![("name", "k"), ("scopes", "read"), ("expires_in_days", "")],
            "how long the key works",
        ),
    ] {
        let form = post(app, &server, &owner, "/accounts/apikeys/create", &fields)
            .await
            .text();
        assert!(form.contains(said), "{fields:?}: {form}");
    }
    let made = || {
        api_keys::table
            .filter(api_keys::user_id.eq(owner.user.id))
            .filter(api_keys::name.eq("k"))
            .select((api_keys::uuid, api_keys::expires_at))
    };
    let none: Vec<(Uuid, Option<DateTime<Utc>>)> = made().load(&mut conn).await.unwrap();
    assert!(none.is_empty(), "{none:?}");

    let fields = [("name", "k"), ("scopes", "read"), ("expires_in_days", "7")];
    post(app, &server, &owner, "/accounts/apikeys/create", &fields).await;
    let (key, until): (Uuid, Option<DateTime<Utc>>) = made().first(&mut conn).await.unwrap();
    let days = (until.unwrap() - Utc::now()).num_hours();
    assert!((167..=168).contains(&days), "{days}");

    // Revoked, it stays in the list, dated, without a countdown.
    let revoke = format!("/accounts/apikeys/{key}/revoke");
    for said in ["API key revoked", "No key was revoked"] {
        let answer = post(app, &server, &owner, &revoke, &[]).await.text();
        assert!(answer.contains(said), "{answer}");
    }
    let list = server
        .get("/accounts/apikeys")
        .add_header(header::COOKIE, format!("access_token={}", owner.token))
        .await
        .text();
    let row = list.split(&format!("api-key-{key}")).nth(1).unwrap();
    let row = row.split("</tr>").next().unwrap();
    assert!(row.contains("Revoked") && !row.contains(" days"), "{row}");
    test_db::cleanup(&mut conn).await;
}

/// As many logins at once as there are connections: none waits for another.
#[tokio::test]
#[serial]
async fn battle_logins_never_wait_for_each_others_connection() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let owner = create_test_user(&mut conn, &app.auth_service, &unique_name("one")).await;
    let mut state = app.app_state.clone();
    let mut config = state.config.clone();
    config.database.max_connections = 1;
    state.db_pool = vauban_web::db::create_pool(&config).await.unwrap();
    let server = server(state);
    let started = std::time::Instant::now();
    let all = futures_util::future::join_all(
        (0..3).map(|_| login(app, &server, &owner.user.username, &owner.password)),
    )
    .await;
    assert!(all.iter().all(admitted));
    assert!(
        started.elapsed() < vauban_web::db::POOL_WAIT,
        "{:?}",
        started.elapsed()
    );
    test_db::cleanup(&mut conn).await;
}

/// An account whose name fills its column is deleted like another.
#[tokio::test]
#[serial]
async fn limit_an_account_with_the_longest_name_is_deleted() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let (admin, code) = admin_with_a_code(app, &mut conn, &unique_name("longadm")).await;
    let long = format!("{:x<141}", unique_name("long"));
    let id = crate::fixtures::create_simple_user(&mut conn, &long).await;
    let uuid: Uuid = users::table
        .filter(users::id.eq(id))
        .select(users::uuid)
        .first(&mut conn)
        .await
        .unwrap();
    let server = server(app.app_state.clone());
    let path = format!("/accounts/users/{uuid}/delete");
    let answer = post(app, &server, &admin, &path, &[("totp_code", &code)]).await;
    assert!(
        flash_of(&answer).contains("deleted"),
        "{}",
        flash_of(&answer)
    );
    let (gone, name): (bool, String) = users::table
        .filter(users::id.eq(id))
        .select((users::is_deleted, users::username))
        .first(&mut conn)
        .await
        .unwrap();
    assert!(
        gone && name.chars().count() == 150 && name.contains("_deleted_"),
        "{name}"
    );
    test_db::cleanup(&mut conn).await;
}

async fn directory_user(conn: &mut AsyncPgConnection, name: &str, id: Option<&str>) -> User {
    let new = NewUser {
        uuid: Uuid::new_v4(),
        username: name.to_string(),
        email: format!("{name}@example.com"),
        password_hash: "!ldap-no-local-login".to_string(),
        first_name: None,
        last_name: None,
        phone: None,
        is_active: true,
        is_staff: false,
        is_superuser: false,
        is_service_account: false,
        mfa_enabled: false,
        mfa_enforced: false,
        mfa_secret: None,
        preferences: json!({}),
        auth_source: AuthSource::Ldap,
        external_id: Some(name.to_string()),
    };
    diesel::insert_into(users::table)
        .values((&new, users::directory_id.eq(id)))
        .returning(User::as_returning())
        .get_result(conn)
        .await
        .unwrap()
}

async fn groups_of(app: &TestApp, user: &User) -> Vec<String> {
    let groups = app.app_state.access_client.list_user_groups(user.id).await;
    groups.unwrap().into_iter().map(|g| g.name).collect()
}

/// A group an administrator takes from a directory user does not come back
/// at the next login, until it is allowed again; adding the user gives it
/// back at once and forgets the removal.
#[tokio::test]
#[serial]
async fn attack_a_removed_group_given_back_by_a_login_is_rejected() {
    let app = TestApp::spawn_ldap_aggregation().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("hold_adm")).await;
    let group = create_test_vauban_group(&mut conn, &unique_name("hold")).await;
    let group_name: String = vauban_groups::table
        .filter(vauban_groups::uuid.eq(group))
        .select(vauban_groups::name)
        .first(&mut conn)
        .await
        .unwrap();
    let user = directory_user(&mut conn, &unique_name("hold_u"), None).await;
    set_stub_search(
        StubSearchMode::Complete,
        vec![test_aggregation_group_key(&group_name)],
    );
    let server = server(app.app_state.clone());
    let enter = async || {
        assert!(admitted(
            &login(app, &server, &user.username, LDAP_GOOD_PASSWORD).await
        ))
    };
    let remove = format!("/accounts/groups/{group}/members/{}/remove", user.uuid);
    let page = "/accounts/users/directory";

    enter().await;
    assert_eq!(
        groups_of(app, &user).await,
        std::slice::from_ref(&group_name)
    );
    let said = flash_of(&post(app, &server, &admin, &remove, &[]).await);
    assert!(said.contains("removed"), "{said}");
    enter().await;
    assert!(
        groups_of(app, &user).await.is_empty(),
        "the login gave it back"
    );

    let shown = server
        .get(page)
        .add_header(header::COOKIE, format!("access_token={}", admin.token))
        .await
        .text();
    assert!(shown.contains(&group_name) && shown.contains(&user.username));
    let allow = format!("{page}/groups/{}/{group}/allow", user.uuid);
    let said = flash_of(&post(app, &server, &admin, &allow, &[]).await);
    assert!(said.contains("next login"), "{said}");
    enter().await;
    assert_eq!(
        groups_of(app, &user).await,
        std::slice::from_ref(&group_name)
    );

    // Taken again, then given by hand.
    post(app, &server, &admin, &remove, &[]).await;
    let add = format!("/accounts/groups/{group}/members");
    post(
        app,
        &server,
        &admin,
        &add,
        &[("user_uuid", &user.uuid.to_string())],
    )
    .await;
    assert_eq!(groups_of(app, &user).await, [group_name]);
    let held: i64 = directory_group_holds::table
        .count()
        .get_result(&mut conn)
        .await
        .unwrap();
    assert_eq!(held, 0);
    reset_stub_search();
    test_db::cleanup(&mut conn).await;
}

/// An account an administrator deleted is not made again by a login, under
/// its name, under another name of the same person, until it is allowed.
#[tokio::test]
#[serial]
async fn attack_a_deleted_account_made_again_by_a_login_is_rejected() {
    let app = TestApp::spawn_ldap_aggregation().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    reset_stub_search();
    let (admin, code) = admin_with_a_code(app, &mut conn, &unique_name("gone_adm")).await;
    let name = unique_name("gone_u");
    let other_name = unique_name("gone_alias");
    let id = format!("guid:{}", Uuid::new_v4().simple());
    for known_as in [&name, &other_name] {
        set_stub_directory_id(known_as, &id);
    }
    let user = directory_user(&mut conn, &name, None).await;
    let server = server(app.app_state.clone());
    let enter =
        async |as_name: &str| admitted(&login(app, &server, as_name, LDAP_GOOD_PASSWORD).await);

    // The login writes who the directory says it is; the other name then
    // opens the same account.
    assert!(enter(&name).await);
    assert_eq!(
        account(&mut conn, &name).await.unwrap().directory_id,
        Some(id.clone())
    );
    assert!(enter(&other_name).await);
    assert!(
        account(&mut conn, &other_name).await.is_none(),
        "a second account"
    );

    let path = format!("/accounts/users/{}/delete", user.uuid);
    let said = flash_of(&post(app, &server, &admin, &path, &[("totp_code", &code)]).await);
    assert!(said.contains("deleted"), "{said}");
    for as_name in [&name, &other_name, &name.to_uppercase()] {
        assert!(!enter(as_name).await, "{as_name}");
        assert!(account(&mut conn, &as_name.to_lowercase()).await.is_none());
    }

    let hold: Uuid = directory_account_holds::table
        .filter(directory_account_holds::username.eq(&name))
        .select(directory_account_holds::uuid)
        .first(&mut conn)
        .await
        .unwrap();
    let allow = format!("/accounts/users/directory/accounts/{hold}/allow");
    post(app, &server, &admin, &allow, &[]).await;
    assert!(enter(&name).await);
    assert!(account(&mut conn, &name).await.is_some());
    test_db::cleanup(&mut conn).await;
}

/// A name the directory gives to somebody else does not open the account of
/// its former owner.
#[tokio::test]
#[serial]
async fn forged_identity_behind_a_reused_name_is_rejected() {
    let app = TestApp::spawn_ldap_aggregation().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    reset_stub_search();
    let name = unique_name("reused");
    directory_user(&mut conn, &name, Some("guid:former")).await;
    set_stub_directory_id(&name, "guid:newcomer");
    let server = server(app.app_state.clone());
    assert!(!admitted(
        &login(app, &server, &name, LDAP_GOOD_PASSWORD).await
    ));
    let kept = account(&mut conn, &name).await.unwrap();
    assert_eq!(kept.directory_id.as_deref(), Some("guid:former"));
    set_stub_directory_id(&name, "guid:former");
    assert!(admitted(
        &login(app, &server, &name, LDAP_GOOD_PASSWORD).await
    ));
    test_db::cleanup(&mut conn).await;
}

/// The code that gives connections back, and the one that never stops for a
/// wait, keep their shape.
#[test]
fn no_login_step_holds_a_connection_while_it_waits() {
    let login = include_str!("../../src/handlers/auth.rs");
    let body = login.split("pub async fn login(").nth(1).unwrap();
    let body = body.split("pub async fn login_web").next().unwrap();
    let at = |what: &str| body.find(what).unwrap_or_else(|| panic!("{what}"));
    assert!(at("drop(conn);") < at("ldap_authenticate("));
    assert!(at("drop(conn);") < at("verify_password_via_auth("));
    let step_up = include_str!("../../src/auth/step_up.rs");
    let body = step_up
        .split("async fn enforce_totp_step_up_inner")
        .nth(1)
        .unwrap();
    let at = |what: &str| body.find(what).unwrap_or_else(|| panic!("{what}"));
    assert!(at("drop(conn);") < at(".mfa_check("));
    for (name, source) in [
        ("access", include_str!("../../src/services/access.rs")),
        (
            "secrets",
            include_str!("../../src/services/secret_access.rs"),
        ),
    ] {
        assert!(
            !source.contains("conn: &mut AsyncPgConnection,\n    user_id"),
            "{name}"
        );
    }
}
