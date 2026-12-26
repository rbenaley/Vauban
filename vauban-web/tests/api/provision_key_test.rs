//! Issuing a key with the `admin` or `provision` scope, and the routes
//! a provisioning key reaches.

use axum::http::Method;
use axum::http::header::{AUTHORIZATION, COOKIE};
use diesel::{ExpressionMethods, QueryDsl};
use diesel_async::{AsyncPgConnection, RunQueryDsl};
use serde_json::{Value, json};
use serial_test::serial;
use shared::messages::AuditEventType;

use crate::common::{TestApp, provisioning_mocks as mocks, test_db};
use crate::fixtures::{
    TestUser, create_real_api_key, create_staff_only_user, create_test_user, unique_name,
};
use vauban_web::models::api_key::ApiKeyScope;

async fn keys_of(conn: &mut AsyncPgConnection, user_id: i32) -> Vec<(uuid::Uuid, Value)> {
    use vauban_web::schema::api_keys;
    api_keys::table
        .filter(api_keys::user_id.eq(user_id))
        .filter(api_keys::name.eq("issued"))
        .order(api_keys::id)
        .select((api_keys::uuid, api_keys::scopes))
        .load(conn)
        .await
        .expect("read the keys")
}

/// Post the creation form with these scopes: status and body.
async fn issue(app: &TestApp, user: &TestUser, scopes: &[&str]) -> (u16, String) {
    let csrf = app.generate_csrf_token();
    let mut body = format!("name=issued&expires_in_days=30&csrf_token={csrf}");
    for scope in scopes {
        body.push_str(&format!("&scopes={scope}"));
    }
    let response = app
        .server
        .post("/accounts/apikeys/create")
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={csrf}", user.token),
        )
        .content_type("application/x-www-form-urlencoded")
        .text(body)
        .await;
    (response.status_code().as_u16(), response.text())
}

async fn form_of(app: &TestApp, user: &TestUser) -> String {
    app.server
        .get("/accounts/apikeys/create")
        .add_header(COOKIE, format!("access_token={}", user.token))
        .await
        .text()
}

#[tokio::test]
#[serial]
async fn attack_forged_form_of_a_plain_user_is_rejected() {
    let app = TestApp::spawn_provisioning().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let user = create_test_user(&mut conn, &app.auth_service, &unique_name("plain")).await;

    let form = form_of(app, &user).await;
    assert!(form.contains(r#"value="read""#), "{form}");
    assert!(!form.contains(r#"value="admin""#));
    assert!(!form.contains(r#"value="provision""#));

    for scopes in [&["admin"][..], &["provision"], &["read", "admin"]] {
        let (status, body) = issue(app, &user, scopes).await;
        assert_eq!(status, 403, "{scopes:?}: {body}");
        assert!(body.contains("api_keys:issue_"), "{body}");
    }
    assert!(keys_of(&mut conn, user.user.id).await.is_empty());

    // What a user could issue, a user still can.
    let (status, _) = issue(app, &user, &["read", "write"]).await;
    assert_eq!(status, 200);
    assert_eq!(
        keys_of(&mut conn, user.user.id).await[0].1,
        json!(["read", "write"])
    );
}

#[tokio::test]
#[serial]
async fn staff_issues_both_scopes_and_each_issue_is_audited() {
    let app = TestApp::spawn_provisioning().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let staff = create_staff_only_user(&mut conn, &app.auth_service, &unique_name("staff")).await;

    let form = form_of(app, &staff).await;
    assert!(form.contains(r#"value="admin""#), "{form}");
    assert!(form.contains(r#"value="provision""#));

    for scope in ["admin", "provision"] {
        let (status, body) = issue(app, &staff, &[scope]).await;
        assert_eq!(status, 200, "{body}");
        assert!(body.contains("vbn_"), "the key is shown once");
    }
    let keys = keys_of(&mut conn, staff.user.id).await;
    assert_eq!(keys.len(), 2);

    let user = staff.user.uuid.to_string();
    let events = mocks::audit_events(AuditEventType::ApiKeyIssued, &user, 2).await;
    assert_eq!(events.len(), 2);
    for ((uuid, scopes), event) in keys.iter().zip(&events) {
        assert_eq!(event["api_key_id"], json!(uuid.to_string()));
        assert_eq!(&event["scopes"], scopes);
        assert!(event["expires_at"].is_string());
        assert!(!event.to_string().contains("vbn_"));
    }
}

/// The two scopes together are refused, and the user is told why: the
/// form comes back with the reason.
#[tokio::test]
#[serial]
async fn provision_with_another_scope_is_rejected_in_the_form() {
    let app = TestApp::spawn_provisioning().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let staff = create_staff_only_user(&mut conn, &app.auth_service, &unique_name("staff")).await;
    let (status, body) = issue(app, &staff, &["read", "provision"]).await;
    assert_eq!(status, 200);
    assert!(body.contains("cannot be combined"), "{body}");
    assert!(body.contains("<form"));
    assert!(!body.contains("vbn_"));
    assert!(keys_of(&mut conn, staff.user.id).await.is_empty());
}

/// On the real router: a provisioning key is refused on every route
/// that is not its own, before anything is read.
#[tokio::test]
#[serial]
async fn attack_provision_key_on_the_other_routes_is_rejected() {
    let app = TestApp::spawn_provisioning().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let staff = create_staff_only_user(&mut conn, &app.auth_service, &unique_name("staff")).await;
    let (_, key) =
        create_real_api_key(&mut conn, staff.user.id, &[ApiKeyScope::Provision], None).await;
    let id = "00000000-0000-4000-8000-000000000001";

    for (method, path) in [
        (Method::GET, "/api/v1/assets".to_string()),
        (Method::GET, "/api/v1/accounts".to_string()),
        (Method::POST, "/api/v1/accounts".to_string()),
        (Method::GET, format!("/api/v1/groups/{id}/members")),
        (Method::GET, "/api/v1/access-rules".to_string()),
        (Method::POST, "/api/v1/access-rules".to_string()),
        (Method::GET, "/api/v1/sessions".to_string()),
        (Method::POST, "/api/v1/sessions".to_string()),
        (Method::POST, "/api/v1/mcp/sessions".to_string()),
        (Method::GET, "/api/v1/vault/secrets".to_string()),
        (Method::GET, "/api/v1/assets/manage/groups".to_string()),
        (
            Method::GET,
            format!("/api/v1/assets/manage/groups/{id}/assets"),
        ),
        (Method::DELETE, format!("/api/v1/assets/manage/{id}")),
    ] {
        let response = app
            .server
            .method(method.clone(), &path)
            .add_header(AUTHORIZATION, app.api_key_header(&key))
            .await;
        assert_eq!(
            response.status_code().as_u16(),
            403,
            "{method} {path}: {}",
            response.text()
        );
        assert!(response.text().contains("provision key"), "{path}");
    }
}

/// The scope never widens the role: a key whose owner cannot manage
/// assets opens nothing, on its own routes too.
#[tokio::test]
#[serial]
async fn attack_provision_key_of_a_plain_user_is_rejected() {
    let app = TestApp::spawn_provisioning().await;
    let mut conn = app.get_conn().await;
    test_db::cleanup(&mut conn).await;
    let user = create_test_user(&mut conn, &app.auth_service, &unique_name("plain")).await;
    let (_, key) =
        create_real_api_key(&mut conn, user.user.id, &[ApiKeyScope::Provision], None).await;
    let response = app
        .server
        .post("/api/v1/assets/manage")
        .add_header(AUTHORIZATION, app.api_key_header(&key))
        .json(&json!({ "name": "n", "hostname": "h.contoso.com", "asset_type": "ssh" }))
        .await;
    assert_eq!(response.status_code().as_u16(), 403);
    assert!(response.text().contains("assets:manage"));
}
