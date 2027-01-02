// VAUBAN Web - JIT Access Tests.
//
// Tests for Just-In-Time access request, approval, and rejection flows.

use crate::common::{TestApp, assertions::assert_status, unwrap_ok};
use crate::fixtures::{
    add_user_to_vauban_group, create_approval_request, create_approval_request_with_duration,
    create_approved_session, create_expired_approved_session, create_jit_session,
    create_simple_admin_user, create_simple_ssh_asset, create_simple_user,
    create_test_access_rule_with_constraints, create_test_asset_group, create_test_asset_in_group,
    create_test_session, create_test_vauban_group, get_asset_uuid, setup_approval_rule,
    unique_name,
};
use axum::http::header::COOKIE;
use diesel::{BoolExpressionMethods, ExpressionMethods, QueryDsl};
use diesel_async::{AsyncPgConnection, RunQueryDsl};
use uuid::Uuid;
use vauban_web::schema::proxy_sessions;

async fn get_user_uuid(conn: &mut AsyncPgConnection, user_id: i32) -> Uuid {
    use vauban_web::schema::users;
    unwrap_ok!(
        users::table
            .filter(users::id.eq(user_id))
            .select(users::uuid)
            .first(conn)
            .await
    )
}

#[tokio::test]
async fn test_approval_list_page_admin_sees_pending_requests() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let admin_name = unique_name("jit_admin_list");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;

    let user_name = unique_name("jit_requester_list");
    let user_id = create_simple_user(&mut conn, &user_name).await;

    let asset_name = unique_name("jit_asset_list");
    let asset_id = create_simple_ssh_asset(&mut conn, &asset_name, admin_id).await;
    create_approval_request(&mut conn, user_id, asset_id).await;

    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_name, true, true)
        .await;

    let response = app
        .server
        .get("/sessions/approvals")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_status(&response, 200);
    let body = response.text();
    assert!(
        body.contains("Need access for maintenance"),
        "approvals list should show justification; body len {}",
        body.len()
    );
}

#[tokio::test]
async fn test_approval_list_page_forbidden_for_regular_user() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let username = unique_name("jit_normal_approvals");
    let user_id = create_simple_user(&mut conn, &username).await;
    let user_uuid = get_user_uuid(&mut conn, user_id).await;

    let token = app
        .generate_test_token(&user_uuid.to_string(), &username, false, false)
        .await;

    let response = app
        .server
        .get("/sessions/approvals")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    let status = response.status_code().as_u16();
    assert!(
        status == 303 || status == 403,
        "regular user should get redirect or forbidden, got {}",
        status
    );
}

#[tokio::test]
async fn test_approve_session_updates_status() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let admin_name = unique_name("jit_admin_approve");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;

    let user_name = unique_name("jit_user_approve");
    let user_id = create_simple_user(&mut conn, &user_name).await;

    let asset_name = unique_name("jit_asset_approve");
    let asset_id = create_simple_ssh_asset(&mut conn, &asset_name, admin_id).await;
    setup_approval_rule(&mut conn, user_id, asset_id).await;
    let session_uuid = create_approval_request(&mut conn, user_id, asset_id).await;

    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_name, true, true)
        .await;
    let csrf_token = app.generate_csrf_token();

    let response = app
        .server
        .post(&format!("/sessions/approvals/{}/approve", session_uuid))
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", token, csrf_token),
        )
        .form(&[("csrf_token", csrf_token.as_str())])
        .await;

    let status = response.status_code().as_u16();
    assert!(
        status == 302 || status == 303,
        "approve should redirect, got {}",
        status
    );

    let new_status: String = unwrap_ok!(
        proxy_sessions::table
            .filter(proxy_sessions::uuid.eq(session_uuid))
            .select(proxy_sessions::status)
            .first(&mut conn)
            .await
    );
    assert_eq!(new_status, "approved");

    let approved_by_id: Option<i32> = unwrap_ok!(
        proxy_sessions::table
            .filter(proxy_sessions::uuid.eq(session_uuid))
            .select(proxy_sessions::approved_by_id)
            .first(&mut conn)
            .await
    );
    assert!(
        approved_by_id.is_some(),
        "approved_by_id should be set after approval"
    );
    assert_eq!(approved_by_id, Some(admin_id));
}

#[tokio::test]
async fn test_reject_session_updates_status() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let admin_name = unique_name("jit_admin_reject");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;

    let user_name = unique_name("jit_user_reject");
    let user_id = create_simple_user(&mut conn, &user_name).await;

    let asset_name = unique_name("jit_asset_reject");
    let asset_id = create_simple_ssh_asset(&mut conn, &asset_name, admin_id).await;
    setup_approval_rule(&mut conn, user_id, asset_id).await;
    let session_uuid = create_approval_request(&mut conn, user_id, asset_id).await;

    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_name, true, true)
        .await;
    let csrf_token = app.generate_csrf_token();

    let response = app
        .server
        .post(&format!("/sessions/approvals/{}/reject", session_uuid))
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", token, csrf_token),
        )
        .form(&[("csrf_token", csrf_token.as_str())])
        .await;

    let status = response.status_code().as_u16();
    assert!(
        status == 302 || status == 303,
        "reject should redirect, got {}",
        status
    );

    let new_status: String = unwrap_ok!(
        proxy_sessions::table
            .filter(proxy_sessions::uuid.eq(session_uuid))
            .select(proxy_sessions::status)
            .first(&mut conn)
            .await
    );
    assert_eq!(new_status, "rejected");
}

#[tokio::test]
async fn test_my_requests_page_shows_user_requests() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let user_name = unique_name("jit_my_requests");
    let user_id = create_simple_user(&mut conn, &user_name).await;
    let user_uuid = get_user_uuid(&mut conn, user_id).await;

    let admin_name = unique_name("jit_asset_owner_mr");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;

    let asset_name = unique_name("jit_asset_mr");
    let asset_id = create_simple_ssh_asset(&mut conn, &asset_name, admin_id).await;
    create_approval_request(&mut conn, user_id, asset_id).await;

    let token = app
        .generate_test_token(&user_uuid.to_string(), &user_name, false, false)
        .await;

    let response = app
        .server
        .get("/sessions/my-requests")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_status(&response, 200);
    let body = response.text();
    let lower = body.to_lowercase();
    assert!(
        lower.contains("pending"),
        "my-requests should mention pending status"
    );
}

#[tokio::test]
async fn test_my_requests_page_shows_duration() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let user_name = unique_name("jit_mr_dur");
    let user_id = create_simple_user(&mut conn, &user_name).await;
    let user_uuid = get_user_uuid(&mut conn, user_id).await;

    let admin_name = unique_name("jit_mr_dur_admin");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;

    let asset_name = unique_name("jit_mr_dur_asset");
    let asset_id = create_simple_ssh_asset(&mut conn, &asset_name, admin_id).await;
    create_approval_request_with_duration(&mut conn, user_id, asset_id, Some(7200)).await;

    let token = app
        .generate_test_token(&user_uuid.to_string(), &user_name, false, false)
        .await;

    let response = app
        .server
        .get("/sessions/my-requests")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_status(&response, 200);
    let body = response.text();
    assert!(
        body.contains("2h"),
        "my-requests should display duration '2h' for 7200s"
    );
}

#[tokio::test]
async fn test_my_requests_page_shows_unlimited_when_no_duration() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let user_name = unique_name("jit_mr_unlim");
    let user_id = create_simple_user(&mut conn, &user_name).await;
    let user_uuid = get_user_uuid(&mut conn, user_id).await;

    let admin_name = unique_name("jit_mr_unlim_admin");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;

    let asset_name = unique_name("jit_mr_unlim_asset");
    let asset_id = create_simple_ssh_asset(&mut conn, &asset_name, admin_id).await;
    create_approval_request_with_duration(&mut conn, user_id, asset_id, None).await;

    let token = app
        .generate_test_token(&user_uuid.to_string(), &user_name, false, false)
        .await;

    let response = app
        .server
        .get("/sessions/my-requests")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_status(&response, 200);
    let body = response.text();
    assert!(
        body.contains("Unlimited"),
        "my-requests should display 'Unlimited' when no max_session_duration"
    );
}

#[tokio::test]
async fn test_my_requests_page_has_websocket_connection() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let user_name = unique_name("jit_mr_ws");
    let user_id = create_simple_user(&mut conn, &user_name).await;
    let user_uuid = get_user_uuid(&mut conn, user_id).await;

    let token = app
        .generate_test_token(&user_uuid.to_string(), &user_name, false, false)
        .await;

    let response = app
        .server
        .get("/sessions/my-requests")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_status(&response, 200);
    let body = response.text();
    assert!(
        body.contains("ws-connect=\"/ws/notifications\""),
        "my-requests page should connect to /ws/notifications"
    );
    assert!(
        body.contains("id=\"jit-notification\""),
        "my-requests page should have jit-notification OOB target"
    );
    assert!(
        body.contains("request_approved"),
        "jit-notification trigger should filter on request_approved"
    );
}

#[tokio::test]
async fn test_my_requests_shows_active_jit_sessions_as_connected() {
    // The 'consumed' phantom status was purged (July 2026 status
    // audit): a JIT grant being used renders as 'active' / Connected.
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let user_name = unique_name("jit_mr_conn");
    let user_id = create_simple_user(&mut conn, &user_name).await;
    let user_uuid = get_user_uuid(&mut conn, user_id).await;

    let admin_name = unique_name("jit_mr_conn_adm");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;

    let asset_name = unique_name("jit_mr_conn_ast");
    let asset_id = create_simple_ssh_asset(&mut conn, &asset_name, admin_id).await;
    let _session_id = create_jit_session(&mut conn, user_id, asset_id, "ssh", "active").await;

    let token = app
        .generate_test_token(&user_uuid.to_string(), &user_name, false, false)
        .await;

    let response = app
        .server
        .get("/sessions/my-requests")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_status(&response, 200);
    let body = response.text();
    assert!(
        body.contains("Connected"),
        "my-requests should show 'Connected' for active JIT sessions"
    );
    assert!(
        body.contains(&asset_name),
        "my-requests should show the asset name for active JIT sessions"
    );
}

#[tokio::test]
async fn test_my_requests_shows_disconnected_jit_sessions() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let user_name = unique_name("jit_mr_disconn");
    let user_id = create_simple_user(&mut conn, &user_name).await;
    let user_uuid = get_user_uuid(&mut conn, user_id).await;

    let admin_name = unique_name("jit_mr_disc_adm");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;

    let asset_name = unique_name("jit_mr_disc_ast");
    let asset_id = create_simple_ssh_asset(&mut conn, &asset_name, admin_id).await;
    let _session_id = create_jit_session(&mut conn, user_id, asset_id, "ssh", "disconnected").await;

    let token = app
        .generate_test_token(&user_uuid.to_string(), &user_name, false, false)
        .await;

    let response = app
        .server
        .get("/sessions/my-requests")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_status(&response, 200);
    let body = response.text();
    assert!(
        body.contains("Completed"),
        "my-requests should show 'Completed' for disconnected JIT sessions"
    );
}

#[tokio::test]
async fn test_my_requests_shows_terminated_jit_sessions() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let user_name = unique_name("jit_mr_term");
    let user_id = create_simple_user(&mut conn, &user_name).await;
    let user_uuid = get_user_uuid(&mut conn, user_id).await;

    let admin_name = unique_name("jit_mr_term_adm");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;

    let asset_name = unique_name("jit_mr_term_ast");
    let asset_id = create_simple_ssh_asset(&mut conn, &asset_name, admin_id).await;
    let _session_id = create_jit_session(&mut conn, user_id, asset_id, "ssh", "terminated").await;

    let token = app
        .generate_test_token(&user_uuid.to_string(), &user_name, false, false)
        .await;

    let response = app
        .server
        .get("/sessions/my-requests")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_status(&response, 200);
    let body = response.text();
    assert!(
        body.contains("Terminated"),
        "my-requests should show 'Terminated' for terminated JIT sessions"
    );
}

#[tokio::test]
async fn test_my_requests_shows_all_jit_lifecycle_statuses() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let user_name = unique_name("jit_mr_all");
    let user_id = create_simple_user(&mut conn, &user_name).await;
    let user_uuid = get_user_uuid(&mut conn, user_id).await;

    let admin_name = unique_name("jit_mr_all_adm");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;

    let asset_name = unique_name("jit_mr_all_ast");
    let asset_id = create_simple_ssh_asset(&mut conn, &asset_name, admin_id).await;

    for status in &[
        "pending",
        "approved",
        "active",
        "disconnected",
        "terminated",
    ] {
        let _id = create_jit_session(&mut conn, user_id, asset_id, "ssh", status).await;
    }

    let token = app
        .generate_test_token(&user_uuid.to_string(), &user_name, false, false)
        .await;

    let response = app
        .server
        .get("/sessions/my-requests")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_status(&response, 200);
    let body = response.text();

    assert!(body.contains("Pending"), "should show Pending");
    assert!(body.contains("Approved"), "should show Approved");
    assert!(body.contains("Connected"), "should show Connected (active)");
    assert!(
        body.contains("Completed"),
        "should show Completed (disconnected)"
    );
    assert!(body.contains("Terminated"), "should show Terminated");
}

#[tokio::test]
async fn test_my_requests_excludes_direct_connections() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let user_name = unique_name("jit_mr_excl");
    let user_id = create_simple_user(&mut conn, &user_name).await;
    let user_uuid = get_user_uuid(&mut conn, user_id).await;

    let admin_name = unique_name("jit_mr_excl_adm");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;

    let asset_name = unique_name("jit_mr_excl_ast");
    let asset_id = create_simple_ssh_asset(&mut conn, &asset_name, admin_id).await;

    create_test_session(&mut conn, user_id, asset_id, "ssh", "disconnected").await;

    let token = app
        .generate_test_token(&user_uuid.to_string(), &user_name, false, false)
        .await;

    let response = app
        .server
        .get("/sessions/my-requests")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_status(&response, 200);
    let body = response.text();
    assert!(
        !body.contains(&asset_name),
        "my-requests should NOT show direct connections (sessions without justification)"
    );
}

#[tokio::test]
async fn test_my_requests_shows_jit_but_not_direct() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let user_name = unique_name("jit_mr_mix");
    let user_id = create_simple_user(&mut conn, &user_name).await;
    let user_uuid = get_user_uuid(&mut conn, user_id).await;

    let admin_name = unique_name("jit_mr_mix_adm");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;

    let jit_asset_name = unique_name("jit_mr_mix_jit");
    let jit_asset_id = create_simple_ssh_asset(&mut conn, &jit_asset_name, admin_id).await;
    create_jit_session(&mut conn, user_id, jit_asset_id, "ssh", "pending").await;

    let direct_asset_name = unique_name("jit_mr_mix_dir");
    let direct_asset_id = create_simple_ssh_asset(&mut conn, &direct_asset_name, admin_id).await;
    create_test_session(&mut conn, user_id, direct_asset_id, "ssh", "disconnected").await;

    let token = app
        .generate_test_token(&user_uuid.to_string(), &user_name, false, false)
        .await;

    let response = app
        .server
        .get("/sessions/my-requests")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_status(&response, 200);
    let body = response.text();
    assert!(
        body.contains(&jit_asset_name),
        "my-requests should show JIT access requests"
    );
    assert!(
        !body.contains(&direct_asset_name),
        "my-requests should NOT show direct connections without justification"
    );
}

#[tokio::test]
async fn test_cancel_own_pending_request() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let user_name = unique_name("jit_cancel_user");
    let user_id = create_simple_user(&mut conn, &user_name).await;
    let user_uuid = get_user_uuid(&mut conn, user_id).await;

    let admin_name = unique_name("jit_cancel_admin");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;

    let asset_name = unique_name("jit_asset_cancel");
    let asset_id = create_simple_ssh_asset(&mut conn, &asset_name, admin_id).await;
    let session_uuid = create_approval_request(&mut conn, user_id, asset_id).await;

    let token = app
        .generate_test_token(&user_uuid.to_string(), &user_name, false, false)
        .await;
    let csrf_token = app.generate_csrf_token();

    let response = app
        .server
        .post(&format!("/sessions/my-requests/{}/cancel", session_uuid))
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", token, csrf_token),
        )
        .form(&[("csrf_token", csrf_token.as_str())])
        .await;

    let status = response.status_code().as_u16();
    assert!(
        status == 302 || status == 303,
        "cancel should redirect, got {}",
        status
    );

    let new_status: String = unwrap_ok!(
        proxy_sessions::table
            .filter(proxy_sessions::uuid.eq(session_uuid))
            .select(proxy_sessions::status)
            .first(&mut conn)
            .await
    );
    assert_eq!(new_status, "cancelled");
}

#[tokio::test]
async fn test_sidebar_shows_my_requests_link() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let username = unique_name("jit_sidebar_mr");
    let user_id = create_simple_user(&mut conn, &username).await;
    let user_uuid = get_user_uuid(&mut conn, user_id).await;

    let token = app
        .generate_test_token(&user_uuid.to_string(), &username, false, false)
        .await;

    let response = app
        .server
        .get("/")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_status(&response, 200);
    let body = response.text();
    assert!(body.contains("My Requests"));
    assert!(body.contains("/sessions/my-requests"));
}

#[tokio::test]
async fn test_sidebar_shows_approval_badge_for_admin() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let admin_name = unique_name("jit_sidebar_admin");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;

    let user_name = unique_name("jit_sidebar_requester");
    let user_id = create_simple_user(&mut conn, &user_name).await;

    let asset_name = unique_name("jit_sidebar_asset");
    let asset_id = create_simple_ssh_asset(&mut conn, &asset_name, admin_id).await;
    create_approval_request(&mut conn, user_id, asset_id).await;

    // Same aggregate as `apply_sidebar_rbac` (shared DB may already have other pending rows).
    let expected_pending: i64 = unwrap_ok!(
        proxy_sessions::table
            .filter(proxy_sessions::status.eq("pending"))
            .count()
            .get_result(&mut conn)
            .await
    );
    assert!(
        expected_pending >= 1,
        "fixture should contribute at least one pending session"
    );

    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_name, true, true)
        .await;

    let response = app
        .server
        .get("/")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_status(&response, 200);
    let body = response.text();
    assert!(body.contains("Approvals"));

    // Pin the lookup on the stable approval-badge id so adding a
    // sibling sidebar badge (e.g. IACS) cannot shadow this assertion
    // by being hit first by a generic `bg-vauban-600` match.
    let badge_id_anchor = r#"id="sidebar-approval-badge""#;
    let id_start = body
        .find(badge_id_anchor)
        .expect("approval badge id in admin sidebar");
    let rel = &body[id_start..];
    let end_rel = rel.find("</span>").expect("badge span closes");
    let chunk = &rel[..end_rel];
    let open = chunk.rfind('>').expect("opening span tag closes with >");
    let badge_text = chunk[open + 1..].trim();
    assert_eq!(
        badge_text,
        expected_pending.to_string(),
        "sidebar badge should match pending session count in DB"
    );
}

#[tokio::test]
async fn test_approve_with_duration_override_updates_max_session_duration() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let admin_name = unique_name("jit_adm_dur_ovr");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;

    let user_name = unique_name("jit_usr_dur_ovr");
    let user_id = create_simple_user(&mut conn, &user_name).await;

    let asset_name = unique_name("jit_ast_dur_ovr");
    let asset_id = create_simple_ssh_asset(&mut conn, &asset_name, admin_id).await;
    setup_approval_rule(&mut conn, user_id, asset_id).await;
    let session_uuid =
        create_approval_request_with_duration(&mut conn, user_id, asset_id, Some(3600)).await;

    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_name, true, true)
        .await;
    let csrf_token = app.generate_csrf_token();

    let response = app
        .server
        .post(&format!("/sessions/approvals/{}/approve", session_uuid))
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", token, csrf_token),
        )
        .form(&[
            ("csrf_token", csrf_token.as_str()),
            ("duration_value", "2"),
            ("duration_unit", "hours"),
        ])
        .await;

    let status = response.status_code().as_u16();
    assert!(
        status == 302 || status == 303,
        "approve with override should redirect, got {}",
        status
    );

    let db_duration: Option<i32> = unwrap_ok!(
        proxy_sessions::table
            .filter(proxy_sessions::uuid.eq(session_uuid))
            .select(proxy_sessions::max_session_duration)
            .first(&mut conn)
            .await
    );
    assert_eq!(
        db_duration,
        Some(7200),
        "max_session_duration should be overridden to 7200"
    );
}

#[tokio::test]
async fn test_approve_without_duration_keeps_default() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let admin_name = unique_name("jit_adm_dur_keep");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;

    let user_name = unique_name("jit_usr_dur_keep");
    let user_id = create_simple_user(&mut conn, &user_name).await;

    let asset_name = unique_name("jit_ast_dur_keep");
    let asset_id = create_simple_ssh_asset(&mut conn, &asset_name, admin_id).await;
    setup_approval_rule(&mut conn, user_id, asset_id).await;
    let session_uuid =
        create_approval_request_with_duration(&mut conn, user_id, asset_id, Some(3600)).await;

    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_name, true, true)
        .await;
    let csrf_token = app.generate_csrf_token();

    let response = app
        .server
        .post(&format!("/sessions/approvals/{}/approve", session_uuid))
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", token, csrf_token),
        )
        .form(&[("csrf_token", csrf_token.as_str())])
        .await;

    let status = response.status_code().as_u16();
    assert!(
        status == 302 || status == 303,
        "approve without override should redirect, got {}",
        status
    );

    let db_duration: Option<i32> = unwrap_ok!(
        proxy_sessions::table
            .filter(proxy_sessions::uuid.eq(session_uuid))
            .select(proxy_sessions::max_session_duration)
            .first(&mut conn)
            .await
    );
    assert_eq!(
        db_duration,
        Some(3600),
        "max_session_duration should remain unchanged at 3600"
    );
}

#[tokio::test]
async fn test_approve_with_invalid_duration_rejected() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let admin_name = unique_name("jit_adm_dur_inv");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;

    let user_name = unique_name("jit_usr_dur_inv");
    let user_id = create_simple_user(&mut conn, &user_name).await;

    let asset_name = unique_name("jit_ast_dur_inv");
    let asset_id = create_simple_ssh_asset(&mut conn, &asset_name, admin_id).await;
    setup_approval_rule(&mut conn, user_id, asset_id).await;
    let session_uuid =
        create_approval_request_with_duration(&mut conn, user_id, asset_id, Some(3600)).await;

    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_name, true, true)
        .await;
    let csrf_token = app.generate_csrf_token();

    let response = app
        .server
        .post(&format!("/sessions/approvals/{}/approve", session_uuid))
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", token, csrf_token),
        )
        .form(&[
            ("csrf_token", csrf_token.as_str()),
            ("duration_value", "0"),
            ("duration_unit", "minutes"),
        ])
        .await;

    let status = response.status_code().as_u16();
    assert!(
        status == 302 || status == 303,
        "invalid duration should redirect with flash error, got {}",
        status
    );

    let db_status: String = unwrap_ok!(
        proxy_sessions::table
            .filter(proxy_sessions::uuid.eq(session_uuid))
            .select(proxy_sessions::status)
            .first(&mut conn)
            .await
    );
    assert_eq!(
        db_status, "pending",
        "session should remain pending after invalid duration"
    );
}

#[tokio::test]
async fn test_approval_detail_shows_duration() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let admin_name = unique_name("jit_adm_dur_det");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;

    let user_name = unique_name("jit_usr_dur_det");
    let user_id = create_simple_user(&mut conn, &user_name).await;

    let asset_name = unique_name("jit_ast_dur_det");
    let asset_id = create_simple_ssh_asset(&mut conn, &asset_name, admin_id).await;
    let _session_uuid =
        create_approval_request_with_duration(&mut conn, user_id, asset_id, Some(7200)).await;

    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_name, true, true)
        .await;

    let response = app
        .server
        .get(&format!("/sessions/approvals/{}", _session_uuid))
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_status(&response, 200);
    let body = response.text();
    assert!(
        body.contains("Session Duration"),
        "detail page should show Session Duration label"
    );
    assert!(
        body.contains("2h"),
        "detail page should show '2h' for 7200s duration"
    );
}

#[tokio::test]
async fn test_approval_list_shows_duration_field_for_pending() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let admin_name = unique_name("jit_adm_dur_fld");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;

    let user_name = unique_name("jit_usr_dur_fld");
    let user_id = create_simple_user(&mut conn, &user_name).await;

    let asset_name = unique_name("jit_ast_dur_fld");
    let asset_id = create_simple_ssh_asset(&mut conn, &asset_name, admin_id).await;
    let _session_uuid =
        create_approval_request_with_duration(&mut conn, user_id, asset_id, Some(3600)).await;

    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_name, true, true)
        .await;

    let response = app
        .server
        .get("/sessions/approvals")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_status(&response, 200);
    let body = response.text();
    assert!(
        body.contains("duration_value"),
        "approval list should contain duration_value input for pending requests"
    );
    assert!(
        body.contains("duration_unit"),
        "approval list should contain duration_unit select for pending requests"
    );
}

// =============================================================================
// Approval form deserialization tests (empty duration_value bugfix)
// =============================================================================

/// Submitting the approve form with an empty duration_value (HTML sends "")
/// must succeed and keep the original max_session_duration from the access rule.
/// This was the 422 bug on staging.
#[tokio::test]
async fn test_approve_with_empty_duration_value_succeeds() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let admin_name = unique_name("jit_adm_empty_dur");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;

    let user_name = unique_name("jit_usr_empty_dur");
    let user_id = create_simple_user(&mut conn, &user_name).await;

    let asset_name = unique_name("jit_ast_empty_dur");
    let asset_id = create_simple_ssh_asset(&mut conn, &asset_name, admin_id).await;
    setup_approval_rule(&mut conn, user_id, asset_id).await;
    let session_uuid =
        create_approval_request_with_duration(&mut conn, user_id, asset_id, Some(900)).await;

    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_name, true, true)
        .await;
    let csrf_token = app.generate_csrf_token();

    let response = app
        .server
        .post(&format!("/sessions/approvals/{}/approve", session_uuid))
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", token, csrf_token),
        )
        .form(&[
            ("csrf_token", csrf_token.as_str()),
            ("duration_value", ""),
            ("duration_unit", "minutes"),
        ])
        .await;

    let status = response.status_code().as_u16();
    assert!(
        status == 302 || status == 303,
        "approve with empty duration_value should redirect (not 422), got {}",
        status
    );

    let (db_status, db_duration): (String, Option<i32>) = unwrap_ok!(
        proxy_sessions::table
            .filter(proxy_sessions::uuid.eq(session_uuid))
            .select((proxy_sessions::status, proxy_sessions::max_session_duration))
            .first(&mut conn)
            .await
    );
    assert_eq!(db_status, "approved");
    assert_eq!(
        db_duration,
        Some(900),
        "original duration should be preserved when no override provided"
    );
}

/// Submitting the approve form with only csrf_token (no duration fields at all)
/// must succeed. This covers the case where JS is disabled or the fields are
/// absent from the DOM.
#[tokio::test]
async fn test_approve_with_no_duration_fields_succeeds() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let admin_name = unique_name("jit_adm_no_dur_f");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;

    let user_name = unique_name("jit_usr_no_dur_f");
    let user_id = create_simple_user(&mut conn, &user_name).await;

    let asset_name = unique_name("jit_ast_no_dur_f");
    let asset_id = create_simple_ssh_asset(&mut conn, &asset_name, admin_id).await;
    setup_approval_rule(&mut conn, user_id, asset_id).await;
    let session_uuid =
        create_approval_request_with_duration(&mut conn, user_id, asset_id, Some(1800)).await;

    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_name, true, true)
        .await;
    let csrf_token = app.generate_csrf_token();

    let response = app
        .server
        .post(&format!("/sessions/approvals/{}/approve", session_uuid))
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", token, csrf_token),
        )
        .form(&[("csrf_token", csrf_token.as_str())])
        .await;

    let status = response.status_code().as_u16();
    assert!(
        status == 302 || status == 303,
        "approve with no duration fields should redirect, got {}",
        status
    );

    let db_status: String = unwrap_ok!(
        proxy_sessions::table
            .filter(proxy_sessions::uuid.eq(session_uuid))
            .select(proxy_sessions::status)
            .first(&mut conn)
            .await
    );
    assert_eq!(db_status, "approved");
}

/// Submitting the approve form for a request without max_session_duration
/// (unlimited) and an empty duration_value must succeed.
#[tokio::test]
async fn test_approve_unlimited_with_empty_duration_value_succeeds() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let admin_name = unique_name("jit_adm_unlim_empty");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;

    let user_name = unique_name("jit_usr_unlim_empty");
    let user_id = create_simple_user(&mut conn, &user_name).await;

    let asset_name = unique_name("jit_ast_unlim_empty");
    let asset_id = create_simple_ssh_asset(&mut conn, &asset_name, admin_id).await;
    setup_approval_rule(&mut conn, user_id, asset_id).await;
    let session_uuid =
        create_approval_request_with_duration(&mut conn, user_id, asset_id, None).await;

    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_name, true, true)
        .await;
    let csrf_token = app.generate_csrf_token();

    let response = app
        .server
        .post(&format!("/sessions/approvals/{}/approve", session_uuid))
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", token, csrf_token),
        )
        .form(&[
            ("csrf_token", csrf_token.as_str()),
            ("duration_value", ""),
            ("duration_unit", "hours"),
        ])
        .await;

    let status = response.status_code().as_u16();
    assert!(
        status == 302 || status == 303,
        "approve unlimited with empty duration should redirect, got {}",
        status
    );

    let (db_status, db_duration): (String, Option<i32>) = unwrap_ok!(
        proxy_sessions::table
            .filter(proxy_sessions::uuid.eq(session_uuid))
            .select((proxy_sessions::status, proxy_sessions::max_session_duration))
            .first(&mut conn)
            .await
    );
    assert_eq!(db_status, "approved");
    assert_eq!(db_duration, None, "unlimited duration should remain NULL");
}

/// The approval list template must render `value="..."` (not just placeholder)
/// for the duration field when the request has a max_session_duration.
#[tokio::test]
async fn test_approval_list_prefills_duration_value() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let admin_name = unique_name("jit_adm_prefill");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;

    let user_name = unique_name("jit_usr_prefill");
    let user_id = create_simple_user(&mut conn, &user_name).await;

    let asset_name = unique_name("jit_ast_prefill");
    let asset_id = create_simple_ssh_asset(&mut conn, &asset_name, admin_id).await;
    create_approval_request_with_duration(&mut conn, user_id, asset_id, Some(1800)).await;

    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_name, true, true)
        .await;

    let response = app
        .server
        .get("/sessions/approvals")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_status(&response, 200);
    let body = response.text();
    assert!(
        body.contains(r#"value="30""#),
        "approval list should pre-fill duration_value with value=\"30\" (30 min for 1800s)"
    );
    assert!(
        !body.contains(r#"placeholder="30""#),
        "approval list must NOT use placeholder for duration_value"
    );
}

/// The approval detail template must render `value="..."` for the duration field.
#[tokio::test]
async fn test_approval_detail_prefills_duration_value() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let admin_name = unique_name("jit_adm_det_pref");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;

    let user_name = unique_name("jit_usr_det_pref");
    let user_id = create_simple_user(&mut conn, &user_name).await;

    let asset_name = unique_name("jit_ast_det_pref");
    let asset_id = create_simple_ssh_asset(&mut conn, &asset_name, admin_id).await;
    let session_uuid =
        create_approval_request_with_duration(&mut conn, user_id, asset_id, Some(7200)).await;

    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_name, true, true)
        .await;

    let response = app
        .server
        .get(&format!("/sessions/approvals/{}", session_uuid))
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_status(&response, 200);
    let body = response.text();
    assert!(
        body.contains(r#"value="2""#),
        "approval detail should pre-fill duration_value with value=\"2\" (2 hrs for 7200s)"
    );
}

/// Submitting the approve form with a non-numeric duration_value like "abc"
/// must return a 422 (form deserialization failure).
#[tokio::test]
async fn test_approve_with_non_numeric_duration_returns_422() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let admin_name = unique_name("jit_adm_nan_dur");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;

    let user_name = unique_name("jit_usr_nan_dur");
    let user_id = create_simple_user(&mut conn, &user_name).await;

    let asset_name = unique_name("jit_ast_nan_dur");
    let asset_id = create_simple_ssh_asset(&mut conn, &asset_name, admin_id).await;
    setup_approval_rule(&mut conn, user_id, asset_id).await;
    let session_uuid =
        create_approval_request_with_duration(&mut conn, user_id, asset_id, Some(900)).await;

    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_name, true, true)
        .await;
    let csrf_token = app.generate_csrf_token();

    let response = app
        .server
        .post(&format!("/sessions/approvals/{}/approve", session_uuid))
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", token, csrf_token),
        )
        .form(&[
            ("csrf_token", csrf_token.as_str()),
            ("duration_value", "abc"),
            ("duration_unit", "minutes"),
        ])
        .await;

    let status = response.status_code().as_u16();
    assert_eq!(
        status, 422,
        "non-numeric duration_value should return 422, got {}",
        status
    );

    let db_status: String = unwrap_ok!(
        proxy_sessions::table
            .filter(proxy_sessions::uuid.eq(session_uuid))
            .select(proxy_sessions::status)
            .first(&mut conn)
            .await
    );
    assert_eq!(
        db_status, "pending",
        "session should remain pending after deserialization failure"
    );
}

// =============================================================================
// Approval expiration & consumption tests (bugfix validation)
// =============================================================================

/// Approving a session with max_session_duration must set expires_at on the
/// approved row itself, bounding the approval validity window.
#[tokio::test]
async fn test_approve_sets_expires_at_on_approved_session() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let admin_name = unique_name("jit_adm_exp_set");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;

    let user_name = unique_name("jit_usr_exp_set");
    let user_id = create_simple_user(&mut conn, &user_name).await;

    let asset_name = unique_name("jit_ast_exp_set");
    let asset_id = create_simple_ssh_asset(&mut conn, &asset_name, admin_id).await;
    setup_approval_rule(&mut conn, user_id, asset_id).await;
    let session_uuid =
        create_approval_request_with_duration(&mut conn, user_id, asset_id, Some(900)).await;

    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_name, true, true)
        .await;
    let csrf_token = app.generate_csrf_token();

    let _response = app
        .server
        .post(&format!("/sessions/approvals/{}/approve", session_uuid))
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", token, csrf_token),
        )
        .form(&[("csrf_token", csrf_token.as_str())])
        .await;

    let (db_status, db_expires_at): (String, Option<chrono::DateTime<chrono::Utc>>) = unwrap_ok!(
        proxy_sessions::table
            .filter(proxy_sessions::uuid.eq(session_uuid))
            .select((proxy_sessions::status, proxy_sessions::expires_at))
            .first(&mut conn)
            .await
    );

    assert_eq!(db_status, "approved");
    assert!(
        db_expires_at.is_some(),
        "expires_at must be set on approved session with max_session_duration"
    );

    let expires = db_expires_at.unwrap();
    let now = chrono::Utc::now();
    let diff = (expires - now).num_seconds();
    assert!(
        diff > 0 && diff <= 900,
        "expires_at should be within 900s from now, got {} seconds",
        diff
    );
}

/// Approving a session with admin duration override must use the override
/// to compute expires_at (not the original max_session_duration).
#[tokio::test]
async fn test_approve_with_override_sets_correct_expires_at() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let admin_name = unique_name("jit_adm_ovr_exp");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;

    let user_name = unique_name("jit_usr_ovr_exp");
    let user_id = create_simple_user(&mut conn, &user_name).await;

    let asset_name = unique_name("jit_ast_ovr_exp");
    let asset_id = create_simple_ssh_asset(&mut conn, &asset_name, admin_id).await;
    setup_approval_rule(&mut conn, user_id, asset_id).await;
    let session_uuid =
        create_approval_request_with_duration(&mut conn, user_id, asset_id, Some(900)).await;

    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_name, true, true)
        .await;
    let csrf_token = app.generate_csrf_token();

    let _response = app
        .server
        .post(&format!("/sessions/approvals/{}/approve", session_uuid))
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", token, csrf_token),
        )
        .form(&[
            ("csrf_token", csrf_token.as_str()),
            ("duration_value", "30"),
            ("duration_unit", "minutes"),
        ])
        .await;

    let (db_duration, db_expires_at): (Option<i32>, Option<chrono::DateTime<chrono::Utc>>) = unwrap_ok!(
        proxy_sessions::table
            .filter(proxy_sessions::uuid.eq(session_uuid))
            .select((
                proxy_sessions::max_session_duration,
                proxy_sessions::expires_at
            ))
            .first(&mut conn)
            .await
    );

    assert_eq!(db_duration, Some(1800), "duration should be 30 min = 1800s");
    assert!(db_expires_at.is_some(), "expires_at must be set");

    let diff = (db_expires_at.unwrap() - chrono::Utc::now()).num_seconds();
    assert!(
        diff > 0 && diff <= 1800,
        "expires_at should be within 1800s, got {}",
        diff
    );
}

/// Approving a session WITHOUT max_session_duration should leave expires_at
/// as NULL (unlimited approval validity).
#[tokio::test]
async fn test_approve_without_duration_leaves_expires_at_null() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let admin_name = unique_name("jit_adm_nodur_exp");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;

    let user_name = unique_name("jit_usr_nodur_exp");
    let user_id = create_simple_user(&mut conn, &user_name).await;

    let asset_name = unique_name("jit_ast_nodur_exp");
    let asset_id = create_simple_ssh_asset(&mut conn, &asset_name, admin_id).await;
    let session_uuid =
        create_approval_request_with_duration(&mut conn, user_id, asset_id, None).await;

    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_name, true, true)
        .await;
    let csrf_token = app.generate_csrf_token();

    let _response = app
        .server
        .post(&format!("/sessions/approvals/{}/approve", session_uuid))
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", token, csrf_token),
        )
        .form(&[("csrf_token", csrf_token.as_str())])
        .await;

    let db_expires_at: Option<chrono::DateTime<chrono::Utc>> = unwrap_ok!(
        proxy_sessions::table
            .filter(proxy_sessions::uuid.eq(session_uuid))
            .select(proxy_sessions::expires_at)
            .first(&mut conn)
            .await
    );

    assert!(
        db_expires_at.is_none(),
        "expires_at should remain NULL for sessions without max_session_duration"
    );
}

/// An expired approved session must not be found when querying for valid
/// approvals. This tests the DB-level filtering that SSH/RDP handlers use.
#[tokio::test]
async fn test_expired_approved_session_not_found_by_status_query() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let user_name = unique_name("jit_usr_exp_nf");
    let user_id = create_simple_user(&mut conn, &user_name).await;

    let admin_name = unique_name("jit_adm_exp_nf");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;

    let asset_name = unique_name("jit_ast_exp_nf");
    let asset_id = create_simple_ssh_asset(&mut conn, &asset_name, admin_id).await;

    let _expired_uuid = create_expired_approved_session(&mut conn, user_id, asset_id).await;

    // Query like SSH/RDP handlers do: approved + not expired
    let now = chrono::Utc::now();
    let found: Option<Uuid> = proxy_sessions::table
        .filter(proxy_sessions::user_id.eq(user_id))
        .filter(proxy_sessions::asset_id.eq(asset_id))
        .filter(proxy_sessions::status.eq("approved"))
        .filter(
            proxy_sessions::expires_at
                .is_null()
                .or(proxy_sessions::expires_at.gt(now)),
        )
        .select(proxy_sessions::uuid)
        .first(&mut conn)
        .await
        .ok();

    assert!(
        found.is_none(),
        "expired approved session must NOT be returned by the handler query"
    );
}

/// A valid (non-expired) approved session must be found by the handler query.
#[tokio::test]
async fn test_valid_approved_session_found_by_status_query() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let user_name = unique_name("jit_usr_val_f");
    let user_id = create_simple_user(&mut conn, &user_name).await;

    let admin_name = unique_name("jit_adm_val_f");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;

    let asset_name = unique_name("jit_ast_val_f");
    let asset_id = create_simple_ssh_asset(&mut conn, &asset_name, admin_id).await;

    let approved_uuid = create_approved_session(&mut conn, user_id, asset_id, Some(900)).await;

    let now = chrono::Utc::now();
    let found: Option<Uuid> = proxy_sessions::table
        .filter(proxy_sessions::user_id.eq(user_id))
        .filter(proxy_sessions::asset_id.eq(asset_id))
        .filter(proxy_sessions::status.eq("approved"))
        .filter(
            proxy_sessions::expires_at
                .is_null()
                .or(proxy_sessions::expires_at.gt(now)),
        )
        .select(proxy_sessions::uuid)
        .first(&mut conn)
        .await
        .ok();

    assert_eq!(
        found,
        Some(approved_uuid),
        "valid approved session should be found"
    );
}

/// After a connection uses an approved session, the approval must remain
/// "approved" so that the user can reconnect within the expiry window.
#[tokio::test]
async fn test_approved_session_survives_connection() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let user_name = unique_name("jit_usr_survive");
    let user_id = create_simple_user(&mut conn, &user_name).await;

    let admin_name = unique_name("jit_adm_survive");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;

    let asset_name = unique_name("jit_ast_survive");
    let asset_id = create_simple_ssh_asset(&mut conn, &asset_name, admin_id).await;

    let approved_uuid = create_approved_session(&mut conn, user_id, asset_id, Some(900)).await;

    // Simulate what the SSH/RDP handler now does: look up approval (no consume)
    let now = chrono::Utc::now();
    let found_before: Option<Uuid> = proxy_sessions::table
        .filter(proxy_sessions::user_id.eq(user_id))
        .filter(proxy_sessions::asset_id.eq(asset_id))
        .filter(proxy_sessions::status.eq("approved"))
        .filter(
            proxy_sessions::expires_at
                .is_null()
                .or(proxy_sessions::expires_at.gt(now)),
        )
        .select(proxy_sessions::uuid)
        .first(&mut conn)
        .await
        .ok();

    assert_eq!(
        found_before,
        Some(approved_uuid),
        "approved session should be found before connection"
    );

    // Simulate creating a connecting session (what the handler does)
    let connecting_uuid = Uuid::new_v4();
    let ip: ipnetwork::IpNetwork = "127.0.0.1".parse().unwrap();
    unwrap_ok!(
        diesel::insert_into(proxy_sessions::table)
            .values((
                proxy_sessions::uuid.eq(connecting_uuid),
                proxy_sessions::user_id.eq(user_id),
                proxy_sessions::asset_id.eq(asset_id),
                proxy_sessions::credential_id.eq("cred-123"),
                proxy_sessions::credential_username.eq("testuser"),
                proxy_sessions::session_type.eq("ssh"),
                proxy_sessions::status.eq("connecting"),
                proxy_sessions::client_ip.eq(ip),
                proxy_sessions::is_recorded.eq(false),
                proxy_sessions::metadata.eq(serde_json::json!({})),
            ))
            .execute(&mut conn)
            .await
    );

    // The approval must still be found after creating a connecting session
    let found_after: Option<Uuid> = proxy_sessions::table
        .filter(proxy_sessions::user_id.eq(user_id))
        .filter(proxy_sessions::asset_id.eq(asset_id))
        .filter(proxy_sessions::status.eq("approved"))
        .filter(
            proxy_sessions::expires_at
                .is_null()
                .or(proxy_sessions::expires_at.gt(now)),
        )
        .select(proxy_sessions::uuid)
        .first(&mut conn)
        .await
        .ok();

    assert_eq!(
        found_after,
        Some(approved_uuid),
        "approved session must survive after connection -- reconnection is allowed"
    );

    // Verify original approval status is unchanged
    let db_status: String = unwrap_ok!(
        proxy_sessions::table
            .filter(proxy_sessions::uuid.eq(approved_uuid))
            .select(proxy_sessions::status)
            .first(&mut conn)
            .await
    );
    assert_eq!(db_status, "approved");
}

/// An approved session must be reusable for multiple connections within the
/// expiry window. Simulates: connect -> disconnect -> reconnect.
#[tokio::test]
async fn test_approved_session_reusable_within_expiry() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let user_name = unique_name("jit_usr_reuse");
    let user_id = create_simple_user(&mut conn, &user_name).await;

    let admin_name = unique_name("jit_adm_reuse");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;

    let asset_name = unique_name("jit_ast_reuse");
    let asset_id = create_simple_ssh_asset(&mut conn, &asset_name, admin_id).await;

    let approved_uuid = create_approved_session(&mut conn, user_id, asset_id, Some(900)).await;

    let now = chrono::Utc::now();
    let ip: ipnetwork::IpNetwork = "127.0.0.1".parse().unwrap();

    // --- Connection 1 ---
    let conn1_uuid = Uuid::new_v4();
    unwrap_ok!(
        diesel::insert_into(proxy_sessions::table)
            .values((
                proxy_sessions::uuid.eq(conn1_uuid),
                proxy_sessions::user_id.eq(user_id),
                proxy_sessions::asset_id.eq(asset_id),
                proxy_sessions::credential_id.eq("cred-123"),
                proxy_sessions::credential_username.eq("testuser"),
                proxy_sessions::session_type.eq("ssh"),
                proxy_sessions::status.eq("connecting"),
                proxy_sessions::client_ip.eq(ip),
                proxy_sessions::is_recorded.eq(false),
                proxy_sessions::metadata.eq(serde_json::json!({})),
            ))
            .execute(&mut conn)
            .await
    );

    // Activate then disconnect connection 1
    unwrap_ok!(
        diesel::update(proxy_sessions::table.filter(proxy_sessions::uuid.eq(conn1_uuid)),)
            .set((
                proxy_sessions::status.eq("active"),
                proxy_sessions::connected_at.eq(now),
            ))
            .execute(&mut conn)
            .await
    );
    unwrap_ok!(
        diesel::update(proxy_sessions::table.filter(proxy_sessions::uuid.eq(conn1_uuid)),)
            .set((
                proxy_sessions::status.eq("disconnected"),
                proxy_sessions::disconnected_at.eq(now),
            ))
            .execute(&mut conn)
            .await
    );

    // --- Connection 2 (reconnection) ---
    let found: Option<Uuid> = proxy_sessions::table
        .filter(proxy_sessions::user_id.eq(user_id))
        .filter(proxy_sessions::asset_id.eq(asset_id))
        .filter(proxy_sessions::status.eq("approved"))
        .filter(
            proxy_sessions::expires_at
                .is_null()
                .or(proxy_sessions::expires_at.gt(now)),
        )
        .select(proxy_sessions::uuid)
        .first(&mut conn)
        .await
        .ok();

    assert_eq!(
        found,
        Some(approved_uuid),
        "approval must still be available for reconnection after disconnect"
    );
}

/// Reconnection must fail when the approved session has expired.
#[tokio::test]
async fn test_reconnection_fails_after_expiry() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let user_name = unique_name("jit_usr_exp_recon");
    let user_id = create_simple_user(&mut conn, &user_name).await;

    let admin_name = unique_name("jit_adm_exp_recon");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;

    let asset_name = unique_name("jit_ast_exp_recon");
    let asset_id = create_simple_ssh_asset(&mut conn, &asset_name, admin_id).await;

    // Create an already-expired approved session
    let _expired_uuid = create_expired_approved_session(&mut conn, user_id, asset_id).await;

    let now = chrono::Utc::now();
    let found: Option<Uuid> = proxy_sessions::table
        .filter(proxy_sessions::user_id.eq(user_id))
        .filter(proxy_sessions::asset_id.eq(asset_id))
        .filter(proxy_sessions::status.eq("approved"))
        .filter(
            proxy_sessions::expires_at
                .is_null()
                .or(proxy_sessions::expires_at.gt(now)),
        )
        .select(proxy_sessions::uuid)
        .first(&mut conn)
        .await
        .ok();

    assert!(
        found.is_none(),
        "expired approval must NOT be found -- reconnection denied"
    );
}

/// Reconnection must also work for RDP assets, not just SSH.
#[tokio::test]
async fn test_reconnection_with_rdp_asset() {
    use crate::fixtures::create_simple_rdp_asset;

    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let user_name = unique_name("jit_usr_rdp_recon");
    let user_id = create_simple_user(&mut conn, &user_name).await;

    let admin_name = unique_name("jit_adm_rdp_recon");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;

    let asset_name = unique_name("jit_ast_rdp_recon");
    let asset_id = create_simple_rdp_asset(&mut conn, &asset_name, admin_id).await;

    let approved_uuid = create_approved_session(&mut conn, user_id, asset_id, Some(900)).await;

    let now = chrono::Utc::now();
    let ip: ipnetwork::IpNetwork = "127.0.0.1".parse().unwrap();

    // Simulate first RDP connection + disconnect
    let conn1_uuid = Uuid::new_v4();
    unwrap_ok!(
        diesel::insert_into(proxy_sessions::table)
            .values((
                proxy_sessions::uuid.eq(conn1_uuid),
                proxy_sessions::user_id.eq(user_id),
                proxy_sessions::asset_id.eq(asset_id),
                proxy_sessions::credential_id.eq("cred-123"),
                proxy_sessions::credential_username.eq("Administrator"),
                proxy_sessions::session_type.eq("rdp"),
                proxy_sessions::status.eq("disconnected"),
                proxy_sessions::client_ip.eq(ip),
                proxy_sessions::connected_at.eq(now),
                proxy_sessions::disconnected_at.eq(now),
                proxy_sessions::is_recorded.eq(false),
                proxy_sessions::metadata.eq(serde_json::json!({})),
            ))
            .execute(&mut conn)
            .await
    );

    // Approval must still be available for RDP reconnection
    let found: Option<Uuid> = proxy_sessions::table
        .filter(proxy_sessions::user_id.eq(user_id))
        .filter(proxy_sessions::asset_id.eq(asset_id))
        .filter(proxy_sessions::status.eq("approved"))
        .filter(
            proxy_sessions::expires_at
                .is_null()
                .or(proxy_sessions::expires_at.gt(now)),
        )
        .select(proxy_sessions::uuid)
        .first(&mut conn)
        .await
        .ok();

    assert_eq!(
        found,
        Some(approved_uuid),
        "RDP approval must survive connection for reconnection"
    );
}

// =============================================================================
// Security tests: isolation and concurrency
// =============================================================================

/// User B must NOT be able to find User A's approved session.
#[tokio::test]
async fn test_approval_not_shared_between_users() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let user_a_name = unique_name("jit_usr_iso_a");
    let user_a_id = create_simple_user(&mut conn, &user_a_name).await;

    let user_b_name = unique_name("jit_usr_iso_b");
    let user_b_id = create_simple_user(&mut conn, &user_b_name).await;

    let admin_name = unique_name("jit_adm_iso");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;

    let asset_name = unique_name("jit_ast_iso");
    let asset_id = create_simple_ssh_asset(&mut conn, &asset_name, admin_id).await;

    // Only User A has an approval
    let _approved_uuid = create_approved_session(&mut conn, user_a_id, asset_id, Some(900)).await;

    // User B queries for approved sessions on the same asset
    let now = chrono::Utc::now();
    let found_by_b: Option<Uuid> = proxy_sessions::table
        .filter(proxy_sessions::user_id.eq(user_b_id))
        .filter(proxy_sessions::asset_id.eq(asset_id))
        .filter(proxy_sessions::status.eq("approved"))
        .filter(
            proxy_sessions::expires_at
                .is_null()
                .or(proxy_sessions::expires_at.gt(now)),
        )
        .select(proxy_sessions::uuid)
        .first(&mut conn)
        .await
        .ok();

    assert!(
        found_by_b.is_none(),
        "User B must NOT see User A's approval"
    );
}

/// An approval for Asset A must NOT grant access to Asset B.
#[tokio::test]
async fn test_approval_not_shared_between_assets() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let user_name = unique_name("jit_usr_ast_iso");
    let user_id = create_simple_user(&mut conn, &user_name).await;

    let admin_name = unique_name("jit_adm_ast_iso");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;

    let asset_a_name = unique_name("jit_ast_a_iso");
    let asset_a_id = create_simple_ssh_asset(&mut conn, &asset_a_name, admin_id).await;

    let asset_b_name = unique_name("jit_ast_b_iso");
    let asset_b_id = create_simple_ssh_asset(&mut conn, &asset_b_name, admin_id).await;

    // Approval only for Asset A
    let _approved_uuid = create_approved_session(&mut conn, user_id, asset_a_id, Some(900)).await;

    // Query for Asset B
    let now = chrono::Utc::now();
    let found_for_b: Option<Uuid> = proxy_sessions::table
        .filter(proxy_sessions::user_id.eq(user_id))
        .filter(proxy_sessions::asset_id.eq(asset_b_id))
        .filter(proxy_sessions::status.eq("approved"))
        .filter(
            proxy_sessions::expires_at
                .is_null()
                .or(proxy_sessions::expires_at.gt(now)),
        )
        .select(proxy_sessions::uuid)
        .first(&mut conn)
        .await
        .ok();

    assert!(
        found_for_b.is_none(),
        "approval for Asset A must NOT be found when querying Asset B"
    );
}

/// Multiple concurrent connecting sessions can coexist for the same
/// user/asset under a single approval.
#[tokio::test]
async fn test_concurrent_connections_from_single_approval() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let user_name = unique_name("jit_usr_conc");
    let user_id = create_simple_user(&mut conn, &user_name).await;

    let admin_name = unique_name("jit_adm_conc");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;

    let asset_name = unique_name("jit_ast_conc");
    let asset_id = create_simple_ssh_asset(&mut conn, &asset_name, admin_id).await;

    let approved_uuid = create_approved_session(&mut conn, user_id, asset_id, Some(900)).await;

    let ip: ipnetwork::IpNetwork = "127.0.0.1".parse().unwrap();

    // Create two concurrent connecting sessions
    for _ in 0..2 {
        let sess_uuid = Uuid::new_v4();
        unwrap_ok!(
            diesel::insert_into(proxy_sessions::table)
                .values((
                    proxy_sessions::uuid.eq(sess_uuid),
                    proxy_sessions::user_id.eq(user_id),
                    proxy_sessions::asset_id.eq(asset_id),
                    proxy_sessions::credential_id.eq("cred-123"),
                    proxy_sessions::credential_username.eq("testuser"),
                    proxy_sessions::session_type.eq("ssh"),
                    proxy_sessions::status.eq("connecting"),
                    proxy_sessions::client_ip.eq(ip),
                    proxy_sessions::is_recorded.eq(false),
                    proxy_sessions::metadata.eq(serde_json::json!({})),
                ))
                .execute(&mut conn)
                .await
        );
    }

    // Both connecting sessions exist
    let connecting_count: i64 = unwrap_ok!(
        proxy_sessions::table
            .filter(proxy_sessions::user_id.eq(user_id))
            .filter(proxy_sessions::asset_id.eq(asset_id))
            .filter(proxy_sessions::status.eq("connecting"))
            .count()
            .get_result(&mut conn)
            .await
    );
    assert_eq!(
        connecting_count, 2,
        "two concurrent connections should coexist"
    );

    // Approval still valid
    let now = chrono::Utc::now();
    let found: Option<Uuid> = proxy_sessions::table
        .filter(proxy_sessions::user_id.eq(user_id))
        .filter(proxy_sessions::asset_id.eq(asset_id))
        .filter(proxy_sessions::status.eq("approved"))
        .filter(
            proxy_sessions::expires_at
                .is_null()
                .or(proxy_sessions::expires_at.gt(now)),
        )
        .select(proxy_sessions::uuid)
        .first(&mut conn)
        .await
        .ok();

    assert_eq!(
        found,
        Some(approved_uuid),
        "approval must survive concurrent connections"
    );
}

/// Cleanup must expire stale approvals but leave valid ones untouched.
#[tokio::test]
async fn test_expired_approval_not_found_after_cleanup() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let user_name = unique_name("jit_usr_cl_mix");
    let user_id = create_simple_user(&mut conn, &user_name).await;

    let admin_name = unique_name("jit_adm_cl_mix");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;

    let asset_name = unique_name("jit_ast_cl_mix");
    let asset_id = create_simple_ssh_asset(&mut conn, &asset_name, admin_id).await;

    let expired_uuid = create_expired_approved_session(&mut conn, user_id, asset_id).await;
    let valid_uuid = create_approved_session(&mut conn, user_id, asset_id, Some(3600)).await;

    // Run cleanup logic
    let now = chrono::Utc::now();
    unwrap_ok!(
        diesel::update(
            proxy_sessions::table
                .filter(proxy_sessions::status.eq("approved"))
                .filter(proxy_sessions::expires_at.le(now)),
        )
        .set((
            proxy_sessions::status.eq("expired"),
            proxy_sessions::updated_at.eq(now),
        ))
        .execute(&mut conn)
        .await
    );

    // Expired one should be gone
    let expired_status: String = unwrap_ok!(
        proxy_sessions::table
            .filter(proxy_sessions::uuid.eq(expired_uuid))
            .select(proxy_sessions::status)
            .first(&mut conn)
            .await
    );
    assert_eq!(expired_status, "expired");

    // Valid one should survive
    let valid_status: String = unwrap_ok!(
        proxy_sessions::table
            .filter(proxy_sessions::uuid.eq(valid_uuid))
            .select(proxy_sessions::status)
            .first(&mut conn)
            .await
    );
    assert_eq!(
        valid_status, "approved",
        "valid approval must survive cleanup"
    );
}

/// The cleanup task must expire approved sessions whose expires_at has passed.
#[tokio::test]
async fn test_cleanup_expires_stale_approved_sessions() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let user_name = unique_name("jit_usr_cleanup");
    let user_id = create_simple_user(&mut conn, &user_name).await;

    let admin_name = unique_name("jit_adm_cleanup");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;

    let asset_name = unique_name("jit_ast_cleanup");
    let asset_id = create_simple_ssh_asset(&mut conn, &asset_name, admin_id).await;

    let expired_uuid = create_expired_approved_session(&mut conn, user_id, asset_id).await;

    // Simulate what the cleanup task does
    let now = chrono::Utc::now();
    let expired_count = unwrap_ok!(
        diesel::update(
            proxy_sessions::table
                .filter(proxy_sessions::status.eq("approved"))
                .filter(proxy_sessions::expires_at.le(now)),
        )
        .set((
            proxy_sessions::status.eq("expired"),
            proxy_sessions::updated_at.eq(now),
        ))
        .execute(&mut conn)
        .await
    );

    assert!(
        expired_count >= 1,
        "cleanup should expire at least the stale approved session"
    );

    let db_status: String = unwrap_ok!(
        proxy_sessions::table
            .filter(proxy_sessions::uuid.eq(expired_uuid))
            .select(proxy_sessions::status)
            .first(&mut conn)
            .await
    );
    assert_eq!(
        db_status, "expired",
        "stale approved session should be marked expired by cleanup"
    );
}

/// Having both an expired and a valid approved session for the same user/asset
/// must only return the valid one.
#[tokio::test]
async fn test_mixed_expired_and_valid_approvals_returns_valid_only() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let user_name = unique_name("jit_usr_mixed");
    let user_id = create_simple_user(&mut conn, &user_name).await;

    let admin_name = unique_name("jit_adm_mixed");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;

    let asset_name = unique_name("jit_ast_mixed");
    let asset_id = create_simple_ssh_asset(&mut conn, &asset_name, admin_id).await;

    // Create one expired and one valid
    let _expired_uuid = create_expired_approved_session(&mut conn, user_id, asset_id).await;
    let valid_uuid = create_approved_session(&mut conn, user_id, asset_id, Some(3600)).await;

    let now = chrono::Utc::now();
    let found: Option<Uuid> = proxy_sessions::table
        .filter(proxy_sessions::user_id.eq(user_id))
        .filter(proxy_sessions::asset_id.eq(asset_id))
        .filter(proxy_sessions::status.eq("approved"))
        .filter(
            proxy_sessions::expires_at
                .is_null()
                .or(proxy_sessions::expires_at.gt(now)),
        )
        .select(proxy_sessions::uuid)
        .first(&mut conn)
        .await
        .ok();

    assert_eq!(
        found,
        Some(valid_uuid),
        "only the valid (non-expired) approval should be returned"
    );
}

/// Approved sessions with NULL expires_at (legacy / unlimited) must still
/// be found by the handler query.
#[tokio::test]
async fn test_approved_session_without_expires_at_still_valid() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let user_name = unique_name("jit_usr_null_exp");
    let user_id = create_simple_user(&mut conn, &user_name).await;

    let admin_name = unique_name("jit_adm_null_exp");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;

    let asset_name = unique_name("jit_ast_null_exp");
    let asset_id = create_simple_ssh_asset(&mut conn, &asset_name, admin_id).await;

    // Create approved session with no duration (NULL expires_at)
    let approved_uuid = create_approved_session(&mut conn, user_id, asset_id, None).await;

    let now = chrono::Utc::now();
    let found: Option<Uuid> = proxy_sessions::table
        .filter(proxy_sessions::user_id.eq(user_id))
        .filter(proxy_sessions::asset_id.eq(asset_id))
        .filter(proxy_sessions::status.eq("approved"))
        .filter(
            proxy_sessions::expires_at
                .is_null()
                .or(proxy_sessions::expires_at.gt(now)),
        )
        .select(proxy_sessions::uuid)
        .first(&mut conn)
        .await
        .ok();

    assert_eq!(
        found,
        Some(approved_uuid),
        "approved session with NULL expires_at should still be valid"
    );
}

// =============================================================================
// UI tests: asset_detail page shows Connect vs Request Access
// =============================================================================

/// When a valid approved session exists, the asset detail page must show
/// the Connect button instead of Request Access.
#[tokio::test]
async fn test_asset_detail_shows_connect_when_approved() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    // Create user, group, asset, access rule with require_approval
    let admin_name = unique_name("jit_ui_adm_conn");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;

    let user_name = unique_name("jit_ui_usr_conn");
    let user_id = create_simple_user(&mut conn, &user_name).await;
    let user_uuid = get_user_uuid(&mut conn, user_id).await;

    let ug_uuid = create_test_vauban_group(&mut conn, &unique_name("jit_ug_conn")).await;
    add_user_to_vauban_group(&mut conn, user_id, &ug_uuid).await;

    let ag_uuid = create_test_asset_group(&mut conn, &unique_name("jit_ag_conn")).await;
    let asset_id = create_test_asset_in_group(
        &mut conn,
        &unique_name("jit_ast_ui_conn"),
        admin_id,
        &ag_uuid,
    )
    .await;
    let _asset_uuid = get_asset_uuid(&mut conn, asset_id).await;

    create_test_access_rule_with_constraints(
        &mut conn,
        &ug_uuid,
        &ag_uuid,
        &["ssh"],
        false,
        true,
        Some(600),
    )
    .await;

    // Create an approved session for the user
    create_approved_session(&mut conn, user_id, asset_id, Some(600)).await;

    let token = app
        .generate_test_token(&user_uuid.to_string(), &user_name, false, false)
        .await;

    // Issue #34: the user-zone /assets/{uuid} detail page is gone.
    // Connect / Request semantics moved to the /assets list (per-row
    // button -> inlined Alpine modal). Read the LIST page instead and
    // assert on the row's button.
    let response = app
        .server
        .get("/assets")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_status(&response, 200);
    let body = response.text();

    assert!(
        body.contains("Connect"),
        "asset list must show the Connect button when an approved \
         session exists for the user/asset"
    );
}

/// When no approved session exists, the asset list must show
/// Request (not Connect) for assets with require_approval.
#[tokio::test]
async fn test_asset_detail_shows_request_when_no_approval() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let admin_name = unique_name("jit_ui_adm_req");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;

    let user_name = unique_name("jit_ui_usr_req");
    let user_id = create_simple_user(&mut conn, &user_name).await;
    let user_uuid = get_user_uuid(&mut conn, user_id).await;

    let ug_uuid = create_test_vauban_group(&mut conn, &unique_name("jit_ug_req")).await;
    add_user_to_vauban_group(&mut conn, user_id, &ug_uuid).await;

    let ag_uuid = create_test_asset_group(&mut conn, &unique_name("jit_ag_req")).await;
    let asset_id = create_test_asset_in_group(
        &mut conn,
        &unique_name("jit_ast_ui_req"),
        admin_id,
        &ag_uuid,
    )
    .await;
    let asset_uuid = get_asset_uuid(&mut conn, asset_id).await;

    create_test_access_rule_with_constraints(
        &mut conn,
        &ug_uuid,
        &ag_uuid,
        &["ssh"],
        false,
        true,
        Some(600),
    )
    .await;

    // No approved session -- user has not requested access yet

    let token = app
        .generate_test_token(&user_uuid.to_string(), &user_name, false, false)
        .await;

    // Issue #34: assert on the /assets list (where the modaux are
    // now inlined), not on the gone /assets/{uuid} detail page.
    let response = app
        .server
        .get("/assets")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_status(&response, 200);
    let body = response.text();
    let _asset_uuid_unused = asset_uuid;

    assert!(
        body.contains("Request"),
        "asset list must show the Request button for an asset that \
         requires approval and has no approved session yet"
    );
    assert!(
        body.contains("$store.accessModal.open("),
        "Request button must trigger the inlined Alpine accessModal"
    );
}

/// When an approved session has expired, the asset list must show
/// Request even though the session record exists.
#[tokio::test]
async fn test_asset_detail_shows_request_when_approval_expired() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let admin_name = unique_name("jit_ui_adm_exp");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;

    let user_name = unique_name("jit_ui_usr_exp");
    let user_id = create_simple_user(&mut conn, &user_name).await;
    let user_uuid = get_user_uuid(&mut conn, user_id).await;

    let ug_uuid = create_test_vauban_group(&mut conn, &unique_name("jit_ug_exp")).await;
    add_user_to_vauban_group(&mut conn, user_id, &ug_uuid).await;

    let ag_uuid = create_test_asset_group(&mut conn, &unique_name("jit_ag_exp")).await;
    let asset_id = create_test_asset_in_group(
        &mut conn,
        &unique_name("jit_ast_ui_exp"),
        admin_id,
        &ag_uuid,
    )
    .await;
    let asset_uuid = get_asset_uuid(&mut conn, asset_id).await;

    create_test_access_rule_with_constraints(
        &mut conn,
        &ug_uuid,
        &ag_uuid,
        &["ssh"],
        false,
        true,
        Some(600),
    )
    .await;

    // Create an EXPIRED approved session
    create_expired_approved_session(&mut conn, user_id, asset_id).await;

    let token = app
        .generate_test_token(&user_uuid.to_string(), &user_name, false, false)
        .await;

    // Issue #34: assert on the /assets list, not on the gone detail page.
    let response = app
        .server
        .get("/assets")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_status(&response, 200);
    let body = response.text();
    let _asset_uuid_unused = asset_uuid;

    assert!(
        body.contains("Request"),
        "asset list must show the Request button when the approved \
         session has expired and a fresh request is needed"
    );
    assert!(
        body.contains("$store.accessModal.open("),
        "Request button must trigger the inlined Alpine accessModal"
    );
}

// =============================================================================
// WebSocket realtime badge & template structure tests
// =============================================================================

/// base.html must include ws-connect="/ws/notifications" for authenticated users.
#[tokio::test]
async fn test_base_html_includes_ws_connect_for_authenticated_user() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let username = unique_name("jit_ws_base");
    let user_id = create_simple_user(&mut conn, &username).await;
    let user_uuid = get_user_uuid(&mut conn, user_id).await;

    let token = app
        .generate_test_token(&user_uuid.to_string(), &username, false, false)
        .await;

    let response = app
        .server
        .get("/")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_status(&response, 200);
    let body = response.text();
    assert!(
        body.contains(r#"ws-connect="/ws/notifications""#),
        "base.html must include ws-connect for authenticated users"
    );
}

/// my_requests.html must NOT have its own ws-connect (inherited from base.html).
#[tokio::test]
async fn test_my_requests_no_duplicate_ws_connect() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let username = unique_name("jit_ws_dedup");
    let user_id = create_simple_user(&mut conn, &username).await;
    let user_uuid = get_user_uuid(&mut conn, user_id).await;

    let token = app
        .generate_test_token(&user_uuid.to_string(), &username, false, false)
        .await;

    let response = app
        .server
        .get("/sessions/my-requests")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_status(&response, 200);
    let body = response.text();
    let count = body.matches(r#"ws-connect="/ws/notifications""#).count();
    assert_eq!(
        count, 1,
        "my-requests should have exactly 1 ws-connect (from base.html), got {}",
        count
    );
}

/// The sidebar must contain a stable #sidebar-approval-badge element for admin.
#[tokio::test]
async fn test_sidebar_contains_approval_badge_element_for_admin() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let admin_name = unique_name("jit_badge_el");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;

    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_name, true, true)
        .await;

    let response = app
        .server
        .get("/")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_status(&response, 200);
    let body = response.text();
    assert!(
        body.contains("sidebar-approval-badge"),
        "sidebar must contain sidebar-approval-badge element for admin"
    );
}

/// The approval list page must have the auto-refresh WS trigger.
#[tokio::test]
async fn test_approval_list_has_ws_trigger() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let admin_name = unique_name("jit_ws_trigger");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;

    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_name, true, true)
        .await;

    let response = app
        .server
        .get("/sessions/approvals")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_status(&response, 200);
    let body = response.text();
    assert!(
        body.contains("approval-ws-trigger"),
        "approval list must contain approval-ws-trigger element"
    );
    assert!(
        body.contains("approvals-list-container"),
        "approval list must contain approvals-list-container"
    );
    assert!(
        body.contains("access_request"),
        "trigger must listen for access_request events"
    );
    assert!(
        body.contains("request_cancelled"),
        "trigger must listen for request_cancelled events"
    );
}

/// Cancel access request should broadcast and update pending count.
#[tokio::test]
async fn test_cancel_request_updates_pending_count() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let user_name = unique_name("jit_cancel_bc");
    let user_id = create_simple_user(&mut conn, &user_name).await;
    let user_uuid = get_user_uuid(&mut conn, user_id).await;

    let admin_name = unique_name("jit_cancel_bc_adm");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;

    let asset_name = unique_name("jit_cancel_bc_ast");
    let asset_id = create_simple_ssh_asset(&mut conn, &asset_name, admin_id).await;
    let session_uuid = create_approval_request(&mut conn, user_id, asset_id).await;

    let count_before: i64 = unwrap_ok!(
        proxy_sessions::table
            .filter(proxy_sessions::status.eq("pending"))
            .count()
            .get_result(&mut conn)
            .await
    );

    let token = app
        .generate_test_token(&user_uuid.to_string(), &user_name, false, false)
        .await;
    let csrf_token = app.generate_csrf_token();

    let response = app
        .server
        .post(&format!("/sessions/my-requests/{}/cancel", session_uuid))
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", token, csrf_token),
        )
        .form(&[("csrf_token", csrf_token.as_str())])
        .await;

    let status = response.status_code().as_u16();
    assert!(
        status == 302 || status == 303,
        "cancel should redirect, got {}",
        status
    );

    let db_status: String = unwrap_ok!(
        proxy_sessions::table
            .filter(proxy_sessions::uuid.eq(session_uuid))
            .select(proxy_sessions::status)
            .first(&mut conn)
            .await
    );
    assert_eq!(db_status, "cancelled");

    let count_after: i64 = unwrap_ok!(
        proxy_sessions::table
            .filter(proxy_sessions::status.eq("pending"))
            .count()
            .get_result(&mut conn)
            .await
    );
    assert_eq!(
        count_after,
        count_before - 1,
        "pending count should decrease by 1 after cancel"
    );
}

/// The sidebar approval badge should show the correct count for admin pages.
#[tokio::test]
async fn test_sidebar_badge_shows_correct_count() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let admin_name = unique_name("jit_badge_cnt");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;

    let user_name = unique_name("jit_badge_cnt_usr");
    let user_id = create_simple_user(&mut conn, &user_name).await;

    let asset_name = unique_name("jit_badge_cnt_ast");
    let asset_id = create_simple_ssh_asset(&mut conn, &asset_name, admin_id).await;
    create_approval_request(&mut conn, user_id, asset_id).await;

    let expected_pending: i64 = unwrap_ok!(
        proxy_sessions::table
            .filter(proxy_sessions::status.eq("pending"))
            .count()
            .get_result(&mut conn)
            .await
    );

    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_name, true, true)
        .await;

    let response = app
        .server
        .get("/")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_status(&response, 200);
    let body = response.text();

    let badge_start = body
        .find("sidebar-approval-badge")
        .expect("sidebar-approval-badge must exist");
    let after_badge = &body[badge_start..];
    let span_end = after_badge.find("</span>").expect("badge span must close");
    let badge_content = &after_badge[..span_end];

    assert!(
        badge_content.contains(&expected_pending.to_string()),
        "badge should show {} pending requests, badge content: {}",
        expected_pending,
        badge_content
    );
}

/// The approval list page must contain ws-connect (inherited from base.html).
#[tokio::test]
async fn test_approval_list_has_ws_connect() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let admin_name = unique_name("jit_ws_app_list");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;

    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_name, true, true)
        .await;

    let response = app
        .server
        .get("/sessions/approvals")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_status(&response, 200);
    let body = response.text();
    assert!(
        body.contains(r#"ws-connect="/ws/notifications""#),
        "approval list page must have ws-connect from base.html"
    );
}

/// The cleanup task must NOT expire approved sessions with NULL expires_at.
#[tokio::test]
async fn test_cleanup_does_not_expire_unlimited_approved_sessions() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let user_name = unique_name("jit_usr_unlim_cl");
    let user_id = create_simple_user(&mut conn, &user_name).await;

    let admin_name = unique_name("jit_adm_unlim_cl");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;

    let asset_name = unique_name("jit_ast_unlim_cl");
    let asset_id = create_simple_ssh_asset(&mut conn, &asset_name, admin_id).await;

    let unlimited_uuid = create_approved_session(&mut conn, user_id, asset_id, None).await;

    // Run cleanup logic
    let now = chrono::Utc::now();
    let _expired_count = unwrap_ok!(
        diesel::update(
            proxy_sessions::table
                .filter(proxy_sessions::status.eq("approved"))
                .filter(proxy_sessions::expires_at.le(now)),
        )
        .set((
            proxy_sessions::status.eq("expired"),
            proxy_sessions::updated_at.eq(now),
        ))
        .execute(&mut conn)
        .await
    );

    // The unlimited session should NOT have been expired
    let db_status: String = unwrap_ok!(
        proxy_sessions::table
            .filter(proxy_sessions::uuid.eq(unlimited_uuid))
            .select(proxy_sessions::status)
            .first(&mut conn)
            .await
    );
    assert_eq!(
        db_status, "approved",
        "unlimited session (NULL expires_at) must NOT be expired by cleanup"
    );
}

// ---- Pagination tests for /sessions/my-requests ----

#[tokio::test]
async fn test_my_requests_page_1_default() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let user_name = unique_name("mrpg1");
    let user_id = create_simple_user(&mut conn, &user_name).await;
    let user_uuid = get_user_uuid(&mut conn, user_id).await;
    let admin_id = create_simple_admin_user(&mut conn, &unique_name("mrpg1adm")).await;
    let asset_id = create_simple_ssh_asset(&mut conn, &unique_name("mrpg1a"), admin_id).await;
    let token = app
        .generate_test_token(&user_uuid.to_string(), &user_name, false, false)
        .await;

    for _ in 0..5 {
        create_jit_session(&mut conn, user_id, asset_id, "ssh", "pending").await;
    }

    let response = app
        .server
        .get("/sessions/my-requests")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;
    assert_status(&response, 200);
    let body = response.text();
    assert!(
        body.contains("Showing"),
        "page 1 should show pagination counter"
    );
    assert!(
        body.contains("of <span class=\"font-medium\">5</span>"),
        "should display total 5 items"
    );
}

#[tokio::test]
async fn test_my_requests_pagination_with_many_items() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let user_name = unique_name("mrpgmany");
    let user_id = create_simple_user(&mut conn, &user_name).await;
    let user_uuid = get_user_uuid(&mut conn, user_id).await;
    let admin_id = create_simple_admin_user(&mut conn, &unique_name("mrpgmanyadm")).await;
    let asset_id = create_simple_ssh_asset(&mut conn, &unique_name("mrpgmanya"), admin_id).await;
    let token = app
        .generate_test_token(&user_uuid.to_string(), &user_name, false, false)
        .await;

    for _ in 0..35 {
        create_jit_session(&mut conn, user_id, asset_id, "ssh", "pending").await;
    }

    let response = app
        .server
        .get("/sessions/my-requests")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;
    assert_status(&response, 200);
    let body = response.text();
    assert!(
        body.contains("Next page"),
        "should have Next link when more than 30 items"
    );
    assert!(body.contains("page=2"), "should link to page 2");
}

#[tokio::test]
async fn test_my_requests_page_2() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let user_name = unique_name("mrpg2");
    let user_id = create_simple_user(&mut conn, &user_name).await;
    let user_uuid = get_user_uuid(&mut conn, user_id).await;
    let admin_id = create_simple_admin_user(&mut conn, &unique_name("mrpg2adm")).await;
    let asset_id = create_simple_ssh_asset(&mut conn, &unique_name("mrpg2a"), admin_id).await;
    let token = app
        .generate_test_token(&user_uuid.to_string(), &user_name, false, false)
        .await;

    for _ in 0..35 {
        create_jit_session(&mut conn, user_id, asset_id, "ssh", "pending").await;
    }

    let response = app
        .server
        .get("/sessions/my-requests?page=2")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;
    assert_status(&response, 200);
    let body = response.text();
    assert!(
        body.contains("Previous page"),
        "page 2 should have Previous link"
    );
    assert!(body.contains("First page"), "page 2 should have First link");
}

#[tokio::test]
async fn test_my_requests_page_999_clamps_to_last() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let user_name = unique_name("mrpg999");
    let user_id = create_simple_user(&mut conn, &user_name).await;
    let user_uuid = get_user_uuid(&mut conn, user_id).await;
    let admin_id = create_simple_admin_user(&mut conn, &unique_name("mrpg999adm")).await;
    let asset_id = create_simple_ssh_asset(&mut conn, &unique_name("mrpg999a"), admin_id).await;
    let token = app
        .generate_test_token(&user_uuid.to_string(), &user_name, false, false)
        .await;

    for _ in 0..5 {
        create_jit_session(&mut conn, user_id, asset_id, "ssh", "pending").await;
    }

    let response = app
        .server
        .get("/sessions/my-requests?page=999")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;
    assert_status(&response, 200);
    let body = response.text();
    assert!(
        body.contains("Showing"),
        "clamped page should still show results"
    );
    assert!(
        !body.contains("Next page"),
        "clamped to last page should not have Next"
    );
}

#[tokio::test]
async fn test_my_requests_page_negative_defaults_to_1() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let user_name = unique_name("mrpgneg");
    let user_id = create_simple_user(&mut conn, &user_name).await;
    let user_uuid = get_user_uuid(&mut conn, user_id).await;
    let admin_id = create_simple_admin_user(&mut conn, &unique_name("mrpgnegadm")).await;
    let asset_id = create_simple_ssh_asset(&mut conn, &unique_name("mrpgnega"), admin_id).await;
    let token = app
        .generate_test_token(&user_uuid.to_string(), &user_name, false, false)
        .await;

    for _ in 0..5 {
        create_jit_session(&mut conn, user_id, asset_id, "ssh", "pending").await;
    }

    let response = app
        .server
        .get("/sessions/my-requests?page=-1")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;
    assert_status(&response, 200);
    let body = response.text();
    assert!(
        body.contains("Showing"),
        "negative page should default to 1 and show results"
    );
}

#[tokio::test]
async fn test_my_requests_page_abc_defaults_to_1() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let user_name = unique_name("mrpgabc");
    let user_id = create_simple_user(&mut conn, &user_name).await;
    let user_uuid = get_user_uuid(&mut conn, user_id).await;
    let admin_id = create_simple_admin_user(&mut conn, &unique_name("mrpgabcadm")).await;
    let asset_id = create_simple_ssh_asset(&mut conn, &unique_name("mrpgabca"), admin_id).await;
    let token = app
        .generate_test_token(&user_uuid.to_string(), &user_name, false, false)
        .await;

    for _ in 0..5 {
        create_jit_session(&mut conn, user_id, asset_id, "ssh", "pending").await;
    }

    let response = app
        .server
        .get("/sessions/my-requests?page=abc")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;
    assert_status(&response, 200);
    let body = response.text();
    assert!(
        body.contains("Showing"),
        "non-numeric page should default to 1"
    );
}

#[tokio::test]
async fn test_my_requests_showing_counter_accurate() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    let user_name = unique_name("mrpgctr");
    let user_id = create_simple_user(&mut conn, &user_name).await;
    let user_uuid = get_user_uuid(&mut conn, user_id).await;
    let admin_id = create_simple_admin_user(&mut conn, &unique_name("mrpgctradm")).await;
    let asset_id = create_simple_ssh_asset(&mut conn, &unique_name("mrpgctra"), admin_id).await;
    let token = app
        .generate_test_token(&user_uuid.to_string(), &user_name, false, false)
        .await;

    for _ in 0..35 {
        create_jit_session(&mut conn, user_id, asset_id, "ssh", "pending").await;
    }

    let response = app
        .server
        .get("/sessions/my-requests?page=2")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;
    assert_status(&response, 200);
    let body = response.text();
    assert!(
        body.contains(">31</span>"),
        "page 2 start_index should be 31"
    );
    assert!(
        body.contains(">35</span>"),
        "page 2 end_index should be 35 (total is 35)"
    );
    assert!(
        body.contains("of <span class=\"font-medium\">35</span>"),
        "total should be 35"
    );
}
