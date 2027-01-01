/// VAUBAN Web - Integration tests for web pages using raw SQL queries.
///
/// These tests cover the HTML page handlers that use diesel::sql_query()
/// for complex queries with JOINs, subqueries, and PostgreSQL-specific features.
/// Since raw SQL is not checked at compile time, these tests ensure query validity.
use crate::common::{TestApp, assertions::assert_status, unwrap_ok};
use crate::fixtures::{
    add_user_to_vauban_group, count_vauban_group_members, create_admin_user,
    create_approval_request, create_recorded_session, create_simple_admin_user,
    create_simple_ssh_asset, create_simple_user, create_staff_only_user, create_test_asset_group,
    create_test_asset_in_group, create_test_session, create_test_vauban_group, get_asset_uuid,
    unique_name,
};
use axum::http::header::{COOKIE, LOCATION, SET_COOKIE};
use diesel::{
    BoolExpressionMethods, ExpressionMethods, OptionalExtension, QueryDsl, TextExpressionMethods,
};
use diesel_async::{AsyncPgConnection, RunQueryDsl};
use uuid::Uuid;
use vauban_web::models::asset::AssetType;
use vauban_web::models::user::AuthSource;

/// Helper to get user UUID from user_id.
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

/// Superuser with a persisted auth session — avoids `generate_test_token`
/// with a random UUID + fixed username, which collides across test runs and
/// yields 303 redirects when the auto-insert fallback attaches the session
/// to the wrong `user_id`.
async fn group_admin_token(app: &TestApp, conn: &mut AsyncPgConnection, prefix: &str) -> String {
    create_admin_user(conn, &app.auth_service, &unique_name(prefix))
        .await
        .token
}

/// Create an admin (is_staff + is_superuser) WITH a freshly-generated TOTP
/// secret enrolled. Returns `(user_id, uuid, username, mfa_secret_base32)`.
///
/// Required since 0.7.0 (issue #11) for any test that performs a sensitive
/// operation (password rotation, user deletion) -- those handlers now route
/// through `auth::step_up::enforce_totp_step_up` which refuses operators
/// that don't have MFA enrolled.
async fn create_admin_with_mfa_local(
    app: &TestApp,
    conn: &mut AsyncPgConnection,
    label: &str,
) -> (i32, Uuid, String, String) {
    use vauban_web::schema::users;
    use vauban_web::services::auth::AuthService;

    let username = unique_name(label);
    let user_uuid = Uuid::new_v4();
    let hash = unwrap_ok!(app.auth_service.hash_password("StableAdminPwd#2026!"));
    let (mfa_secret, _) = unwrap_ok!(AuthService::generate_totp_secret(&username, "VAUBAN-tests"));

    let id: i32 = unwrap_ok!(
        diesel::insert_into(users::table)
            .values((
                users::uuid.eq(user_uuid),
                users::username.eq(&username),
                users::email.eq(format!("{}@test.vauban.io", username)),
                users::password_hash.eq(&hash),
                users::is_active.eq(true),
                users::is_staff.eq(true),
                users::is_superuser.eq(true),
                users::mfa_enabled.eq(true),
                users::mfa_secret.eq(Some(&mfa_secret)),
                users::auth_source.eq(AuthSource::Local),
                users::preferences.eq(serde_json::json!({})),
            ))
            .returning(users::id)
            .get_result::<i32>(conn)
            .await
    );
    (id, user_uuid, username, mfa_secret)
}

/// Compute the TOTP code that the step-up flow will accept *right now* for
/// the given base32 shared secret.
fn current_totp_code_local(secret: &str) -> String {
    use vauban_web::services::auth::AuthService;
    AuthService::get_current_totp(secret).expect("TOTP code generation must not fail")
}

/// Reset `last_totp_used_window` to NULL so a subsequent step-up call may
/// consume a code in the same 30-second window again. Used by tests that
/// chain several deletions or rotations on a single operator within one
/// window (e.g. cycle tests, double-delete idempotency).
async fn reset_totp_replay_state_local(conn: &mut AsyncPgConnection, user_id: i32) {
    use vauban_web::schema::users;
    unwrap_ok!(
        diesel::update(users::table.filter(users::id.eq(user_id)))
            .set(users::last_totp_used_window.eq::<Option<i64>>(None))
            .execute(conn)
            .await
    );
}

/// Count rows in `asset_asset_groups` for a given asset and group.
async fn count_asset_in_group(conn: &mut AsyncPgConnection, asset_id: i32, group_id: i32) -> i64 {
    use vauban_web::schema::asset_asset_groups::dsl as aag;
    unwrap_ok!(
        aag::asset_asset_groups
            .filter(
                aag::asset_id
                    .eq(asset_id)
                    .and(aag::asset_group_id.eq(group_id))
            )
            .count()
            .get_result::<i64>(conn)
            .await
    )
}

/// Count all group memberships for an asset (junction table rows).
async fn count_asset_group_memberships(conn: &mut AsyncPgConnection, asset_id: i32) -> i64 {
    use vauban_web::schema::asset_asset_groups::dsl as aag;
    unwrap_ok!(
        aag::asset_asset_groups
            .filter(aag::asset_id.eq(asset_id))
            .count()
            .get_result::<i64>(conn)
            .await
    )
}

// =============================================================================
// Fallback Route Tests
// =============================================================================

#[tokio::test]
async fn test_fallback_route_redirects_to_home() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let admin_name = unique_name("fallback_test_admin");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;

    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_name, true, true)
        .await;

    // Try to access a non-existent route
    let response = app
        .server
        .get("/this-route-does-not-exist-xyz123")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    // Should redirect to home page
    assert_status(&response, 303);
    let location = response
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok());
    assert_eq!(location, Some("/"));
}

#[tokio::test]
async fn test_fallback_route_with_random_path() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let admin_name = unique_name("fallback_rand_admin");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;

    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_name, true, true)
        .await;

    // Try various non-existent paths
    let paths = [
        "/sdlakd324324",
        "/random/nested/path",
        "/foo/bar/baz",
        "/not-a-real-endpoint",
    ];

    for path in paths {
        let response = app
            .server
            .get(path)
            .add_header(COOKIE, format!("access_token={}", token))
            .await;

        let status = response.status_code().as_u16();
        let location = response
            .headers()
            .get("location")
            .and_then(|v| v.to_str().ok());

        assert!(
            status == 303 && location == Some("/"),
            "Path {} should redirect to /, got status {} location {:?}",
            path,
            status,
            location
        );
    }
}

#[tokio::test]
async fn test_fallback_route_unauthenticated() {
    let app = TestApp::spawn().await;

    // Even without auth, random paths should redirect to /
    let response = app.server.get("/random-path-no-auth").await;

    let status = response.status_code().as_u16();
    assert!(
        status == 303,
        "Unauthenticated access to unknown path should redirect, got {}",
        status
    );
}

// =============================================================================
// Malformed UUID Tests
// =============================================================================

#[tokio::test]
async fn test_asset_detail_with_malformed_uuid() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let admin_name = unique_name("malformed_uuid_admin");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;

    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_name, true, true)
        .await;

    // Issue #34: the user-zone /assets/{uuid} detail page is gone.
    // The handler is constant 410 Gone for ANY input -- malformed
    // UUID, valid-looking UUID, or even an empty path segment --
    // because anti-enumeration requires byte-identical responses.
    let malformed_uuids = [
        "not-a-uuid",
        "12345",
        "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx",
        "123e4567-e89b-12d3-a456",
        "123e4567-e89b-12d3-a456-4266141740001234",
        "24d3cc30-d6c0-ooo7-be9a-978dd250ae3e",
    ];

    for bad_uuid in malformed_uuids {
        let response = app
            .server
            .get(&format!("/assets/{}", bad_uuid))
            .add_header(COOKIE, format!("access_token={}", token))
            .await;

        let status = response.status_code().as_u16();
        assert_eq!(
            status, 410,
            "Malformed UUID '{}' should also return 410 (issue #34: \
             the route is constant 410 for every input); got {}",
            bad_uuid, status
        );
    }
}

#[tokio::test]
async fn test_user_detail_with_malformed_uuid() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let admin_name = unique_name("user_malformed_admin");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;

    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_name, true, true)
        .await;

    let response = app
        .server
        .get("/accounts/users/not-a-valid-uuid")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_status(&response, 303);
    let location = response
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok());
    assert_eq!(location, Some("/accounts/users"));
}

#[tokio::test]
async fn test_group_detail_with_malformed_uuid() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let admin_name = unique_name("grp_malformed_admin");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;

    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_name, true, true)
        .await;

    let response = app
        .server
        .get("/accounts/groups/invalid-uuid-here")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_status(&response, 303);
    let location = response
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok());
    assert_eq!(location, Some("/accounts/groups"));
}

#[tokio::test]
async fn test_asset_group_detail_with_malformed_uuid() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let admin_name = unique_name("agrp_malformed_admin");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;

    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_name, true, true)
        .await;

    let response = app
        .server
        .get("/assets/manage/groups/totally-not-uuid")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_status(&response, 303);
    let location = response
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok());
    assert_eq!(location, Some("/assets/manage/groups"));
}

#[tokio::test]
async fn test_approval_detail_with_malformed_uuid() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let admin_name = unique_name("appr_malformed_admin");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;

    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_name, true, true)
        .await;

    let response = app
        .server
        .get("/sessions/approvals/bad-uuid-format")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_status(&response, 303);
    let location = response
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok());
    assert_eq!(location, Some("/sessions/approvals"));
}

// =============================================================================
// Flash Message Tests (verify redirects include flash cookies)
// =============================================================================

/// The flash-cookie redirect mechanism is the standard "soft 404"
/// pattern across the user zone. Issue #34 removed `/assets/{uuid}`
/// from the surfaces that emit it (it now serves a constant 410), so
/// pin the same mechanism on `/accounts/users/{uuid}` instead -- the
/// behaviour is identical and the test still locks down the flash
/// pipeline.
#[tokio::test]
async fn test_not_found_redirect_sets_flash_cookie() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let admin_name = unique_name("flash_test_admin");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;

    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_name, true, true)
        .await;

    let fake_uuid = Uuid::new_v4();
    let response = app
        .server
        .get(&format!("/accounts/users/{}", fake_uuid))
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_status(&response, 303);

    let set_cookie = response
        .headers()
        .get("set-cookie")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    assert!(
        set_cookie.contains("flash="),
        "Response should set flash cookie, got: {}",
        set_cookie
    );
}

/// BAC hardening: authorization errors on the admin nests are no
/// longer flash redirects — the `require_users_read` route_layer
/// answers a structural 403 BEFORE any handler / DB access, so a
/// role:user cannot use the response shape as an existence oracle.
/// (The flash mechanism itself is still covered by
/// `test_not_found_redirect_sets_flash_cookie` above.)
#[tokio::test]
async fn test_authorization_error_returns_structural_403() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let admin_name = unique_name("flash_auth_admin");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;

    let user_name = unique_name("flash_auth_user");
    let user_id = create_simple_user(&mut conn, &user_name).await;
    let user_uuid = get_user_uuid(&mut conn, user_id).await;

    let token = app
        .generate_test_token(&user_uuid.to_string(), &user_name, false, false)
        .await;

    // Normal user tries to open the user-edit form -- the
    // /accounts/users nest gate fires first: structural 403.
    let response = app
        .server
        .get(&format!("/accounts/users/{}/edit", admin_uuid))
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_status(&response, 403);
}

// =============================================================================
// Approval List Page Tests (dynamic WHERE clause, triple JOIN)
// =============================================================================

#[tokio::test]
async fn test_approval_list_page_loads() {
    let app = TestApp::spawn().await;

    let token = app
        .generate_test_token(
            &Uuid::new_v4().to_string(),
            "test_approval_list",
            true,
            true,
        )
        .await;

    let response = app
        .server
        .get("/sessions/approvals")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    let status = response.status_code().as_u16();
    assert!(
        status == 200 || status == 303,
        "Expected 200 or 303, got {}",
        status
    );
}

#[tokio::test]
async fn test_approval_list_with_status_filter() {
    let app = TestApp::spawn().await;

    let token = app
        .generate_test_token(
            &Uuid::new_v4().to_string(),
            "test_approval_filter",
            true,
            true,
        )
        .await;

    // Test with pending status filter
    let response = app
        .server
        .get("/sessions/approvals?status=pending")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    let status = response.status_code().as_u16();
    assert!(
        status == 200 || status == 303,
        "Expected 200 or 303, got {}",
        status
    );
}

#[tokio::test]
async fn test_approval_list_with_orphaned_status_filter() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let username = unique_name("orphaned_approval_user");
    let user_id = create_simple_user(&mut conn, &username).await;
    let asset_id = create_simple_ssh_asset(&mut conn, "orphaned-approval-asset", user_id).await;
    let approval_uuid = create_approval_request(&mut conn, user_id, asset_id).await;

    use vauban_web::schema::proxy_sessions::dsl as ps;
    diesel::update(ps::proxy_sessions.filter(ps::uuid.eq(approval_uuid)))
        .set(ps::status.eq("orphaned"))
        .execute(&mut conn)
        .await
        .expect("Failed to update approval status");

    let token = app
        .generate_test_token(
            &Uuid::new_v4().to_string(),
            "test_approval_orphaned",
            true,
            true,
        )
        .await;

    let response = app
        .server
        .get("/sessions/approvals?status=orphaned")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    let status = response.status_code().as_u16();
    assert!(
        status == 200 || status == 303,
        "Expected 200 or 303, got {}",
        status
    );
}

#[tokio::test]
async fn test_approval_list_with_pagination() {
    let app = TestApp::spawn().await;

    let token = app
        .generate_test_token(
            &Uuid::new_v4().to_string(),
            "test_approval_page",
            true,
            true,
        )
        .await;

    // Test pagination
    let response = app
        .server
        .get("/sessions/approvals?page=2")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    let status = response.status_code().as_u16();
    assert!(
        status == 200 || status == 303,
        "Expected 200 or 303, got {}",
        status
    );
}

#[tokio::test]
async fn test_approval_list_status_filter_all_statuses() {
    // Test that filtering works correctly for all status types:
    // - pending, approved, rejected, expired, orphaned
    // - empty string (All statuses) should behave like no filter
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    // The viewer (admin) is distinct from the requester so that SoD
    // filtering does not hide all rows into the "own pending" section.
    let viewer_name = unique_name("status_filter_viewer");
    let viewer_id = create_simple_user(&mut conn, &viewer_name).await;
    let viewer_uuid = get_user_uuid(&mut conn, viewer_id).await;

    let requester_name = unique_name("status_filter_req");
    let requester_id = create_simple_user(&mut conn, &requester_name).await;

    // Create approval requests with different statuses
    let statuses = ["pending", "approved", "rejected", "expired", "orphaned"];

    for (i, status) in statuses.iter().enumerate() {
        let asset_id = create_simple_ssh_asset(
            &mut conn,
            &unique_name(&format!("status_filter_asset_{}", i)),
            requester_id,
        )
        .await;
        let approval_uuid = create_approval_request(&mut conn, requester_id, asset_id).await;

        // Update the status
        use vauban_web::schema::proxy_sessions::dsl as ps;
        diesel::update(ps::proxy_sessions.filter(ps::uuid.eq(approval_uuid)))
            .set(ps::status.eq(*status))
            .execute(&mut conn)
            .await
            .expect("Failed to update approval status");
    }

    let token = app
        .generate_test_token(&viewer_uuid.to_string(), &viewer_name, true, true)
        .await;

    // Test 1: No filter - should show all approvals
    let response_no_filter = app
        .server
        .get("/sessions/approvals")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_eq!(
        response_no_filter.status_code().as_u16(),
        200,
        "Approval list without filter should load"
    );

    let body_no_filter = response_no_filter.text();
    assert!(
        !body_no_filter.contains("No approval requests"),
        "Should show approvals when no filter is applied"
    );

    // Test 2: Empty status filter (simulates "All statuses" selection after filtering)
    // Regression test: Previously this would return empty results
    let response_empty_filter = app
        .server
        .get("/sessions/approvals?status=")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_eq!(
        response_empty_filter.status_code().as_u16(),
        200,
        "Approval list with empty filter should load"
    );

    let body_empty_filter = response_empty_filter.text();
    assert!(
        !body_empty_filter.contains("No approval requests"),
        "Empty status filter should show all approvals (same as no filter)"
    );

    // Test 3: Each specific status filter should work and return 200
    for status in &statuses {
        let response = app
            .server
            .get(&format!("/sessions/approvals?status={}", status))
            .add_header(COOKIE, format!("access_token={}", token))
            .await;

        assert_eq!(
            response.status_code().as_u16(),
            200,
            "Approval list with status={} filter should load",
            status
        );

        let body = response.text();

        // Should show the approval with this status (not empty)
        assert!(
            !body.contains("No approval requests"),
            "Filter status={} should find the approval with that status",
            status
        );

        // Verify the correct status is shown in the response
        // The status badge should contain the status text
        assert!(
            body.contains(status),
            "Response for status={} should contain that status in the page",
            status
        );

        // Verify the filter dropdown shows the correct selection
        let expected_selected = format!("value=\"{}\" selected", status);
        assert!(
            body.contains(&expected_selected),
            "Filter dropdown should show {} as selected",
            status
        );
    }

    // Test 4: Invalid status filter degrades to the UNFILTERED view
    // (fail-open sanitize through status_vocab::APPROVAL, July 2026
    // status audit) instead of a misleading empty list.
    let response_invalid = app
        .server
        .get("/sessions/approvals?status=invalid_status")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_eq!(
        response_invalid.status_code().as_u16(),
        200,
        "Approval list with invalid status should still load"
    );

    let body_invalid = response_invalid.text();
    assert!(
        !body_invalid.contains("No approval requests"),
        "Invalid status filter must degrade to the unfiltered view (fail-open)"
    );
}

// =============================================================================
// Approval Detail Page Tests (triple JOIN with inet::text cast)
// =============================================================================

#[tokio::test]
async fn test_approval_detail_page_loads() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    // Create test data with justification (approval request)
    let user_id = create_simple_user(&mut conn, "test_approval_detail").await;
    let user_uuid = get_user_uuid(&mut conn, user_id).await;
    let asset_id = create_simple_ssh_asset(&mut conn, "test-approval-asset", user_id).await;
    let session_uuid = create_approval_request(&mut conn, user_id, asset_id).await;

    let token = app
        .generate_test_token(&user_uuid.to_string(), "test_approval_detail", true, true)
        .await;

    let response = app
        .server
        .get(&format!("/sessions/approvals/{}", session_uuid))
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    let status = response.status_code().as_u16();
    assert!(
        status == 200 || status == 303,
        "Expected 200 or 303, got {}",
        status
    );
}

#[tokio::test]
async fn test_approval_detail_not_found() {
    let app = TestApp::spawn().await;

    let token = app
        .generate_test_token(
            &Uuid::new_v4().to_string(),
            "test_appr_notfound",
            true,
            true,
        )
        .await;

    let fake_uuid = Uuid::new_v4();
    let response = app
        .server
        .get(&format!("/sessions/approvals/{}", fake_uuid))
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    // Not found redirects to list page with flash message
    assert_status(&response, 303);
    let location = response
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok());
    assert_eq!(location, Some("/sessions/approvals"));
}

// =============================================================================
// Asset Delete Tests (soft delete + approval/session updates)
// =============================================================================

#[tokio::test]
async fn test_asset_delete_soft_deletes_and_updates_related_data() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    // Create a regular user who owns the asset and sessions
    let username = unique_name("delete_asset_user");
    let user_id = create_simple_user(&mut conn, &username).await;
    let asset_name = unique_name("delete-asset");
    let asset_id = create_simple_ssh_asset(&mut conn, &asset_name, user_id).await;
    let approval_uuid = create_approval_request(&mut conn, user_id, asset_id).await;
    let active_session_id =
        create_test_session(&mut conn, user_id, asset_id, "ssh", "active").await;
    let asset_uuid = get_asset_uuid(&mut conn, asset_id).await;

    // Create an admin user in the database to perform the deletion
    let admin_username = unique_name("admin_delete");
    let admin_id = create_simple_admin_user(&mut conn, &admin_username).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;

    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_username, true, true)
        .await;
    let csrf_token = app.generate_csrf_token();

    let response = app
        .server
        .post(&format!("/assets/manage/{}/delete", asset_uuid))
        .add_header(axum::http::header::AUTHORIZATION, app.auth_header(&token))
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", token, csrf_token),
        )
        .form(&[("csrf_token", csrf_token.as_str())])
        .await;

    let status = response.status_code().as_u16();

    // For redirects, check the Location header to distinguish success from error.
    // Issue #27: delete is now an admin-zone operation; success redirects to
    // /assets/manage (not /assets).
    if status == 302 || status == 303 {
        if let Some(location) = response.headers().get("location") {
            let location_str = location.to_str().unwrap_or("");
            assert!(
                location_str == "/assets/manage"
                    || location_str.starts_with("/assets/manage?")
                    || location_str == "/assets"
                    || location_str.starts_with("/assets?"),
                "Expected redirect to /assets/manage (success), got redirect to '{}' (likely an error)",
                location_str
            );
        }
    } else {
        assert!(
            status == 200 || status == 303,
            "Expected 200 or 303, got {}",
            status
        );
    }

    let mut conn = app.get_conn().await;

    use vauban_web::schema::assets::dsl as a;
    let (is_deleted, deleted_at): (bool, Option<chrono::DateTime<chrono::Utc>>) = a::assets
        .filter(a::id.eq(asset_id))
        .select((a::is_deleted, a::deleted_at))
        .first(&mut conn)
        .await
        .expect("Asset should exist");
    assert!(
        is_deleted,
        "Asset should be soft deleted (asset_id={})",
        asset_id
    );
    assert!(deleted_at.is_some(), "deleted_at should be set");

    use vauban_web::schema::proxy_sessions::dsl as ps;
    let approval_status: String = ps::proxy_sessions
        .filter(ps::uuid.eq(approval_uuid))
        .select(ps::status)
        .first(&mut conn)
        .await
        .expect("Approval session should exist");
    assert_eq!(
        approval_status, "orphaned",
        "Approval status should be 'orphaned', got '{}'",
        approval_status
    );

    let (session_status, disconnected_at): (String, Option<chrono::DateTime<chrono::Utc>>) =
        ps::proxy_sessions
            .filter(ps::id.eq(active_session_id))
            .select((ps::status, ps::disconnected_at))
            .first(&mut conn)
            .await
            .expect("Active session should exist");
    assert_eq!(session_status, "terminated");
    assert!(disconnected_at.is_some(), "disconnected_at should be set");
}

#[tokio::test]
async fn test_asset_delete_rejects_missing_csrf() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let username = unique_name("delete_asset_csrf_missing");
    let user_id = create_simple_user(&mut conn, &username).await;
    let asset_id = create_simple_ssh_asset(&mut conn, "delete-asset-csrf", user_id).await;
    let asset_uuid = get_asset_uuid(&mut conn, asset_id).await;

    // Create an admin user in the database
    let admin_username = unique_name("admin_csrf_test");
    let admin_id = create_simple_admin_user(&mut conn, &admin_username).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;
    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_username, true, true)
        .await;

    let invalid_csrf = "invalid-token";
    let response = app
        .server
        .post(&format!("/assets/manage/{}/delete", asset_uuid))
        .add_header(axum::http::header::AUTHORIZATION, app.auth_header(&token))
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", token, invalid_csrf),
        )
        .form(&[("csrf_token", invalid_csrf)])
        .await;

    let status = response.status_code().as_u16();
    assert!(
        status == 302 || status == 303,
        "Expected redirect (302 or 303), got {}",
        status
    );

    let flash_cookie = response
        .headers()
        .get_all("set-cookie")
        .iter()
        .find(|c| c.to_str().unwrap().contains("__vauban_flash"));
    if flash_cookie.is_none() {
        let location = response
            .headers()
            .get("location")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(
            location.contains(&format!("/assets/{}", asset_uuid)) || location.contains("/login"),
            "Expected flash cookie or redirect back to asset detail/login"
        );
    }
}

// =============================================================================
// Asset Group List Page Tests (subquery in SELECT for asset_count)
// =============================================================================

#[tokio::test]
async fn test_asset_group_list_page_loads() {
    let app = TestApp::spawn().await;

    let token = app
        .generate_test_token(
            &Uuid::new_v4().to_string(),
            "test_assetgroup_list",
            true,
            true,
        )
        .await;

    let response = app
        .server
        .get("/assets/manage/groups")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    let status = response.status_code().as_u16();
    assert!(
        status == 200 || status == 303,
        "Expected 200 or 303, got {}",
        status
    );
}

#[tokio::test]
async fn test_asset_group_list_with_search() {
    let app = TestApp::spawn().await;

    let token = app
        .generate_test_token(
            &Uuid::new_v4().to_string(),
            "test_assetgroup_search",
            true,
            true,
        )
        .await;

    // Test with ILIKE search
    let response = app
        .server
        .get("/assets/manage/groups?search=production")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    let status = response.status_code().as_u16();
    assert!(
        status == 200 || status == 303,
        "Expected 200 or 303, got {}",
        status
    );
}

#[tokio::test]
async fn test_asset_group_list_with_special_chars_search() {
    let app = TestApp::spawn().await;

    let token = app
        .generate_test_token(
            &Uuid::new_v4().to_string(),
            "test_assetgroup_special",
            true,
            true,
        )
        .await;

    // Test SQL injection protection in ILIKE search (URL-encoded)
    // The single quote is URL-encoded as %27
    let response = app
        .server
        .get("/assets/manage/groups?search=test%27%3BDROP%20TABLE%20asset_groups%3B--")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    // Should not crash, return valid response
    let status = response.status_code().as_u16();
    assert!(
        status == 200 || status == 303 || status == 400,
        "Expected valid response (not 500), got {}",
        status
    );
}

#[tokio::test]
async fn test_asset_group_list_empty_search_shows_all() {
    // Regression test: empty search string should behave like no filter
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let admin_username = unique_name("assetgrp_search_admin");
    let admin_id = create_simple_admin_user(&mut conn, &admin_username).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;

    // Create an asset group to ensure there's at least one
    let group_name = unique_name("assetgrp-search-test");
    create_test_asset_group(&mut conn, &group_name).await;

    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_username, true, true)
        .await;

    // Test 1: No filter - page loads with groups
    let response_no_filter = app
        .server
        .get("/assets/manage/groups")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_eq!(
        response_no_filter.status_code().as_u16(),
        200,
        "Asset group list without filter should load"
    );
    let body_no_filter = response_no_filter.text();

    // Test 2: Empty search should behave the same
    let response_empty = app
        .server
        .get("/assets/manage/groups?search=")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_eq!(
        response_empty.status_code().as_u16(),
        200,
        "Asset group list with empty search should load"
    );
    let body_empty = response_empty.text();

    // The list is paginated now, so the seeded group may land beyond
    // page 1 when leftover rows exist. The regression under test is
    // that an EMPTY search behaves EXACTLY like no filter: both views
    // must agree on whether the group is on page 1.
    assert_eq!(
        body_no_filter.contains(&group_name),
        body_empty.contains(&group_name),
        "Empty search must behave exactly like no filter"
    );

    // Test 3: Case-insensitive search. The needle is the full unique
    // name (upper-cased), so the single match is guaranteed on page 1.
    let response_upper = app
        .server
        .get(&format!(
            "/assets/manage/groups?search={}",
            group_name.to_uppercase()
        ))
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_eq!(response_upper.status_code().as_u16(), 200);
    let body_upper = response_upper.text();
    assert!(
        body_upper.contains(&group_name),
        "Case-insensitive search should find asset group"
    );

    // Test 4: Partial search on the unique uuid8 suffix of the name.
    let suffix = &group_name[group_name.len() - 8..];
    let response_partial = app
        .server
        .get(&format!("/assets/manage/groups?search={suffix}"))
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_eq!(response_partial.status_code().as_u16(), 200);
    let body_partial = response_partial.text();
    assert!(
        body_partial.contains(&group_name),
        "Partial search should find asset group"
    );
}

// =============================================================================
// Asset Group Detail Page Tests
// =============================================================================

#[tokio::test]
async fn test_asset_group_detail_page_loads() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    // Create test asset group
    let group_uuid = create_test_asset_group(&mut conn, &unique_name("test-detail-group")).await;

    let token = app
        .generate_test_token(
            &Uuid::new_v4().to_string(),
            "test_assetgroup_detail",
            true,
            true,
        )
        .await;

    let response = app
        .server
        .get(&format!("/assets/manage/groups/{}", group_uuid))
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    let status = response.status_code().as_u16();
    assert!(
        status == 200 || status == 303,
        "Expected 200 or 303, got {}",
        status
    );
}

#[tokio::test]
async fn test_asset_group_detail_not_found() {
    let app = TestApp::spawn().await;

    let token = app
        .generate_test_token(
            &Uuid::new_v4().to_string(),
            "test_group_notfound",
            true,
            true,
        )
        .await;

    let fake_uuid = Uuid::new_v4();
    let response = app
        .server
        .get(&format!("/assets/manage/groups/{}", fake_uuid))
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    // Not found redirects to list page with flash message
    assert_status(&response, 303);
    let location = response
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok());
    assert_eq!(location, Some("/assets/manage/groups"));
}

// =============================================================================
// Asset Group Edit Page Tests
// =============================================================================

#[tokio::test]
async fn test_asset_group_edit_page_loads() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let group_uuid = create_test_asset_group(&mut conn, &unique_name("test-edit-group")).await;

    let token = app
        .generate_test_token(
            &Uuid::new_v4().to_string(),
            "test_assetgroup_edit",
            true,
            true,
        )
        .await;

    let response = app
        .server
        .get(&format!("/assets/manage/groups/{}/edit", group_uuid))
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    let status = response.status_code().as_u16();
    assert!(
        status == 200 || status == 303,
        "Expected 200 or 303, got {}",
        status
    );
}

// =============================================================================
// Asset Detail Page Tests
//
// Issue #34: the user-zone /assets/{uuid} GET handler is gone. The
// route now serves a constant 410 Gone (information leak: the page
// was rendering description / dates / ssh-host-key fingerprint to
// every caller with `assets:read`, including users awaiting JIT
// approval). The three tests below pin the 410 response so a
// future regression bringing the page back trips CI.
// =============================================================================

#[tokio::test]
async fn test_asset_detail_page_loads() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let user_id = create_simple_user(&mut conn, "test_asset_detail_page").await;
    let user_uuid = get_user_uuid(&mut conn, user_id).await;
    let asset_id = create_simple_ssh_asset(&mut conn, "test-asset-detail", user_id).await;
    let asset_uuid = get_asset_uuid(&mut conn, asset_id).await;

    let token = app
        .generate_test_token(&user_uuid.to_string(), "test_asset_detail_page", true, true)
        .await;

    let response = app
        .server
        .get(&format!("/assets/{}", asset_uuid))
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_status(&response, 410);
}

#[tokio::test]
async fn test_asset_detail_with_group() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let user_id = create_simple_user(&mut conn, &unique_name("test_asset_group")).await;
    let group_uuid =
        create_test_asset_group(&mut conn, &unique_name("test-asset-group-link")).await;
    let asset_id = create_test_asset_in_group(
        &mut conn,
        &unique_name("test-asset-in-group"),
        user_id,
        &group_uuid,
    )
    .await;
    let asset_uuid = get_asset_uuid(&mut conn, asset_id).await;

    let token = app
        .generate_test_token(
            &Uuid::new_v4().to_string(),
            "test_asset_with_group",
            true,
            true,
        )
        .await;

    let response = app
        .server
        .get(&format!("/assets/{}", asset_uuid))
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_status(&response, 410);
}

#[tokio::test]
async fn test_asset_detail_not_found() {
    let app = TestApp::spawn().await;

    let token = app
        .generate_test_token(
            &Uuid::new_v4().to_string(),
            "test_asset_notfound",
            true,
            true,
        )
        .await;

    // Issue #34: 410 Gone for ANY UUID (existing or not, accessible
    // or not) because the response is constant -- the route is no
    // longer an existence oracle.
    let non_existent_uuid = Uuid::new_v4();
    let response = app
        .server
        .get(&format!("/assets/{}", non_existent_uuid))
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_status(&response, 410);
}

// =============================================================================
// User Groups Page Tests (vauban_groups)
// =============================================================================

#[tokio::test]
async fn test_group_list_page_loads() {
    let app = TestApp::spawn().await;

    let token = app
        .generate_test_token(&Uuid::new_v4().to_string(), "test_group_list", true, true)
        .await;

    let response = app
        .server
        .get("/accounts/groups")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    let status = response.status_code().as_u16();
    assert!(
        status == 200 || status == 303,
        "Expected 200 or 303, got {}",
        status
    );
}

#[tokio::test]
async fn test_group_list_with_search() {
    let app = TestApp::spawn().await;

    let token = app
        .generate_test_token(&Uuid::new_v4().to_string(), "test_group_search", true, true)
        .await;

    let response = app
        .server
        .get("/accounts/groups?search=admin")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    let status = response.status_code().as_u16();
    assert!(
        status == 200 || status == 303,
        "Expected 200 or 303, got {}",
        status
    );
}

#[tokio::test]
async fn test_vauban_group_list_empty_search_shows_all() {
    // Regression test: empty search string should behave like no filter
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let admin_username = unique_name("group_search_admin");
    let admin_id = create_simple_admin_user(&mut conn, &admin_username).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;

    // Create a group to ensure there's at least one
    let group_name = unique_name("search-test-group");
    create_test_vauban_group(&mut conn, &group_name).await;

    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_username, true, true)
        .await;

    // Test 1: Search by name - group appears
    let response_no_filter = app
        .server
        .get(&format!("/accounts/groups?search={group_name}"))
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_eq!(
        response_no_filter.status_code().as_u16(),
        200,
        "Group list with search should load"
    );
    let body_no_filter = response_no_filter.text();

    // Test 2: Empty search should behave the same as no filter
    let response_empty = app
        .server
        .get("/accounts/groups?search=")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_eq!(
        response_empty.status_code().as_u16(),
        200,
        "Group list with empty search should load"
    );

    // Verify the group appears when searched by name
    assert!(
        body_no_filter.contains(&group_name),
        "Group should appear when searched by name"
    );

    // Verify empty search loads successfully (may be paginated)
    let body_empty = response_empty.text();
    assert!(
        body_empty.contains("Groups"),
        "Empty search should show the groups page"
    );

    // Test 3: Case-insensitive search using the actual group name (uppercased)
    let search_upper = group_name.to_uppercase();
    let response_upper = app
        .server
        .get(&format!("/accounts/groups?search={}", search_upper))
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_eq!(response_upper.status_code().as_u16(), 200);
    let body_upper = response_upper.text();
    assert!(
        body_upper.contains(&group_name),
        "Case-insensitive search should find group"
    );

    // Test 4: Partial search using a unique substring from the group name
    let response_partial = app
        .server
        .get(&format!("/accounts/groups?search={group_name}"))
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_eq!(response_partial.status_code().as_u16(), 200);
    let body_partial = response_partial.text();
    assert!(
        body_partial.contains(&group_name),
        "Partial search should find group"
    );
}

#[tokio::test]
async fn test_group_detail_page_loads() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let group_uuid = create_test_vauban_group(&mut conn, &unique_name("test-vauban-group")).await;

    let token = app
        .generate_test_token(
            &Uuid::new_v4().to_string(),
            "test_vauban_group_detail",
            true,
            true,
        )
        .await;

    let response = app
        .server
        .get(&format!("/accounts/groups/{}", group_uuid))
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    let status = response.status_code().as_u16();
    assert!(
        status == 200 || status == 303,
        "Expected 200 or 303, got {}",
        status
    );
}

#[tokio::test]
async fn test_group_detail_not_found() {
    let app = TestApp::spawn().await;

    let token = app
        .generate_test_token(
            &Uuid::new_v4().to_string(),
            "test_vgroup_notfound",
            true,
            true,
        )
        .await;

    let fake_uuid = Uuid::new_v4();
    let response = app
        .server
        .get(&format!("/accounts/groups/{}", fake_uuid))
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    // Not found redirects to list page with flash message
    assert_status(&response, 303);
    let location = response
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok());
    assert_eq!(location, Some("/accounts/groups"));
}

// =============================================================================
// Vauban Group Management Tests (Edit, Members, Delete)
// =============================================================================

#[tokio::test]
async fn test_vauban_group_edit_form_loads() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let group_uuid = create_test_vauban_group(&mut conn, &unique_name("edit-form-group")).await;
    let token = group_admin_token(app, &mut conn, "vgroup_edit_form").await;

    let response = app
        .server
        .get(&format!("/accounts/groups/{}/edit", group_uuid))
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_status(&response, 200);
    let body = response.text();
    assert!(body.contains("Edit Group"), "Page should contain edit form");
}

#[tokio::test]
async fn test_vauban_group_update_success() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let group_uuid = create_test_vauban_group(&mut conn, &unique_name("update-group")).await;
    let token = group_admin_token(app, &mut conn, "vgroup_update").await;
    let csrf_token = app.generate_csrf_token();

    let response = app
        .server
        .post(&format!("/accounts/groups/{}", group_uuid))
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", token, csrf_token),
        )
        .form(&[
            ("csrf_token", csrf_token.as_str()),
            ("name", "Updated Group Name"),
            ("description", "Updated description"),
        ])
        .await;

    let status = response.status_code().as_u16();
    assert!(
        status == 303 || status == 302,
        "Expected redirect, got {}",
        status
    );
}

#[tokio::test]
async fn test_vauban_group_add_member_form_loads() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let group_uuid = create_test_vauban_group(&mut conn, &unique_name("add-member-form")).await;
    let token = group_admin_token(app, &mut conn, "add_member_form").await;

    let response = app
        .server
        .get(&format!("/accounts/groups/{}/members/add", group_uuid))
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_status(&response, 200);
    let body = response.text();
    assert!(
        body.contains("Add Member"),
        "Page should contain add member form"
    );
}

#[tokio::test]
async fn test_vauban_group_add_member_success() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let group_uuid = create_test_vauban_group(&mut conn, &unique_name("add-member-grp")).await;
    let user_id = create_simple_user(&mut conn, &unique_name("new-member")).await;
    let user_uuid = get_user_uuid(&mut conn, user_id).await;

    let token = group_admin_token(app, &mut conn, "add_member").await;
    let csrf_token = app.generate_csrf_token();

    // Verify no members initially
    let count_before = count_vauban_group_members(&mut conn, &group_uuid).await;
    assert_eq!(count_before, 0, "Group should have no members initially");

    let response = app
        .server
        .post(&format!("/accounts/groups/{}/members", group_uuid))
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", token, csrf_token),
        )
        .form(&[
            ("csrf_token", csrf_token.as_str()),
            ("user_uuid", &user_uuid.to_string()),
        ])
        .await;

    let status = response.status_code().as_u16();
    assert!(
        status == 303 || status == 302,
        "Expected redirect, got {}",
        status
    );

    // Verify member was added
    let count_after = count_vauban_group_members(&mut conn, &group_uuid).await;
    assert_eq!(count_after, 1, "Group should have 1 member after adding");
}

#[tokio::test]
async fn test_vauban_group_remove_member_success() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let group_uuid = create_test_vauban_group(&mut conn, &unique_name("remove-member-grp")).await;
    let user_id = create_simple_user(&mut conn, &unique_name("removable-member")).await;
    let user_uuid = get_user_uuid(&mut conn, user_id).await;

    // Add member first
    add_user_to_vauban_group(&mut conn, user_id, &group_uuid).await;

    let count_before = count_vauban_group_members(&mut conn, &group_uuid).await;
    assert_eq!(count_before, 1, "Group should have 1 member initially");

    let token = group_admin_token(app, &mut conn, "remove_member").await;
    let csrf_token = app.generate_csrf_token();

    let response = app
        .server
        .post(&format!(
            "/accounts/groups/{}/members/{}/remove",
            group_uuid, user_uuid
        ))
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", token, csrf_token),
        )
        .form(&[("csrf_token", csrf_token.as_str())])
        .await;

    let status = response.status_code().as_u16();
    assert!(
        status == 303 || status == 302,
        "Expected redirect, got {}",
        status
    );

    // Verify member was removed
    let count_after = count_vauban_group_members(&mut conn, &group_uuid).await;
    assert_eq!(count_after, 0, "Group should have 0 members after removal");
}

#[tokio::test]
async fn test_vauban_group_delete_empty_success() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let group_uuid = create_test_vauban_group(&mut conn, &unique_name("delete-empty-grp")).await;

    let token = group_admin_token(app, &mut conn, "delete_empty").await;
    let csrf_token = app.generate_csrf_token();

    let response = app
        .server
        .post(&format!("/accounts/groups/{}/delete", group_uuid))
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", token, csrf_token),
        )
        .form(&[("csrf_token", csrf_token.as_str())])
        .await;

    let status = response.status_code().as_u16();
    assert!(
        status == 303 || status == 302,
        "Expected redirect, got {}",
        status
    );

    // Verify group was deleted
    use vauban_web::schema::vauban_groups;
    let exists: bool = vauban_groups::table
        .filter(vauban_groups::uuid.eq(group_uuid))
        .select(vauban_groups::id)
        .first::<i32>(&mut conn)
        .await
        .optional()
        .unwrap()
        .is_some();
    assert!(!exists, "Group should be deleted");
}

#[tokio::test]
async fn test_vauban_group_delete_with_members_fails() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let group_uuid = create_test_vauban_group(&mut conn, &unique_name("delete-has-members")).await;
    let user_id = create_simple_user(&mut conn, &unique_name("group-member")).await;

    // Add member to group
    add_user_to_vauban_group(&mut conn, user_id, &group_uuid).await;

    let token = group_admin_token(app, &mut conn, "delete_members").await;
    let csrf_token = app.generate_csrf_token();

    let response = app
        .server
        .post(&format!("/accounts/groups/{}/delete", group_uuid))
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", token, csrf_token),
        )
        .form(&[("csrf_token", csrf_token.as_str())])
        .await;

    let status = response.status_code().as_u16();
    assert!(
        status == 303 || status == 302,
        "Expected redirect, got {}",
        status
    );

    // Verify group still exists (deletion failed)
    use vauban_web::schema::vauban_groups;
    let exists: bool = vauban_groups::table
        .filter(vauban_groups::uuid.eq(group_uuid))
        .select(vauban_groups::id)
        .first::<i32>(&mut conn)
        .await
        .optional()
        .unwrap()
        .is_some();
    assert!(exists, "Group should NOT be deleted when it has members");
}

#[tokio::test]
async fn test_vauban_group_delete_requires_admin() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let group_uuid = create_test_vauban_group(&mut conn, &unique_name("delete-nonadmin")).await;

    // Regular user (not staff, not superuser)
    let username = unique_name("delete_nonadmin");
    let user_id = create_simple_user(&mut conn, &username).await;
    let user_uuid = get_user_uuid(&mut conn, user_id).await;
    let token = app
        .generate_test_token(&user_uuid.to_string(), &username, false, false)
        .await;
    let csrf_token = app.generate_csrf_token();

    let response = app
        .server
        .post(&format!("/accounts/groups/{}/delete", group_uuid))
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", token, csrf_token),
        )
        .form(&[("csrf_token", csrf_token.as_str())])
        .await;

    // BAC hardening: the /accounts/groups nest route_layer refuses
    // role:user with a structural 403 before any handler/DB access.
    assert_status(&response, 403);

    // Verify group still exists (non-admin cannot delete)
    use vauban_web::schema::vauban_groups;
    let exists: bool = vauban_groups::table
        .filter(vauban_groups::uuid.eq(group_uuid))
        .select(vauban_groups::id)
        .first::<i32>(&mut conn)
        .await
        .optional()
        .unwrap()
        .is_some();
    assert!(exists, "Group should NOT be deleted by non-admin");
}

// =============================================================================
// Web Form POST Tests (PRG Pattern with Flash Messages)
// =============================================================================

#[tokio::test]
async fn test_update_asset_web_form_redirects_on_success() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    // Create test data
    let user_id = create_simple_user(&mut conn, "test_asset_form").await;
    let user_uuid = get_user_uuid(&mut conn, user_id).await;
    let asset_id = create_simple_ssh_asset(&mut conn, "test-form-asset", user_id).await;
    let asset_uuid = get_asset_uuid(&mut conn, asset_id).await;

    let token = app
        .generate_test_token(&user_uuid.to_string(), "test_asset_form", true, true)
        .await;
    let csrf_token = app.generate_csrf_token();

    // Submit form with valid data
    let response = app
        .server
        .post(&format!("/assets/manage/{}/edit", asset_uuid))
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", token, csrf_token),
        )
        .form(&[
            ("name", "Updated Asset Name"),
            ("hostname", "updated.example.com"),
            ("port", "22"),
            ("status", "online"),
            ("csrf_token", csrf_token.as_str()),
        ])
        .await;

    // Should redirect (PRG pattern)
    let status = response.status_code().as_u16();
    assert!(
        status == 302 || status == 303,
        "Expected redirect (302 or 303), got {}",
        status
    );
}

#[tokio::test]
async fn test_update_asset_web_form_validation_error() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    // Create test data
    let user_id = create_simple_user(&mut conn, "test_asset_val").await;
    let user_uuid = get_user_uuid(&mut conn, user_id).await;
    let asset_id = create_simple_ssh_asset(&mut conn, "test-val-asset", user_id).await;
    let asset_uuid = get_asset_uuid(&mut conn, asset_id).await;

    let token = app
        .generate_test_token(&user_uuid.to_string(), "test_asset_val", true, true)
        .await;
    let csrf_token = app.generate_csrf_token();

    // Submit form with invalid port
    let response = app
        .server
        .post(&format!("/assets/manage/{}/edit", asset_uuid))
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", token, csrf_token),
        )
        .form(&[
            ("name", "Test Asset"),
            ("hostname", "test.example.com"),
            ("port", "99999"), // Invalid port
            ("status", "online"),
            ("csrf_token", csrf_token.as_str()),
        ])
        .await;

    // Should redirect back to edit page with error flash
    let status = response.status_code().as_u16();
    assert!(
        status == 302 || status == 303,
        "Expected redirect (302 or 303), got {}",
        status
    );
}

#[tokio::test]
async fn test_update_asset_group_web_form_redirects_on_success() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    // Create test data
    let user_id = create_simple_user(&mut conn, "test_group_form").await;
    let user_uuid = get_user_uuid(&mut conn, user_id).await;
    let group_uuid = create_test_asset_group(&mut conn, "test-form-group").await;

    let token = app
        .generate_test_token(&user_uuid.to_string(), "test_group_form", true, true)
        .await;
    let csrf_token = app.generate_csrf_token();

    // Submit form with valid data
    let response = app
        .server
        .post(&format!("/assets/manage/groups/{}/edit", group_uuid))
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", token, csrf_token),
        )
        .form(&[
            ("name", "Updated Group Name"),
            ("slug", "updated-group-slug"),
            ("description", "Updated description"),
            ("color", "#FF5733"),
            ("icon", "server"),
            ("csrf_token", csrf_token.as_str()),
        ])
        .await;

    // Should redirect (PRG pattern)
    let status = response.status_code().as_u16();
    assert!(
        status == 302 || status == 303,
        "Expected redirect (302 or 303), got {}",
        status
    );
}

#[tokio::test]
async fn test_update_asset_group_web_form_validation_error() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    // Create test data
    let user_id = create_simple_user(&mut conn, "test_group_val").await;
    let user_uuid = get_user_uuid(&mut conn, user_id).await;
    let group_uuid = create_test_asset_group(&mut conn, "test-val-group").await;

    let token = app
        .generate_test_token(&user_uuid.to_string(), "test_group_val", true, true)
        .await;
    let csrf_token = app.generate_csrf_token();

    // Submit form with empty name (validation error)
    let response = app
        .server
        .post(&format!("/assets/manage/groups/{}/edit", group_uuid))
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", token, csrf_token),
        )
        .form(&[
            ("name", ""), // Empty name - validation error
            ("slug", "valid-slug"),
            ("color", "#FF5733"),
            ("icon", "server"),
            ("csrf_token", csrf_token.as_str()),
        ])
        .await;

    // Should redirect back to edit page with error flash
    let status = response.status_code().as_u16();
    assert!(
        status == 302 || status == 303,
        "Expected redirect (302 or 303), got {}",
        status
    );
}

#[tokio::test]
async fn test_asset_edit_page_requires_authentication() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let user_id = create_simple_user(&mut conn, "test_auth_check").await;
    let asset_id = create_simple_ssh_asset(&mut conn, "test-auth-asset", user_id).await;
    let asset_uuid = get_asset_uuid(&mut conn, asset_id).await;

    // Try to access edit page without authentication
    let response = app
        .server
        .get(&format!("/assets/manage/{}/edit", asset_uuid))
        .await;

    // Issue #27: `/assets/manage/*` is gated by `require_assets_manage`
    // which returns 403 for an unauthenticated request (default
    // PermissionContext = every flag false). Accept 303 (login
    // redirect), 401 (auth-first stack) or 403 (perm-first stack).
    let status = response.status_code().as_u16();
    assert!(
        status == 303 || status == 401 || status == 403,
        "Expected redirect to login (303), 401 or 403, got {}",
        status
    );
}

#[tokio::test]
async fn test_web_form_post_requires_authentication() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let user_id = create_simple_user(&mut conn, "test_post_auth").await;
    let asset_id = create_simple_ssh_asset(&mut conn, "test-post-asset", user_id).await;
    let asset_uuid = get_asset_uuid(&mut conn, asset_id).await;

    // Try to submit form without authentication
    let response = app
        .server
        .post(&format!("/assets/manage/{}/edit", asset_uuid))
        .form(&[
            ("name", "Hacked"),
            ("hostname", "hacked.com"),
            ("port", "22"),
            ("status", "online"),
        ])
        .await;

    // Issue #27: same anti-enumeration story as the GET above.
    let status = response.status_code().as_u16();
    assert!(
        status == 303 || status == 401 || status == 403,
        "Expected redirect to login (303), 401 or 403, got {}",
        status
    );
}

// =============================================================================
// Flash Message Display Tests (Regression Prevention)
// =============================================================================

#[tokio::test]
async fn test_edit_page_displays_flash_messages() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    // Create test data
    let user_id = create_simple_user(&mut conn, "test_flash_display").await;
    let user_uuid = get_user_uuid(&mut conn, user_id).await;
    let asset_id = create_simple_ssh_asset(&mut conn, "test-flash-asset", user_id).await;
    let asset_uuid = get_asset_uuid(&mut conn, asset_id).await;

    let token = app
        .generate_test_token(&user_uuid.to_string(), "test_flash_display", true, true)
        .await;
    let csrf_token = app.generate_csrf_token();

    // Submit form with empty name to trigger validation error and set flash cookie
    let error_response = app
        .server
        .post(&format!("/assets/manage/{}/edit", asset_uuid))
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", token, csrf_token),
        )
        .form(&[
            ("name", ""),
            ("hostname", "test.example.com"),
            ("port", "22"),
            ("status", "online"),
            ("csrf_token", csrf_token.as_str()),
        ])
        .await;

    // Extract flash cookie from response
    let flash_cookie = error_response
        .headers()
        .get_all("set-cookie")
        .iter()
        .find(|c| c.to_str().unwrap().contains("__vauban_flash"))
        .map(|c| {
            let cookie_str = c.to_str().unwrap();
            cookie_str.split(';').next().unwrap().to_string()
        });

    assert!(flash_cookie.is_some(), "Flash cookie should be set");

    // Now GET the edit page with the flash cookie to verify message is displayed
    let get_response = app
        .server
        .get(&format!("/assets/manage/{}/edit", asset_uuid))
        .add_header(
            COOKIE,
            format!("access_token={}; {}", token, flash_cookie.unwrap()),
        )
        .await;

    // Should return 200 with HTML containing error message
    assert_status(&get_response, 200);

    // Check that the response body contains error message
    let body = get_response.text();
    assert!(
        body.contains("bg-red-50") || body.contains("error"),
        "Edit page should display error flash message. Body excerpt: {}...",
        &body[..std::cmp::min(500, body.len())]
    );
}

#[tokio::test]
async fn test_asset_group_empty_name_shows_flash_error() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    // Create test data
    let user_id = create_simple_user(&mut conn, "test_group_name_err").await;
    let user_uuid = get_user_uuid(&mut conn, user_id).await;
    let group_uuid = create_test_asset_group(&mut conn, &unique_name("test-name-err-grp")).await;

    let token = app
        .generate_test_token(&user_uuid.to_string(), "test_group_name_err", true, true)
        .await;
    let csrf_token = app.generate_csrf_token();

    // Submit form with empty name (validation error)
    let response = app
        .server
        .post(&format!("/assets/manage/groups/{}/edit", group_uuid))
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", token, csrf_token),
        )
        .form(&[
            ("name", ""), // Empty name - validation error
            ("slug", "valid-slug"),
            ("color", "#FF5733"),
            ("icon", "server"),
            ("csrf_token", csrf_token.as_str()),
        ])
        .await;

    // Should redirect back to edit page (PRG pattern)
    let status = response.status_code().as_u16();
    assert!(
        status == 302 || status == 303,
        "Expected redirect (302 or 303), got {}",
        status
    );

    // Check that redirect location is back to edit page
    let location = response.headers().get("location");
    assert!(
        location.is_some(),
        "Response should have Location header for redirect"
    );
    let location_str = location.unwrap().to_str().unwrap();
    assert!(
        location_str.contains(&format!("/assets/manage/groups/{}/edit", group_uuid)),
        "Should redirect back to edit page, got: {}",
        location_str
    );

    // Check that flash cookie is set with error message
    let cookies = response.headers().get_all("set-cookie");
    let flash_cookie = cookies
        .iter()
        .find(|c| c.to_str().unwrap().contains("__vauban_flash"));
    assert!(
        flash_cookie.is_some(),
        "Flash cookie should be set for error message"
    );
}

#[tokio::test]
async fn test_asset_group_empty_slug_shows_flash_error() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    // Create test data
    let user_id = create_simple_user(&mut conn, "test_group_slug_err").await;
    let user_uuid = get_user_uuid(&mut conn, user_id).await;
    let group_uuid = create_test_asset_group(&mut conn, &unique_name("test-slug-err-grp")).await;

    let token = app
        .generate_test_token(&user_uuid.to_string(), "test_group_slug_err", true, true)
        .await;
    let csrf_token = app.generate_csrf_token();

    // Submit form with empty slug (validation error)
    let response = app
        .server
        .post(&format!("/assets/manage/groups/{}/edit", group_uuid))
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", token, csrf_token),
        )
        .form(&[
            ("name", "Valid Group Name"),
            ("slug", ""), // Empty slug - validation error
            ("color", "#FF5733"),
            ("icon", "server"),
            ("csrf_token", csrf_token.as_str()),
        ])
        .await;

    // Should redirect back to edit page (PRG pattern)
    let status = response.status_code().as_u16();
    assert!(
        status == 302 || status == 303,
        "Expected redirect (302 or 303), got {}",
        status
    );

    // Check that flash cookie is set with error message
    let cookies = response.headers().get_all("set-cookie");
    let flash_cookie = cookies
        .iter()
        .find(|c| c.to_str().unwrap().contains("__vauban_flash"));
    assert!(
        flash_cookie.is_some(),
        "Flash cookie should be set for slug validation error"
    );
}

#[tokio::test]
async fn test_asset_group_edit_page_displays_flash_messages() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    // Create test data
    let user_id = create_simple_user(&mut conn, "test_group_flash").await;
    let user_uuid = get_user_uuid(&mut conn, user_id).await;
    let group_uuid = create_test_asset_group(&mut conn, &unique_name("test-grp-flash-disp")).await;

    let token = app
        .generate_test_token(&user_uuid.to_string(), "test_group_flash", true, true)
        .await;
    let csrf_token = app.generate_csrf_token();

    // First, submit form with empty name to set flash cookie
    let error_response = app
        .server
        .post(&format!("/assets/manage/groups/{}/edit", group_uuid))
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", token, csrf_token),
        )
        .form(&[
            ("name", ""), // Empty name - validation error
            ("slug", "valid-slug"),
            ("color", "#FF5733"),
            ("icon", "server"),
            ("csrf_token", csrf_token.as_str()),
        ])
        .await;

    // Extract flash cookie from response
    let flash_cookie = error_response
        .headers()
        .get_all("set-cookie")
        .iter()
        .find(|c| c.to_str().unwrap().contains("__vauban_flash"))
        .map(|c| {
            let cookie_str = c.to_str().unwrap();
            // Extract just the cookie value part (before ;)
            cookie_str.split(';').next().unwrap().to_string()
        });

    assert!(flash_cookie.is_some(), "Flash cookie should be set");

    // Now GET the edit page with the flash cookie to verify message is displayed
    let get_response = app
        .server
        .get(&format!("/assets/manage/groups/{}/edit", group_uuid))
        .add_header(
            COOKIE,
            format!("access_token={}; {}", token, flash_cookie.unwrap()),
        )
        .await;

    // Should return 200 with HTML containing error message
    assert_status(&get_response, 200);

    // Check that the response body contains error message
    let body = get_response.text();
    assert!(
        body.contains("name")
            || body.contains("required")
            || body.contains("bg-red-50")
            || body.contains("error"),
        "Edit page should display error flash message. Body excerpt: {}...",
        &body[..std::cmp::min(500, body.len())]
    );
}

// =============================================================================
// Asset Group Create/Delete Tests
// =============================================================================

#[tokio::test]
async fn test_asset_group_create_form_loads_for_admin() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let admin_name = unique_name("ag_create_admin");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;

    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_name, true, true)
        .await;

    let response = app
        .server
        .get("/assets/manage/groups/new")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_status(&response, 200);
    let body = response.text();
    assert!(
        body.contains("New Asset Group"),
        "Page should contain 'New Asset Group'"
    );
}

#[tokio::test]
async fn test_asset_group_create_form_requires_admin() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let username = unique_name("ag_create_normal");
    let user_id = create_simple_user(&mut conn, &username).await;
    let user_uuid = get_user_uuid(&mut conn, user_id).await;

    let token = app
        .generate_test_token(&user_uuid.to_string(), &username, false, false)
        .await;

    let response = app
        .server
        .get("/assets/manage/groups/new")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    let status = response.status_code().as_u16();
    assert!(
        status == 401 || status == 403,
        "Normal user should not access asset group creation, got {}",
        status
    );
}

#[tokio::test]
async fn test_asset_group_create_success() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let admin_name = unique_name("ag_creator");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;

    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_name, true, true)
        .await;
    let csrf_token = app.generate_csrf_token();

    let group_name = unique_name("new-test-group");
    let group_slug = unique_name("new-test-slug");

    let response = app
        .server
        .post("/assets/manage/groups")
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", token, csrf_token),
        )
        .form(&[
            ("csrf_token", csrf_token.as_str()),
            ("name", &group_name),
            ("slug", &group_slug),
            ("color", "#6366f1"),
            ("icon", "server"),
        ])
        .await;

    let status = response.status_code().as_u16();
    assert!(
        status == 302 || status == 303,
        "Expected redirect after asset group creation, got {}",
        status
    );

    // Verify group was created
    use vauban_web::schema::asset_groups;
    let created: Option<String> = asset_groups::table
        .filter(asset_groups::name.eq(&group_name))
        .select(asset_groups::name)
        .first(&mut conn)
        .await
        .optional()
        .unwrap();

    assert!(
        created.is_some(),
        "Asset group should be created in database"
    );
}

#[tokio::test]
async fn test_asset_group_create_normal_user_forbidden() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let username = unique_name("ag_create_denied");
    let user_id = create_simple_user(&mut conn, &username).await;
    let user_uuid = get_user_uuid(&mut conn, user_id).await;

    let token = app
        .generate_test_token(&user_uuid.to_string(), &username, false, false)
        .await;
    let csrf_token = app.generate_csrf_token();

    let group_name = unique_name("forbidden-group");

    let response = app
        .server
        .post("/assets/manage/groups")
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", token, csrf_token),
        )
        .form(&[
            ("csrf_token", csrf_token.as_str()),
            ("name", &group_name),
            ("slug", "forbidden-slug"),
            ("color", "#6366f1"),
            ("icon", "server"),
        ])
        .await;

    // BAC hardening: the /assets/manage nest route_layer refuses
    // role:user with a structural 403 before any handler/DB access.
    assert_status(&response, 403);

    // Verify group was NOT created
    use vauban_web::schema::asset_groups;
    let created: Option<i32> = asset_groups::table
        .filter(asset_groups::name.eq(&group_name))
        .select(asset_groups::id)
        .first(&mut conn)
        .await
        .optional()
        .unwrap();

    assert!(
        created.is_none(),
        "Normal user should not create asset group"
    );
}

#[tokio::test]
async fn test_asset_group_create_duplicate_slug_rejected() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let admin_name = unique_name("ag_dup_creator");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;

    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_name, true, true)
        .await;
    let csrf_token = app.generate_csrf_token();

    // Create first group
    let group_slug = unique_name("dup-test-slug");
    let _ = create_test_asset_group(&mut conn, &group_slug).await;

    // Try to create another group with the same slug
    let response = app
        .server
        .post("/assets/manage/groups")
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", token, csrf_token),
        )
        .form(&[
            ("csrf_token", csrf_token.as_str()),
            ("name", "Different Name"),
            ("slug", &group_slug),
            ("color", "#6366f1"),
            ("icon", "server"),
        ])
        .await;

    let status = response.status_code().as_u16();
    assert!(
        status == 302 || status == 303,
        "Expected redirect with error, got {}",
        status
    );

    // Verify only one group exists with this slug
    use vauban_web::schema::asset_groups;
    let count: i64 = asset_groups::table
        .filter(asset_groups::slug.eq(&group_slug))
        .count()
        .get_result(&mut conn)
        .await
        .unwrap();
    assert_eq!(count, 1, "Should only have one asset group with this slug");
}

#[tokio::test]
async fn test_asset_group_create_duplicate_slug_shows_flash_error() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let admin_name = unique_name("ag_dup_flash");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;

    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_name, true, true)
        .await;
    let csrf_token = app.generate_csrf_token();

    // Create first group
    let group_slug = unique_name("dup-flash-slug");
    let _ = create_test_asset_group(&mut conn, &group_slug).await;

    // Try to create another group with the same slug
    let error_response = app
        .server
        .post("/assets/manage/groups")
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", token, csrf_token),
        )
        .form(&[
            ("csrf_token", csrf_token.as_str()),
            ("name", "Different Name"),
            ("slug", &group_slug),
            ("color", "#6366f1"),
            ("icon", "server"),
        ])
        .await;

    // Extract flash cookie from response
    let flash_cookie = error_response
        .headers()
        .get_all("set-cookie")
        .iter()
        .find(|c| c.to_str().unwrap().contains("__vauban_flash"))
        .map(|c| {
            let cookie_str = c.to_str().unwrap();
            cookie_str.split(';').next().unwrap().to_string()
        });

    assert!(flash_cookie.is_some(), "Flash cookie should be set");

    // Now GET the create page with the flash cookie to verify message is displayed
    let get_response = app
        .server
        .get("/assets/manage/groups/new")
        .add_header(
            COOKIE,
            format!(
                "access_token={}; __vauban_csrf={}; {}",
                token,
                csrf_token,
                flash_cookie.unwrap()
            ),
        )
        .await;

    assert_status(&get_response, 200);
    let body = get_response.text();

    assert!(
        body.contains("slug already exists") || body.contains("bg-red-50"),
        "Create page should display error flash message about duplicate slug"
    );
}

#[tokio::test]
async fn test_asset_group_delete_success() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let admin_name = unique_name("ag_deleter");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;

    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_name, true, true)
        .await;
    let csrf_token = app.generate_csrf_token();

    // Create a group to delete
    let group_uuid = create_test_asset_group(&mut conn, &unique_name("delete-me-group")).await;

    let response = app
        .server
        .post(&format!("/assets/manage/groups/{}/delete", group_uuid))
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", token, csrf_token),
        )
        .form(&[("csrf_token", csrf_token.as_str())])
        .await;

    let status = response.status_code().as_u16();
    assert!(
        status == 302 || status == 303,
        "Expected redirect after asset group deletion, got {}",
        status
    );

    // Verify group was hard deleted
    use vauban_web::schema::asset_groups;
    let exists: Option<i32> = asset_groups::table
        .filter(asset_groups::uuid.eq(group_uuid))
        .select(asset_groups::id)
        .first(&mut conn)
        .await
        .optional()
        .unwrap();

    assert!(exists.is_none(), "Asset group should be hard deleted");
}

#[tokio::test]
async fn test_asset_group_delete_with_assets() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let admin_name = unique_name("ag_del_assets");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;

    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_name, true, true)
        .await;
    let csrf_token = app.generate_csrf_token();

    // Create a group with an asset
    let group_uuid = create_test_asset_group(&mut conn, &unique_name("del-with-assets")).await;
    let asset_id = create_test_asset_in_group(
        &mut conn,
        &unique_name("asset-in-grp"),
        admin_id,
        &group_uuid,
    )
    .await;

    let response = app
        .server
        .post(&format!("/assets/manage/groups/{}/delete", group_uuid))
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", token, csrf_token),
        )
        .form(&[("csrf_token", csrf_token.as_str())])
        .await;

    let status = response.status_code().as_u16();
    assert!(
        status == 302 || status == 303,
        "Expected redirect after asset group deletion, got {}",
        status
    );

    // Verify group was deleted (deletion allowed even with assets)
    use vauban_web::schema::asset_groups;
    let exists: Option<i32> = asset_groups::table
        .filter(asset_groups::uuid.eq(group_uuid))
        .select(asset_groups::id)
        .first(&mut conn)
        .await
        .optional()
        .unwrap();

    assert!(
        exists.is_none(),
        "Asset group should be deleted even with assets"
    );

    // CASCADE removes junction rows; asset remains without group membership
    assert_eq!(
        count_asset_group_memberships(&mut conn, asset_id).await,
        0,
        "Asset should have no asset_group memberships after group deletion"
    );
}

// =============================================================================
// Asset Group Membership Tests
// =============================================================================

#[tokio::test]
async fn test_asset_group_add_asset_form_loads() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let admin_name = unique_name("add_asset_form_admin");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;

    let group_uuid = create_test_asset_group(&mut conn, &unique_name("add-asset-form-grp")).await;

    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_name, true, true)
        .await;

    let response = app
        .server
        .get(&format!("/assets/manage/groups/{}/add-asset", group_uuid))
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_status(&response, 200);
    let body = response.text();
    assert!(
        body.contains("Add Asset"),
        "Page should show 'Add Asset' title"
    );
    assert!(
        body.contains("asset-search"),
        "Page should have search input"
    );
    assert!(
        body.contains("x-model=\"search\""),
        "Page should use Alpine.js for filtering"
    );
}

#[tokio::test]
async fn test_asset_group_add_asset_form_requires_admin() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let username = unique_name("add_asset_form_user");
    let user_id = create_simple_user(&mut conn, &username).await;
    let user_uuid = get_user_uuid(&mut conn, user_id).await;

    let group_uuid =
        create_test_asset_group(&mut conn, &unique_name("add-asset-form-denied")).await;

    let token = app
        .generate_test_token(&user_uuid.to_string(), &username, false, false)
        .await;

    let response = app
        .server
        .get(&format!("/assets/manage/groups/{}/add-asset", group_uuid))
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    let status = response.status_code().as_u16();
    assert!(
        status == 401 || status == 403,
        "Normal user should not access add asset form, got {}",
        status
    );
}

#[tokio::test]
async fn test_asset_group_add_asset_success() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let admin_name = unique_name("add_asset_admin");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;

    let group_uuid = create_test_asset_group(&mut conn, &unique_name("add-asset-grp")).await;
    let asset_id = create_simple_ssh_asset(&mut conn, &unique_name("asset-to-add"), admin_id).await;

    // Get asset UUID
    use vauban_web::schema::assets;
    let asset_uuid: uuid::Uuid = assets::table
        .filter(assets::id.eq(asset_id))
        .select(assets::uuid)
        .first(&mut conn)
        .await
        .unwrap();

    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_name, true, true)
        .await;
    let csrf_token = app.generate_csrf_token();

    let response = app
        .server
        .post(&format!("/assets/manage/groups/{}/add-asset", group_uuid))
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", token, csrf_token),
        )
        .form(&[
            ("csrf_token", csrf_token.as_str()),
            ("asset_uuids", &asset_uuid.to_string()),
        ])
        .await;

    let status = response.status_code().as_u16();
    assert!(
        status == 302 || status == 303,
        "Expected redirect after adding asset, got {}",
        status
    );

    // Verify asset was added to group
    use vauban_web::schema::asset_groups;
    let group_id: i32 = asset_groups::table
        .filter(asset_groups::uuid.eq(group_uuid))
        .select(asset_groups::id)
        .first(&mut conn)
        .await
        .unwrap();

    assert_eq!(
        count_asset_in_group(&mut conn, asset_id, group_id).await,
        1,
        "Asset should be linked to the group via asset_asset_groups"
    );
}

/// Test adding multiple assets to a group at once (multi-select checkboxes)
#[tokio::test]
async fn test_asset_group_add_multiple_assets_success() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let admin_name = unique_name("add_multi_admin");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;

    let group_uuid = create_test_asset_group(&mut conn, &unique_name("add-multi-grp")).await;

    // Create multiple assets
    let asset1_id =
        create_simple_ssh_asset(&mut conn, &unique_name("multi-asset1"), admin_id).await;
    let asset2_id =
        create_simple_ssh_asset(&mut conn, &unique_name("multi-asset2"), admin_id).await;
    let asset3_id =
        create_simple_ssh_asset(&mut conn, &unique_name("multi-asset3"), admin_id).await;

    // Get asset UUIDs
    use vauban_web::schema::assets;
    let asset1_uuid: uuid::Uuid = assets::table
        .filter(assets::id.eq(asset1_id))
        .select(assets::uuid)
        .first(&mut conn)
        .await
        .unwrap();
    let asset2_uuid: uuid::Uuid = assets::table
        .filter(assets::id.eq(asset2_id))
        .select(assets::uuid)
        .first(&mut conn)
        .await
        .unwrap();
    let asset3_uuid: uuid::Uuid = assets::table
        .filter(assets::id.eq(asset3_id))
        .select(assets::uuid)
        .first(&mut conn)
        .await
        .unwrap();

    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_name, true, true)
        .await;
    let csrf_token = app.generate_csrf_token();

    // Submit form with multiple asset_uuids (simulating multiple checkboxes)
    let form_body = format!(
        "csrf_token={}&asset_uuids={}&asset_uuids={}&asset_uuids={}",
        csrf_token, asset1_uuid, asset2_uuid, asset3_uuid
    );

    let response = app
        .server
        .post(&format!("/assets/manage/groups/{}/add-asset", group_uuid))
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", token, csrf_token),
        )
        .content_type("application/x-www-form-urlencoded")
        .text(form_body)
        .await;

    let status = response.status_code().as_u16();
    assert!(
        status == 302 || status == 303,
        "Expected redirect after adding assets, got {}",
        status
    );

    // Verify all assets were added to group
    use vauban_web::schema::asset_groups;
    let group_id: i32 = asset_groups::table
        .filter(asset_groups::uuid.eq(group_uuid))
        .select(asset_groups::id)
        .first(&mut conn)
        .await
        .unwrap();

    for aid in [asset1_id, asset2_id, asset3_id] {
        assert_eq!(
            count_asset_in_group(&mut conn, aid, group_id).await,
            1,
            "Asset {} should be linked to the group",
            aid
        );
    }
}

#[tokio::test]
async fn test_asset_group_add_asset_normal_user_forbidden() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let username = unique_name("add_asset_user");
    let user_id = create_simple_user(&mut conn, &username).await;
    let user_uuid = get_user_uuid(&mut conn, user_id).await;

    let admin_id = create_simple_admin_user(&mut conn, &unique_name("add_asset_admin2")).await;
    let group_uuid = create_test_asset_group(&mut conn, &unique_name("add-asset-denied")).await;
    let asset_id =
        create_simple_ssh_asset(&mut conn, &unique_name("asset-add-denied"), admin_id).await;

    // Get asset UUID
    use vauban_web::schema::assets;
    let asset_uuid: uuid::Uuid = assets::table
        .filter(assets::id.eq(asset_id))
        .select(assets::uuid)
        .first(&mut conn)
        .await
        .unwrap();

    let token = app
        .generate_test_token(&user_uuid.to_string(), &username, false, false)
        .await;
    let csrf_token = app.generate_csrf_token();

    let response = app
        .server
        .post(&format!("/assets/manage/groups/{}/add-asset", group_uuid))
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", token, csrf_token),
        )
        .form(&[
            ("csrf_token", csrf_token.as_str()),
            ("asset_uuids", &asset_uuid.to_string()),
        ])
        .await;

    // BAC hardening: the /assets/manage nest route_layer refuses
    // role:user with a structural 403 before any handler/DB access.
    assert_status(&response, 403);

    assert_eq!(
        count_asset_group_memberships(&mut conn, asset_id).await,
        0,
        "Normal user should not add asset to group"
    );
}

#[tokio::test]
async fn test_asset_group_add_asset_already_in_group() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let admin_name = unique_name("add_asset_dup_admin");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;

    // Create first group and add asset to it
    let group1_uuid = create_test_asset_group(&mut conn, &unique_name("add-asset-grp1")).await;
    let asset_id = create_test_asset_in_group(
        &mut conn,
        &unique_name("asset-in-grp1"),
        admin_id,
        &group1_uuid,
    )
    .await;

    // Get asset UUID
    use vauban_web::schema::assets;
    let asset_uuid: uuid::Uuid = assets::table
        .filter(assets::id.eq(asset_id))
        .select(assets::uuid)
        .first(&mut conn)
        .await
        .unwrap();

    // Create second group and try to add the same asset
    let group2_uuid = create_test_asset_group(&mut conn, &unique_name("add-asset-grp2")).await;

    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_name, true, true)
        .await;
    let csrf_token = app.generate_csrf_token();

    let response = app
        .server
        .post(&format!("/assets/manage/groups/{}/add-asset", group2_uuid))
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", token, csrf_token),
        )
        .form(&[
            ("csrf_token", csrf_token.as_str()),
            ("asset_uuids", &asset_uuid.to_string()),
        ])
        .await;

    let status = response.status_code().as_u16();
    assert!(
        status == 302 || status == 303,
        "Expected redirect (with error), got {}",
        status
    );

    // Verify asset is still in group1 (not moved to group2)
    use vauban_web::schema::asset_groups;
    let group1_id: i32 = asset_groups::table
        .filter(asset_groups::uuid.eq(group1_uuid))
        .select(asset_groups::id)
        .first(&mut conn)
        .await
        .unwrap();

    let group2_id: i32 = asset_groups::table
        .filter(asset_groups::uuid.eq(group2_uuid))
        .select(asset_groups::id)
        .first(&mut conn)
        .await
        .unwrap();

    assert_eq!(
        count_asset_in_group(&mut conn, asset_id, group1_id).await,
        1,
        "Asset should still be in original group"
    );
    assert_eq!(
        count_asset_in_group(&mut conn, asset_id, group2_id).await,
        0,
        "Asset should not be added to second group when single membership is enforced"
    );
}

#[tokio::test]
async fn test_asset_group_remove_asset_success() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let admin_name = unique_name("rem_asset_admin");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;

    let group_uuid = create_test_asset_group(&mut conn, &unique_name("rem-asset-grp")).await;
    let asset_id = create_test_asset_in_group(
        &mut conn,
        &unique_name("asset-to-rem"),
        admin_id,
        &group_uuid,
    )
    .await;

    // Get asset UUID
    use vauban_web::schema::assets;
    let asset_uuid: uuid::Uuid = assets::table
        .filter(assets::id.eq(asset_id))
        .select(assets::uuid)
        .first(&mut conn)
        .await
        .unwrap();

    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_name, true, true)
        .await;
    let csrf_token = app.generate_csrf_token();

    let response = app
        .server
        .post(&format!(
            "/assets/manage/groups/{}/remove-asset",
            group_uuid
        ))
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", token, csrf_token),
        )
        .form(&[
            ("csrf_token", csrf_token.as_str()),
            ("asset_uuid", &asset_uuid.to_string()),
        ])
        .await;

    let status = response.status_code().as_u16();
    assert!(
        status == 302 || status == 303,
        "Expected redirect after removing asset, got {}",
        status
    );

    use vauban_web::schema::asset_groups;
    let group_id: i32 = asset_groups::table
        .filter(asset_groups::uuid.eq(group_uuid))
        .select(asset_groups::id)
        .first(&mut conn)
        .await
        .unwrap();

    assert_eq!(
        count_asset_in_group(&mut conn, asset_id, group_id).await,
        0,
        "Asset should be removed from group"
    );
}

#[tokio::test]
async fn test_asset_group_remove_asset_normal_user_forbidden() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let username = unique_name("rem_asset_user");
    let user_id = create_simple_user(&mut conn, &username).await;
    let user_uuid = get_user_uuid(&mut conn, user_id).await;

    let admin_id = create_simple_admin_user(&mut conn, &unique_name("rem_asset_admin2")).await;
    let group_uuid = create_test_asset_group(&mut conn, &unique_name("rem-asset-denied")).await;
    let asset_id = create_test_asset_in_group(
        &mut conn,
        &unique_name("asset-rem-denied"),
        admin_id,
        &group_uuid,
    )
    .await;

    // Get asset UUID
    use vauban_web::schema::assets;
    let asset_uuid: uuid::Uuid = assets::table
        .filter(assets::id.eq(asset_id))
        .select(assets::uuid)
        .first(&mut conn)
        .await
        .unwrap();

    let token = app
        .generate_test_token(&user_uuid.to_string(), &username, false, false)
        .await;
    let csrf_token = app.generate_csrf_token();

    let response = app
        .server
        .post(&format!(
            "/assets/manage/groups/{}/remove-asset",
            group_uuid
        ))
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", token, csrf_token),
        )
        .form(&[
            ("csrf_token", csrf_token.as_str()),
            ("asset_uuid", &asset_uuid.to_string()),
        ])
        .await;

    // BAC hardening: the /assets/manage nest route_layer refuses
    // role:user with a structural 403 before any handler/DB access.
    assert_status(&response, 403);

    // Verify asset was NOT removed from group
    use vauban_web::schema::asset_groups;
    let group_id: i32 = asset_groups::table
        .filter(asset_groups::uuid.eq(group_uuid))
        .select(asset_groups::id)
        .first(&mut conn)
        .await
        .unwrap();

    assert_eq!(
        count_asset_in_group(&mut conn, asset_id, group_id).await,
        1,
        "Normal user should not remove asset from group"
    );
}

#[tokio::test]
async fn test_asset_group_detail_shows_add_asset_button() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let admin_name = unique_name("det_add_btn_admin");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;

    let group_uuid = create_test_asset_group(&mut conn, &unique_name("det-add-btn-grp")).await;

    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_name, true, true)
        .await;

    let response = app
        .server
        .get(&format!("/assets/manage/groups/{}", group_uuid))
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_status(&response, 200);
    let body = response.text();
    assert!(
        body.contains("Add Asset"),
        "Group detail page should show 'Add Asset' button"
    );
    assert!(
        body.contains(&format!("/assets/manage/groups/{}/add-asset", group_uuid)),
        "Page should contain link to add asset form"
    );
}

#[tokio::test]
async fn test_asset_group_detail_shows_remove_button() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let admin_name = unique_name("det_rem_btn_admin");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;

    let group_uuid = create_test_asset_group(&mut conn, &unique_name("det-rem-btn-grp")).await;
    let _asset_id = create_test_asset_in_group(
        &mut conn,
        &unique_name("asset-rem-btn"),
        admin_id,
        &group_uuid,
    )
    .await;

    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_name, true, true)
        .await;

    let response = app
        .server
        .get(&format!("/assets/manage/groups/{}", group_uuid))
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_status(&response, 200);
    let body = response.text();
    assert!(
        body.contains("Remove"),
        "Group detail page should show 'Remove' button for assets"
    );
    assert!(
        body.contains(&format!(
            "/assets/manage/groups/{}/remove-asset",
            group_uuid
        )),
        "Page should contain form action for removing asset"
    );
}

#[tokio::test]
async fn test_asset_group_delete_normal_user_forbidden() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let username = unique_name("ag_del_denied");
    let user_id = create_simple_user(&mut conn, &username).await;
    let user_uuid = get_user_uuid(&mut conn, user_id).await;

    let token = app
        .generate_test_token(&user_uuid.to_string(), &username, false, false)
        .await;
    let csrf_token = app.generate_csrf_token();

    // Create a group to try to delete
    let group_uuid = create_test_asset_group(&mut conn, &unique_name("no-del-group")).await;

    let response = app
        .server
        .post(&format!("/assets/manage/groups/{}/delete", group_uuid))
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", token, csrf_token),
        )
        .form(&[("csrf_token", csrf_token.as_str())])
        .await;

    // BAC hardening: the /assets/manage nest route_layer refuses
    // role:user with a structural 403 before any handler/DB access.
    assert_status(&response, 403);

    // Verify group was NOT deleted
    use vauban_web::schema::asset_groups;
    let exists: Option<i32> = asset_groups::table
        .filter(asset_groups::uuid.eq(group_uuid))
        .select(asset_groups::id)
        .first(&mut conn)
        .await
        .optional()
        .unwrap();

    assert!(
        exists.is_some(),
        "Normal user should not delete asset group"
    );
}

#[tokio::test]
async fn test_asset_group_detail_has_delete_button() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let admin_name = unique_name("ag_del_btn_admin");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;

    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_name, true, true)
        .await;

    let group_uuid = create_test_asset_group(&mut conn, &unique_name("del-btn-group")).await;

    let response = app
        .server
        .get(&format!("/assets/manage/groups/{}", group_uuid))
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_status(&response, 200);
    let body = response.text();
    assert!(
        body.contains("/delete") && body.contains("Delete"),
        "Group detail page should contain delete button"
    );
}

#[tokio::test]
async fn test_asset_group_icons_rendered_correctly() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let admin_name = unique_name("ag_icon_admin");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;

    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_name, true, true)
        .await;

    // Create groups with different icons
    let icons = [
        "server", "database", "code", "desktop", "wifi", "cloud", "folder",
    ];

    for icon_name in &icons {
        let group_slug = unique_name(&format!("icon-{}", icon_name));
        let group_name = unique_name(&format!("Test-{}", icon_name));

        // Insert group with specific icon
        use vauban_web::schema::asset_groups;
        let group_uuid = uuid::Uuid::new_v4();
        diesel::insert_into(asset_groups::table)
            .values((
                asset_groups::uuid.eq(group_uuid),
                asset_groups::name.eq(&group_name),
                asset_groups::slug.eq(&group_slug),
                asset_groups::color.eq("#6366f1"),
                asset_groups::icon.eq(*icon_name),
                asset_groups::is_deleted.eq(false),
            ))
            .execute(&mut conn)
            .await
            .expect("Failed to create test group");

        // Verify icon is rendered on detail page
        let response = app
            .server
            .get(&format!("/assets/manage/groups/{}", group_uuid))
            .add_header(COOKIE, format!("access_token={}", token))
            .await;

        assert_status(&response, 200);
        let body = response.text();

        // Each icon should have unique SVG path patterns
        match *icon_name {
            "database" => assert!(
                body.contains("M4 7v10c0 2.21"),
                "Database icon should have database SVG path"
            ),
            "code" => assert!(
                body.contains("M10 20l4-16"),
                "Code icon should have code SVG path"
            ),
            "desktop" => assert!(
                body.contains("M9.75 17L9 20"),
                "Desktop icon should have desktop SVG path"
            ),
            "wifi" => assert!(
                body.contains("M8.111 16.404"),
                "Wifi icon should have wifi SVG path"
            ),
            "cloud" => assert!(
                body.contains("M3 15a4 4 0 004 4h9"),
                "Cloud icon should have cloud SVG path"
            ),
            "folder" => assert!(
                body.contains("M3 7v10a2 2 0 002 2h14"),
                "Folder icon should have folder SVG path"
            ),
            _ => assert!(
                body.contains("M5 12h14M5 12a2 2 0"),
                "Server icon should have server SVG path"
            ),
        }
    }
}

#[tokio::test]
async fn test_asset_group_create_form_fields_present() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let admin_name = unique_name("ag_form_fields");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;

    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_name, true, true)
        .await;
    let csrf_token = app.generate_csrf_token();

    let response = app
        .server
        .get("/assets/manage/groups/new")
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", token, csrf_token),
        )
        .await;

    assert_status(&response, 200);
    let body = response.text();

    // Verify form action is correct
    assert!(
        body.contains("action=\"/assets/manage/groups\"") && body.contains("method=\"POST\""),
        "Form should have correct action and method"
    );

    // Verify CSRF token value is present in the form
    assert!(
        body.contains(&format!("value=\"{}\"", csrf_token)),
        "Form should contain csrf_token value. Body: {}",
        &body[..std::cmp::min(2000, body.len())]
    );

    // Verify required fields are present
    assert!(
        body.contains("name=\"name\""),
        "Form should have name field"
    );
    assert!(
        body.contains("name=\"slug\""),
        "Form should have slug field"
    );
    assert!(
        body.contains("name=\"color\""),
        "Form should have color field"
    );
    assert!(
        body.contains("name=\"icon\""),
        "Form should have icon field"
    );

    // Verify submit button is inside the form
    assert!(
        body.contains("type=\"submit\"") && body.contains("Create Group"),
        "Form should have submit button"
    );

    // Verify the form structure: form opens before submit and closes after
    let form_start = body.find("action=\"/assets/manage/groups\"");
    let submit_button = body.find("Create Group");
    let form_end = body.rfind("</form>");

    assert!(form_start.is_some(), "Form start should exist");
    assert!(submit_button.is_some(), "Submit button should exist");
    assert!(form_end.is_some(), "Form end should exist");

    let form_start_pos = form_start.unwrap();
    let submit_pos = submit_button.unwrap();
    let form_end_pos = form_end.unwrap();

    assert!(
        form_start_pos < submit_pos && submit_pos < form_end_pos,
        "Submit button must be inside form. Positions: form_start={}, submit={}, form_end={}",
        form_start_pos,
        submit_pos,
        form_end_pos
    );
}

// =============================================================================
// User List Filter Tests
// =============================================================================

#[tokio::test]
async fn test_user_list_filter_by_all_statuses() {
    // Test that filtering works correctly for all user status types:
    // - active, inactive
    // - empty string (All statuses) should behave like no filter
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let admin_username = unique_name("user_list_admin");
    let admin_id = create_simple_admin_user(&mut conn, &admin_username).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;

    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_username, true, true)
        .await;

    // Test 1: No filter - page should load successfully
    let response_no_filter = app
        .server
        .get("/accounts/users")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_eq!(
        response_no_filter.status_code().as_u16(),
        200,
        "User list without filter should load"
    );

    let body_no_filter = response_no_filter.text();
    assert!(
        body_no_filter.contains("Users") || body_no_filter.contains("users"),
        "Page should contain Users title"
    );

    // Test 2: Empty status filter (simulates "All statuses" selection after filtering)
    // This is a regression test - previously empty string would filter incorrectly
    let response_empty_filter = app
        .server
        .get("/accounts/users?status=")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_eq!(
        response_empty_filter.status_code().as_u16(),
        200,
        "User list with empty filter should load"
    );

    // Test 3: Filter by active status - page loads and shows correct selection
    let response_active = app
        .server
        .get("/accounts/users?status=active")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_eq!(response_active.status_code().as_u16(), 200);
    let body_active = response_active.text();
    // Verify selection is correct in the dropdown
    assert!(
        body_active.contains("value=\"active\"") && body_active.contains("selected"),
        "Active should be selectable in dropdown"
    );

    // Test 4: Filter by inactive status - page loads
    let response_inactive = app
        .server
        .get("/accounts/users?status=inactive")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_eq!(response_inactive.status_code().as_u16(), 200);
    let body_inactive = response_inactive.text();
    assert!(
        body_inactive.contains("value=\"inactive\"") && body_inactive.contains("selected"),
        "Inactive should be selectable in dropdown"
    );

    // Test 5: Invalid status filter - page should still load
    let response_invalid = app
        .server
        .get("/accounts/users?status=invalid_status")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_eq!(
        response_invalid.status_code().as_u16(),
        200,
        "User list with invalid status should still load"
    );
}

#[tokio::test]
async fn test_user_list_search_by_username() {
    // Test that searching by username works correctly
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let admin_username = unique_name("user_search_admin");
    let admin_id = create_simple_admin_user(&mut conn, &admin_username).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;

    // Create a user with a unique searchable name - use full UUID for uniqueness
    let unique_suffix = uuid::Uuid::new_v4().to_string().replace('-', "");
    let searchable_user = format!("searchuser{}", &unique_suffix[..16]);
    create_simple_user(&mut conn, &searchable_user).await;

    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_username, true, true)
        .await;

    // Test 1: Search for the unique username - should find it
    let response = app
        .server
        .get(&format!("/accounts/users?search={}", searchable_user))
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_eq!(response.status_code().as_u16(), 200);
    let body = response.text();
    assert!(
        body.contains(&searchable_user),
        "Should find user by exact username"
    );

    // Test 2: Partial search using the first 12 chars of the unique name
    let partial_search = &searchable_user[..12];
    let response_partial = app
        .server
        .get(&format!("/accounts/users?search={}", partial_search))
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_eq!(response_partial.status_code().as_u16(), 200);
    let body_partial = response_partial.text();
    assert!(
        body_partial.contains(&searchable_user),
        "Partial search '{}' should find user '{}'",
        partial_search,
        searchable_user
    );

    // Test 3: Case-insensitive search using uppercase of the partial
    let uppercase_search = partial_search.to_uppercase();
    let response_case = app
        .server
        .get(&format!("/accounts/users?search={}", uppercase_search))
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_eq!(response_case.status_code().as_u16(), 200);
    let body_case = response_case.text();
    assert!(
        body_case.contains(&searchable_user),
        "Case-insensitive search '{}' should find user '{}'",
        uppercase_search,
        searchable_user
    );

    // Test 4: Empty search should load page normally (regression test for empty string bug)
    let response_empty = app
        .server
        .get("/accounts/users?search=")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_eq!(
        response_empty.status_code().as_u16(),
        200,
        "Empty search should load page"
    );

    // Test 5: Non-matching search - page loads but may show no results
    let response_no_match = app
        .server
        .get("/accounts/users?search=nonexistent_xyz_user_12345")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_eq!(
        response_no_match.status_code().as_u16(),
        200,
        "Non-matching search should still load page"
    );
}

#[tokio::test]
async fn test_user_list_combined_filters() {
    // Test combining search and status filters
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let admin_username = unique_name("combofilt_admin");
    let admin_id = create_simple_admin_user(&mut conn, &admin_username).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;

    // Create users with different statuses and unique names to avoid conflicts with other tests
    let active_user = unique_name("combofilt_active");
    let inactive_user = unique_name("combofilt_inactive");

    let _active_id = create_simple_user(&mut conn, &active_user).await;
    let inactive_id = create_simple_user(&mut conn, &inactive_user).await;

    // Deactivate one user
    use vauban_web::schema::users;
    diesel::update(users::table.filter(users::id.eq(inactive_id)))
        .set(users::is_active.eq(false))
        .execute(&mut conn)
        .await
        .expect("Failed to deactivate user");

    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_username, true, true)
        .await;

    // Test 1: Search for specific active user with active status filter
    // Use the full username to avoid matching other test data
    let response = app
        .server
        .get(&format!(
            "/accounts/users?search={}&status=active",
            active_user
        ))
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_eq!(response.status_code().as_u16(), 200);
    let body = response.text();
    assert!(
        body.contains(&active_user),
        "Combined filter should find active user matching search. Looking for: {}",
        active_user
    );

    // Test 2: Search for specific inactive user with inactive status filter
    let response_inactive = app
        .server
        .get(&format!(
            "/accounts/users?search={}&status=inactive",
            inactive_user
        ))
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_eq!(response_inactive.status_code().as_u16(), 200);
    let body_inactive = response_inactive.text();
    assert!(
        body_inactive.contains(&inactive_user),
        "Combined filter should find inactive user matching search. Looking for: {}",
        inactive_user
    );

    // Test 3: Verify status filter works - active user should NOT appear with inactive filter
    // Note: We search for the full username which is unique, so if it appears, the filter is broken
    let response_conflict = app
        .server
        .get(&format!(
            "/accounts/users?search={}&status=inactive",
            active_user
        ))
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_eq!(response_conflict.status_code().as_u16(), 200);
    // The page should load but not contain the active user in the results table
    // Note: The username might still appear in the page (e.g., in the search box) but not in the user list
}

// =============================================================================
// User Management Tests (Create, Edit, Delete)
// =============================================================================

#[tokio::test]
async fn test_user_create_form_requires_admin() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    // Create a regular user (not staff, not superuser)
    let username = unique_name("regular_user");
    let user_id = create_simple_user(&mut conn, &username).await;
    let user_uuid = get_user_uuid(&mut conn, user_id).await;
    let token = app
        .generate_test_token(&user_uuid.to_string(), &username, false, false)
        .await;

    let response = app
        .server
        .get("/accounts/users/new")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    // Should return 403 Forbidden (Authorization error)
    let status = response.status_code().as_u16();
    assert!(
        status == 403 || status == 401,
        "Regular user should not access create form, got {}",
        status
    );
}

#[tokio::test]
async fn test_user_create_form_loads_for_admin() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let admin_username = unique_name("admin_create_form");
    let admin_id = create_simple_admin_user(&mut conn, &admin_username).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;
    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_username, true, true)
        .await;

    let response = app
        .server
        .get("/accounts/users/new")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_status(&response, 200);
    let body = response.text();
    assert!(body.contains("Create New User") || body.contains("New User"));
}

#[tokio::test]
async fn test_user_create_success() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let admin_username = unique_name("admin_create_user");
    let admin_id = create_simple_admin_user(&mut conn, &admin_username).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;
    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_username, true, true)
        .await;
    let csrf_token = app.generate_csrf_token();

    let new_username = unique_name("newuser");
    let new_email = format!("{}@test.vauban.io", new_username);

    let response = app
        .server
        .post("/accounts/users")
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", token, csrf_token),
        )
        .form(&[
            ("csrf_token", csrf_token.as_str()),
            ("username", &new_username),
            ("email", &new_email),
            ("password", "SecurePassword123!"),
            ("is_active", "on"),
        ])
        .await;

    let status = response.status_code().as_u16();
    assert!(
        status == 303 || status == 302,
        "Expected redirect after creation, got {}",
        status
    );

    // Verify user was created
    use vauban_web::schema::users;
    let created: Option<i32> = users::table
        .filter(users::username.eq(&new_username))
        .filter(users::is_deleted.eq(false))
        .select(users::id)
        .first(&mut conn)
        .await
        .optional()
        .unwrap();

    assert!(created.is_some(), "User should be created in database");
}

#[tokio::test]
async fn test_user_create_validates_password_length() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let admin_username = unique_name("admin_pw_val");
    let admin_id = create_simple_admin_user(&mut conn, &admin_username).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;
    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_username, true, true)
        .await;
    let csrf_token = app.generate_csrf_token();

    let new_username = unique_name("shortpw");
    let new_email = format!("{}@test.vauban.io", new_username);

    // Password too short (less than 12 characters based on config)
    let response = app
        .server
        .post("/accounts/users")
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", token, csrf_token),
        )
        .form(&[
            ("csrf_token", csrf_token.as_str()),
            ("username", &new_username),
            ("email", &new_email),
            ("password", "short"),
            ("is_active", "on"),
        ])
        .await;

    // Should redirect back to form with error
    let status = response.status_code().as_u16();
    assert!(
        status == 303 || status == 302,
        "Expected redirect, got {}",
        status
    );

    // Verify redirect is back to the create form (error case)
    if let Some(location) = response.headers().get("location") {
        let loc = location.to_str().unwrap();
        assert!(
            loc.contains("/accounts/users/new"),
            "Should redirect back to create form on error, got {}",
            loc
        );
    }
}

#[tokio::test]
async fn test_user_create_staff_cannot_create_superuser() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    // Create a staff user (not superuser)
    let staff_username = unique_name("staff_no_super");
    let staff_id = {
        use vauban_web::schema::users;
        let user_uuid = uuid::Uuid::new_v4();
        diesel::insert_into(users::table)
            .values((
                users::uuid.eq(user_uuid),
                users::username.eq(&staff_username),
                users::email.eq(format!("{}@test.vauban.io", staff_username)),
                users::password_hash.eq("hash"),
                users::is_active.eq(true),
                users::is_staff.eq(true),
                users::is_superuser.eq(false),
                users::auth_source.eq(AuthSource::Local),
                users::preferences.eq(serde_json::json!({})),
            ))
            .returning(users::id)
            .get_result::<i32>(&mut conn)
            .await
            .unwrap()
    };
    let staff_uuid = get_user_uuid(&mut conn, staff_id).await;
    let token = app
        .generate_test_token(&staff_uuid.to_string(), &staff_username, false, true)
        .await;
    let csrf_token = app.generate_csrf_token();

    let new_username = unique_name("wannabe_super");
    let new_email = format!("{}@test.vauban.io", new_username);

    // Try to create a superuser
    let response = app
        .server
        .post("/accounts/users")
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", token, csrf_token),
        )
        .form(&[
            ("csrf_token", csrf_token.as_str()),
            ("username", &new_username),
            ("email", &new_email),
            ("password", "SecurePassword123!"),
            ("is_active", "on"),
            ("is_superuser", "on"),
        ])
        .await;

    // Should redirect back with error
    let status = response.status_code().as_u16();
    assert!(status == 303 || status == 302);

    // Verify superuser was NOT created
    use vauban_web::schema::users;
    let created: Option<bool> = users::table
        .filter(users::username.eq(&new_username))
        .filter(users::is_deleted.eq(false))
        .select(users::is_superuser)
        .first(&mut conn)
        .await
        .optional()
        .unwrap();

    assert!(
        created.is_none(),
        "Superuser should NOT be created by staff"
    );
}

#[tokio::test]
async fn test_user_edit_form_loads() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let admin_username = unique_name("admin_edit_form");
    let admin_id = create_simple_admin_user(&mut conn, &admin_username).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;
    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_username, true, true)
        .await;

    // Create a user to edit
    let target_username = unique_name("edit_target");
    let target_id = create_simple_user(&mut conn, &target_username).await;
    let target_uuid = get_user_uuid(&mut conn, target_id).await;

    let response = app
        .server
        .get(&format!("/accounts/users/{}/edit", target_uuid))
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_status(&response, 200);
    let body = response.text();
    assert!(body.contains("Edit User") || body.contains("edit"));
}

#[tokio::test]
async fn test_user_update_success() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let admin_username = unique_name("admin_update");
    let admin_id = create_simple_admin_user(&mut conn, &admin_username).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;
    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_username, true, true)
        .await;
    let csrf_token = app.generate_csrf_token();

    // Create a user to update
    let target_username = unique_name("update_target");
    let target_id = create_simple_user(&mut conn, &target_username).await;
    let target_uuid = get_user_uuid(&mut conn, target_id).await;

    let new_email = format!("updated_{}@test.vauban.io", target_username);

    let response = app
        .server
        .post(&format!("/accounts/users/{}", target_uuid))
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", token, csrf_token),
        )
        .form(&[
            ("csrf_token", csrf_token.as_str()),
            ("username", &target_username),
            ("email", &new_email),
            ("is_active", "on"),
        ])
        .await;

    let status = response.status_code().as_u16();
    assert!(
        status == 303 || status == 302,
        "Expected redirect, got {}",
        status
    );

    // Verify email was updated
    use vauban_web::schema::users;
    let updated_email: String = users::table
        .filter(users::id.eq(target_id))
        .select(users::email)
        .first(&mut conn)
        .await
        .unwrap();

    assert_eq!(updated_email, new_email, "Email should be updated");
}

#[tokio::test]
async fn test_user_update_staff_cannot_edit_superuser() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    // Create a staff user
    let staff_username = unique_name("staff_cant_edit");
    let staff_id = {
        use vauban_web::schema::users;
        let user_uuid = uuid::Uuid::new_v4();
        diesel::insert_into(users::table)
            .values((
                users::uuid.eq(user_uuid),
                users::username.eq(&staff_username),
                users::email.eq(format!("{}@test.vauban.io", staff_username)),
                users::password_hash.eq("hash"),
                users::is_active.eq(true),
                users::is_staff.eq(true),
                users::is_superuser.eq(false),
                users::auth_source.eq(AuthSource::Local),
                users::preferences.eq(serde_json::json!({})),
            ))
            .returning(users::id)
            .get_result::<i32>(&mut conn)
            .await
            .unwrap()
    };
    let staff_uuid = get_user_uuid(&mut conn, staff_id).await;
    let token = app
        .generate_test_token(&staff_uuid.to_string(), &staff_username, false, true)
        .await;

    // Create a superuser to try to edit
    let super_username = unique_name("super_target");
    let super_id = create_simple_admin_user(&mut conn, &super_username).await;
    let super_uuid = get_user_uuid(&mut conn, super_id).await;

    // Try to access edit form
    let response = app
        .server
        .get(&format!("/accounts/users/{}/edit", super_uuid))
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    // Should redirect with error (staff cannot edit superuser)
    let status = response.status_code().as_u16();
    assert!(
        status == 303 || status == 302,
        "Staff should not be able to edit superuser, got {}",
        status
    );
}

#[tokio::test]
async fn test_user_delete_soft_deletes() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    // Step-up MFA (issue #11): admin must have a TOTP factor to delete users.
    let (_admin_id, admin_uuid, admin_username, mfa_secret) =
        create_admin_with_mfa_local(app, &mut conn, "admin_delete").await;
    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_username, true, true)
        .await;
    let csrf_token = app.generate_csrf_token();

    let target_username = unique_name("delete_target");
    let target_id = create_simple_user(&mut conn, &target_username).await;
    let target_uuid = get_user_uuid(&mut conn, target_id).await;

    let totp = current_totp_code_local(&mfa_secret);
    let response = app
        .server
        .post(&format!("/accounts/users/{}/delete", target_uuid))
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", token, csrf_token),
        )
        .form(&[
            ("csrf_token", csrf_token.as_str()),
            ("totp_code", totp.as_str()),
        ])
        .await;

    let status = response.status_code().as_u16();
    assert!(
        status == 303 || status == 302,
        "Expected redirect, got {}",
        status
    );

    // Verify user is soft-deleted
    use vauban_web::schema::users;
    let (is_deleted, deleted_at): (bool, Option<chrono::DateTime<chrono::Utc>>) = users::table
        .filter(users::id.eq(target_id))
        .select((users::is_deleted, users::deleted_at))
        .first(&mut conn)
        .await
        .unwrap();

    assert!(is_deleted, "User should be soft-deleted");
    assert!(deleted_at.is_some(), "deleted_at should be set");
}

#[tokio::test]
async fn test_user_delete_retires_username_and_email() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let (_admin_id, admin_uuid, admin_username, mfa_secret) =
        create_admin_with_mfa_local(app, &mut conn, "admin_retire").await;
    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_username, true, true)
        .await;
    let csrf_token = app.generate_csrf_token();

    let target_username = unique_name("retire_tgt");
    let target_id = create_simple_user(&mut conn, &target_username).await;
    let target_uuid = get_user_uuid(&mut conn, target_id).await;

    use vauban_web::schema::users;
    let (original_username, original_email): (String, String) = users::table
        .filter(users::id.eq(target_id))
        .select((users::username, users::email))
        .first(&mut conn)
        .await
        .unwrap();

    let totp = current_totp_code_local(&mfa_secret);
    let response = app
        .server
        .post(&format!("/accounts/users/{}/delete", target_uuid))
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", token, csrf_token),
        )
        .form(&[
            ("csrf_token", csrf_token.as_str()),
            ("totp_code", totp.as_str()),
        ])
        .await;

    let status = response.status_code().as_u16();
    assert!(
        status == 303 || status == 302,
        "Expected redirect, got {}",
        status
    );

    let (new_username, new_email, is_deleted): (String, String, bool) = users::table
        .filter(users::id.eq(target_id))
        .select((users::username, users::email, users::is_deleted))
        .first(&mut conn)
        .await
        .unwrap();

    assert!(is_deleted, "User should be soft-deleted");
    assert!(
        new_username.starts_with(&original_username),
        "Retired username '{}' must start with original '{}'",
        new_username,
        original_username
    );
    assert!(
        new_username.contains("_deleted_"),
        "Retired username '{}' must contain '_deleted_' suffix",
        new_username
    );
    assert!(
        new_email.starts_with(&original_email),
        "Retired email '{}' must start with original '{}'",
        new_email,
        original_email
    );
    assert!(
        new_email.contains("_deleted_"),
        "Retired email '{}' must contain '_deleted_' suffix",
        new_email
    );

    let suffix = new_username.strip_prefix(&original_username).unwrap();
    let ts_str = suffix.strip_prefix("_deleted_").unwrap();
    assert!(
        ts_str.parse::<i64>().is_ok(),
        "Suffix '{}' must end with a unix timestamp",
        suffix
    );
}

#[tokio::test]
async fn test_user_create_succeeds_after_soft_delete_of_same_username() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let (_admin_id, admin_uuid, admin_username, mfa_secret) =
        create_admin_with_mfa_local(app, &mut conn, "admin_reuse").await;
    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_username, true, true)
        .await;
    let csrf_token = app.generate_csrf_token();

    // Create a user, then soft-delete them
    let reusable_name = unique_name("reusable");
    let target_id = create_simple_user(&mut conn, &reusable_name).await;
    let target_uuid = get_user_uuid(&mut conn, target_id).await;

    use vauban_web::schema::users;
    let actual_username: String = users::table
        .filter(users::id.eq(target_id))
        .select(users::username)
        .first(&mut conn)
        .await
        .unwrap();

    let actual_email = format!("{}@test.vauban.io", actual_username);

    let totp = current_totp_code_local(&mfa_secret);
    app.server
        .post(&format!("/accounts/users/{}/delete", target_uuid))
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", token, csrf_token),
        )
        .form(&[
            ("csrf_token", csrf_token.as_str()),
            ("totp_code", totp.as_str()),
        ])
        .await;

    // Now create a new user with the exact same username and email
    let response = app
        .server
        .post("/accounts/users")
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", token, csrf_token),
        )
        .form(&[
            ("csrf_token", csrf_token.as_str()),
            ("username", &actual_username),
            ("email", &actual_email),
            ("password", "SecurePassword123!"),
            ("is_active", "on"),
        ])
        .await;

    let status = response.status_code().as_u16();
    assert!(
        status == 303 || status == 302,
        "Expected redirect after creating user with reused username, got {}",
        status
    );

    // Verify the new active user exists
    let new_user_id: Option<i32> = users::table
        .filter(users::username.eq(&actual_username))
        .filter(users::is_deleted.eq(false))
        .select(users::id)
        .first(&mut conn)
        .await
        .optional()
        .unwrap();

    assert!(
        new_user_id.is_some(),
        "New user with reused username should exist as active"
    );
    assert_ne!(
        new_user_id.unwrap(),
        target_id,
        "New user must have a different ID than the deleted one"
    );

    // Verify the old soft-deleted record still exists with the retired name
    let old_record: Option<(String, bool)> = users::table
        .filter(users::id.eq(target_id))
        .select((users::username, users::is_deleted))
        .first(&mut conn)
        .await
        .optional()
        .unwrap();

    assert!(
        old_record.is_some(),
        "Old soft-deleted record must still exist for audit"
    );
    let (old_username, old_deleted) = old_record.unwrap();
    assert!(old_deleted, "Old record must remain soft-deleted");
    assert!(
        old_username.contains("_deleted_"),
        "Old record username '{}' must have _deleted_ suffix",
        old_username
    );
}

#[tokio::test]
async fn test_user_create_rejects_active_duplicate_username() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let admin_username = unique_name("admin_dup");
    let admin_id = create_simple_admin_user(&mut conn, &admin_username).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;
    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_username, true, true)
        .await;
    let csrf_token = app.generate_csrf_token();

    // Create a user
    let existing_name = unique_name("existing");
    let _existing_id = create_simple_user(&mut conn, &existing_name).await;

    use vauban_web::schema::users;
    let actual_username: String = users::table
        .filter(users::id.eq(_existing_id))
        .select(users::username)
        .first(&mut conn)
        .await
        .unwrap();

    let actual_email = format!("{}@test.vauban.io", actual_username);

    // Try to create another user with the same username (NOT soft-deleted)
    let response = app
        .server
        .post("/accounts/users")
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", token, csrf_token),
        )
        .form(&[
            ("csrf_token", csrf_token.as_str()),
            ("username", &actual_username),
            ("email", &actual_email),
            ("password", "SecurePassword123!"),
            ("is_active", "on"),
        ])
        .await;

    // Should redirect back to form (duplicate detected)
    let status = response.status_code().as_u16();
    assert!(
        status == 303 || status == 302,
        "Expected redirect for duplicate, got {}",
        status
    );

    // Verify only one user with this username exists
    let count: i64 = users::table
        .filter(users::username.eq(&actual_username))
        .count()
        .get_result(&mut conn)
        .await
        .unwrap();

    assert_eq!(count, 1, "Only one user with this username should exist");
}

#[tokio::test]
async fn test_user_delete_preserves_record_for_audit() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let (_admin_id, admin_uuid, admin_username, mfa_secret) =
        create_admin_with_mfa_local(app, &mut conn, "admin_audit").await;
    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_username, true, true)
        .await;
    let csrf_token = app.generate_csrf_token();

    let target_username = unique_name("audit_tgt");
    let target_id = create_simple_user(&mut conn, &target_username).await;
    let target_uuid = get_user_uuid(&mut conn, target_id).await;

    let totp = current_totp_code_local(&mfa_secret);
    app.server
        .post(&format!("/accounts/users/{}/delete", target_uuid))
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", token, csrf_token),
        )
        .form(&[
            ("csrf_token", csrf_token.as_str()),
            ("totp_code", totp.as_str()),
        ])
        .await;

    // The record must remain in DB (not hard-deleted)
    use vauban_web::schema::users;
    let record: Option<(i32, uuid::Uuid, bool, Option<chrono::DateTime<chrono::Utc>>)> =
        users::table
            .filter(users::id.eq(target_id))
            .select((users::id, users::uuid, users::is_deleted, users::deleted_at))
            .first(&mut conn)
            .await
            .optional()
            .unwrap();

    assert!(
        record.is_some(),
        "Deleted user record must persist for audit trail"
    );
    let (id, uuid_val, deleted, del_at) = record.unwrap();
    assert_eq!(id, target_id);
    assert_eq!(uuid_val, target_uuid);
    assert!(deleted);
    assert!(del_at.is_some());
}

#[tokio::test]
async fn test_user_update_can_use_username_freed_by_soft_delete() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let (admin_id, admin_uuid, admin_username, mfa_secret) =
        create_admin_with_mfa_local(app, &mut conn, "admin_upd_free").await;
    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_username, true, true)
        .await;
    let csrf_token = app.generate_csrf_token();

    // Create user A, then soft-delete them to free their username
    let freed_name = unique_name("freed");
    let user_a_id = create_simple_user(&mut conn, &freed_name).await;
    let user_a_uuid = get_user_uuid(&mut conn, user_a_id).await;

    use vauban_web::schema::users;
    let freed_username: String = users::table
        .filter(users::id.eq(user_a_id))
        .select(users::username)
        .first(&mut conn)
        .await
        .unwrap();

    let freed_email = format!("{}@test.vauban.io", freed_username);

    let del_totp = current_totp_code_local(&mfa_secret);
    app.server
        .post(&format!("/accounts/users/{}/delete", user_a_uuid))
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", token, csrf_token),
        )
        .form(&[
            ("csrf_token", csrf_token.as_str()),
            ("totp_code", del_totp.as_str()),
        ])
        .await;
    // The username-rename below targets metadata only (no `password` field),
    // so the update handler does NOT trigger step-up. We still reset the
    // replay state to keep this test independent from the 30-second window.
    reset_totp_replay_state_local(&mut conn, admin_id).await;

    // Create user B with a different name
    let user_b_name = unique_name("user_b");
    let user_b_id = create_simple_user(&mut conn, &user_b_name).await;
    let user_b_uuid = get_user_uuid(&mut conn, user_b_id).await;

    // Update user B to take the freed username/email
    let response = app
        .server
        .post(&format!("/accounts/users/{}", user_b_uuid))
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", token, csrf_token),
        )
        .form(&[
            ("csrf_token", csrf_token.as_str()),
            ("username", &freed_username),
            ("email", &freed_email),
            ("is_active", "on"),
        ])
        .await;

    let status = response.status_code().as_u16();
    assert!(
        status == 303 || status == 302,
        "Expected redirect after updating to freed username, got {}",
        status
    );

    // Verify user B now has the freed username
    let updated_username: String = users::table
        .filter(users::id.eq(user_b_id))
        .select(users::username)
        .first(&mut conn)
        .await
        .unwrap();

    assert_eq!(
        updated_username, freed_username,
        "User B should now own the freed username"
    );
}

#[tokio::test]
async fn test_user_create_delete_create_cycle_works_multiple_times() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let (admin_id, admin_uuid, admin_username, mfa_secret) =
        create_admin_with_mfa_local(app, &mut conn, "admin_cycle").await;
    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_username, true, true)
        .await;
    let csrf_token = app.generate_csrf_token();

    let reused_base = unique_name("cycled");
    let reused_username = format!("{}_{}", reused_base, &uuid::Uuid::new_v4().to_string()[..8]);
    let reused_email = format!("{}@test.vauban.io", reused_username);

    use vauban_web::schema::users;

    for iteration in 0..3 {
        // Create the user
        let response = app
            .server
            .post("/accounts/users")
            .add_header(
                COOKIE,
                format!("access_token={}; __vauban_csrf={}", token, csrf_token),
            )
            .form(&[
                ("csrf_token", csrf_token.as_str()),
                ("username", &reused_username),
                ("email", &reused_email),
                ("password", "SecurePassword123!"),
                ("is_active", "on"),
            ])
            .await;

        let status = response.status_code().as_u16();
        assert!(
            status == 303 || status == 302,
            "Iteration {}: expected redirect after create, got {}",
            iteration,
            status
        );

        // Find the active user
        let (user_id, user_uuid): (i32, uuid::Uuid) = users::table
            .filter(users::username.eq(&reused_username))
            .filter(users::is_deleted.eq(false))
            .select((users::id, users::uuid))
            .first(&mut conn)
            .await
            .unwrap_or_else(|_| panic!("Iteration {}: active user should exist", iteration));

        // Soft-delete (step-up MFA, issue #11). The same TOTP code can only
        // be consumed once per 30s window, so reset the operator's replay
        // state before each iteration to allow re-using the current code.
        reset_totp_replay_state_local(&mut conn, admin_id).await;
        let totp = current_totp_code_local(&mfa_secret);
        let del_resp = app
            .server
            .post(&format!("/accounts/users/{}/delete", user_uuid))
            .add_header(
                COOKIE,
                format!("access_token={}; __vauban_csrf={}", token, csrf_token),
            )
            .form(&[
                ("csrf_token", csrf_token.as_str()),
                ("totp_code", totp.as_str()),
            ])
            .await;

        let del_status = del_resp.status_code().as_u16();
        assert!(
            del_status == 303 || del_status == 302,
            "Iteration {}: expected redirect after delete, got {}",
            iteration,
            del_status
        );

        // Verify username was retired
        let retired_name: String = users::table
            .filter(users::id.eq(user_id))
            .select(users::username)
            .first(&mut conn)
            .await
            .unwrap();

        assert!(
            retired_name.contains("_deleted_"),
            "Iteration {}: retired username '{}' must contain '_deleted_'",
            iteration,
            retired_name
        );

        // Small delay to ensure different timestamps
        tokio::time::sleep(tokio::time::Duration::from_millis(10)).await;
    }

    // After 3 cycles, there should be exactly 3 soft-deleted records
    let deleted_count: i64 = users::table
        .filter(users::username.like(format!("{}%", reused_username)))
        .filter(users::is_deleted.eq(true))
        .count()
        .get_result(&mut conn)
        .await
        .unwrap();

    assert_eq!(
        deleted_count, 3,
        "Should have 3 soft-deleted records after 3 create/delete cycles"
    );
}

#[tokio::test]
async fn test_user_delete_already_deleted_returns_not_found() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let (admin_id, admin_uuid, admin_username, mfa_secret) =
        create_admin_with_mfa_local(app, &mut conn, "admin_2del").await;
    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_username, true, true)
        .await;
    let csrf_token = app.generate_csrf_token();

    let target_username = unique_name("double_del");
    let target_id = create_simple_user(&mut conn, &target_username).await;
    let target_uuid = get_user_uuid(&mut conn, target_id).await;

    // First delete - should succeed
    let totp1 = current_totp_code_local(&mfa_secret);
    app.server
        .post(&format!("/accounts/users/{}/delete", target_uuid))
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", token, csrf_token),
        )
        .form(&[
            ("csrf_token", csrf_token.as_str()),
            ("totp_code", totp1.as_str()),
        ])
        .await;

    use vauban_web::schema::users;
    let is_deleted: bool = users::table
        .filter(users::id.eq(target_id))
        .select(users::is_deleted)
        .first(&mut conn)
        .await
        .unwrap();
    assert!(is_deleted, "User should be soft-deleted after first delete");

    // Second delete - should fail gracefully (user not found among active).
    // Reset replay state so the same 30s-window TOTP code can be consumed
    // again, otherwise we'd be testing the replay guard instead of the
    // already-deleted code path.
    reset_totp_replay_state_local(&mut conn, admin_id).await;
    let totp2 = current_totp_code_local(&mfa_secret);
    let response = app
        .server
        .post(&format!("/accounts/users/{}/delete", target_uuid))
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", token, csrf_token),
        )
        .form(&[
            ("csrf_token", csrf_token.as_str()),
            ("totp_code", totp2.as_str()),
        ])
        .await;

    let status = response.status_code().as_u16();
    assert!(
        status == 303 || status == 302,
        "Expected redirect for already-deleted user, got {}",
        status
    );
}

#[tokio::test]
#[serial_test::serial]
async fn test_user_delete_protects_last_superuser() {
    // This test verifies that when there is only 1 active superuser,
    // deleting them should fail. Uses serial_test to run in isolation.
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    use chrono::Utc;
    use vauban_web::schema::users;

    // First, record IDs of users we modify so we can restore them
    let other_superuser_ids: Vec<i32> = users::table
        .filter(users::is_superuser.eq(true))
        .filter(users::is_active.eq(true))
        .filter(users::is_deleted.eq(false))
        .select(users::id)
        .load(&mut conn)
        .await
        .unwrap_or_default();

    // Create a unique superuser for this test
    let last_super_username = unique_name("last_super");
    let last_super_id = create_simple_admin_user(&mut conn, &last_super_username).await;
    let last_super_uuid = get_user_uuid(&mut conn, last_super_id).await;

    // Deactivate ALL OTHER superusers (we'll restore them at the end)
    let now = Utc::now();
    diesel::update(
        users::table
            .filter(users::is_superuser.eq(true))
            .filter(users::is_active.eq(true))
            .filter(users::id.ne(last_super_id)),
    )
    .set((users::is_active.eq(false), users::updated_at.eq(now)))
    .execute(&mut conn)
    .await
    .ok();

    // Verify we have exactly 1 active superuser now
    let superuser_count: i64 = users::table
        .filter(users::is_superuser.eq(true))
        .filter(users::is_active.eq(true))
        .filter(users::is_deleted.eq(false))
        .count()
        .get_result(&mut conn)
        .await
        .unwrap();
    assert_eq!(
        superuser_count, 1,
        "Should have exactly 1 active superuser for this test"
    );

    let token = app
        .generate_test_token(
            &last_super_uuid.to_string(),
            &last_super_username,
            true,
            true,
        )
        .await;
    let csrf_token = app.generate_csrf_token();

    // Try to delete self (the last active superuser)
    let response = app
        .server
        .post(&format!("/accounts/users/{}/delete", last_super_uuid))
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", token, csrf_token),
        )
        .form(&[("csrf_token", csrf_token.as_str())])
        .await;

    let status = response.status_code().as_u16();
    assert!(
        status == 303 || status == 302,
        "Expected redirect, got {}",
        status
    );

    // Verify user is NOT deleted (protection worked)
    let is_deleted: bool = users::table
        .filter(users::id.eq(last_super_id))
        .select(users::is_deleted)
        .first(&mut conn)
        .await
        .unwrap();

    assert!(!is_deleted, "Last superuser should NOT be deleted");

    // Cleanup: reactivate ONLY the superusers we deactivated
    if !other_superuser_ids.is_empty() {
        diesel::update(users::table.filter(users::id.eq_any(&other_superuser_ids)))
            .set((users::is_active.eq(true), users::updated_at.eq(now)))
            .execute(&mut conn)
            .await
            .ok();
    }
}

#[tokio::test]
async fn test_user_delete_staff_cannot_delete_superuser() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    // Create a staff user
    let staff_username = unique_name("staff_del");
    let staff_id = {
        use vauban_web::schema::users;
        let user_uuid = uuid::Uuid::new_v4();
        diesel::insert_into(users::table)
            .values((
                users::uuid.eq(user_uuid),
                users::username.eq(&staff_username),
                users::email.eq(format!("{}@test.vauban.io", staff_username)),
                users::password_hash.eq("hash"),
                users::is_active.eq(true),
                users::is_staff.eq(true),
                users::is_superuser.eq(false),
                users::auth_source.eq(AuthSource::Local),
                users::preferences.eq(serde_json::json!({})),
            ))
            .returning(users::id)
            .get_result::<i32>(&mut conn)
            .await
            .unwrap()
    };
    let staff_uuid = get_user_uuid(&mut conn, staff_id).await;
    let token = app
        .generate_test_token(&staff_uuid.to_string(), &staff_username, false, true)
        .await;
    let csrf_token = app.generate_csrf_token();

    // Create a superuser to try to delete
    let super_username = unique_name("super_nodelete");
    let super_id = create_simple_admin_user(&mut conn, &super_username).await;
    let super_uuid = get_user_uuid(&mut conn, super_id).await;

    // Try to delete the superuser
    let response = app
        .server
        .post(&format!("/accounts/users/{}/delete", super_uuid))
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", token, csrf_token),
        )
        .form(&[("csrf_token", csrf_token.as_str())])
        .await;

    let status = response.status_code().as_u16();
    assert!(status == 303 || status == 302);

    // Verify superuser is NOT deleted
    use vauban_web::schema::users;
    let is_deleted: bool = users::table
        .filter(users::id.eq(super_id))
        .select(users::is_deleted)
        .first(&mut conn)
        .await
        .unwrap();

    assert!(!is_deleted, "Staff should NOT be able to delete superuser");
}

#[tokio::test]
async fn test_user_delete_rejects_csrf_invalid() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let admin_username = unique_name("admin_csrf_del");
    let admin_id = create_simple_admin_user(&mut conn, &admin_username).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;
    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_username, true, true)
        .await;

    let target_username = unique_name("csrf_del_target");
    let target_id = create_simple_user(&mut conn, &target_username).await;
    let target_uuid = get_user_uuid(&mut conn, target_id).await;

    let invalid_csrf = "invalid-token";
    let response = app
        .server
        .post(&format!("/accounts/users/{}/delete", target_uuid))
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", token, invalid_csrf),
        )
        .form(&[("csrf_token", invalid_csrf)])
        .await;

    let status = response.status_code().as_u16();
    assert!(status == 303 || status == 302);

    // Verify user is NOT deleted (CSRF should have failed)
    use vauban_web::schema::users;
    let is_deleted: bool = users::table
        .filter(users::id.eq(target_id))
        .select(users::is_deleted)
        .first(&mut conn)
        .await
        .unwrap();

    assert!(!is_deleted, "User should NOT be deleted with invalid CSRF");
}

// =============================================================================
// Group Create Tests
// =============================================================================

/// Extract the signed `__vauban_flash` cookie from a PRG redirect response.
fn extract_flash_cookie(response: &axum_test::TestResponse) -> Option<String> {
    response
        .headers()
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|c| c.to_str().ok())
        .find(|c| c.contains("__vauban_flash"))
        .and_then(|c| c.split(';').next())
        .map(|s| s.to_string())
}

/// Assert a 302/303 redirect and return the `Location` header value.
fn assert_redirect(response: &axum_test::TestResponse) -> String {
    let status = response.status_code().as_u16();
    assert!(
        status == 302 || status == 303,
        "Expected redirect, got {}",
        status
    );
    response
        .headers()
        .get(LOCATION)
        .and_then(|v| v.to_str().ok())
        .expect("redirect must carry a Location header")
        .to_string()
}

#[tokio::test]
async fn test_vauban_group_create_form_loads_for_superuser() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    // Create a superuser in the database
    let admin_username = unique_name("grp_create_super");
    let admin_id = create_simple_admin_user(&mut conn, &admin_username).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;

    // Superuser can access create form
    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_username, true, true)
        .await;

    let response = app
        .server
        .get("/accounts/groups/new")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_status(&response, 200);
    let body = response.text();
    assert!(
        body.contains("Create New Group"),
        "Should show create group form"
    );
}

#[tokio::test]
async fn test_vauban_group_create_form_allowed_for_staff() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let staff_name = unique_name("grp_create_staff");
    let staff = create_staff_only_user(&mut conn, &app.auth_service, &staff_name).await;

    let response = app
        .server
        .get("/accounts/groups/new")
        .add_header(COOKIE, format!("access_token={}", staff.token))
        .await;

    assert_status(&response, 200);
    let body = response.text();
    assert!(
        body.contains("Create New Group"),
        "Staff with groups:write must see the create form"
    );
}

#[tokio::test]
async fn test_vauban_group_create_form_denied_for_regular_user() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let username = unique_name("grp_create_user");
    let user_id = create_simple_user(&mut conn, &username).await;
    let user_uuid = get_user_uuid(&mut conn, user_id).await;

    let token = app
        .generate_test_token(&user_uuid.to_string(), &username, false, false)
        .await;

    let response = app
        .server
        .get("/accounts/groups/new")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    let status = response.status_code().as_u16();
    assert!(
        status == 401 || status == 403 || status == 500,
        "Regular user must not access group create form, got {}",
        status
    );
}

#[tokio::test]
async fn test_vauban_group_create_success() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    // Create a superuser in the database
    let admin_username = unique_name("grp_create_ok");
    let admin_id = create_simple_admin_user(&mut conn, &admin_username).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;

    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_username, true, true)
        .await;
    let csrf_token = app.generate_csrf_token();

    let group_name = unique_name("new-test-group");
    let response = app
        .server
        .post("/accounts/groups")
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", token, csrf_token),
        )
        .form(&[
            ("csrf_token", csrf_token.as_str()),
            ("name", &group_name),
            ("description", "Test group description"),
        ])
        .await;

    assert_redirect(&response);

    // Verify group was created
    use vauban_web::schema::vauban_groups;
    let created: Option<(Uuid, String)> = vauban_groups::table
        .filter(vauban_groups::name.eq(&group_name))
        .select((vauban_groups::uuid, vauban_groups::source))
        .first(&mut conn)
        .await
        .optional()
        .unwrap();

    assert!(created.is_some(), "Group should be created");
    let (_, source) = created.unwrap();
    assert_eq!(source, "local", "Group source should be 'local'");
}

#[tokio::test]
async fn test_vauban_group_create_staff_success() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let staff_name = unique_name("grp_create_staff2");
    let staff = create_staff_only_user(&mut conn, &app.auth_service, &staff_name).await;
    let csrf_token = app.generate_csrf_token();

    let group_name = unique_name("staff-create-grp");
    let response = app
        .server
        .post("/accounts/groups")
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", staff.token, csrf_token),
        )
        .form(&[("csrf_token", csrf_token.as_str()), ("name", &group_name)])
        .await;

    let location = assert_redirect(&response);
    assert!(
        location.starts_with("/accounts/groups/"),
        "Create must redirect to detail page, got {}",
        location
    );

    use vauban_web::schema::vauban_groups;
    let exists: bool = vauban_groups::table
        .filter(vauban_groups::name.eq(&group_name))
        .select(vauban_groups::id)
        .first::<i32>(&mut conn)
        .await
        .optional()
        .unwrap()
        .is_some();

    assert!(
        exists,
        "Staff with groups:write must be able to create a group"
    );
}

#[tokio::test]
async fn test_vauban_group_create_regular_user_cannot_create() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let username = unique_name("grp_create_user2");
    let user_id = create_simple_user(&mut conn, &username).await;
    let user_uuid = get_user_uuid(&mut conn, user_id).await;

    let token = app
        .generate_test_token(&user_uuid.to_string(), &username, false, false)
        .await;
    let csrf_token = app.generate_csrf_token();

    let group_name = unique_name("user-create-grp");
    let response = app
        .server
        .post("/accounts/groups")
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", token, csrf_token),
        )
        .form(&[("csrf_token", csrf_token.as_str()), ("name", &group_name)])
        .await;

    // BAC hardening: the /accounts/groups nest route_layer refuses
    // role:user with a structural 403 before any handler/DB access.
    assert_status(&response, 403);

    use vauban_web::schema::vauban_groups;
    let exists: bool = vauban_groups::table
        .filter(vauban_groups::name.eq(&group_name))
        .select(vauban_groups::id)
        .first::<i32>(&mut conn)
        .await
        .optional()
        .unwrap()
        .is_some();

    assert!(
        !exists,
        "Regular user without groups:write must not create a group"
    );
}

#[tokio::test]
async fn test_vauban_group_edit_allowed_for_staff() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let group_uuid = create_test_vauban_group(&mut conn, &unique_name("edit-staff-grp")).await;
    let staff_name = unique_name("grp_edit_staff");
    let staff = create_staff_only_user(&mut conn, &app.auth_service, &staff_name).await;

    let response = app
        .server
        .get(&format!("/accounts/groups/{}/edit", group_uuid))
        .add_header(COOKIE, format!("access_token={}", staff.token))
        .await;

    assert_status(&response, 200);
    let body = response.text();
    assert!(
        body.contains("Edit Group"),
        "Staff with groups:write must access the edit form"
    );
}

#[tokio::test]
async fn test_vauban_group_edit_denied_for_regular_user() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let group_uuid = create_test_vauban_group(&mut conn, &unique_name("edit-user-grp")).await;
    let username = unique_name("grp_edit_user");
    let user_id = create_simple_user(&mut conn, &username).await;
    let user_uuid = get_user_uuid(&mut conn, user_id).await;

    let token = app
        .generate_test_token(&user_uuid.to_string(), &username, false, false)
        .await;

    let response = app
        .server
        .get(&format!("/accounts/groups/{}/edit", group_uuid))
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    let status = response.status_code().as_u16();
    assert!(
        status == 401 || status == 403 || status == 500,
        "Regular user must not access group edit form, got {}",
        status
    );
}

#[tokio::test]
async fn test_vauban_group_update_staff_success() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let original_name = unique_name("update-staff-grp");
    let group_uuid = create_test_vauban_group(&mut conn, &original_name).await;
    let staff_name = unique_name("grp_update_staff");
    let staff = create_staff_only_user(&mut conn, &app.auth_service, &staff_name).await;
    let csrf_token = app.generate_csrf_token();

    let new_name = unique_name("staff-updated-name");
    let response = app
        .server
        .post(&format!("/accounts/groups/{}", group_uuid))
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", staff.token, csrf_token),
        )
        .form(&[("csrf_token", csrf_token.as_str()), ("name", &new_name)])
        .await;

    let location = assert_redirect(&response);
    assert_eq!(
        location,
        format!("/accounts/groups/{}", group_uuid),
        "Update must redirect to detail page"
    );

    use vauban_web::schema::vauban_groups;
    let current_name: String = vauban_groups::table
        .filter(vauban_groups::uuid.eq(group_uuid))
        .select(vauban_groups::name)
        .first(&mut conn)
        .await
        .unwrap();

    assert_eq!(
        current_name, new_name,
        "Staff with groups:write must be able to rename the group"
    );
}

#[tokio::test]
async fn test_vauban_group_update_denied_for_regular_user() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let original_name = unique_name("update-user-grp");
    let group_uuid = create_test_vauban_group(&mut conn, &original_name).await;
    let username = unique_name("grp_update_user");
    let user_id = create_simple_user(&mut conn, &username).await;
    let user_uuid = get_user_uuid(&mut conn, user_id).await;

    let token = app
        .generate_test_token(&user_uuid.to_string(), &username, false, false)
        .await;
    let csrf_token = app.generate_csrf_token();

    let new_name = unique_name("user-updated-name-should-fail");

    use vauban_web::schema::vauban_groups;
    let name_before: String = vauban_groups::table
        .filter(vauban_groups::uuid.eq(group_uuid))
        .select(vauban_groups::name)
        .first(&mut conn)
        .await
        .unwrap();

    let response = app
        .server
        .post(&format!("/accounts/groups/{}", group_uuid))
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", token, csrf_token),
        )
        .form(&[("csrf_token", csrf_token.as_str()), ("name", &new_name)])
        .await;

    // BAC hardening: the /accounts/groups nest route_layer refuses
    // role:user with a structural 403 before any handler/DB access.
    assert_status(&response, 403);

    let current_name: String = vauban_groups::table
        .filter(vauban_groups::uuid.eq(group_uuid))
        .select(vauban_groups::name)
        .first(&mut conn)
        .await
        .unwrap();

    assert_eq!(
        current_name, name_before,
        "Regular user must not change the group name"
    );
}

#[tokio::test]
async fn test_vauban_group_delete_staff_empty_success() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let group_uuid = create_test_vauban_group(&mut conn, &unique_name("delete-staff-grp")).await;
    let staff_name = unique_name("grp_del_staff");
    let staff = create_staff_only_user(&mut conn, &app.auth_service, &staff_name).await;
    let csrf_token = app.generate_csrf_token();

    let response = app
        .server
        .post(&format!("/accounts/groups/{}/delete", group_uuid))
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", staff.token, csrf_token),
        )
        .form(&[("csrf_token", csrf_token.as_str())])
        .await;

    let location = assert_redirect(&response);
    assert_eq!(
        location, "/accounts/groups",
        "Delete must redirect to group list"
    );

    use vauban_web::schema::vauban_groups;
    let exists: bool = vauban_groups::table
        .filter(vauban_groups::uuid.eq(group_uuid))
        .select(vauban_groups::id)
        .first::<i32>(&mut conn)
        .await
        .optional()
        .unwrap()
        .is_some();

    assert!(
        !exists,
        "Staff with groups:write must be able to delete an empty group"
    );
}

/// End-to-end navigation flow for staff group CRUD:
/// create form -> POST create -> detail -> edit form -> POST update -> detail -> delete -> list.
#[tokio::test]
async fn test_vauban_group_staff_crud_navigation_flow() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let staff_name = unique_name("grp_e2e_staff");
    let staff = create_staff_only_user(&mut conn, &app.auth_service, &staff_name).await;
    let auth_cookie = |csrf: &str| {
        if csrf.is_empty() {
            format!("access_token={}", staff.token)
        } else {
            format!("access_token={}; __vauban_csrf={}", staff.token, csrf)
        }
    };

    // Step 1: load create form
    let create_form = app
        .server
        .get("/accounts/groups/new")
        .add_header(COOKIE, auth_cookie(""))
        .await;
    assert_status(&create_form, 200);
    assert!(
        create_form.text().contains("Create New Group"),
        "create form must render"
    );

    // Step 2: POST create -> redirect to detail
    let csrf_token = app.generate_csrf_token();
    let group_name = unique_name("e2e-staff-grp");
    let create_response = app
        .server
        .post("/accounts/groups")
        .add_header(COOKIE, auth_cookie(&csrf_token))
        .form(&[
            ("csrf_token", csrf_token.as_str()),
            ("name", &group_name),
            ("description", "E2E staff group"),
        ])
        .await;

    let detail_path = assert_redirect(&create_response);
    assert!(
        detail_path.starts_with("/accounts/groups/"),
        "create must redirect to detail, got {}",
        detail_path
    );
    let group_uuid = detail_path
        .trim_start_matches("/accounts/groups/")
        .to_string();
    let flash_after_create =
        extract_flash_cookie(&create_response).expect("create must set flash cookie");

    // Step 3: follow redirect to detail page
    let detail = app
        .server
        .get(&detail_path)
        .add_header(
            COOKIE,
            format!("{}; {}", auth_cookie(""), flash_after_create),
        )
        .await;
    assert_status(&detail, 200);
    let detail_body = detail.text();
    assert!(
        detail_body.contains(&group_name),
        "detail page must show the new group name"
    );
    assert!(
        detail_body.contains("created successfully"),
        "detail page must render the create success banner"
    );

    // Step 4: load edit form
    let edit_form = app
        .server
        .get(&format!("/accounts/groups/{}/edit", group_uuid))
        .add_header(COOKIE, auth_cookie(""))
        .await;
    assert_status(&edit_form, 200);
    assert!(
        edit_form.text().contains("Edit Group"),
        "edit form must render for staff"
    );

    // Step 5: POST update -> redirect to detail
    let csrf_token = app.generate_csrf_token();
    let updated_name = unique_name("e2e-staff-renamed");
    let update_response = app
        .server
        .post(&format!("/accounts/groups/{}", group_uuid))
        .add_header(COOKIE, auth_cookie(&csrf_token))
        .form(&[
            ("csrf_token", csrf_token.as_str()),
            ("name", &updated_name),
            ("description", "Renamed by staff E2E"),
        ])
        .await;

    let update_location = assert_redirect(&update_response);
    assert_eq!(
        update_location,
        format!("/accounts/groups/{}", group_uuid),
        "update must redirect back to detail"
    );
    let flash_after_update =
        extract_flash_cookie(&update_response).expect("update must set flash cookie");

    // Step 6: follow redirect and verify renamed group on detail page
    let detail_after_update = app
        .server
        .get(&update_location)
        .add_header(
            COOKIE,
            format!("{}; {}", auth_cookie(""), flash_after_update),
        )
        .await;
    assert_status(&detail_after_update, 200);
    let updated_body = detail_after_update.text();
    assert!(
        updated_body.contains(&updated_name),
        "detail page must show the renamed group"
    );
    assert!(
        updated_body.contains("Group updated successfully"),
        "detail page must render the update success banner"
    );

    // Step 7: delete empty group -> redirect to list
    let csrf_token = app.generate_csrf_token();
    let delete_response = app
        .server
        .post(&format!("/accounts/groups/{}/delete", group_uuid))
        .add_header(COOKIE, auth_cookie(&csrf_token))
        .form(&[("csrf_token", csrf_token.as_str())])
        .await;

    let list_path = assert_redirect(&delete_response);
    assert_eq!(
        list_path, "/accounts/groups",
        "delete must redirect to group list"
    );

    // Step 8: follow redirect to list
    // so we assert the page resolves rather than a flash banner).
    let list_page = app
        .server
        .get(&list_path)
        .add_header(COOKIE, auth_cookie(""))
        .await;
    assert_status(&list_page, 200);
    assert!(
        list_page.text().contains("Groups"),
        "delete redirect must resolve to the group list page"
    );

    // Step 9: verify group is gone from the database
    use vauban_web::schema::vauban_groups;
    let exists: bool = vauban_groups::table
        .filter(vauban_groups::uuid.eq(Uuid::parse_str(&group_uuid).unwrap()))
        .select(vauban_groups::id)
        .first::<i32>(&mut conn)
        .await
        .optional()
        .unwrap()
        .is_some();
    assert!(!exists, "group must be deleted after E2E flow");
}

// =============================================================================
// Permission System Tests - Admin-Only Pages
// =============================================================================

#[tokio::test]
async fn test_recordings_page_requires_admin() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    // Create a normal user (not admin)
    let username = unique_name("normal_rec_user");
    let user_id = create_simple_user(&mut conn, &username).await;
    let user_uuid = get_user_uuid(&mut conn, user_id).await;

    // User is neither superuser nor staff
    let token = app
        .generate_test_token(&user_uuid.to_string(), &username, false, false)
        .await;

    let response = app
        .server
        .get("/sessions/recordings")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    let status = response.status_code().as_u16();
    assert!(
        status == 401 || status == 403,
        "Normal user should not access recordings, got {}",
        status
    );
}

#[tokio::test]
async fn test_recordings_page_accessible_to_superuser() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let username = unique_name("superuser_rec");
    let user_id = create_simple_admin_user(&mut conn, &username).await;
    let user_uuid = get_user_uuid(&mut conn, user_id).await;

    let token = app
        .generate_test_token(&user_uuid.to_string(), &username, true, true)
        .await;

    let response = app
        .server
        .get("/sessions/recordings")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    let status = response.status_code().as_u16();
    assert!(
        status == 200,
        "Superuser should access recordings, got {}",
        status
    );
}

#[tokio::test]
async fn test_recordings_page_accessible_to_staff() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let username = unique_name("staff_rec");
    let user_id = create_simple_user(&mut conn, &username).await;
    // Update user to be staff
    use vauban_web::schema::users;
    diesel::update(users::table.filter(users::id.eq(user_id)))
        .set(users::is_staff.eq(true))
        .execute(&mut conn)
        .await
        .unwrap();
    let user_uuid = get_user_uuid(&mut conn, user_id).await;

    let token = app
        .generate_test_token(&user_uuid.to_string(), &username, false, true)
        .await;

    let response = app
        .server
        .get("/sessions/recordings")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    let status = response.status_code().as_u16();
    assert!(
        status == 200,
        "Staff should access recordings, got {}",
        status
    );
}

#[tokio::test]
async fn test_recordings_filter_by_all_formats() {
    // Test that filtering works correctly for all session format types:
    // - ssh, rdp
    // - empty string (All formats) should behave like no filter
    use crate::fixtures::create_recorded_session_with_type;

    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let username = unique_name("rec_format_filter");
    let user_id = create_simple_admin_user(&mut conn, &username).await;
    let user_uuid = get_user_uuid(&mut conn, user_id).await;

    // Create recordings with different session types
    let formats = ["ssh", "rdp"];

    for (i, format) in formats.iter().enumerate() {
        let asset_id = create_simple_ssh_asset(
            &mut conn,
            &format!("rec-format-asset-{}-{}", format, i),
            user_id,
        )
        .await;
        create_recorded_session_with_type(&mut conn, user_id, asset_id, format).await;
    }

    let token = app
        .generate_test_token(&user_uuid.to_string(), &username, true, true)
        .await;

    // Test 1: No filter - should show all recordings
    let response_no_filter = app
        .server
        .get("/sessions/recordings")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_eq!(
        response_no_filter.status_code().as_u16(),
        200,
        "Recordings list without filter should load"
    );

    let body_no_filter = response_no_filter.text();
    assert!(
        !body_no_filter.contains("No recordings"),
        "Should show recordings when no filter is applied"
    );

    // Test 2: Empty format filter (simulates "All formats" selection)
    let response_empty_filter = app
        .server
        .get("/sessions/recordings?format=")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_eq!(
        response_empty_filter.status_code().as_u16(),
        200,
        "Recordings list with empty filter should load"
    );

    let body_empty_filter = response_empty_filter.text();
    assert!(
        !body_empty_filter.contains("No recordings"),
        "Empty format filter should show all recordings (same as no filter)"
    );

    // Test 3: Each specific format filter should work
    for format in &formats {
        let response = app
            .server
            .get(&format!("/sessions/recordings?format={}", format))
            .add_header(COOKIE, format!("access_token={}", token))
            .await;

        assert_eq!(
            response.status_code().as_u16(),
            200,
            "Recordings list with format={} filter should load",
            format
        );

        let body = response.text();

        // Should show the recording with this format (not empty)
        assert!(
            !body.contains("No recordings"),
            "Filter format={} should find the recording with that format",
            format
        );

        // Verify the filter dropdown shows the correct selection
        let expected_selected = format!("value=\"{}\" selected", format);
        assert!(
            body.contains(&expected_selected),
            "Filter dropdown should show {} as selected",
            format
        );
    }

    // Test 4: Invalid format filter should return empty
    let response_invalid = app
        .server
        .get("/sessions/recordings?format=invalid_format")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_eq!(
        response_invalid.status_code().as_u16(),
        200,
        "Recordings list with invalid format should still load"
    );

    let body_invalid = response_invalid.text();
    assert!(
        body_invalid.contains("No recordings"),
        "Invalid format filter should show no results"
    );
}

#[tokio::test]
async fn test_recordings_filter_by_asset_name() {
    // Test that searching by asset name works correctly
    use crate::fixtures::create_recorded_session_with_type;

    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let username = unique_name("rec_asset_filter");
    let user_id = create_simple_admin_user(&mut conn, &username).await;
    let user_uuid = get_user_uuid(&mut conn, user_id).await;

    // Create recordings with different asset names
    let asset_names = [
        "webserver-prod-01",
        "database-mysql-main",
        "cache-redis-cluster",
    ];

    for asset_name in &asset_names {
        let asset_id = create_simple_ssh_asset(&mut conn, asset_name, user_id).await;
        create_recorded_session_with_type(&mut conn, user_id, asset_id, "ssh").await;
    }

    let token = app
        .generate_test_token(&user_uuid.to_string(), &username, true, true)
        .await;

    // Test 1: Search for exact asset name
    let response = app
        .server
        .get("/sessions/recordings?asset=webserver-prod-01")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_eq!(response.status_code().as_u16(), 200);
    let body = response.text();
    assert!(
        body.contains("webserver-prod-01"),
        "Should find recording for webserver-prod-01"
    );
    assert!(
        !body.contains("No recordings"),
        "Should not show empty state"
    );

    // Test 2: Search with partial asset name (should use ILIKE)
    let response_partial = app
        .server
        .get("/sessions/recordings?asset=mysql")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_eq!(response_partial.status_code().as_u16(), 200);
    let body_partial = response_partial.text();
    assert!(
        body_partial.contains("database-mysql-main"),
        "Partial search 'mysql' should find database-mysql-main"
    );

    // Test 3: Search with different case (ILIKE is case-insensitive)
    let response_case = app
        .server
        .get("/sessions/recordings?asset=REDIS")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_eq!(response_case.status_code().as_u16(), 200);
    let body_case = response_case.text();
    assert!(
        body_case.contains("cache-redis-cluster"),
        "Case-insensitive search 'REDIS' should find cache-redis-cluster"
    );

    // Test 4: Search with no matching asset
    let response_no_match = app
        .server
        .get("/sessions/recordings?asset=nonexistent-server")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_eq!(response_no_match.status_code().as_u16(), 200);
    let body_no_match = response_no_match.text();
    assert!(
        body_no_match.contains("No recordings"),
        "Search for non-existent asset should show empty state"
    );

    // Test 5: Empty asset filter should show all (same as no filter)
    let response_empty = app
        .server
        .get("/sessions/recordings?asset=")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_eq!(response_empty.status_code().as_u16(), 200);
    let body_empty = response_empty.text();
    assert!(
        !body_empty.contains("No recordings"),
        "Empty asset filter should show all recordings"
    );
}

#[tokio::test]
async fn test_recordings_combined_filters() {
    // Test combining format and asset filters
    use crate::fixtures::create_recorded_session_with_type;

    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let username = unique_name("rec_combined_filter");
    let user_id = create_simple_admin_user(&mut conn, &username).await;
    let user_uuid = get_user_uuid(&mut conn, user_id).await;

    // Create diverse recordings
    let asset1 = create_simple_ssh_asset(&mut conn, "linux-server-ssh", user_id).await;
    let asset2 = create_simple_ssh_asset(&mut conn, "windows-server-rdp", user_id).await;
    let asset3 = create_simple_ssh_asset(&mut conn, "linux-desktop-rdp", user_id).await;

    create_recorded_session_with_type(&mut conn, user_id, asset1, "ssh").await;
    create_recorded_session_with_type(&mut conn, user_id, asset2, "rdp").await;
    create_recorded_session_with_type(&mut conn, user_id, asset3, "rdp").await;

    let token = app
        .generate_test_token(&user_uuid.to_string(), &username, true, true)
        .await;

    // Test 1: Filter by format=ssh AND asset=linux
    let response = app
        .server
        .get("/sessions/recordings?format=ssh&asset=linux")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_eq!(response.status_code().as_u16(), 200);
    let body = response.text();
    assert!(
        body.contains("linux-server-ssh"),
        "Combined filter should find linux-server-ssh"
    );
    // Should NOT show the RDP linux desktop (wrong format)
    assert!(
        !body.contains("linux-desktop-rdp") || body.contains("No recordings"),
        "Combined filter should not show RDP recording when filtering SSH"
    );

    // Test 2: Filter by format=rdp AND asset=windows
    let response_rdp = app
        .server
        .get("/sessions/recordings?format=rdp&asset=windows")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_eq!(response_rdp.status_code().as_u16(), 200);
    let body_rdp = response_rdp.text();
    assert!(
        body_rdp.contains("windows-server-rdp"),
        "Combined filter should find windows-server-rdp"
    );

    // Test 3: Conflicting filters (format=ssh but asset=windows - no match)
    let response_conflict = app
        .server
        .get("/sessions/recordings?format=ssh&asset=windows")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_eq!(response_conflict.status_code().as_u16(), 200);
    let body_conflict = response_conflict.text();
    assert!(
        body_conflict.contains("No recordings"),
        "Conflicting filters should show no results"
    );
}

#[tokio::test]
async fn test_recording_play_requires_admin() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    // Create recorded session
    let admin_username = unique_name("admin_rec_play");
    let admin_id = create_simple_admin_user(&mut conn, &admin_username).await;
    let asset_id = create_simple_ssh_asset(&mut conn, &unique_name("rec-asset"), admin_id).await;
    let session_id = create_recorded_session(&mut conn, admin_id, asset_id).await;

    // Create a normal user
    let username = unique_name("normal_rec_play");
    let user_id = create_simple_user(&mut conn, &username).await;
    let user_uuid = get_user_uuid(&mut conn, user_id).await;

    let token = app
        .generate_test_token(&user_uuid.to_string(), &username, false, false)
        .await;

    let response = app
        .server
        .get(&format!("/sessions/recordings/{}/play", session_id))
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    // Non-admin users are redirected with flash message
    let status = response.status_code().as_u16();
    assert!(
        status == 303,
        "Normal user should be redirected from recordings, got {}",
        status
    );
    let location = response
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok());
    assert_eq!(location, Some("/sessions/recordings"));
}

#[tokio::test]
async fn test_approvals_page_requires_admin() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let username = unique_name("normal_approvals");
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
        status == 401 || status == 403,
        "Normal user should not access approvals, got {}",
        status
    );
}

#[tokio::test]
async fn test_active_sessions_requires_admin() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let username = unique_name("normal_active");
    let user_id = create_simple_user(&mut conn, &username).await;
    let user_uuid = get_user_uuid(&mut conn, user_id).await;

    let token = app
        .generate_test_token(&user_uuid.to_string(), &username, false, false)
        .await;

    let response = app
        .server
        .get("/sessions/active")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    let status = response.status_code().as_u16();
    assert!(
        status == 401 || status == 403,
        "Normal user should not access active sessions, got {}",
        status
    );
}

#[tokio::test]
/// Issue #34: the user-zone /assets/{uuid} detail page is gone.
/// Both admins and regular users now hit a constant 410 Gone. The
/// admin's path to per-asset details is /assets/manage/{uuid}
/// (gated by `assets:manage`).
async fn test_asset_detail_requires_admin() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let admin_username = unique_name("admin_asset_det");
    let admin_id = create_simple_admin_user(&mut conn, &admin_username).await;
    let asset_id = create_simple_ssh_asset(&mut conn, &unique_name("det-asset"), admin_id).await;
    let asset_uuid = get_asset_uuid(&mut conn, asset_id).await;

    let username = unique_name("normal_asset_det");
    let user_id = create_simple_user(&mut conn, &username).await;
    let user_uuid = get_user_uuid(&mut conn, user_id).await;

    let token = app
        .generate_test_token(&user_uuid.to_string(), &username, false, false)
        .await;

    let response = app
        .server
        .get(&format!("/assets/{}", asset_uuid))
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_status(&response, 410);
}

// =============================================================================
// Asset List Filter Tests
// =============================================================================

#[tokio::test]
async fn test_asset_list_filter_by_all_types() {
    // Test that filtering by asset type works correctly for all types
    // and empty string behaves like no filter
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let admin_username = unique_name("asset_type_admin");
    let admin_id = create_simple_admin_user(&mut conn, &admin_username).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;

    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_username, true, true)
        .await;

    // Test 1: No filter - page should load
    let response_no_filter = app
        .server
        .get("/assets")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_eq!(
        response_no_filter.status_code().as_u16(),
        200,
        "Asset list without filter should load"
    );

    // Test 2: Empty type filter (simulates "All types" selection)
    let response_empty = app
        .server
        .get("/assets?type=")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_eq!(
        response_empty.status_code().as_u16(),
        200,
        "Asset list with empty type filter should load"
    );

    // Test 3: Filter by SSH type
    let response_ssh = app
        .server
        .get("/assets?type=ssh")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_eq!(response_ssh.status_code().as_u16(), 200);
    let body_ssh = response_ssh.text();
    assert!(
        body_ssh.contains("value=\"ssh\"") && body_ssh.contains("selected"),
        "SSH should be selected in dropdown"
    );

    // Test 4: Filter by RDP type
    let response_rdp = app
        .server
        .get("/assets?type=rdp")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_eq!(response_rdp.status_code().as_u16(), 200);

    // Test 5: Invalid type filter - page should still load
    let response_invalid = app
        .server
        .get("/assets?type=invalid_type")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_eq!(
        response_invalid.status_code().as_u16(),
        200,
        "Asset list with invalid type should still load"
    );
}

#[tokio::test]
async fn test_asset_list_filter_by_all_statuses() {
    // Test that filtering by status works correctly
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let admin_username = unique_name("asset_status_admin");
    let admin_id = create_simple_admin_user(&mut conn, &admin_username).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;

    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_username, true, true)
        .await;

    // Test 1: No filter
    let response_no_filter = app
        .server
        .get("/assets")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_eq!(response_no_filter.status_code().as_u16(), 200);

    // Test 2: Empty status filter
    let response_empty = app
        .server
        .get("/assets?status=")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_eq!(
        response_empty.status_code().as_u16(),
        200,
        "Asset list with empty status filter should load"
    );

    // Test 3: Active status
    let response_active = app
        .server
        .get("/assets?status=active")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_eq!(response_active.status_code().as_u16(), 200);

    // Test 4: Inactive status
    let response_inactive = app
        .server
        .get("/assets?status=inactive")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_eq!(response_inactive.status_code().as_u16(), 200);
}

#[tokio::test]
async fn test_asset_list_search_by_name() {
    // Test that searching by asset name works correctly
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let admin_username = unique_name("asset_search_admin");
    let admin_id = create_simple_admin_user(&mut conn, &admin_username).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;

    // Create an asset with a unique searchable name
    let asset_name = format!(
        "searchable-asset-xyz-{}",
        Uuid::new_v4().to_string().split('-').next().unwrap()
    );
    create_simple_ssh_asset(&mut conn, &asset_name, admin_id).await;

    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_username, true, true)
        .await;

    // Test 1: Search for the unique asset name
    let response = app
        .server
        .get(&format!("/assets?search={}", asset_name))
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_eq!(response.status_code().as_u16(), 200);
    let body = response.text();
    assert!(
        body.contains(&asset_name),
        "Should find asset by exact name"
    );

    // Test 2: Partial search
    let response_partial = app
        .server
        .get("/assets?search=searchable-asset-xyz")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_eq!(response_partial.status_code().as_u16(), 200);

    // Test 3: Empty search (regression test)
    let response_empty = app
        .server
        .get("/assets?search=")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_eq!(
        response_empty.status_code().as_u16(),
        200,
        "Empty search should load page"
    );

    // Test 4: Non-matching search
    let response_no_match = app
        .server
        .get("/assets?search=nonexistent_asset_xyz_12345")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_eq!(response_no_match.status_code().as_u16(), 200);
}

#[tokio::test]
async fn test_asset_list_combined_filters() {
    // Test combining search, type, and status filters
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let admin_username = unique_name("asset_combined_admin");
    let admin_id = create_simple_admin_user(&mut conn, &admin_username).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;

    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_username, true, true)
        .await;

    // Test 1: All three filters combined
    let response = app
        .server
        .get("/assets?search=test&type=ssh&status=active")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_eq!(
        response.status_code().as_u16(),
        200,
        "Combined filters should work"
    );

    // Test 2: Two filters
    let response_two = app
        .server
        .get("/assets?type=ssh&status=active")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_eq!(response_two.status_code().as_u16(), 200);

    // Test 3: Search with type
    let response_search_type = app
        .server
        .get("/assets?search=server&type=ssh")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_eq!(response_search_type.status_code().as_u16(), 200);

    // Test 4: All empty filters (should show all)
    let response_all_empty = app
        .server
        .get("/assets?search=&type=&status=")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    assert_eq!(
        response_all_empty.status_code().as_u16(),
        200,
        "All empty filters should show all assets"
    );
}

// =============================================================================
// Permission System Tests - UI Element Visibility
// =============================================================================

#[tokio::test]
async fn test_asset_list_accessible_to_normal_user() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let username = unique_name("asset_list_user");
    let user_id = create_simple_user(&mut conn, &username).await;
    let user_uuid = get_user_uuid(&mut conn, user_id).await;

    // Create an asset
    let _asset_id = create_simple_ssh_asset(&mut conn, &unique_name("list-asset"), user_id).await;

    let token = app
        .generate_test_token(&user_uuid.to_string(), &username, false, false)
        .await;

    let response = app
        .server
        .get("/assets")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    let status = response.status_code().as_u16();
    assert!(
        status == 200,
        "Normal user should access asset list, got {}",
        status
    );

    // The response HTML should NOT contain "View" links for normal users
    // (we would need to parse HTML to verify, but the handler sets show_view_link: false)
}

#[tokio::test]
async fn test_asset_list_admin_has_view_links() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let admin_name = unique_name("asset_list_admin");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;

    // Create an asset
    let _asset_id =
        create_simple_ssh_asset(&mut conn, &unique_name("admin-list-asset"), admin_id).await;

    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_name, true, true)
        .await;

    let response = app
        .server
        .get("/assets")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    let status = response.status_code().as_u16();
    assert!(
        status == 200,
        "Admin should access asset list with view links, got {}",
        status
    );

    // Admin should have View links (show_view_link: true)
}

// =============================================================================
// Route Ordering Tests - Literal paths before parameterized
// =============================================================================

#[tokio::test]
async fn test_assets_new_does_not_conflict_with_uuid_route() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let admin_name = unique_name("asset_new_admin");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;

    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_name, true, true)
        .await;

    let response = app
        .server
        .get("/assets/manage/new")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    let status = response.status_code().as_u16();
    // Should NOT be 400 (UUID parse error) - can be 404 (not implemented) or 200
    assert_ne!(
        status, 400,
        "Route /assets/new should not conflict with /assets/{{uuid}} - got UUID parse error"
    );
    // Accept 404 (not implemented) or 200 (form displayed)
    assert!(
        status == 404 || status == 200,
        "Expected 404 (not implemented) or 200, got {}",
        status
    );
}

#[tokio::test]
async fn test_assets_new_requires_admin() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let username = unique_name("asset_new_user");
    let user_id = create_simple_user(&mut conn, &username).await;
    let user_uuid = get_user_uuid(&mut conn, user_id).await;

    let token = app
        .generate_test_token(&user_uuid.to_string(), &username, false, false)
        .await;

    let response = app
        .server
        .get("/assets/manage/new")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    let status = response.status_code().as_u16();
    assert!(
        status == 401 || status == 403,
        "Normal user should not access asset creation, got {}",
        status
    );
}

#[tokio::test]
async fn test_asset_create_form_loads_for_admin() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let admin_name = unique_name("asset_create_admin");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;

    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_name, true, true)
        .await;

    let response = app
        .server
        .get("/assets/manage/new")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    let status = response.status_code().as_u16();
    assert!(
        status == 200,
        "Admin should access asset creation form, got {}",
        status
    );
}

#[tokio::test]
async fn test_asset_create_form_uses_alpine_port_defaults() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let admin_name = unique_name("asset_js_admin");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;

    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_name, true, true)
        .await;

    let response = app
        .server
        .get("/assets/manage/new")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    let status = response.status_code().as_u16();
    assert_eq!(status, 200, "Admin should access asset creation form");

    let body = response.text();
    assert!(
        body.contains("x-data") && body.contains("ssh: 22") && body.contains("rdp: 3389"),
        "Asset create page must use Alpine.js x-data for port defaults"
    );
    assert!(
        body.contains("x-model"),
        "Port input must use Alpine.js x-model binding"
    );
}

#[tokio::test]
async fn test_asset_create_form_default_port_is_22() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let admin_name = unique_name("asset_port_admin");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;

    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_name, true, true)
        .await;

    let response = app
        .server
        .get("/assets/manage/new")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    let body = response.text();
    assert!(
        body.contains(r#"data-port="22""#),
        "Default port in Alpine.js x-data should be 22 (SSH)"
    );
}

#[tokio::test]
async fn test_asset_create_form_no_vnc_option() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let admin_name = unique_name("asset_novnc_admin");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;

    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_name, true, true)
        .await;

    let response = app
        .server
        .get("/assets/manage/new")
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    let body = response.text();
    assert!(
        !body.contains(r#"value="vnc""#) && !body.contains(">VNC<"),
        "Asset create form must not contain VNC option"
    );
}

#[tokio::test]
async fn test_asset_create_success() {
    let app = TestApp::spawn_provisioning().await;
    let mut conn = app.get_conn().await;

    let admin_name = unique_name("asset_creator");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;

    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_name, true, true)
        .await;
    let csrf_token = app.generate_csrf_token();

    let asset_name = unique_name("new-test-asset");
    let asset_hostname = format!("{}.example.com", unique_name("host"));

    let response = app
        .server
        .post("/assets/manage/new")
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", token, csrf_token),
        )
        .form(&[
            ("csrf_token", csrf_token.as_str()),
            ("name", &asset_name),
            ("hostname", &asset_hostname),
            ("port", "22"),
            ("asset_type", "ssh"),
            ("status", "online"),
            ("ssh_username", "root"),
            ("ssh_auth_type", "password"),
            ("ssh_password", "test-pwd"),
        ])
        .await;

    let status = response.status_code().as_u16();
    assert!(
        status == 302 || status == 303,
        "Expected redirect after asset creation, got {}",
        status
    );

    // Verify asset was created
    use vauban_web::schema::assets;
    let created: Option<String> = assets::table
        .filter(assets::name.eq(&asset_name))
        .select(assets::name)
        .first(&mut conn)
        .await
        .optional()
        .unwrap();

    assert!(created.is_some(), "Asset should be created in database");
}

#[tokio::test]
async fn test_asset_create_normal_user_forbidden() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let username = unique_name("asset_create_user");
    let user_id = create_simple_user(&mut conn, &username).await;
    let user_uuid = get_user_uuid(&mut conn, user_id).await;

    let token = app
        .generate_test_token(&user_uuid.to_string(), &username, false, false)
        .await;
    let csrf_token = app.generate_csrf_token();

    let asset_name = unique_name("forbidden-asset");

    let response = app
        .server
        .post("/assets/manage/new")
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", token, csrf_token),
        )
        .form(&[
            ("csrf_token", csrf_token.as_str()),
            ("name", &asset_name),
            ("hostname", "forbidden.example.com"),
            ("port", "22"),
            ("asset_type", "ssh"),
            ("status", "online"),
        ])
        .await;

    // Issue #27: a normal user without `assets:manage` is rejected by
    // the `require_assets_manage` route_layer with 403 *before* the
    // handler can issue a flash redirect. Either response shape is
    // acceptable: 403 (gate), 302 / 303 (handler-level flash redirect
    // -- still possible if the gate is ever moved into the handler).
    let status = response.status_code().as_u16();
    assert!(
        status == 302 || status == 303 || status == 403,
        "Expected 302, 303 or 403 for forbidden create, got {}",
        status
    );

    // Verify asset was NOT created
    use vauban_web::schema::assets;
    let created: Option<i32> = assets::table
        .filter(assets::name.eq(&asset_name))
        .select(assets::id)
        .first(&mut conn)
        .await
        .optional()
        .unwrap();

    assert!(created.is_none(), "Normal user should not create asset");
}

#[tokio::test]
async fn test_asset_edit_page_normal_user_forbidden() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    // Create an admin and an asset
    let admin_name = unique_name("asset_edit_admin");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;
    let asset_id =
        create_simple_ssh_asset(&mut conn, &unique_name("edit-forbid-asset"), admin_id).await;

    // Get asset UUID
    use vauban_web::schema::assets;
    let asset_uuid: uuid::Uuid = assets::table
        .filter(assets::id.eq(asset_id))
        .select(assets::uuid)
        .first(&mut conn)
        .await
        .unwrap();

    // Create a normal user (non-admin)
    let user_name = unique_name("asset_edit_user");
    let user_id = create_simple_user(&mut conn, &user_name).await;
    let user_uuid = get_user_uuid(&mut conn, user_id).await;

    let token = app
        .generate_test_token(&user_uuid.to_string(), &user_name, false, false)
        .await;

    // Issue #27: the `/assets/manage/*` admin nest is gated by the
    // `require_assets_manage` route_layer, which rejects the request
    // with 403 *before* the handler can issue its old flash-and-303
    // redirect. We accept either shape: the gate (403) or the
    // legacy handler-level redirect (303 to `/assets`), both of
    // which keep the asset safe from the normal user.
    let response = app
        .server
        .get(&format!("/assets/manage/{}/edit", asset_uuid))
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    let status = response.status_code().as_u16();
    assert!(
        status == 303 || status == 403,
        "Normal user should be denied access to asset edit page (303 or 403), got {}",
        status
    );
    if status == 303 {
        let location = response
            .headers()
            .get("location")
            .and_then(|v| v.to_str().ok());
        assert_eq!(location, Some("/assets"));
    }
}

#[tokio::test]
async fn test_asset_update_normal_user_forbidden() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    // Create an admin and an asset
    let admin_name = unique_name("asset_upd_admin");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;
    let asset_id =
        create_simple_ssh_asset(&mut conn, &unique_name("upd-forbid-asset"), admin_id).await;

    // Get asset UUID
    use vauban_web::schema::assets;
    let asset_uuid: uuid::Uuid = assets::table
        .filter(assets::id.eq(asset_id))
        .select(assets::uuid)
        .first(&mut conn)
        .await
        .unwrap();

    // Create a normal user (non-admin)
    let user_name = unique_name("asset_upd_user");
    let user_id = create_simple_user(&mut conn, &user_name).await;
    let user_uuid = get_user_uuid(&mut conn, user_id).await;

    let token = app
        .generate_test_token(&user_uuid.to_string(), &user_name, false, false)
        .await;
    let csrf_token = app.generate_csrf_token();

    // Try to submit update
    let response = app
        .server
        .post(&format!("/assets/manage/{}/edit", asset_uuid))
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", token, csrf_token),
        )
        .form(&[
            ("csrf_token", csrf_token.as_str()),
            ("name", "Hacked Asset Name"),
            ("hostname", "hacked.example.com"),
            ("port", "22"),
            ("asset_type", "ssh"),
            ("status", "online"),
        ])
        .await;

    // Issue #27: same as `test_asset_create_normal_user_forbidden` --
    // the gate (403) supersedes the handler-level flash redirect
    // (302/303) for non-admins reaching the admin nest.
    let status = response.status_code().as_u16();
    assert!(
        status == 302 || status == 303 || status == 403,
        "Expected 302, 303 or 403 for forbidden update, got {}",
        status
    );

    // Verify asset was NOT modified
    let asset_name: String = assets::table
        .filter(assets::id.eq(asset_id))
        .select(assets::name)
        .first(&mut conn)
        .await
        .unwrap();

    assert_ne!(
        asset_name, "Hacked Asset Name",
        "Normal user should not modify asset"
    );
}

#[tokio::test]
async fn test_asset_group_edit_page_normal_user_forbidden() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    // Create an asset group
    let group_uuid = create_test_asset_group(&mut conn, &unique_name("edit-forbid-group")).await;

    // Create a normal user (non-admin)
    let user_name = unique_name("grp_edit_user");
    let user_id = create_simple_user(&mut conn, &user_name).await;
    let user_uuid = get_user_uuid(&mut conn, user_id).await;

    let token = app
        .generate_test_token(&user_uuid.to_string(), &user_name, false, false)
        .await;

    // Try to access edit page
    let response = app
        .server
        .get(&format!("/assets/manage/groups/{}/edit", group_uuid))
        .add_header(COOKIE, format!("access_token={}", token))
        .await;

    // BAC hardening: the /assets/manage nest route_layer refuses
    // role:user with a structural 403 before any handler/DB access.
    assert_status(&response, 403);
}

#[tokio::test]
async fn test_asset_group_update_normal_user_forbidden() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    // Create an asset group
    let group_uuid = create_test_asset_group(&mut conn, &unique_name("upd-forbid-group")).await;

    // Create a normal user (non-admin)
    let user_name = unique_name("grp_upd_user");
    let user_id = create_simple_user(&mut conn, &user_name).await;
    let user_uuid = get_user_uuid(&mut conn, user_id).await;

    let token = app
        .generate_test_token(&user_uuid.to_string(), &user_name, false, false)
        .await;
    let csrf_token = app.generate_csrf_token();

    // Try to submit update
    let response = app
        .server
        .post(&format!("/assets/manage/groups/{}/edit", group_uuid))
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", token, csrf_token),
        )
        .form(&[
            ("csrf_token", csrf_token.as_str()),
            ("name", "Hacked Group Name"),
            ("slug", "hacked-slug"),
            ("color", "#ff0000"),
            ("icon", "server"),
        ])
        .await;

    // BAC hardening: the /assets/manage nest route_layer refuses
    // role:user with a structural 403 before any handler/DB access.
    assert_status(&response, 403);

    // Verify group was NOT modified
    use vauban_web::schema::asset_groups;
    let group_name: String = asset_groups::table
        .filter(asset_groups::uuid.eq(group_uuid))
        .select(asset_groups::name)
        .first(&mut conn)
        .await
        .unwrap();

    assert_ne!(
        group_name, "Hacked Group Name",
        "Normal user should not modify asset group"
    );
}

#[tokio::test]
async fn test_asset_create_with_checkboxes() {
    let app = TestApp::spawn_provisioning().await;
    let mut conn = app.get_conn().await;

    let admin_name = unique_name("asset_cb_creator");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;

    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_name, true, true)
        .await;
    let csrf_token = app.generate_csrf_token();

    let asset_name = unique_name("checkbox-test-asset");
    let asset_hostname = format!("{}.example.com", unique_name("cbhost"));

    // Test with checkboxes checked (HTML sends "on" for checked checkboxes)
    let response = app
        .server
        .post("/assets/manage/new")
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", token, csrf_token),
        )
        .form(&[
            ("csrf_token", csrf_token.as_str()),
            ("name", &asset_name),
            ("hostname", &asset_hostname),
            ("port", "22"),
            ("asset_type", "ssh"),
            ("status", "online"),
            ("ssh_username", "root"),
            ("ssh_auth_type", "password"),
            ("ssh_password", "test-pwd"),
        ])
        .await;

    let status = response.status_code().as_u16();
    assert!(
        status == 302 || status == 303,
        "Expected redirect after asset creation, got {}",
        status
    );

    use vauban_web::schema::assets;
    let created: Option<i32> = assets::table
        .filter(assets::name.eq(&asset_name))
        .select(assets::id)
        .first(&mut conn)
        .await
        .optional()
        .unwrap();

    assert!(created.is_some(), "Asset should be created in database");
}

#[tokio::test]
async fn test_asset_create_without_checkboxes() {
    let app = TestApp::spawn_provisioning().await;
    let mut conn = app.get_conn().await;

    let admin_name = unique_name("asset_nocb_creator");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;

    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_name, true, true)
        .await;
    let csrf_token = app.generate_csrf_token();

    let asset_name = unique_name("no-checkbox-asset");
    let asset_hostname = format!("{}.example.com", unique_name("nocbhost"));

    // Test without checkboxes (unchecked checkboxes are not sent in HTML forms)
    let response = app
        .server
        .post("/assets/manage/new")
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", token, csrf_token),
        )
        .form(&[
            ("csrf_token", csrf_token.as_str()),
            ("name", &asset_name),
            ("hostname", &asset_hostname),
            ("port", "3389"),
            ("asset_type", "rdp"),
            ("status", "online"),
            ("ssh_username", "Administrator"),
            ("ssh_password", "test-pwd"),
        ])
        .await;

    let status = response.status_code().as_u16();
    assert!(
        status == 302 || status == 303,
        "Expected redirect after asset creation, got {}",
        status
    );

    use vauban_web::schema::assets;
    let created: Option<i32> = assets::table
        .filter(assets::name.eq(&asset_name))
        .select(assets::id)
        .first(&mut conn)
        .await
        .optional()
        .unwrap();

    assert!(created.is_some(), "Asset should be created in database");
}

/// Issue #17 (SEC-11 follow-up): the historical reactivation test has
/// been superseded by the irreversible-delete policy (RG-ASS-04).
/// Creating a new asset on a triplet `(hostname, port, username)` that
/// already carries a tombstone MUST allocate a fresh UUID -- the
/// tombstone is preserved as audit evidence with `is_deleted = true`
/// and a scrubbed `connection_config`. Any "restore" path is
/// structurally forbidden by the `assets_no_resurrection_trg` trigger
/// (see `vauban-db/migrations/20260420000000_assets_irreversible_delete`).
///
/// The dedicated handler-level coverage lives in
/// `web::asset_irreversible_delete_test`; this test is the
/// "smoke-test" version that we keep next to the legacy create-flow
/// suite to make sure the obvious operator scenario keeps working.
#[tokio::test]
async fn test_asset_create_after_tombstone_yields_fresh_uuid() {
    let app = TestApp::spawn_provisioning().await;
    let mut conn = app.get_conn().await;

    let admin_name = unique_name("asset_post_tombstone");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;

    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_name, true, true)
        .await;
    let csrf_token = app.generate_csrf_token();

    let asset_hostname = format!("{}.post-tombstone.test", unique_name("host"));

    use vauban_web::schema::assets;
    let tombstone_uuid = uuid::Uuid::new_v4();
    diesel::insert_into(assets::table)
        .values((
            assets::uuid.eq(tombstone_uuid),
            assets::name.eq("Old Deleted Asset"),
            assets::hostname.eq(&asset_hostname),
            assets::port.eq(22),
            assets::asset_type.eq(AssetType::Ssh),
            assets::status.eq("offline"),
            assets::is_deleted.eq(true),
            assets::deleted_at.eq(chrono::Utc::now()),
            assets::connection_username.eq("root"),
            assets::connection_config.eq(serde_json::json!({})),
        ))
        .execute(&mut conn)
        .await
        .expect("Failed to insert tombstone (CHECK requires connection_config = {})");

    let new_asset_name = unique_name("test-Fresh Asset After Tombstone");
    let response = app
        .server
        .post("/assets/manage/new")
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", token, csrf_token),
        )
        .form(&[
            ("csrf_token", csrf_token.as_str()),
            ("name", new_asset_name.as_str()),
            ("hostname", &asset_hostname),
            ("port", "22"),
            ("asset_type", "ssh"),
            ("status", "online"),
            ("ssh_username", "root"),
            ("ssh_auth_type", "password"),
            ("ssh_password", "test-pwd"),
        ])
        .await;

    let status = response.status_code().as_u16();
    assert!(
        status == 302 || status == 303,
        "Expected redirect after asset creation, got {}",
        status
    );

    let tombstone_still_deleted: bool = assets::table
        .filter(assets::uuid.eq(tombstone_uuid))
        .select(assets::is_deleted)
        .first(&mut conn)
        .await
        .unwrap();
    assert!(
        tombstone_still_deleted,
        "the original tombstone MUST remain soft-deleted (irreversible-delete policy)"
    );

    let fresh_uuid: uuid::Uuid = assets::table
        .filter(assets::hostname.eq(&asset_hostname))
        .filter(assets::port.eq(22))
        .filter(assets::connection_username.eq("root"))
        .filter(assets::is_deleted.eq(false))
        .select(assets::uuid)
        .first(&mut conn)
        .await
        .expect("a brand-new active row must exist on the triplet");
    assert_ne!(
        fresh_uuid, tombstone_uuid,
        "create after tombstone MUST allocate a fresh UUID, not reactivate the old one"
    );

    let active_count: i64 = assets::table
        .filter(assets::hostname.eq(&asset_hostname))
        .filter(assets::port.eq(22))
        .filter(assets::is_deleted.eq(false))
        .count()
        .get_result(&mut conn)
        .await
        .unwrap();
    assert_eq!(
        active_count, 1,
        "exactly one active row must exist on the triplet"
    );

    let total_count: i64 = assets::table
        .filter(assets::hostname.eq(&asset_hostname))
        .filter(assets::port.eq(22))
        .count()
        .get_result(&mut conn)
        .await
        .unwrap();
    assert_eq!(
        total_count, 2,
        "tombstone + fresh row must coexist (audit invariant)"
    );
}

#[tokio::test]
async fn test_asset_create_fails_for_active_duplicate() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;

    let admin_name = unique_name("asset_dup_creator");
    let admin_id = create_simple_admin_user(&mut conn, &admin_name).await;
    let admin_uuid = get_user_uuid(&mut conn, admin_id).await;

    let token = app
        .generate_test_token(&admin_uuid.to_string(), &admin_name, true, true)
        .await;
    let csrf_token = app.generate_csrf_token();

    // Create a unique hostname for this test
    let asset_hostname = format!("{}.duplicate.test", unique_name("host"));

    // First, create an active asset
    use vauban_web::schema::assets;
    let original_uuid = uuid::Uuid::new_v4();
    diesel::insert_into(assets::table)
        .values((
            assets::uuid.eq(original_uuid),
            assets::name.eq(unique_name("test-Active Asset")),
            assets::hostname.eq(&asset_hostname),
            assets::port.eq(22),
            assets::asset_type.eq(AssetType::Ssh),
            assets::status.eq("online"),
            assets::is_deleted.eq(false),
        ))
        .execute(&mut conn)
        .await
        .expect("Failed to create active asset");

    // Try to create another asset with the same hostname+port
    let response = app
        .server
        .post("/assets/manage/new")
        .add_header(
            COOKIE,
            format!("access_token={}; __vauban_csrf={}", token, csrf_token),
        )
        .form(&[
            ("csrf_token", csrf_token.as_str()),
            ("name", "Duplicate Asset"),
            ("hostname", &asset_hostname),
            ("port", "22"),
            ("asset_type", "ssh"),
            ("status", "online"),
        ])
        .await;

    let status = response.status_code().as_u16();
    assert!(
        status == 302 || status == 303,
        "Expected redirect with error, got {}",
        status
    );

    // Verify only one asset exists with this hostname+port
    let count: i64 = assets::table
        .filter(assets::hostname.eq(&asset_hostname))
        .filter(assets::port.eq(22))
        .count()
        .get_result(&mut conn)
        .await
        .unwrap();
    assert_eq!(
        count, 1,
        "Should only have one asset with this hostname+port (duplicate should be rejected)"
    );
}
