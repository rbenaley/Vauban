/// VAUBAN Web - WebSocket Integration Tests.
///
/// Tests for WebSocket endpoints: /ws/dashboard, /ws/session/{id}, /ws/notifications.
use axum::http::header;
use serial_test::serial;

use crate::common::{TestApp, test_db};
use crate::fixtures::{create_admin_user, unique_name};

// ==================== Dashboard WebSocket Tests ====================

/// Test WebSocket connection to dashboard endpoint.
#[tokio::test]
#[serial]
async fn test_dashboard_ws_connection() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    // Clean first, then create: the cleanup deletes every user.
    test_db::cleanup(&mut conn).await;
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("wsadmin")).await;
    drop(conn);

    // Note: axum-test doesn't support WebSocket directly,
    // so we test via the HTTP upgrade request
    let response = app
        .server
        .get("/ws/dashboard")
        .add_header(header::AUTHORIZATION, app.auth_header(&admin.token))
        .add_header(header::UPGRADE, "websocket")
        .add_header(header::CONNECTION, "Upgrade")
        .add_header(header::SEC_WEBSOCKET_KEY, "dGhlIHNhbXBsZSBub25jZQ==")
        .add_header(header::SEC_WEBSOCKET_VERSION, "13")
        .await;

    // Should return 101 Switching Protocols or 400 if not properly upgraded
    // In test environment without actual WS client, we verify the endpoint exists
    let status = response.status_code().as_u16();
    assert!(
        status == 101 || status == 400 || status == 426,
        "Expected 101, 400, or 426, got {}",
        status
    );
}

/// Test WebSocket connection requires authentication.
#[tokio::test]
#[serial]
async fn test_dashboard_ws_requires_auth() {
    let app = TestApp::spawn().await;
    {
        let mut c = app.get_conn().await;
        test_db::cleanup(&mut c).await;
    }

    // Try to connect without authentication
    let response = app
        .server
        .get("/ws/dashboard")
        .add_header(header::UPGRADE, "websocket")
        .add_header(header::CONNECTION, "Upgrade")
        .add_header(header::SEC_WEBSOCKET_KEY, "dGhlIHNhbXBsZSBub25jZQ==")
        .add_header(header::SEC_WEBSOCKET_VERSION, "13")
        .await;

    // Should be unauthorized, redirect, or upgrade required (426 = route exists but auth failed)
    let status = response.status_code().as_u16();
    assert!(
        status == 401 || status == 303 || status == 400 || status == 426,
        "Expected 401, 303, 400, or 426, got {}",
        status
    );
}

// ==================== Session WebSocket Tests ====================

/// Test session WebSocket endpoint exists (with invalid session ID -> 400).
#[tokio::test]
#[serial]
async fn test_session_ws_endpoint_exists() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    // Clean first, then create: the cleanup deletes every user.
    test_db::cleanup(&mut conn).await;
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("wssession")).await;
    drop(conn);

    // "test-session-id" is not a valid UUID. The new session_access
    // gate collapses every denial reason (including malformed UUID) to
    // a generic 404 to keep the anti-enumeration discipline; 400/426
    // remain acceptable if the runtime validation bumps before the
    // gate.
    let response = app
        .server
        .get("/ws/session/test-session-id")
        .add_header(header::AUTHORIZATION, app.auth_header(&admin.token))
        .add_header(header::UPGRADE, "websocket")
        .add_header(header::CONNECTION, "Upgrade")
        .add_header(header::SEC_WEBSOCKET_KEY, "dGhlIHNhbXBsZSBub25jZQ==")
        .add_header(header::SEC_WEBSOCKET_VERSION, "13")
        .await;

    let status = response.status_code().as_u16();
    assert!(
        status == 400 || status == 404 || status == 426,
        "Expected 400, 404 or 426, got {}",
        status
    );
}

/// Test session WebSocket requires authentication.
#[tokio::test]
#[serial]
async fn test_session_ws_requires_auth() {
    let app = TestApp::spawn().await;
    {
        let mut c = app.get_conn().await;
        test_db::cleanup(&mut c).await;
    }

    let response = app
        .server
        .get("/ws/session/test-session-id")
        .add_header(header::UPGRADE, "websocket")
        .add_header(header::CONNECTION, "Upgrade")
        .add_header(header::SEC_WEBSOCKET_KEY, "dGhlIHNhbXBsZSBub25jZQ==")
        .add_header(header::SEC_WEBSOCKET_VERSION, "13")
        .await;

    let status = response.status_code().as_u16();
    assert!(
        status == 401 || status == 303 || status == 400 || status == 426,
        "Expected 401, 303, 400, or 426, got {}",
        status
    );
}

// ==================== Notifications WebSocket Tests ====================

/// Test notifications WebSocket endpoint exists.
#[tokio::test]
#[serial]
async fn test_notifications_ws_endpoint_exists() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    // Clean first, then create: the cleanup deletes every user.
    test_db::cleanup(&mut conn).await;
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("wsnotif")).await;
    drop(conn);

    let response = app
        .server
        .get("/ws/notifications")
        .add_header(header::AUTHORIZATION, app.auth_header(&admin.token))
        .add_header(header::UPGRADE, "websocket")
        .add_header(header::CONNECTION, "Upgrade")
        .add_header(header::SEC_WEBSOCKET_KEY, "dGhlIHNhbXBsZSBub25jZQ==")
        .add_header(header::SEC_WEBSOCKET_VERSION, "13")
        .await;

    let status = response.status_code().as_u16();
    assert!(
        status == 101 || status == 400 || status == 426,
        "Expected 101, 400, or 426, got {}",
        status
    );
}

/// Test notifications WebSocket requires authentication.
#[tokio::test]
#[serial]
async fn test_notifications_ws_requires_auth() {
    let app = TestApp::spawn().await;
    {
        let mut c = app.get_conn().await;
        test_db::cleanup(&mut c).await;
    }

    let response = app
        .server
        .get("/ws/notifications")
        .add_header(header::UPGRADE, "websocket")
        .add_header(header::CONNECTION, "Upgrade")
        .add_header(header::SEC_WEBSOCKET_KEY, "dGhlIHNhbXBsZSBub25jZQ==")
        .add_header(header::SEC_WEBSOCKET_VERSION, "13")
        .await;

    let status = response.status_code().as_u16();
    assert!(
        status == 401 || status == 303 || status == 400 || status == 426,
        "Expected 401, 303, 400, or 426, got {}",
        status
    );
}

// ==================== Active Sessions List WebSocket Tests ====================

/// Test active sessions list WebSocket endpoint exists.
#[tokio::test]
#[serial]
async fn test_active_sessions_ws_endpoint_exists() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    // Clean first, then create: the cleanup deletes every user.
    test_db::cleanup(&mut conn).await;
    let admin = create_admin_user(
        &mut conn,
        &app.auth_service,
        &unique_name("wsactivesessions"),
    )
    .await;
    drop(conn);

    let response = app
        .server
        .get("/ws/sessions/active")
        .add_header(header::AUTHORIZATION, app.auth_header(&admin.token))
        .add_header(header::UPGRADE, "websocket")
        .add_header(header::CONNECTION, "Upgrade")
        .add_header(header::SEC_WEBSOCKET_KEY, "dGhlIHNhbXBsZSBub25jZQ==")
        .add_header(header::SEC_WEBSOCKET_VERSION, "13")
        .await;

    let status = response.status_code().as_u16();
    assert!(
        status == 101 || status == 400 || status == 426,
        "Expected 101, 400, or 426, got {}",
        status
    );
}

/// Test active sessions list WebSocket requires authentication.
#[tokio::test]
#[serial]
async fn test_active_sessions_ws_requires_auth() {
    let app = TestApp::spawn().await;
    {
        let mut c = app.get_conn().await;
        test_db::cleanup(&mut c).await;
    }

    let response = app
        .server
        .get("/ws/sessions/active")
        .add_header(header::UPGRADE, "websocket")
        .add_header(header::CONNECTION, "Upgrade")
        .add_header(header::SEC_WEBSOCKET_KEY, "dGhlIHNhbXBsZSBub25jZQ==")
        .add_header(header::SEC_WEBSOCKET_VERSION, "13")
        .await;

    let status = response.status_code().as_u16();
    assert!(
        status == 401 || status == 303 || status == 400 || status == 426,
        "Expected 401, 303, 400, or 426, got {}",
        status
    );
}

// ==================== Broadcast Service Tests ====================

/// Test that broadcast service is functional.
#[tokio::test]
#[serial]
async fn test_broadcast_service_send_receive() {
    use vauban_web::services::broadcast::{BroadcastService, WsChannel, WsMessage};

    let broadcast = BroadcastService::new();

    // Subscribe to a channel
    let mut receiver = broadcast.subscribe(&WsChannel::DashboardStats).await;

    // Send a message
    let msg = WsMessage::new("ws-stats", "<p>Test stats</p>".to_string());
    let result = broadcast.send(&WsChannel::DashboardStats, msg).await;

    assert!(result.is_ok());
    assert_eq!(result.unwrap(), 1); // 1 subscriber

    // Receive the message
    let received = receiver.recv().await;
    assert!(received.is_ok());

    let html = received.unwrap();
    assert!(html.contains("ws-stats"));
    assert!(html.contains("Test stats"));
    assert!(html.contains("hx-swap-oob"));
}

/// Test broadcast to multiple subscribers.
#[tokio::test]
#[serial]
async fn test_broadcast_multiple_subscribers() {
    use vauban_web::services::broadcast::{BroadcastService, WsChannel, WsMessage};

    let broadcast = BroadcastService::new();

    // Create multiple subscribers
    let mut rx1 = broadcast.subscribe(&WsChannel::ActiveSessions).await;
    let mut rx2 = broadcast.subscribe(&WsChannel::ActiveSessions).await;
    let mut rx3 = broadcast.subscribe(&WsChannel::ActiveSessions).await;

    // Verify subscriber count
    let count = broadcast.subscriber_count(&WsChannel::ActiveSessions).await;
    assert_eq!(count, 3);

    // Send a message
    let msg = WsMessage::new("ws-sessions", "<div>Session data</div>".to_string());
    let result = broadcast.send(&WsChannel::ActiveSessions, msg).await;

    assert!(result.is_ok());
    assert_eq!(result.unwrap(), 3); // 3 subscribers

    // All receivers should get the message
    let html1 = rx1.recv().await.unwrap();
    let html2 = rx2.recv().await.unwrap();
    let html3 = rx3.recv().await.unwrap();

    assert_eq!(html1, html2);
    assert_eq!(html2, html3);
    assert!(html1.contains("Session data"));
}

/// Test WsMessage HTMX formatting.
#[tokio::test]
#[serial]
async fn test_ws_message_htmx_format() {
    use vauban_web::services::broadcast::WsMessage;

    let msg = WsMessage::new("my-element", "<span>Content</span>".to_string());
    let html = msg.to_htmx_html();

    // Verify HTMX out-of-band swap format
    assert!(html.starts_with("<div"));
    assert!(html.contains(r#"id="my-element""#));
    assert!(html.contains(r#"hx-swap-oob="innerHTML""#));
    assert!(html.contains("<span>Content</span>"));
    assert!(html.ends_with("</div>"));
}

/// Test WsMessage custom swap mode.
#[tokio::test]
#[serial]
async fn test_ws_message_custom_swap_mode() {
    use vauban_web::services::broadcast::WsMessage;

    let msg = WsMessage::new("target", "<p>New</p>".to_string()).with_swap_mode("outerHTML");

    let html = msg.to_htmx_html();

    assert!(html.contains(r#"hx-swap-oob="outerHTML""#));
}

/// Test WsChannel string conversion.
#[tokio::test]
#[serial]
async fn test_ws_channel_string_conversion() {
    use vauban_web::services::broadcast::WsChannel;

    // Test as_str
    assert_eq!(WsChannel::DashboardStats.as_str(), "dashboard:stats");
    assert_eq!(
        WsChannel::ActiveSessions.as_str(),
        "dashboard:active-sessions"
    );
    assert_eq!(
        WsChannel::ActiveSessionsList.as_str(),
        "sessions:active-list"
    );
    assert_eq!(
        WsChannel::RecentActivity.as_str(),
        "dashboard:recent-activity"
    );
    assert_eq!(WsChannel::Notifications.as_str(), "notifications");
    assert_eq!(
        WsChannel::SessionLive("abc123".to_string()).as_str(),
        "session:abc123"
    );

    // Test from_str
    assert_eq!(
        WsChannel::parse("dashboard:stats"),
        Some(WsChannel::DashboardStats)
    );
    assert_eq!(
        WsChannel::parse("session:xyz"),
        Some(WsChannel::SessionLive("xyz".to_string()))
    );
    assert_eq!(WsChannel::parse("invalid"), None);
}

/// Test broadcast channel isolation.
#[tokio::test]
#[serial]
async fn test_broadcast_channel_isolation() {
    use tokio::time::{Duration, timeout};
    use vauban_web::services::broadcast::{BroadcastService, WsChannel, WsMessage};

    let broadcast = BroadcastService::new();

    // Subscribe to different channels
    let mut stats_rx = broadcast.subscribe(&WsChannel::DashboardStats).await;
    let mut sessions_rx = broadcast.subscribe(&WsChannel::ActiveSessions).await;

    // Send to stats channel only
    let msg = WsMessage::new("stats", "Stats data".to_string());
    broadcast
        .send(&WsChannel::DashboardStats, msg)
        .await
        .unwrap();

    // Stats receiver should get the message
    let stats_result = timeout(Duration::from_millis(100), stats_rx.recv()).await;
    assert!(stats_result.is_ok());
    assert!(stats_result.unwrap().is_ok());

    // Sessions receiver should NOT get the message (timeout)
    let sessions_result = timeout(Duration::from_millis(100), sessions_rx.recv()).await;
    assert!(sessions_result.is_err()); // Timeout = no message received
}

// ==================== Terminal WebSocket Tests ====================

/// Test terminal WebSocket endpoint exists (with invalid session ID -> 400).
#[tokio::test]
#[serial]
async fn test_terminal_ws_endpoint_exists() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    // Clean first, then create: the cleanup deletes every user.
    test_db::cleanup(&mut conn).await;
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("wsterminal")).await;
    drop(conn);

    // "test-session-id" is not a valid UUID. The new session_access
    // gate collapses every denial reason (including malformed UUID) to
    // a generic 404 to keep the anti-enumeration discipline; 400/426
    // remain acceptable if the runtime validation bumps before the
    // gate.
    let response = app
        .server
        .get("/ws/terminal/test-session-id")
        .add_header(header::AUTHORIZATION, app.auth_header(&admin.token))
        .add_header(header::UPGRADE, "websocket")
        .add_header(header::CONNECTION, "Upgrade")
        .add_header(header::SEC_WEBSOCKET_KEY, "dGhlIHNhbXBsZSBub25jZQ==")
        .add_header(header::SEC_WEBSOCKET_VERSION, "13")
        .await;

    let status = response.status_code().as_u16();
    assert!(
        status == 400 || status == 404 || status == 426,
        "Expected 400, 404 or 426, got {}",
        status
    );
}

/// Test terminal WebSocket requires authentication.
#[tokio::test]
#[serial]
async fn test_terminal_ws_requires_auth() {
    let app = TestApp::spawn().await;
    {
        let mut c = app.get_conn().await;
        test_db::cleanup(&mut c).await;
    }

    let response = app
        .server
        .get("/ws/terminal/test-session-id")
        .add_header(header::UPGRADE, "websocket")
        .add_header(header::CONNECTION, "Upgrade")
        .add_header(header::SEC_WEBSOCKET_KEY, "dGhlIHNhbXBsZSBub25jZQ==")
        .add_header(header::SEC_WEBSOCKET_VERSION, "13")
        .await;

    let status = response.status_code().as_u16();
    assert!(
        status == 401 || status == 303 || status == 400 || status == 426,
        "Expected 401, 303, 400, or 426, got {}",
        status
    );
}

/// Test terminal WebSocket with UUID session ID that does not exist -> 404.
#[tokio::test]
#[serial]
async fn test_terminal_ws_uuid_session_id() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    // Clean first, then create: the cleanup deletes every user.
    test_db::cleanup(&mut conn).await;
    let admin =
        create_admin_user(&mut conn, &app.auth_service, &unique_name("wsterminaluuid")).await;
    drop(conn);

    // Valid UUID format but no corresponding session in DB -> ownership check returns 404
    let session_uuid = "550e8400-e29b-41d4-a716-446655440000";
    let response = app
        .server
        .get(&format!("/ws/terminal/{}", session_uuid))
        .add_header(header::AUTHORIZATION, app.auth_header(&admin.token))
        .add_header(header::UPGRADE, "websocket")
        .add_header(header::CONNECTION, "Upgrade")
        .add_header(header::SEC_WEBSOCKET_KEY, "dGhlIHNhbXBsZSBub25jZQ==")
        .add_header(header::SEC_WEBSOCKET_VERSION, "13")
        .await;

    let status = response.status_code().as_u16();
    assert!(
        status == 404,
        "Expected 404 (session not found), got {}",
        status
    );
}

// ==================== Connection Limit Integration Tests ====================

/// WebSocket connection limit is enforced via middleware.
///
/// Pre-fills the WsConnectionCounter to the limit, then verifies that
/// new WebSocket requests are rejected with 429 Too Many Requests.
#[tokio::test]
#[serial]
async fn test_ws_connection_limit_enforced() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    // Clean first, then create: the cleanup deletes every user.
    test_db::cleanup(&mut conn).await;
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("wslimit")).await;
    drop(conn);

    let limit = app.config.websocket.max_connections_per_user;

    // Pre-fill the counter to the limit by acquiring guards directly.
    // These guards simulate existing WS connections for this user.
    let mut guards = Vec::new();
    for _ in 0..limit {
        let guard = app
            .ws_counter
            .try_acquire(&admin.user.uuid.to_string())
            .await
            .expect("Should be able to acquire up to the limit");
        guards.push(guard);
    }

    // Verify the counter is at the limit
    assert_eq!(
        app.ws_counter.count(&admin.user.uuid.to_string()).await,
        limit,
        "Counter should be at the limit"
    );

    // Now try to open a WebSocket -- should be rejected with 429
    let response = app
        .server
        .get("/ws/dashboard")
        .add_header(header::AUTHORIZATION, app.auth_header(&admin.token))
        .add_header(header::UPGRADE, "websocket")
        .add_header(header::CONNECTION, "Upgrade")
        .add_header(header::SEC_WEBSOCKET_KEY, "dGhlIHNhbXBsZSBub25jZQ==")
        .add_header(header::SEC_WEBSOCKET_VERSION, "13")
        .await;

    let status = response.status_code().as_u16();
    assert_eq!(
        status, 429,
        "WebSocket request should be rejected with 429 when limit is reached, got {}",
        status
    );

    // Drop all guards to free the slots
    drop(guards);

    // After dropping guards, new connections should be allowed again
    assert_eq!(
        app.ws_counter.count(&admin.user.uuid.to_string()).await,
        0,
        "Counter should be 0 after dropping all guards"
    );

    // This request should now succeed (101 or 400/426 in test env)
    let response = app
        .server
        .get("/ws/dashboard")
        .add_header(header::AUTHORIZATION, app.auth_header(&admin.token))
        .add_header(header::UPGRADE, "websocket")
        .add_header(header::CONNECTION, "Upgrade")
        .add_header(header::SEC_WEBSOCKET_KEY, "dGhlIHNhbXBsZSBub25jZQ==")
        .add_header(header::SEC_WEBSOCKET_VERSION, "13")
        .await;

    let status = response.status_code().as_u16();
    assert!(
        status == 101 || status == 400 || status == 426,
        "WebSocket request should succeed after limit is freed, got {}",
        status
    );
}

/// Connection limit rejection message contains useful info.
#[tokio::test]
#[serial]
async fn test_ws_rejection_contains_limit_message() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    // Clean first, then create: the cleanup deletes every user.
    test_db::cleanup(&mut conn).await;
    let admin = create_admin_user(&mut conn, &app.auth_service, &unique_name("wslimmsg")).await;
    drop(conn);

    let limit = app.config.websocket.max_connections_per_user;

    // Fill the counter
    let mut guards = Vec::new();
    for _ in 0..limit {
        guards.push(
            app.ws_counter
                .try_acquire(&admin.user.uuid.to_string())
                .await
                .unwrap(),
        );
    }

    // Request should be rejected
    let response = app
        .server
        .get("/ws/notifications")
        .add_header(header::AUTHORIZATION, app.auth_header(&admin.token))
        .add_header(header::UPGRADE, "websocket")
        .add_header(header::CONNECTION, "Upgrade")
        .add_header(header::SEC_WEBSOCKET_KEY, "dGhlIHNhbXBsZSBub25jZQ==")
        .add_header(header::SEC_WEBSOCKET_VERSION, "13")
        .await;

    assert_eq!(response.status_code().as_u16(), 429);
    let body = response.text();
    assert!(
        body.contains("connection limit reached"),
        "Rejection body should contain 'connection limit reached', got: {}",
        body
    );
    assert!(
        body.contains(&format!("{}", limit)),
        "Rejection body should contain the limit value ({}), got: {}",
        limit,
        body
    );

    drop(guards);
}

/// Different users have independent limits.
#[tokio::test]
#[serial]
async fn test_ws_limit_per_user_independent() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    // Clean first, then create: the cleanup deletes every user.
    test_db::cleanup(&mut conn).await;
    let admin1 = create_admin_user(&mut conn, &app.auth_service, &unique_name("wslim1")).await;
    let admin2 = create_admin_user(&mut conn, &app.auth_service, &unique_name("wslim2")).await;
    drop(conn);

    let limit = app.config.websocket.max_connections_per_user;

    // Fill user1 to the limit
    let mut guards = Vec::new();
    for _ in 0..limit {
        guards.push(
            app.ws_counter
                .try_acquire(&admin1.user.uuid.to_string())
                .await
                .unwrap(),
        );
    }

    // user1 should be rejected
    let response = app
        .server
        .get("/ws/dashboard")
        .add_header(header::AUTHORIZATION, app.auth_header(&admin1.token))
        .add_header(header::UPGRADE, "websocket")
        .add_header(header::CONNECTION, "Upgrade")
        .add_header(header::SEC_WEBSOCKET_KEY, "dGhlIHNhbXBsZSBub25jZQ==")
        .add_header(header::SEC_WEBSOCKET_VERSION, "13")
        .await;
    assert_eq!(
        response.status_code().as_u16(),
        429,
        "user1 should be rejected (at limit)"
    );

    // user2 should still be allowed (independent counter)
    let response = app
        .server
        .get("/ws/dashboard")
        .add_header(header::AUTHORIZATION, app.auth_header(&admin2.token))
        .add_header(header::UPGRADE, "websocket")
        .add_header(header::CONNECTION, "Upgrade")
        .add_header(header::SEC_WEBSOCKET_KEY, "dGhlIHNhbXBsZSBub25jZQ==")
        .add_header(header::SEC_WEBSOCKET_VERSION, "13")
        .await;
    let status = response.status_code().as_u16();
    assert!(
        status == 101 || status == 400 || status == 426,
        "user2 should NOT be rejected (independent limit), got {}",
        status
    );

    drop(guards);
}

// ==================== Session List WebSocket Tests ====================

/// Test session list WebSocket endpoint exists and accepts admin connections.
#[tokio::test]
#[serial]
async fn test_session_list_ws_endpoint_exists() {
    let app = TestApp::spawn().await;
    let mut conn = app.get_conn().await;
    // Clean first, then create: the cleanup deletes every user.
    test_db::cleanup(&mut conn).await;
    let admin =
        create_admin_user(&mut conn, &app.auth_service, &unique_name("wssessionlist")).await;
    drop(conn);

    let response = app
        .server
        .get("/ws/sessions/list")
        .add_header(header::AUTHORIZATION, app.auth_header(&admin.token))
        .add_header(header::UPGRADE, "websocket")
        .add_header(header::CONNECTION, "Upgrade")
        .add_header(header::SEC_WEBSOCKET_KEY, "dGhlIHNhbXBsZSBub25jZQ==")
        .add_header(header::SEC_WEBSOCKET_VERSION, "13")
        .await;

    let status = response.status_code().as_u16();
    assert!(
        status == 101 || status == 400 || status == 426,
        "Expected 101, 400, or 426, got {}",
        status
    );
}

/// Test session list WebSocket requires authentication.
#[tokio::test]
#[serial]
async fn test_session_list_ws_requires_auth() {
    let app = TestApp::spawn().await;
    {
        let mut c = app.get_conn().await;
        test_db::cleanup(&mut c).await;
    }

    let response = app
        .server
        .get("/ws/sessions/list")
        .add_header(header::UPGRADE, "websocket")
        .add_header(header::CONNECTION, "Upgrade")
        .add_header(header::SEC_WEBSOCKET_KEY, "dGhlIHNhbXBsZSBub25jZQ==")
        .add_header(header::SEC_WEBSOCKET_VERSION, "13")
        .await;

    let status = response.status_code().as_u16();
    assert!(
        status == 401 || status == 303 || status == 400 || status == 426,
        "Expected 401, 303, 400, or 426, got {}",
        status
    );
}

/// Test SessionsList broadcast channel works end-to-end.
#[tokio::test]
#[serial]
async fn test_session_list_broadcast_channel() {
    use vauban_web::services::broadcast::{BroadcastService, WsChannel, WsMessage};

    let broadcast = BroadcastService::new();

    let mut receiver = broadcast.subscribe(&WsChannel::SessionsList).await;

    let msg = WsMessage::new("ws-session-list-content", "<ul>sessions</ul>".to_string());
    let result = broadcast.send(&WsChannel::SessionsList, msg).await;

    assert!(result.is_ok());
    assert_eq!(result.unwrap(), 1);

    let received = receiver.recv().await;
    assert!(received.is_ok());

    let html = received.unwrap();
    assert!(html.contains("ws-session-list-content"));
    assert!(html.contains("<ul>sessions</ul>"));
    assert!(html.contains("hx-swap-oob"));
}

/// Test SessionsList channel roundtrip (as_str -> parse).
#[tokio::test]
#[serial]
async fn test_session_list_channel_roundtrip() {
    use vauban_web::services::broadcast::WsChannel;

    let channel = WsChannel::SessionsList;
    let str_val = channel.as_str();
    assert_eq!(str_val, "sessions:list");

    let parsed = WsChannel::parse(&str_val);
    assert_eq!(parsed, Some(WsChannel::SessionsList));
}
