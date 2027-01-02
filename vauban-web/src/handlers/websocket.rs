/// VAUBAN Web - WebSocket handlers.
///
/// Handles WebSocket connections for real-time updates.
///
/// All WebSocket routes are protected by the `ws_connection_limit`
/// middleware, which enforces a per-user connection limit configured via
/// `[websocket] max_connections_per_user` in config.toml.
///
/// The middleware stores the RAII guard (`WsGuard`) in request extensions.
/// **Every** handler must accept a `WsGuard` parameter and move it into
/// the `on_upgrade` closure so the guard lives for the entire WebSocket
/// connection lifetime (not just the HTTP upgrade handshake).
use askama::Template;
use axum::{
    extract::{
        FromRequestParts, Path, State,
        ws::{Message, WebSocket, WebSocketUpgrade},
    },
    http::StatusCode,
    middleware::Next,
    response::{IntoResponse, Response},
};
use axum_extra::extract::CookieJar;
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use sha3::{Digest, Sha3_256};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::time::interval;
use tracing::{debug, error, info, trace, warn};

use crate::utils::format_duration;

use crate::AppState;
use crate::middleware::auth::{AuthSessionId, AuthUser, WsAuthUser};
use crate::models::session::SessionStatus;
use crate::services::broadcast::WsChannel;
use crate::services::connections::WsConnectionGuard;
use crate::services::live_observation::{self, Protocol as ObservedProtocol};
use crate::services::session_activity::ActivityThrottle;

// ============================================================================
// WebSocket connection limit middleware + guard extractor
// ============================================================================

/// RAII guard wrapper extracted by WebSocket handlers.
///
/// Each WebSocket handler **must** accept this as a parameter and move it
/// into the `on_upgrade` closure. This ensures the guard lives for the
/// entire duration of the WebSocket connection, not just the HTTP handshake.
///
/// When the guard is dropped (connection closed), the per-user counter is
/// automatically decremented.
/// The inner `Arc<WsConnectionGuard>` is intentionally never read; it is kept
/// alive solely for its `Drop` side-effect (decrementing the atomic counter).
#[derive(Clone, Debug)]
pub struct WsGuard(#[allow(dead_code)] Arc<WsConnectionGuard>);

impl<S> FromRequestParts<S> for WsGuard
where
    S: Send + Sync,
{
    type Rejection = StatusCode;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _state: &S,
    ) -> Result<Self, Self::Rejection> {
        parts
            .extensions
            .get::<WsGuard>()
            .cloned()
            .ok_or_else(|| {
                warn!("WsGuard not found in request extensions -- is ws_connection_limit middleware applied?");
                StatusCode::INTERNAL_SERVER_ERROR
            })
    }
}

/// Middleware that enforces the per-user WebSocket connection limit.
///
/// Applied as a layer on the `ws_routes` group in main.rs so that **every**
/// WebSocket handler -- current and future -- is automatically protected.
///
/// Stores a `WsGuard` in request extensions. Each handler must extract it
/// (via the `WsGuard` parameter) and move it into the `on_upgrade` closure
/// so the guard lives for the duration of the WebSocket connection.
pub async fn ws_connection_limit(
    State(state): State<AppState>,
    mut request: axum::extract::Request,
    next: Next,
) -> Response {
    // Extract the authenticated user from request extensions
    let user = match request.extensions().get::<AuthUser>() {
        Some(u) => u.clone(),
        None => {
            // Should not happen -- auth middleware runs before WS routes
            warn!("ws_connection_limit: no AuthUser in request extensions");
            return StatusCode::UNAUTHORIZED.into_response();
        }
    };

    // SECURITY: layer 1 of WebSocket MFA enforcement.
    //
    // This middleware runs on **every** /ws/* route (see `ws_limit_layer`
    // in main.rs), so rejecting pre-MFA tokens here protects the entire
    // WebSocket surface even before per-handler extractors run. We reject
    // with 403 (no redirect): WS clients cannot follow HTML redirects, and
    // returning a redirect would mask the rejection.
    if !user.mfa_verified {
        warn!(
            user = %user.username,
            uuid = %user.uuid,
            path = %request.uri().path(),
            "WebSocket connection refused: token has mfa_verified=false"
        );
        return (
            StatusCode::FORBIDDEN,
            "MFA verification required for WebSocket access",
        )
            .into_response();
    }

    // Try to acquire a connection slot
    match state.ws_counter.try_acquire(&user.uuid).await {
        Ok(guard) => {
            // Wrap in WsGuard (Arc-based, Clone) so it can be inserted into
            // extensions and later extracted by the handler.
            request.extensions_mut().insert(WsGuard(Arc::new(guard)));
            next.run(request).await
        }
        Err(e) => {
            warn!(
                user = %user.username,
                "WebSocket connection rejected: {e}"
            );
            // Return 429 Too Many Requests with the error message.
            (StatusCode::TOO_MANY_REQUESTS, format!("{e}")).into_response()
        }
    }
}

/// Middleware enforcing the `admin:view` Casbin permission on
/// admin-only WebSocket routes.
///
/// SECURITY: the global-fanout WebSockets `/ws/sessions/list` and
/// `/ws/sessions/active` mirror admin-only HTML pages. Without this
/// guard any MFA-verified user could open them and watch every
/// active session in real time. We enforce the gate as a middleware
/// (and not as an in-handler check) because the `WebSocketUpgrade`
/// extractor rejects requests without an `Upgrade: websocket`
/// header with a 400 *before* the handler body runs, which would
/// mask the authorisation failure behind an extractor rejection
/// and leak the endpoint to unauthenticated network probes.
///
/// The `permission_context_middleware` populates the
/// `PermissionContext` extension upstream; we read it back here so
/// the gate stays consistent with the request-scoped Casbin batch
/// (and aligns with the rule in `.cursor/rules/casbin-permissions.mdc`).
pub async fn ws_admin_view_guard(
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use crate::auth::PermissionContext;
    let perms = request
        .extensions()
        .get::<PermissionContext>()
        .cloned()
        .unwrap_or_default();
    if !perms.admin_view {
        let user = request
            .extensions()
            .get::<AuthUser>()
            .map(|u| u.username.clone())
            .unwrap_or_else(|| "<anonymous>".to_string());
        warn!(
            user = %user,
            path = %request.uri().path(),
            "WebSocket admin gate denied: admin:view permission required"
        );
        return axum::http::StatusCode::FORBIDDEN.into_response();
    }
    next.run(request).await
}

/// Verify that a proxy session exists and belongs to the authenticated user.
///
/// Returns `Ok(())` if:
/// - The session exists in the database with the given UUID
/// - The session is in a connectable state (connecting or active)
/// - The session's `user_id` matches the authenticated user's UUID
/// - OR the caller holds `sessions:supervise` (live shadowing for audit)
///
/// `can_supervise` MUST come from the request-scoped
/// [`crate::auth::PermissionContext`] so the gate is uniform with the
/// rest of the application; passing the raw `is_staff || is_superuser`
/// shortcut here would silently bypass any custom Casbin policy.
///
/// Returns `Err(StatusCode)` otherwise (`NOT_FOUND`, `GONE`, `FORBIDDEN`,
/// `BAD_REQUEST`, or `INTERNAL_SERVER_ERROR`).
///
/// SECURITY: exposed at `pub(crate)` so non-WebSocket handlers (e.g.
/// `handlers::web::ssh::terminal_page`) can perform the same ownership
/// check before serving HTML wrappers, plugging the IDOR found in the
/// post-MFA security audit.
///
/// SECURITY: thin wrapper that delegates to
/// [`crate::services::session_access::verify`] with intent
/// `ConsumeWs`. The single seam is responsible for ownership AND
/// access-rule re-check (status `terminated` / `expired` /
/// `disconnected` -> 410 GONE; everything else collapses to 404 to
/// keep anti-enumeration parity with the HTML viewer surface).
///
/// Kept as a thin wrapper for two reasons:
/// 1. existing call sites (`ws_session_guard` below) want a
///    `Result<(), StatusCode>` shape, while `session_access::verify`
///    speaks the response-shaped `SessionAccessOutcome` enum;
/// 2. the structural lints in `tests.rs` (terminated/expired/GONE
///    strings) act as belt-and-braces against future regressions.
pub(crate) async fn verify_session_ownership(
    state: &AppState,
    session_uuid_str: &str,
    user: &AuthUser,
    can_supervise: bool,
) -> Result<(), axum::http::StatusCode> {
    use crate::auth::PermissionContext;
    use crate::services::session_access::{self, SessionAccessOutcome};
    use shared::messages::SessionAccessIntent;

    // Build a minimal PermissionContext that only carries the
    // supervise bit. The full context is loaded by middleware on
    // every request, but `ws_session_guard` cannot extract it through
    // the typed `AppState`/`AuthUser` channel; the supervise flag is
    // forwarded explicitly via the `can_supervise` argument so
    // callers can pre-load it (e.g. from request extensions).
    //
    // SECURITY: any failure mode (NotFound / NotOwner /
    // AccessRuleRevoked / IPC error) lands as `Denied404` which we
    // surface as the canonical HTTP 404, while a `Gone` session
    // stays a 410 (terminated/expired/disconnected) so the front-end
    // closes gracefully.
    let perms = PermissionContext {
        sessions_supervise: can_supervise,
        ..PermissionContext::default()
    };
    match session_access::verify(
        state,
        session_uuid_str,
        user,
        &perms,
        SessionAccessIntent::ConsumeWs,
    )
    .await
    {
        SessionAccessOutcome::Allowed => Ok(()),
        SessionAccessOutcome::DeniedGone => {
            warn!(
                session_id = %session_uuid_str,
                user = %user.username,
                "WebSocket rejected: session is no longer active (terminated/expired/disconnected -> GONE)"
            );
            Err(axum::http::StatusCode::GONE)
        }
        SessionAccessOutcome::Denied404 => {
            warn!(
                session_id = %session_uuid_str,
                user = %user.username,
                "WebSocket rejected: session not found / not owned / access-rule revoked (collapsed to 404)"
            );
            Err(axum::http::StatusCode::NOT_FOUND)
        }
    }
}

/// Which callers a session-bound WebSocket route admits.
///
/// The split exists because the two families of routes are different
/// objects:
///
/// * `/ws/session/{id}` is a broadcast push feed. It carries no input
///   and fans out to any number of subscribers, so a holder of
///   `sessions:supervise` may watch it.
/// * `/ws/terminal/{id}` and `/ws/rdp/{id}` are the interactive data
///   plane of ONE proxy session. Every frame received is relayed to the
///   target as keystrokes / pointer events, the output channel is
///   single-consumer (a second subscriber replaces the first), and the
///   socket teardown closes the proxy session. They are owner-only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WsSessionAudience {
    /// The session owner, or a holder of `sessions:supervise`.
    OwnerOrSupervisor,
    /// The session owner only. `sessions:supervise` is ignored.
    OwnerOnly,
}

impl WsSessionAudience {
    /// Whether the Casbin `sessions:supervise` OR-override is honored
    /// for this audience. `holds_supervise` is the caller's
    /// `PermissionContext::sessions_supervise` flag.
    pub const fn honors_supervise(self, holds_supervise: bool) -> bool {
        match self {
            Self::OwnerOrSupervisor => holds_supervise,
            Self::OwnerOnly => false,
        }
    }
}

/// Middleware guard for the session push feed (`/ws/session/{id}`).
///
/// Extracts the session ID from the last URI path segment and verifies
/// that the authenticated user owns the session or holds
/// `sessions:supervise`.
///
/// This middleware MUST run before the WebSocket handler so that
/// ownership is checked before the WebSocket upgrade extractor.
///
/// Do NOT mount it on an interactive route: use
/// [`ws_session_owner_guard`] for `/ws/terminal/{id}` and
/// `/ws/rdp/{id}`.
pub async fn ws_session_guard(
    State(state): State<AppState>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    guard_session_ws(state, request, next, WsSessionAudience::OwnerOrSupervisor).await
}

/// Shared body of [`ws_session_guard`] and [`ws_session_owner_guard`].
async fn guard_session_ws(
    state: AppState,
    request: axum::extract::Request,
    next: axum::middleware::Next,
    audience: WsSessionAudience,
) -> axum::response::Response {
    // Extract AuthUser from request extensions (set by auth middleware)
    let user = match request.extensions().get::<AuthUser>() {
        Some(user) => user.clone(),
        None => {
            return axum::http::StatusCode::UNAUTHORIZED.into_response();
        }
    };

    // SECURITY: layer 2 of WebSocket MFA enforcement.
    //
    // `ws_connection_limit` (layer 1) already rejects pre-MFA tokens for
    // every /ws/* route, but we re-check here as defence in depth. If a
    // future refactor moves session-bound routes outside the
    // `ws_limit_layer`, this guard still blocks the bypass.
    if !user.mfa_verified {
        warn!(
            user = %user.username,
            uuid = %user.uuid,
            path = %request.uri().path(),
            "ws_session_guard: rejecting pre-MFA token"
        );
        return axum::http::StatusCode::FORBIDDEN.into_response();
    }

    // The supervise capability comes from the request-scoped
    // PermissionContext (Casbin), never from `is_staff || is_superuser`.
    // A missing context is treated as "no supervise" (fail-closed). The
    // audience then decides whether the capability counts at all: on
    // the interactive data plane it never does.
    let holds_supervise = request
        .extensions()
        .get::<crate::auth::PermissionContext>()
        .map(|p| p.sessions_supervise)
        .unwrap_or(false);
    let can_supervise = audience.honors_supervise(holds_supervise);

    // Extract session ID from the last path segment
    // (e.g., /ws/terminal/{session_id} or /ws/session/{id})
    let path = request.uri().path().to_string();
    let session_id = path.rsplit('/').next().unwrap_or("");

    match verify_session_ownership(&state, session_id, &user, can_supervise).await {
        Err(status) => status.into_response(),
        Ok(()) => next.run(request).await,
    }
}

/// Middleware guard for the interactive data plane (`/ws/terminal/{id}`
/// and `/ws/rdp/{id}`): the session owner only.
///
/// Same checks as [`ws_session_guard`] (authentication, MFA, the
/// `services::session_access` seam with intent `ConsumeWs`), except
/// that `sessions:supervise` is NOT honored. A supervisor who is not
/// the owner gets the same collapsed 404 as any other non-owner, so the
/// route is not an oracle for session existence either.
///
/// Rationale: these sockets relay every received frame to the target as
/// input, their output channel is single-consumer, and their teardown
/// closes the proxy session and marks the row `disconnected`. Admitting
/// a second principal would let it type as the owner, take the output
/// stream away from the owner, and end the session by leaving.
/// Supervisors observe through `/ws/session/{id}` instead.
pub async fn ws_session_owner_guard(
    State(state): State<AppState>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    guard_session_ws(state, request, next, WsSessionAudience::OwnerOnly).await
}

/// Terminal control commands received from the frontend.
#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
enum TerminalCommand {
    /// Resize the terminal PTY.
    Resize { cols: u16, rows: u16 },
    /// Explicit data to send to terminal (alternative to raw text).
    Data { data: String },
    /// The page displayed the observation notice of this generation.
    /// A technical signal: it is not user activity and is never
    /// forwarded to the PTY.
    #[serde(rename = "observation_ack")]
    ObservationAck { generation: u64 },
}

/// Ping interval to keep WebSocket connection alive.
const PING_INTERVAL_SECS: u64 = 30;

/// How often the SSH/RDP loops re-validate that the login session is
/// still alive. Without this, a live socket survives token expiry / idle
/// reaping (the auth is only checked once, at the HTTP handshake). The
/// interval must stay well below `session_idle_timeout_secs` so an idle
/// session is torn down promptly after expiry.
const REVALIDATE_INTERVAL_SECS: u64 = 30;

/// Application-private WebSocket close code (RFC 6455 range 4000-4999)
/// signalling that the login session expired mid-session. The browser
/// maps it to a redirect to `/login`. Distinct from the `1000`
/// ("Session ended") used for admin termination / proxy exit, which must
/// NOT redirect to login.
const WS_CLOSE_AUTH_EXPIRED: u16 = 4401;

/// Application-private WebSocket close code (RFC 6455 range 4000-4999)
/// signalling that the PROXY session is no longer live in the database
/// (JIT grant revoked -> cascade terminated, admin terminate racing the
/// socket, or `expires_at` horizon reached). The browser shows an
/// "access revoked" message and navigates back to /assets -- it must
/// NOT redirect to /login (the login session is still valid). Distinct
/// from 4401 (auth expired) and 1000 (clean end).
const WS_CLOSE_ACCESS_REVOKED: u16 = 4403;

/// Dashboard WebSocket handler (supervisor / Global view).
///
/// Establishes a WebSocket connection for the supervisor-facing
/// Bastion Watch dashboard. Subscribes to: dashboard:stats (Global
/// scope), active-sessions, recent-activity, notifications.
///
/// SECURITY (Bastion Watch isolation, defence-in-depth): the
/// non-supervisor variant of the dashboard subscribes to
/// `/ws/dashboard/personal` instead. We re-check
/// `perms.sessions_supervise` here so a non-supervisor connecting
/// to `/ws/dashboard` (whether by URL guess or by template
/// regression) is rejected with 403 BEFORE the upgrade. The
/// template's `ws-connect` attribute already routes them to the
/// personal endpoint -- this is the belt to the template's
/// suspenders.
pub async fn dashboard_ws(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
    // SECURITY: layer 3 of WebSocket MFA enforcement. `WsAuthUser` rejects
    // pre-MFA tokens with 403 (no redirect) -- see `middleware::auth::WsAuthUser`.
    user: WsAuthUser,
    perms: crate::auth::PermissionContext,
    ws_guard: WsGuard,
    // Browser timezone captured at handshake (from the `vbn_tz`
    // cookie); used to render the live-pushed recent-activity feed in
    // the viewer's local time -- per-connection rendering.
    browser_tz: crate::middleware::BrowserTz,
) -> Response {
    let user = user.0;
    let channel = WsChannel::DashboardStats.as_str();
    if !perms.sessions_supervise {
        warn!(
            user = %user.username, user_uuid = %user.uuid,
            "WebSocket /ws/dashboard rejected: sessions:supervise required \
             (use /ws/dashboard/personal for the user-scoped view)"
        );
        return axum::http::StatusCode::FORBIDDEN.into_response();
    }
    info!(channel = %channel, user = %user.username, user_uuid = %user.uuid,
          "WebSocket connection requested");
    ws.on_upgrade(move |socket| {
        handle_dashboard_socket(socket, state, user, ws_guard, browser_tz.0)
    })
    .into_response()
}

/// Per-user Bastion Watch dashboard WebSocket handler.
///
/// SECURITY (Bastion Watch isolation): non-supervisor users connect
/// here. The handler subscribes ONLY to `WsChannel::DashboardStatsUser(self.uuid)`
/// (a parametric, high-cardinality channel) so it cannot observe
/// fragments produced for another user. The pusher computes the
/// user-scoped snapshot under `DashboardScope::User(self.id)` (L2
/// SQL filter) and broadcasts here.
pub async fn dashboard_personal_ws(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
    user: WsAuthUser,
    ws_guard: WsGuard,
) -> impl IntoResponse {
    let user = user.0;
    let channel = WsChannel::DashboardStatsUser(user.uuid.clone()).as_str();
    info!(channel = %channel, user = %user.username, user_uuid = %user.uuid,
          "WebSocket connection requested");
    ws.on_upgrade(move |socket| handle_dashboard_personal_socket(socket, state, user, ws_guard))
}

/// Per-user dashboard WS connection loop.
///
/// Mirrors [`handle_dashboard_socket`] minus the singleton stats
/// subscription. The user channel is parametric and disappears as
/// soon as the last subscriber drops, so no explicit cleanup is
/// needed beyond the standard `BroadcastService` reaper.
async fn handle_dashboard_personal_socket(
    socket: WebSocket,
    state: AppState,
    user: AuthUser,
    _ws_guard: WsGuard,
) {
    let (mut sender, mut receiver) = socket.split();
    let target_channel = WsChannel::DashboardStatsUser(user.uuid.clone());
    let channel = target_channel.as_str();
    let mut close_cause: &'static str = "unknown";

    info!(channel = %channel, user = %user.username, user_uuid = %user.uuid,
          "WebSocket connected");

    // No initial-data send: the client receives its first tile
    // fragments at the next pusher tick (within 1 s on the fast
    // tier). The full HTML page already carries the latest
    // snapshot for the immediate render, so the WS is only
    // responsible for live deltas.

    let mut user_rx = state.broadcast.subscribe(&target_channel).await;
    let mut notifications_rx = state.broadcast.subscribe(&WsChannel::Notifications).await;

    let mut ping_interval = interval(Duration::from_secs(PING_INTERVAL_SECS));
    let mut should_close = false;

    loop {
        tokio::select! {
            msg = receiver.next() => {
                match msg {
                    Some(Ok(Message::Text(text))) => {
                        debug!(user = %user.username, message = %text, "Received WS text message");
                    }
                    Some(Ok(Message::Ping(_))) => {
                        debug!(user = %user.username, "Received WS ping");
                    }
                    Some(Ok(Message::Pong(_))) => {
                        debug!(user = %user.username, "Received WS pong");
                    }
                    Some(Ok(Message::Close(_))) => {
                        close_cause = "close";
                        should_close = true;
                    }
                    Some(Err(e)) => {
                        warn!(channel = %channel, user = %user.username, error = %e,
                              "WebSocket recv error");
                        close_cause = "error";
                        should_close = true;
                    }
                    None => {
                        close_cause = "stream_end";
                        should_close = true;
                    }
                    _ => {}
                }
            }

            _ = ping_interval.tick() => {
                if sender.send(Message::Ping(vec![].into())).await.is_err() {
                    warn!(channel = %channel, user = %user.username, "Ping send failed");
                    close_cause = "ping_fail";
                    should_close = true;
                } else {
                    debug!(user = %user.username, "Sent WS ping");
                }
            }

            result = user_rx.recv() => {
                if let Ok(html) = result
                    && sender.send(Message::Text(html.into())).await.is_err()
                {
                    close_cause = "send_fail";
                    should_close = true;
                }
            }

            result = notifications_rx.recv() => {
                if let Ok(html) = result
                    && sender.send(Message::Text(html.into())).await.is_err()
                {
                    close_cause = "send_fail";
                    should_close = true;
                }
            }
        }

        if should_close {
            break;
        }
    }

    info!(channel = %channel, user = %user.username, cause = %close_cause,
          "WebSocket closed");
    info!(channel = %channel, user = %user.username, "WebSocket disconnected");
}

/// Render the recent-activity broadcast payload (a JSON
/// `Vec<ActivityItem>`) into the out-of-band HTMX fragment, localised
/// to `tz`. Returns `None` if the payload is malformed.
fn render_recent_activity_oob(json: &str, tz: chrono_tz::Tz) -> Option<String> {
    use crate::services::broadcast::WsMessage;
    use crate::templates::dashboard::widgets::{ActivityItem, RecentActivityWidget};
    let activities: Vec<ActivityItem> = serde_json::from_str(json).ok()?;
    let widget = RecentActivityWidget { activities, tz };
    let html = widget.render().ok()?;
    Some(WsMessage::new("ws-recent-activity", html).to_htmx_html())
}

/// Handle dashboard WebSocket connection.
async fn handle_dashboard_socket(
    socket: WebSocket,
    state: AppState,
    user: AuthUser,
    _ws_guard: WsGuard,
    tz: chrono_tz::Tz,
) {
    let (mut sender, mut receiver) = socket.split();
    let channel = WsChannel::DashboardStats.as_str();
    let mut close_cause: &'static str = "unknown";

    info!(channel = %channel, user = %user.username, user_uuid = %user.uuid,
          "WebSocket connected");

    // Send initial data immediately on connection
    if let Err(e) = send_initial_dashboard_data(&mut sender, &state, tz).await {
        error!(user = %user.username, error = %e, "Failed to send initial data");
        return;
    }
    debug!(user = %user.username, "Initial dashboard data sent");

    // Subscribe to dashboard channels for future updates
    let mut stats_rx = state.broadcast.subscribe(&WsChannel::DashboardStats).await;
    let mut sessions_rx = state.broadcast.subscribe(&WsChannel::ActiveSessions).await;
    let mut activity_rx = state.broadcast.subscribe(&WsChannel::RecentActivity).await;
    let mut notifications_rx = state.broadcast.subscribe(&WsChannel::Notifications).await;

    // Create ping interval to keep connection alive
    let mut ping_interval = interval(Duration::from_secs(PING_INTERVAL_SECS));

    // Flag to track if connection should close
    let mut should_close = false;

    // Main loop: handle incoming messages, broadcast updates, and keep-alive pings
    loop {
        tokio::select! {
            // Handle incoming messages from client
            msg = receiver.next() => {
                match msg {
                    Some(Ok(Message::Text(text))) => {
                        debug!(user = %user.username, message = %text, "Received WS text message");
                    }
                    Some(Ok(Message::Ping(_))) => {
                        debug!(user = %user.username, "Received WS ping");
                        // Pong is sent automatically by axum
                    }
                    Some(Ok(Message::Pong(_))) => {
                        debug!(user = %user.username, "Received WS pong");
                    }
                    Some(Ok(Message::Close(_))) => {
                        close_cause = "close";
                        should_close = true;
                    }
                    Some(Err(e)) => {
                        warn!(channel = %channel, user = %user.username, error = %e,
                              "WebSocket recv error");
                        close_cause = "error";
                        should_close = true;
                    }
                    None => {
                        close_cause = "stream_end";
                        should_close = true;
                    }
                    _ => {}
                }
            }

            // Send periodic ping to keep connection alive
            _ = ping_interval.tick() => {
                if sender.send(Message::Ping(vec![].into())).await.is_err() {
                    warn!(channel = %channel, user = %user.username, "Ping send failed");
                    close_cause = "ping_fail";
                    should_close = true;
                } else {
                    debug!(user = %user.username, "Sent WS ping");
                }
            }

            // Stats channel updates
            result = stats_rx.recv() => {
                if let Ok(html) = result
                    && sender.send(Message::Text(html.into())).await.is_err()
                {
                    should_close = true;
                }
            }

            // Active sessions channel updates
            result = sessions_rx.recv() => {
                if let Ok(html) = result
                    && sender.send(Message::Text(html.into())).await.is_err()
                {
                    should_close = true;
                }
            }

            // Recent activity channel updates. The broadcast carries
            // the raw `Vec<ActivityItem>` (JSON); render it in THIS
            // connection's timezone so timestamps are local.
            result = activity_rx.recv() => {
                if let Ok(json) = result
                    && let Some(html) = render_recent_activity_oob(&json, tz)
                    && sender.send(Message::Text(html.into())).await.is_err()
                {
                    should_close = true;
                }
            }

            // Notifications channel updates
            result = notifications_rx.recv() => {
                if let Ok(html) = result
                    && sender.send(Message::Text(html.into())).await.is_err()
                {
                    should_close = true;
                }
            }
        }

        if should_close {
            break;
        }
    }

    info!(channel = %channel, user = %user.username, cause = %close_cause,
          "WebSocket closed");
    info!(channel = %channel, user = %user.username, "WebSocket disconnected");
}

/// Send initial dashboard data immediately on WebSocket connection.
async fn send_initial_dashboard_data(
    sender: &mut futures_util::stream::SplitSink<WebSocket, Message>,
    state: &AppState,
    tz: chrono_tz::Tz,
) -> Result<(), String> {
    use crate::services::broadcast::WsMessage;
    use crate::templates::dashboard::widgets::{
        ActiveSessionsWidget, RecentActivityWidget, StatsWidget,
    };

    // Fetch and send stats
    let stats = fetch_initial_stats(state).await?;
    let stats_widget = StatsWidget { stats };
    if let Ok(html) = stats_widget.render() {
        let msg = WsMessage::new("ws-stats", html);
        sender
            .send(Message::Text(msg.to_htmx_html().into()))
            .await
            .map_err(|e| e.to_string())?;
    }

    // Fetch and send active sessions
    let sessions = fetch_initial_sessions(state).await?;
    let sessions_widget = ActiveSessionsWidget { sessions };
    if let Ok(html) = sessions_widget.render() {
        let msg = WsMessage::new("ws-active-sessions", html);
        sender
            .send(Message::Text(msg.to_htmx_html().into()))
            .await
            .map_err(|e| e.to_string())?;
    }

    // Fetch and send recent activity
    let activities = fetch_initial_activity(state).await?;
    let activity_widget = RecentActivityWidget { activities, tz };
    if let Ok(html) = activity_widget.render() {
        let msg = WsMessage::new("ws-recent-activity", html);
        sender
            .send(Message::Text(msg.to_htmx_html().into()))
            .await
            .map_err(|e| e.to_string())?;
    }

    Ok(())
}

/// Fetch initial stats data.
async fn fetch_initial_stats(
    state: &AppState,
) -> Result<crate::templates::dashboard::widgets::StatsData, String> {
    use crate::templates::dashboard::widgets::StatsData;
    use chrono::Utc;
    use diesel::{ExpressionMethods, QueryDsl};
    use diesel_async::RunQueryDsl;

    let mut conn = state.db_pool.get().await.map_err(|e| e.to_string())?;

    use crate::schema::proxy_sessions::dsl::*;

    // Mirrors `tasks::dashboard::fetch_stats`: SSH/RDP run as
    // `active`, IACS as `tunnel_active`. Both are live so the
    // dashboard tile reflects what the operator sees on the
    // active-sessions page.
    let active_count: i64 = proxy_sessions
        .filter(status.eq_any(SessionStatus::OPERATOR_ACTIVE_AS_STR))
        .count()
        .get_result(&mut conn)
        .await
        .unwrap_or(0);

    let today_start = Utc::now()
        .date_naive()
        .and_hms_opt(0, 0, 0)
        .map(|dt| dt.and_utc())
        .unwrap_or_else(Utc::now);

    let today_count: i64 = proxy_sessions
        .filter(created_at.ge(today_start))
        .count()
        .get_result(&mut conn)
        .await
        .unwrap_or(0);

    let week_start = Utc::now() - chrono::Duration::days(7);
    let week_count: i64 = proxy_sessions
        .filter(created_at.ge(week_start))
        .count()
        .get_result(&mut conn)
        .await
        .unwrap_or(0);

    Ok(StatsData {
        active_sessions: active_count as i32,
        today_sessions: today_count as i32,
        week_sessions: week_count as i32,
    })
}

/// Fetch initial active sessions.
async fn fetch_initial_sessions(
    state: &AppState,
) -> Result<Vec<crate::templates::dashboard::widgets::ActiveSessionItem>, String> {
    use crate::models::session::ProxySession;
    use crate::templates::dashboard::widgets::ActiveSessionItem;
    use chrono::Utc;
    use diesel::{ExpressionMethods, QueryDsl};
    use diesel_async::RunQueryDsl;

    let mut conn = state.db_pool.get().await.map_err(|e| e.to_string())?;

    use crate::schema::proxy_sessions::dsl::*;

    // Same composite filter as the rest of the active-list pipeline:
    // see `tasks::dashboard::fetch_active_sessions`. SSH/RDP are
    // `active`, IACS tunnels are `tunnel_active`.
    let sessions: Vec<ProxySession> = proxy_sessions
        .filter(status.eq_any(SessionStatus::OPERATOR_ACTIVE_AS_STR))
        .order(created_at.desc())
        .limit(10)
        .load(&mut conn)
        .await
        .unwrap_or_default();

    let now = Utc::now();
    Ok(sessions
        .into_iter()
        .map(|s| {
            let duration_secs = now.signed_duration_since(s.created_at).num_seconds();
            ActiveSessionItem {
                id: s.id,
                asset_name: format!("Asset {}", s.asset_id),
                asset_hostname: s.client_ip.to_string(),
                session_type: s.session_type.to_string(),
                duration: Some(format_duration(duration_secs)),
            }
        })
        .collect())
}

/// Fetch initial recent activity.
async fn fetch_initial_activity(
    state: &AppState,
) -> Result<Vec<crate::templates::dashboard::widgets::ActivityItem>, String> {
    use crate::models::session::ProxySession;
    use crate::templates::dashboard::widgets::ActivityItem;
    use diesel::{ExpressionMethods, QueryDsl};
    use diesel_async::RunQueryDsl;

    let mut conn = state.db_pool.get().await.map_err(|e| e.to_string())?;

    use crate::schema::proxy_sessions::dsl::*;

    let sessions: Vec<ProxySession> = proxy_sessions
        .order(created_at.desc())
        .limit(10)
        .load(&mut conn)
        .await
        .unwrap_or_default();

    Ok(sessions
        .into_iter()
        .map(|s| {
            let action_str = match s.session_type.as_str() {
                "ssh" => "SSH session started",
                "rdp" => "RDP session started",
                _ => "Session started",
            };
            ActivityItem {
                user: format!("User {}", s.user_id),
                action: action_str.to_string(),
                asset: Some(format!("Asset {}", s.asset_id)),
                timestamp: s.created_at,
            }
        })
        .collect())
}

/// Session live WebSocket handler.
///
/// Establishes a WebSocket connection for live session updates.
///
/// Security: Session ownership is verified by the `ws_session_guard` middleware
/// before this handler is called. Only the session owner or staff/superuser
/// users can reach this handler.
pub async fn session_ws(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
    Path(session_id): Path<String>,
    // SECURITY: see `middleware::auth::WsAuthUser`.
    user: WsAuthUser,
    ws_guard: WsGuard,
) -> impl IntoResponse {
    let user = user.0;
    let channel = WsChannel::SessionLive(session_id.clone());
    let channel_label = channel.as_str();
    info!(channel = %channel_label, user = %user.username, user_uuid = %user.uuid,
          session_id = %session_id, "WebSocket connection requested");

    ws.on_upgrade(move |socket| handle_session_socket(socket, state, session_id, user, ws_guard))
}

/// Handle session WebSocket connection.
async fn handle_session_socket(
    socket: WebSocket,
    state: AppState,
    session_id: String,
    user: AuthUser,
    _ws_guard: WsGuard,
) {
    let (mut sender, mut receiver) = socket.split();
    let channel = WsChannel::SessionLive(session_id.clone());
    let channel_label = channel.as_str();
    let mut session_rx = state.broadcast.subscribe(&channel).await;
    let mut close_cause: &'static str = "unknown";
    let mut should_close = false;

    info!(channel = %channel_label, user = %user.username, user_uuid = %user.uuid,
          session_id = %session_id, "WebSocket connected");

    // Single tokio::select loop for uniformity with the other WS handlers.
    // See `.cursor/rules/websocket-logging.mdc` for the rationale: a
    // single loop owns `close_cause` so the lifecycle "WebSocket closed"
    // line carries the canonical termination reason.
    loop {
        tokio::select! {
            msg = receiver.next() => {
                match msg {
                    Some(Ok(Message::Text(text))) => {
                        debug!(
                            user = %user.username,
                            session_id = %session_id,
                            message = %text,
                            "Received session WS message"
                        );
                    }
                    Some(Ok(Message::Close(_))) => {
                        close_cause = "close";
                        should_close = true;
                    }
                    Some(Err(e)) => {
                        warn!(
                            channel = %channel_label,
                            user = %user.username,
                            session_id = %session_id,
                            error = %e,
                            "WebSocket recv error"
                        );
                        close_cause = "error";
                        should_close = true;
                    }
                    None => {
                        close_cause = "stream_end";
                        should_close = true;
                    }
                    _ => {}
                }
            }

            result = session_rx.recv() => {
                match result {
                    Ok(html) => {
                        if sender.send(Message::Text(html.into())).await.is_err() {
                            close_cause = "send_fail";
                            should_close = true;
                        }
                    }
                    Err(e) => {
                        warn!(
                            channel = %channel_label,
                            session_id = %session_id,
                            error = %e,
                            "Session channel lagged"
                        );
                    }
                }
            }
        }

        if should_close {
            break;
        }
    }

    info!(channel = %channel_label, user = %user.username,
          session_id = %session_id, cause = %close_cause, "WebSocket closed");
    info!(channel = %channel_label, user = %user.username,
          session_id = %session_id, "WebSocket disconnected");
}

/// Notifications WebSocket handler.
///
/// Establishes a WebSocket connection for user notifications only.
/// Extracts the access_token cookie to compute token_hash for personalized messages.
pub async fn notifications_ws(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
    jar: CookieJar,
    // SECURITY: see `middleware::auth::WsAuthUser`.
    user: WsAuthUser,
    // Login-session uuid (handshake-validated) for periodic re-validation.
    auth_session: AuthSessionId,
    ws_guard: WsGuard,
) -> impl IntoResponse {
    let user = user.0;
    let channel = WsChannel::Notifications.as_str();
    info!(channel = %channel, user = %user.username, user_uuid = %user.uuid,
          "WebSocket connection requested");

    // Compute token_hash from access_token cookie for personalized session identification
    let token_hash = jar
        .get("access_token")
        .map(|cookie| {
            let mut hasher = Sha3_256::new();
            hasher.update(cookie.value().as_bytes());
            format!("{:x}", hasher.finalize())
        })
        .unwrap_or_default();

    ws.on_upgrade(move |socket| {
        handle_notifications_socket(socket, state, user, auth_session, token_hash, ws_guard)
    })
}

/// Handle notifications WebSocket connection.
/// Subscribes to user-specific channels for auth sessions and API keys updates.
/// Also registers with UserConnectionRegistry for personalized session updates.
async fn handle_notifications_socket(
    socket: WebSocket,
    state: AppState,
    user: AuthUser,
    auth_session: AuthSessionId,
    token_hash: String,
    _ws_guard: WsGuard,
) {
    // Register for personalized messaging
    let (connection_id, mut personalized_rx) = state
        .user_connections
        .register(&user.uuid, token_hash)
        .await;

    let (mut sender, mut receiver) = socket.split();
    let channel = WsChannel::Notifications.as_str();

    // Subscribe to broadcast channels for other updates
    let mut notifications_rx = state.broadcast.subscribe(&WsChannel::Notifications).await;
    let mut api_keys_rx = state
        .broadcast
        .subscribe(&WsChannel::UserApiKeys(user.uuid.clone()))
        .await;
    // SFTP mandates. The user's own channel always; the supervision
    // channel only with `sessions:supervise`. What travels on them is a
    // reload signal without data (see `services::sftp_mandate`), so a
    // subscription gives nothing by itself: the rows are fetched under
    // the viewer's permissions.
    let mut sftp_mandates_rx = state
        .broadcast
        .subscribe(&WsChannel::UserSftpMandates(user.uuid.clone()))
        .await;
    let supervises = crate::auth::check_rbac(&state, &user, "sessions", "supervise").await;
    let mut sftp_mandates_all_rx = if supervises {
        Some(
            state
                .broadcast
                .subscribe(&WsChannel::AdminSftpMandates)
                .await,
        )
    } else {
        None
    };
    // MCP supervision events (HITL, suspend / resume): supervisors only.
    let mut mcp_supervision_rx = if supervises {
        Some(
            state
                .broadcast
                .subscribe(&WsChannel::AdminMcpSupervision)
                .await,
        )
    } else {
        None
    };
    // SQL mandates, on the same terms: a reload signal without data.
    let mut db_mandates_rx = state
        .broadcast
        .subscribe(&WsChannel::UserDbMandates(user.uuid.clone()))
        .await;
    let mut db_mandates_all_rx = if supervises {
        Some(state.broadcast.subscribe(&WsChannel::AdminDbMandates).await)
    } else {
        None
    };

    info!(
        channel = %channel,
        user = %user.username,
        user_uuid = %user.uuid,
        connection_id = %connection_id,
        "WebSocket connected"
    );

    // Create ping interval to keep connection alive
    let mut ping_interval = interval(Duration::from_secs(PING_INTERVAL_SECS));
    // Periodically re-validate the login session. Because /ws/notifications
    // is present on EVERY authenticated page, this is the single global
    // liveness signal: on expiry we push the canonical force-logout OOB
    // fragment so the whole UI (dashboard, lists, detail) bounces to
    // /login without waiting for a click. Consume the immediate first
    // tick: the session was just validated at the handshake.
    let mut reval_interval = interval(Duration::from_secs(REVALIDATE_INTERVAL_SECS));
    reval_interval.tick().await;
    let mut should_close = false;
    let mut close_cause: &'static str = "unknown";

    loop {
        tokio::select! {
            // Handle incoming messages from client
            msg = receiver.next() => {
                match msg {
                    Some(Ok(Message::Close(_))) => {
                        close_cause = "close";
                        should_close = true;
                    }
                    Some(Err(e)) => {
                        warn!(channel = %channel, user = %user.username, error = %e,
                              "WebSocket recv error");
                        close_cause = "error";
                        should_close = true;
                    }
                    None => {
                        close_cause = "stream_end";
                        should_close = true;
                    }
                    _ => {}
                }
            }

            // Send periodic ping to keep connection alive
            _ = ping_interval.tick() => {
                if sender.send(Message::Ping(vec![].into())).await.is_err() {
                    close_cause = "ping_fail";
                    should_close = true;
                }
            }

            // Periodically re-validate the login session. On expiry (idle
            // timeout / max-duration / reaped), push the canonical
            // force-logout OOB fragment so the page bounces to /login, then
            // close. Redirect is driven by the OOB swap (same path as the
            // admin force-logout), so no 4401 close code here.
            _ = reval_interval.tick() => {
                if !crate::services::session_activity::is_login_session_live(&state, auth_session.0).await {
                    let fragment =
                        crate::services::session_activity::force_logout_oob("session_expired");
                    let _ = sender.send(Message::Text(fragment.into())).await;
                    close_cause = "auth_expired";
                    should_close = true;
                }
            }

            // General notifications channel. Lagged drops are logged
            // (not fatal): the Recording Details page also polls every
            // 5s so a missed `recording_hydrated` still lands.
            result = notifications_rx.recv() => {
                match result {
                    Ok(html) => {
                        if sender.send(Message::Text(html.into())).await.is_err() {
                            close_cause = "send_fail";
                            should_close = true;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                        warn!(
                            channel = %channel,
                            user = %user.username,
                            lagged = n,
                            "WebSocket notifications channel lagged; dropped messages"
                        );
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                        close_cause = "server_close";
                        should_close = true;
                    }
                }
            }

            // Personalized auth sessions updates (from UserConnectionRegistry)
            Some(html) = personalized_rx.recv() => {
                debug!(user = %user.username, "Sending personalized auth sessions update");
                if sender.send(Message::Text(html.into())).await.is_err() {
                    should_close = true;
                }
            }

            // User API keys channel (for /accounts/apikeys page)
            result = api_keys_rx.recv() => {
                if let Ok(html) = result {
                    debug!(user = %user.username, "Sending API keys update");
                    if sender.send(Message::Text(html.into())).await.is_err() {
                        should_close = true;
                    }
                }
            }

            // SFTP mandates of this user (for /accounts/sftp-mandates)
            result = sftp_mandates_rx.recv() => {
                if let Ok(html) = result {
                    debug!(user = %user.username, "Sending SFTP mandates reload signal");
                    if sender.send(Message::Text(html.into())).await.is_err() {
                        should_close = true;
                    }
                }
            }

            // MCP supervision events, for a holder of `sessions:supervise`.
            result = async {
                match mcp_supervision_rx.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                if let Ok(html) = result {
                    debug!(user = %user.username, "Sending MCP supervision reload signal");
                    if sender.send(Message::Text(html.into())).await.is_err() {
                        should_close = true;
                    }
                }
            }

            // Every SFTP mandate, for a holder of `sessions:supervise`.
            // Without the permission there is no receiver and this arm
            // never completes.
            result = async {
                match sftp_mandates_all_rx.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                if let Ok(html) = result {
                    debug!(user = %user.username, "Sending SFTP supervision reload signal");
                    if sender.send(Message::Text(html.into())).await.is_err() {
                        should_close = true;
                    }
                }
            }

            // SQL mandates of this user (for /accounts/db-mandates)
            result = db_mandates_rx.recv() => {
                if let Ok(html) = result {
                    debug!(user = %user.username, "Sending SQL mandates reload signal");
                    if sender.send(Message::Text(html.into())).await.is_err() {
                        should_close = true;
                    }
                }
            }

            // Every SQL mandate, for a holder of `sessions:supervise`.
            result = async {
                match db_mandates_all_rx.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                if let Ok(html) = result {
                    debug!(user = %user.username, "Sending SQL supervision reload signal");
                    if sender.send(Message::Text(html.into())).await.is_err() {
                        should_close = true;
                    }
                }
            }
        }

        if should_close {
            break;
        }
    }

    info!(
        channel = %channel,
        user = %user.username,
        user_uuid = %user.uuid,
        connection_id = %connection_id,
        cause = %close_cause,
        "WebSocket closed"
    );

    // Unregister this connection
    state
        .user_connections
        .unregister(&user.uuid, connection_id)
        .await;

    info!(
        channel = %channel,
        user = %user.username,
        user_uuid = %user.uuid,
        connection_id = %connection_id,
        "WebSocket disconnected"
    );
}

/// Active sessions list WebSocket handler.
///
/// Establishes a WebSocket connection for real-time active sessions list updates.
/// Used by the /sessions/active page.
///
/// SECURITY: the `admin:view` Casbin gate MUST run BEFORE the
/// `WebSocketUpgrade` extractor; otherwise a request without the
/// `Upgrade: websocket` header is rejected with a 400 by the
/// extractor (axum rejects unsatisfiable WS upgrades) and the
/// handler body is never reached, masking the authorisation failure
/// behind a generic 400. The gate is therefore implemented as a
/// dedicated middleware (`ws_admin_view_guard` below) applied as a
/// layer on this route in `main.rs`.
pub async fn active_sessions_ws(
    State(state): State<AppState>,
    user: WsAuthUser,
    ws_guard: WsGuard,
    // Browser timezone captured at handshake (from the `vbn_tz`
    // cookie). Used to render the live-pushed `connected_at` in the
    // viewer's local time -- per-connection rendering.
    browser_tz: crate::middleware::BrowserTz,
    // Decides, for this connection, whether the pushed rows carry the
    // View Session button. The right itself is checked when a live
    // view is asked for; this only keeps the button out of sight.
    perms: crate::auth::PermissionContext,
    ws: WebSocketUpgrade,
) -> axum::response::Response {
    let user = user.0;
    let channel = WsChannel::ActiveSessionsList.as_str();
    info!(channel = %channel, user = %user.username, user_uuid = %user.uuid,
          "WebSocket connection requested");
    let can_observe =
        state.live_observation.enabled() && perms.admin_view && perms.sessions_observe;
    ws.on_upgrade(move |socket| {
        handle_active_sessions_socket(socket, state, user, ws_guard, browser_tz.0, can_observe)
    })
    .into_response()
}

/// Render the active-sessions-list broadcast payload into the two
/// out-of-band HTMX fragments (stats + content), localised to `tz`.
/// Returns `None` if the payload is malformed (skip the tick).
fn render_active_list_oob(
    json: &str,
    tz: chrono_tz::Tz,
    can_observe: bool,
    sftp_enabled: bool,
    sql_enabled: bool,
    mcp_enabled: bool,
) -> Option<Vec<String>> {
    use crate::services::broadcast::WsMessage;
    use crate::templates::sessions::{
        ActiveListContentWidget, ActiveListPayload, ActiveListStatsWidget,
    };
    let payload: ActiveListPayload = serde_json::from_str(json).ok()?;
    let mut out = Vec::with_capacity(2);
    let stats = ActiveListStatsWidget {
        sessions: payload.sessions.clone(),
        industrial_enabled: payload.industrial_enabled,
        sftp_enabled,
        sql_enabled,
        mcp_enabled,
    };
    if let Ok(html) = stats.render() {
        out.push(WsMessage::new("ws-sessions-stats", html).to_htmx_html());
    }
    let content = ActiveListContentWidget {
        sessions: payload.sessions,
        can_observe,
        tz,
    };
    if let Ok(html) = content.render() {
        out.push(WsMessage::new("ws-sessions-list", html).to_htmx_html());
    }
    Some(out)
}

/// Handle active sessions list WebSocket connection.
async fn handle_active_sessions_socket(
    socket: WebSocket,
    state: AppState,
    user: AuthUser,
    _ws_guard: WsGuard,
    tz: chrono_tz::Tz,
    can_observe: bool,
) {
    let (mut sender, mut receiver) = socket.split();
    let channel = WsChannel::ActiveSessionsList.as_str();
    let mut close_cause: &'static str = "unknown";

    info!(channel = %channel, user = %user.username, user_uuid = %user.uuid,
          "WebSocket connected");

    // Send initial data immediately on connection
    if let Err(e) = send_initial_active_sessions_data(&mut sender, &state, tz, can_observe).await {
        error!(user = %user.username, error = %e, "Failed to send initial active sessions data");
        return;
    }
    debug!(user = %user.username, "Initial active sessions data sent");

    // Subscribe to active sessions list channel for future updates
    let mut sessions_rx = state
        .broadcast
        .subscribe(&WsChannel::ActiveSessionsList)
        .await;

    // Create ping interval to keep connection alive
    let mut ping_interval = interval(Duration::from_secs(PING_INTERVAL_SECS));

    // Flag to track if connection should close
    let mut should_close = false;

    // Main loop: handle incoming messages, broadcast updates, and keep-alive pings
    loop {
        tokio::select! {
            // Handle incoming messages from client
            msg = receiver.next() => {
                match msg {
                    Some(Ok(Message::Text(text))) => {
                        debug!(user = %user.username, message = %text, "Received WS text message");
                    }
                    Some(Ok(Message::Ping(_))) => {
                        debug!(user = %user.username, "Received WS ping");
                    }
                    Some(Ok(Message::Pong(_))) => {
                        debug!(user = %user.username, "Received WS pong");
                    }
                    Some(Ok(Message::Close(_))) => {
                        close_cause = "close";
                        should_close = true;
                    }
                    Some(Err(e)) => {
                        warn!(channel = %channel, user = %user.username, error = %e,
                              "WebSocket recv error");
                        close_cause = "error";
                        should_close = true;
                    }
                    None => {
                        close_cause = "stream_end";
                        should_close = true;
                    }
                    _ => {}
                }
            }

            // Send periodic ping to keep connection alive
            _ = ping_interval.tick() => {
                if sender.send(Message::Ping(vec![].into())).await.is_err() {
                    warn!(channel = %channel, user = %user.username, "Ping send failed");
                    close_cause = "ping_fail";
                    should_close = true;
                } else {
                    debug!(user = %user.username, "Sent WS ping");
                }
            }

            // Active sessions list channel updates. The broadcast now
            // carries the raw `ActiveListPayload` (JSON); render it in
            // THIS connection's timezone so `connected_at` is local.
            result = sessions_rx.recv() => {
                if let Ok(json) = result
                    && let Some(fragments) = render_active_list_oob(
                        &json,
                        tz,
                        can_observe,
                        state.config.ssh.sftp.enabled,
                        state.config.ssh.database.enabled,
                        state.config.mcp.enabled,
                    )
                {
                    for html in fragments {
                        if sender.send(Message::Text(html.into())).await.is_err() {
                            close_cause = "send_fail";
                            should_close = true;
                            break;
                        }
                    }
                }
            }
        }

        if should_close {
            break;
        }
    }

    info!(channel = %channel, user = %user.username, cause = %close_cause,
          "WebSocket closed");
    info!(channel = %channel, user = %user.username, "WebSocket disconnected");
}

/// Send initial active sessions data immediately on WebSocket
/// connection, rendered in the viewer's browser timezone `tz`.
async fn send_initial_active_sessions_data(
    sender: &mut futures_util::stream::SplitSink<WebSocket, Message>,
    state: &AppState,
    tz: chrono_tz::Tz,
    can_observe: bool,
) -> Result<(), String> {
    use crate::services::broadcast::WsMessage;
    use crate::templates::sessions::{ActiveListContentWidget, ActiveListStatsWidget};

    // Fetch active sessions
    let sessions = fetch_active_sessions_list(state).await?;

    // Send stats widget
    let stats_widget = ActiveListStatsWidget {
        sessions: sessions.clone(),
        industrial_enabled: state.config.industrial.enabled,
        sftp_enabled: state.config.ssh.sftp.enabled,
        sql_enabled: state.config.ssh.database.enabled,
        mcp_enabled: state.config.mcp.enabled,
    };
    if let Ok(html) = stats_widget.render() {
        let msg = WsMessage::new("ws-sessions-stats", html);
        sender
            .send(Message::Text(msg.to_htmx_html().into()))
            .await
            .map_err(|e| e.to_string())?;
    }

    // Send sessions list content
    let content_widget = ActiveListContentWidget {
        sessions,
        can_observe,
        tz,
    };
    if let Ok(html) = content_widget.render() {
        let msg = WsMessage::new("ws-sessions-list", html);
        sender
            .send(Message::Text(msg.to_htmx_html().into()))
            .await
            .map_err(|e| e.to_string())?;
    }

    Ok(())
}

/// Fetch active sessions list for the dedicated page.
///
/// Uses JOIN queries to resolve real usernames and asset names (not placeholders).
pub(crate) async fn fetch_active_sessions_list(
    state: &AppState,
) -> Result<Vec<crate::templates::sessions::ActiveSessionItem>, String> {
    use crate::templates::sessions::ActiveSessionItem;
    use chrono::Utc;
    use diesel::{ExpressionMethods, JoinOnDsl, QueryDsl};
    use diesel_async::RunQueryDsl;

    let mut conn = state.db_pool.get().await.map_err(|e| e.to_string())?;

    use crate::schema::{assets as schema_assets, proxy_sessions, users};

    #[allow(clippy::type_complexity)]
    let rows: Vec<(
        i32,
        uuid::Uuid,
        String,
        String,
        String,
        String,
        ipnetwork::IpNetwork,
        Option<chrono::DateTime<chrono::Utc>>,
        // Active-list filter: see the rationale on the matching site in
        // `handlers::web::sessions::active_sessions`. SSH/RDP run as
        // `status = 'active'`, IACS tunnels run as
        // `status = 'tunnel_active'`; both surface on this WebSocket
        // initial-data send so a freshly-subscribed admin tab matches
        // the page-load HTML byte-for-byte.
    )> = {
        let mut q = proxy_sessions::table
            .inner_join(schema_assets::table)
            .inner_join(users::table.on(users::id.eq(proxy_sessions::user_id)))
            .filter(proxy_sessions::status.eq_any(SessionStatus::OPERATOR_ACTIVE_AS_STR))
            .filter(proxy_sessions::connected_at.is_not_null())
            .into_boxed();
        // Industrial kill-switch (layer 2): exclude IACS tunnels from
        // the WebSocket initial-data send when `industrial.enabled =
        // false`, so a freshly-subscribed admin tab matches the
        // (already IACS-filtered) page-load HTML.
        if !state.config.industrial.enabled {
            q = q.filter(
                proxy_sessions::session_type.ne(crate::models::session::SessionType::IacsTunnel),
            );
        }
        q.select((
            proxy_sessions::id,
            proxy_sessions::uuid,
            users::username,
            schema_assets::name,
            schema_assets::hostname,
            proxy_sessions::session_type,
            proxy_sessions::client_ip,
            proxy_sessions::connected_at,
        ))
        .order(proxy_sessions::connected_at.desc())
        .load(&mut conn)
        .await
        .unwrap_or_default()
    };

    let now = Utc::now();
    Ok(rows
        .into_iter()
        .filter_map(
            |(
                session_id,
                uuid,
                username,
                asset_name,
                asset_hostname,
                session_type,
                client_ip,
                connected_at,
            ): (
                i32,
                uuid::Uuid,
                String,
                String,
                String,
                String,
                ipnetwork::IpNetwork,
                Option<chrono::DateTime<chrono::Utc>>,
            )| {
                let connected = connected_at?;
                let duration_secs = now.signed_duration_since(connected).num_seconds();
                let duration_str = format_duration(duration_secs);
                Some(ActiveSessionItem {
                    id: session_id,
                    uuid: uuid.to_string(),
                    username,
                    asset_name,
                    asset_hostname,
                    session_type,
                    client_ip: client_ip.ip().to_string(),
                    connected_at: connected,
                    duration: duration_str,
                })
            },
        )
        .collect())
}

/// Session list WebSocket handler.
///
/// Establishes a WebSocket connection for real-time session history updates.
/// Used by the /sessions page (admin-only, page 1, no filters).
///
/// SECURITY: the `admin:view` Casbin gate is applied as a middleware
/// layer on the route (see `ws_admin_view_guard`) so it runs BEFORE
/// the `WebSocketUpgrade` extractor and surfaces a clean 403 to
/// unauthorised callers (instead of the 400 that the WS extractor
/// would emit on a missing `Upgrade` header).
pub async fn session_list_ws(
    State(state): State<AppState>,
    user: WsAuthUser,
    ws_guard: WsGuard,
    // Browser timezone captured at handshake (from the `vbn_tz`
    // cookie); used to render live-pushed `connected_at` in local time.
    browser_tz: crate::middleware::BrowserTz,
    ws: WebSocketUpgrade,
) -> axum::response::Response {
    let user = user.0;
    let channel = WsChannel::SessionsList.as_str();
    info!(channel = %channel, user = %user.username, user_uuid = %user.uuid,
          "WebSocket connection requested");
    ws.on_upgrade(move |socket| {
        handle_session_list_socket(socket, state, user, ws_guard, browser_tz.0)
    })
    .into_response()
}

/// Render the session-list broadcast payload into the out-of-band
/// HTMX content fragment, localised to `tz`. Returns `None` if the
/// payload is malformed (skip the tick).
fn render_session_list_oob(json: &str, tz: chrono_tz::Tz) -> Option<String> {
    use crate::services::broadcast::WsMessage;
    use crate::templates::sessions::{SessionListContentWidget, SessionListPayload};
    let payload: SessionListPayload = serde_json::from_str(json).ok()?;
    let widget = SessionListContentWidget {
        sessions: payload.sessions,
        show_view_link: payload.show_view_link,
        tz,
    };
    let html = widget.render().ok()?;
    Some(WsMessage::new("ws-session-list-content", html).to_htmx_html())
}

/// Handle session list WebSocket connection.
async fn handle_session_list_socket(
    socket: WebSocket,
    state: AppState,
    user: AuthUser,
    _ws_guard: WsGuard,
    tz: chrono_tz::Tz,
) {
    let (mut sender, mut receiver) = socket.split();
    let channel = WsChannel::SessionsList.as_str();
    let mut close_cause: &'static str = "unknown";

    info!(channel = %channel, user = %user.username, user_uuid = %user.uuid,
          "WebSocket connected");

    if let Err(e) = send_initial_session_list_data(&mut sender, &state, tz).await {
        error!(user = %user.username, error = %e, "Failed to send initial session list data");
        return;
    }
    debug!(user = %user.username, "Initial session list data sent");

    let mut sessions_rx = state.broadcast.subscribe(&WsChannel::SessionsList).await;

    let mut ping_interval = interval(Duration::from_secs(PING_INTERVAL_SECS));
    let mut should_close = false;

    loop {
        tokio::select! {
            msg = receiver.next() => {
                match msg {
                    Some(Ok(Message::Text(text))) => {
                        debug!(user = %user.username, message = %text, "Received WS text message");
                    }
                    Some(Ok(Message::Ping(_))) => {
                        debug!(user = %user.username, "Received WS ping");
                    }
                    Some(Ok(Message::Pong(_))) => {
                        debug!(user = %user.username, "Received WS pong");
                    }
                    Some(Ok(Message::Close(_))) => {
                        close_cause = "close";
                        should_close = true;
                    }
                    Some(Err(e)) => {
                        warn!(channel = %channel, user = %user.username, error = %e,
                              "WebSocket recv error");
                        close_cause = "error";
                        should_close = true;
                    }
                    None => {
                        close_cause = "stream_end";
                        should_close = true;
                    }
                    _ => {}
                }
            }

            _ = ping_interval.tick() => {
                if sender.send(Message::Ping(vec![].into())).await.is_err() {
                    warn!(channel = %channel, user = %user.username, "Ping send failed");
                    close_cause = "ping_fail";
                    should_close = true;
                } else {
                    debug!(user = %user.username, "Sent WS ping");
                }
            }

            // Session list channel updates. The broadcast carries the
            // raw `SessionListPayload` (JSON); render it in THIS
            // connection's timezone so `connected_at` is local.
            result = sessions_rx.recv() => {
                if let Ok(json) = result
                    && let Some(html) = render_session_list_oob(&json, tz)
                    && sender.send(Message::Text(html.into())).await.is_err()
                {
                    close_cause = "send_fail";
                    should_close = true;
                }
            }
        }

        if should_close {
            break;
        }
    }

    info!(channel = %channel, user = %user.username, cause = %close_cause,
          "WebSocket closed");
    info!(channel = %channel, user = %user.username, "WebSocket disconnected");
}

/// Send initial session list data immediately on WebSocket
/// connection, rendered in the viewer's browser timezone `tz`.
async fn send_initial_session_list_data(
    sender: &mut futures_util::stream::SplitSink<WebSocket, Message>,
    state: &AppState,
    tz: chrono_tz::Tz,
) -> Result<(), String> {
    use crate::services::broadcast::WsMessage;
    use crate::templates::sessions::SessionListContentWidget;

    let sessions = fetch_session_list_data(state).await?;

    let widget = SessionListContentWidget {
        sessions,
        show_view_link: true,
        tz,
    };
    if let Ok(html) = widget.render() {
        let msg = WsMessage::new("ws-session-list-content", html);
        sender
            .send(Message::Text(msg.to_htmx_html().into()))
            .await
            .map_err(|e| e.to_string())?;
    }

    Ok(())
}

/// Fetch all sessions for the session list page (admin view, page 1, no filters).
pub(crate) async fn fetch_session_list_data(
    state: &AppState,
) -> Result<Vec<crate::templates::sessions::SessionListItem>, String> {
    use chrono::Utc;
    use diesel::{ExpressionMethods, JoinOnDsl, QueryDsl};
    use diesel_async::RunQueryDsl;

    let mut conn = state.db_pool.get().await.map_err(|e| e.to_string())?;

    use crate::schema::{assets as schema_assets, proxy_sessions};

    const SESSIONS_PER_PAGE: i64 = 30;

    let db_sessions: Vec<crate::services::session_history::SessionHistoryDbRow> = {
        let mut q = proxy_sessions::table
            .inner_join(schema_assets::table)
            .inner_join(
                crate::schema::users::table
                    .on(crate::schema::users::id.eq(proxy_sessions::user_id)),
            )
            .filter(proxy_sessions::status.ne("pending"))
            .filter(proxy_sessions::status.ne("orphaned"))
            .into_boxed();
        // Industrial kill-switch (layer 2): exclude IACS history rows
        // from the realtime `/sessions` list initial-data send when
        // the master switch is off (mirror of the page-load handler).
        if !state.config.industrial.enabled {
            q = q.filter(
                proxy_sessions::session_type.ne(crate::models::session::SessionType::IacsTunnel),
            );
        }
        q.select((
            proxy_sessions::id,
            proxy_sessions::uuid,
            schema_assets::name,
            schema_assets::hostname,
            proxy_sessions::session_type,
            proxy_sessions::status,
            proxy_sessions::credential_id,
            proxy_sessions::credential_username,
            proxy_sessions::tunnel_target_addr,
            proxy_sessions::connected_at,
            proxy_sessions::disconnected_at,
            proxy_sessions::is_recorded,
            proxy_sessions::recording_path,
            crate::schema::users::username,
            proxy_sessions::created_at,
        ))
        .order((proxy_sessions::created_at.desc(), proxy_sessions::id.desc()))
        .limit(SESSIONS_PER_PAGE)
        .load(&mut conn)
        .await
        .unwrap_or_default()
    };

    let now = Utc::now();
    Ok(db_sessions
        .into_iter()
        .map(crate::services::session_history::SessionHistoryRow::from)
        .map(|row| row.into_list_item(now))
        .collect())
}

/// Transition a proxy session from `connecting` to `active`.
///
/// Sets `connected_at` to now and computes `expires_at` from `max_session_duration`
/// when present, enabling the cleanup task to enforce session time limits. An
/// `expires_at` written at the opening is the end of the approval: it is kept
/// when it comes first.
///
/// The `UPDATE` is filtered on `status = 'connecting'`, so it applies
/// exactly once per session. A later socket on an already `active` row
/// (second tab, reconnect) leaves `connected_at` and `expires_at`
/// untouched: the duration horizon is anchored on the first connection
/// and is not pushed back by reconnecting.
pub async fn activate_proxy_session(state: &AppState, session_id: &str) {
    use diesel::prelude::*;
    use diesel_async::RunQueryDsl;

    let session_uuid = match ::uuid::Uuid::parse_str(session_id) {
        Ok(u) => u,
        Err(_) => return,
    };

    let mut conn = match state.db_pool.get().await {
        Ok(c) => c,
        Err(e) => {
            warn!(session_id = %session_id, error = %e, "Failed to get DB connection for session activation");
            return;
        }
    };

    use crate::schema::proxy_sessions::dsl;
    let now = chrono::Utc::now();

    type Limits = (Option<i32>, Option<chrono::DateTime<chrono::Utc>>);
    let (max_dur, approval_ends): Limits = match dsl::proxy_sessions
        .filter(dsl::uuid.eq(session_uuid))
        .select((dsl::max_session_duration, dsl::expires_at))
        .first(&mut conn)
        .await
    {
        Ok(limits) => limits,
        Err(e) => {
            warn!(session_id = %session_id, error = %e, "Failed to read the limits of a session");
            return;
        }
    };

    // Its own duration counts from now, never past the end of its approval.
    let by_duration = max_dur.map(|secs| now + chrono::Duration::seconds(i64::from(secs)));
    let expires = match (by_duration, approval_ends) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    };

    match diesel::update(
        dsl::proxy_sessions
            .filter(dsl::uuid.eq(session_uuid))
            .filter(dsl::status.eq("connecting")),
    )
    .set((
        dsl::status.eq("active"),
        dsl::connected_at.eq(now),
        dsl::expires_at.eq(expires),
        dsl::updated_at.eq(now),
    ))
    .execute(&mut conn)
    .await
    {
        Ok(1) => {
            if let Some(exp) = expires {
                info!(session_id = %session_id, expires_at = %exp, "Session activated with expiry");
            } else {
                info!(session_id = %session_id, "Session activated (no duration limit)");
            }
        }
        Ok(_) => debug!(
            session_id = %session_id,
            "Session not in `connecting` state; activation skipped"
        ),
        Err(e) => warn!(session_id = %session_id, error = %e, "Failed to activate session"),
    }
}

/// Terminal WebSocket handler for SSH sessions.
///
/// Establishes a bidirectional WebSocket connection for interactive SSH terminal.
/// Receives terminal input from client, forwards to SSH proxy.
/// Receives SSH output from proxy, forwards to client.
///
/// Security: mounted behind [`ws_session_owner_guard`]. Only the session
/// owner reaches this handler; `sessions:supervise` is not honored on
/// the interactive data plane (supervisors use `/ws/session/{id}`).
pub async fn terminal_ws(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
    Path(session_id): Path<String>,
    // SECURITY: see `middleware::auth::WsAuthUser`.
    user: WsAuthUser,
    // Login-session uuid, used to keep `last_activity` fresh on input.
    auth_session: AuthSessionId,
    ws_guard: WsGuard,
) -> impl IntoResponse {
    let user = user.0;
    let channel = WsChannel::SessionLive(session_id.clone());
    let channel_label = channel.as_str();
    info!(channel = %channel_label, user = %user.username, user_uuid = %user.uuid,
          session_id = %session_id, "WebSocket connection requested");

    ws.on_upgrade(move |socket| {
        handle_terminal_socket(socket, state, session_id, user, auth_session, ws_guard)
    })
}

/// Handle terminal WebSocket connection for SSH sessions.
async fn handle_terminal_socket(
    socket: WebSocket,
    state: AppState,
    session_id: String,
    user: AuthUser,
    auth_session: AuthSessionId,
    _ws_guard: WsGuard,
) {
    let (mut sender, mut receiver) = socket.split();
    let channel = WsChannel::SessionLive(session_id.clone());
    let channel_label = channel.as_str();
    let mut close_cause: &'static str = "unknown";

    // Keep the login session alive while the user is typing: refresh
    // `auth_sessions.last_activity` at most once per minute on real
    // terminal input. The front-end `/htmx/empty` heartbeat handles
    // cookie renewal; this is the server-side anti-idle-reaper backstop.
    let mut activity_throttle = ActivityThrottle::new(Duration::from_secs(
        crate::services::session_activity::ACTIVITY_REFRESH_MIN_INTERVAL_SECS,
    ));

    info!(channel = %channel_label, user = %user.username, user_uuid = %user.uuid,
          session_id = %session_id, "WebSocket connected");

    // Session ownership has been verified in terminal_ws() before the upgrade.

    // Check if we have the SSH proxy client
    let proxy_client = match &state.ssh_proxy {
        Some(client) => client.clone(),
        None => {
            error!(session_id = %session_id, "SSH proxy client not available");
            let _ = sender
                .send(Message::Text(
                    r#"{"error":"SSH proxy not available"}"#.to_string().into(),
                ))
                .await;
            return;
        }
    };

    // Subscribe to SSH data for this specific session
    let mut data_rx = proxy_client.subscribe_session(&session_id).await;

    // Live observation: this loop stays the only consumer of the proxy
    // stream and hands the hub a copy of what it forwards. `None` while
    // the feature is off.
    let mut observation = ::uuid::Uuid::parse_str(&session_id).ok().and_then(|uuid| {
        state
            .live_observation
            .attach_owner(uuid, ObservedProtocol::Ssh)
    });

    // Activate session: transition connecting -> active, set connected_at and expires_at
    activate_proxy_session(&state, &session_id).await;

    // Create ping interval
    let mut ping_interval = interval(Duration::from_secs(PING_INTERVAL_SECS));
    // Periodically re-validate the login session so an expired / idle-reaped
    // token tears the socket down (mirrors the HTTP auth_middleware path).
    // Consume the immediate first tick: the session was just validated at
    // the handshake.
    let mut reval_interval = interval(Duration::from_secs(REVALIDATE_INTERVAL_SECS));
    reval_interval.tick().await;
    let mut should_close = false;
    let mut traffic = crate::services::session_end::Traffic::default();

    loop {
        tokio::select! {
            // Handle incoming messages from client (terminal input)
            msg = receiver.next() => {
                match msg {
                    Some(Ok(Message::Text(text))) => {
                        // Parse first: a control frame must be told apart
                        // from input before anything is done with it.
                        let command = if text.starts_with('{') {
                            serde_json::from_str::<TerminalCommand>(&text).ok()
                        } else {
                            None
                        };
                        if let Some(TerminalCommand::ObservationAck { generation }) = command {
                            // The page showed the observation notice. Not
                            // user activity: the login session is not
                            // refreshed, and nothing goes to the PTY.
                            if let Some(owner) = &observation {
                                owner.ack(generation);
                            }
                        } else {
                            // Real client input (keystrokes / resize) -> keep the
                            // login session alive. Throttled to <=1 DB write/min;
                            // Ping/Pong/Close arms below deliberately do NOT count.
                            if activity_throttle.should_fire(Instant::now()) {
                                crate::services::session_activity::touch_login_session(&state, auth_session.0).await;
                            }
                            match command {
                                Some(TerminalCommand::Resize { cols, rows }) => {
                                    debug!(
                                        session_id = %session_id,
                                        cols = cols,
                                        rows = rows,
                                        "Terminal resize requested"
                                    );
                                    if let Err(e) = proxy_client.resize(&session_id, cols, rows) {
                                        warn!(session_id = %session_id, error = %e, "Failed to resize terminal");
                                    }
                                    if let Some(owner) = &observation {
                                        owner.ssh_resize(cols, rows);
                                    }
                                }
                                Some(TerminalCommand::Data { data }) => {
                                    traffic.received(data.len());
                                    // Explicit data command
                                    if let Err(e) = proxy_client.send_data(&session_id, data.as_bytes()) {
                                        error!(session_id = %session_id, error = %e, "Failed to send to SSH proxy");
                                        should_close = true;
                                    }
                                }
                                // Handled above, before the activity refresh.
                                Some(TerminalCommand::ObservationAck { .. }) => {}
                                None => {
                                    // Plain text, or JSON that is not a
                                    // command: terminal input.
                                    debug!(
                                        session_id = %session_id,
                                        len = text.len(),
                                        "Received terminal input"
                                    );
                                    traffic.received(text.len());
                                    if let Err(e) = proxy_client.send_data(&session_id, text.as_bytes()) {
                                        error!(session_id = %session_id, error = %e, "Failed to send to SSH proxy");
                                        should_close = true;
                                    }
                                }
                            }
                        }
                    }
                    Some(Ok(Message::Binary(data))) => {
                        if activity_throttle.should_fire(Instant::now()) {
                            crate::services::session_activity::touch_login_session(&state, auth_session.0).await;
                        }
                        // Binary input from terminal
                        debug!(
                            session_id = %session_id,
                            len = data.len(),
                            "Received binary terminal input"
                        );
                        traffic.received(data.len());
                        if let Err(e) = proxy_client.send_data(&session_id, &data) {
                            error!(session_id = %session_id, error = %e, "Failed to send to SSH proxy");
                            should_close = true;
                        }
                    }
                    Some(Ok(Message::Ping(_))) => {
                        debug!(session_id = %session_id, "Received WS ping");
                    }
                    Some(Ok(Message::Pong(_))) => {
                        debug!(session_id = %session_id, "Received WS pong");
                    }
                    Some(Ok(Message::Close(_))) => {
                        // Close the SSH session
                        if let Err(e) = proxy_client.close_session(&session_id) {
                            warn!(channel = %channel_label, session_id = %session_id,
                                  error = %e, "Failed to close SSH session");
                        }
                        close_cause = "close";
                        should_close = true;
                    }
                    Some(Err(e)) => {
                        warn!(channel = %channel_label, session_id = %session_id,
                              error = %e, "WebSocket recv error");
                        close_cause = "error";
                        should_close = true;
                    }
                    None => {
                        close_cause = "stream_end";
                        should_close = true;
                    }
                }
            }

            // SSH output from proxy -> send to client
            result = data_rx.recv() => {
                match result {
                    Some(data) => {
                        // Send binary data to terminal
                        let data = axum::body::Bytes::from(data);
                        traffic.sent(data.len());
                        if sender.send(Message::Binary(data.clone())).await.is_err() {
                            warn!(channel = %channel_label, session_id = %session_id,
                                  "Failed to send SSH output to WebSocket");
                            close_cause = "send_fail";
                            should_close = true;
                        }
                        // The owner first, then a copy for those who
                        // watch. Never waits on them.
                        if let Some(owner) = &observation {
                            owner.publish_ssh_output(&data);
                        }
                    }
                    None => {
                        // Channel closed - session ended (admin termination or proxy exit).
                        // Send Close(1000) so the browser does NOT auto-reconnect.
                        warn!(channel = %channel_label, session_id = %session_id,
                              "SSH data channel closed");
                        // Said first: the close carries a code, not a reason.
                        if let Some(said) =
                            crate::services::session_end::farewell(&state, &session_id).await
                        {
                            let _ = sender.send(Message::Text(said.into())).await;
                        }
                        let _ = sender.send(Message::Close(Some(
                            axum::extract::ws::CloseFrame {
                                code: 1000,
                                reason: "Session ended".into(),
                            },
                        ))).await;
                        close_cause = "server_close";
                        should_close = true;
                    }
                }
            }

            // Tell the owner's page how many operators are watching.
            event = live_observation::next_owner_event(&mut observation) => {
                // An SSH session never asks the proxy for a picture: its
                // screen is rebuilt here, from the output stream.
                if let live_observation::OwnerEvent::Notice(notice) = event
                    && sender.send(Message::Text(notice.to_json().into())).await.is_err()
                {
                    warn!(channel = %channel_label, session_id = %session_id,
                          "Failed to send the observation notice to WebSocket");
                    close_cause = "send_fail";
                    should_close = true;
                }
            }

            // Send periodic ping
            _ = ping_interval.tick() => {
                if sender.send(Message::Ping(vec![].into())).await.is_err() {
                    warn!(channel = %channel_label, session_id = %session_id,
                          "Ping send failed");
                    close_cause = "ping_fail";
                    should_close = true;
                }
            }

            // Periodically re-validate BOTH liveness invariants:
            //   1. the login session (idle timeout / max-duration /
            //      reaped) -> close 4401, browser bounces to /login;
            //   2. the proxy session row (JIT grant revoked -> cascade
            //      terminated, admin terminate race, expires_at horizon
            //      reached) -> close 4403, browser shows "access
            //      revoked" and does NOT redirect to /login.
            _ = reval_interval.tick() => {
                traffic.keep(&state, &session_id).await;
                if !crate::services::session_activity::is_login_session_live(&state, auth_session.0).await {
                    if let Err(e) = proxy_client.close_session(&session_id) {
                        warn!(channel = %channel_label, session_id = %session_id,
                              error = %e, "Failed to close SSH session after auth expiry");
                    }
                    let _ = sender.send(Message::Close(Some(
                        axum::extract::ws::CloseFrame {
                            code: WS_CLOSE_AUTH_EXPIRED,
                            reason: "auth-expired".into(),
                        },
                    ))).await;
                    close_cause = "auth_expired";
                    should_close = true;
                } else if !crate::services::session_activity::is_proxy_session_live(&state, &session_id).await {
                    if let Err(e) = proxy_client.close_session(&session_id) {
                        warn!(channel = %channel_label, session_id = %session_id,
                              error = %e, "Failed to close SSH session after access revocation");
                    }
                    let _ = sender.send(Message::Close(Some(
                        axum::extract::ws::CloseFrame {
                            code: WS_CLOSE_ACCESS_REVOKED,
                            reason: "access-revoked".into(),
                        },
                    ))).await;
                    close_cause = "access_revoked";
                    should_close = true;
                }
            }
        }

        if should_close {
            break;
        }
    }

    info!(channel = %channel_label, user = %user.username,
          session_id = %session_id, cause = %close_cause, "WebSocket closed");

    // The session itself is over: those who watch it are told at once.
    // Any other cause only detaches this socket (handle dropped below).
    if owner_close_ends_session(close_cause)
        && let Some(owner) = &observation
    {
        owner.session_ended();
    }

    traffic.keep(&state, &session_id).await;

    // Unsubscribe from session data
    proxy_client.unsubscribe_session(&session_id).await;

    // Always mark the session as disconnected when the WebSocket closes.
    // Only transition if the session is still "active" or "connecting" --
    // never overwrite a terminal status like "terminated".
    {
        use diesel::prelude::*;
        use diesel_async::RunQueryDsl;

        let now = chrono::Utc::now();
        let is_recording = state.config.recording.ssh_recording_enabled();

        if let Ok(mut conn) = state.db_pool.get().await {
            use crate::schema::proxy_sessions::dsl;
            if let Ok(session_uuid) = ::uuid::Uuid::parse_str(&session_id) {
                if is_recording {
                    // The proxy names the folder after the month the session
                    // began, which may not be the one it ends in.
                    let began = dsl::proxy_sessions
                        .filter(dsl::uuid.eq(session_uuid))
                        .select(dsl::connected_at)
                        .first::<Option<chrono::DateTime<chrono::Utc>>>(&mut conn)
                        .await;
                    let recording_path =
                        crate::services::recording_hydrator::recording_dir_for_session(
                            &state.config.recording.storage_path,
                            &session_id,
                            began.ok().flatten().unwrap_or(now),
                        );
                    let update_result = diesel::update(
                        dsl::proxy_sessions
                            .filter(dsl::uuid.eq(session_uuid))
                            .filter(dsl::status.eq_any(SessionStatus::SSH_RDP_INFLIGHT_AS_STR)),
                    )
                    .set((
                        dsl::is_recorded.eq(true),
                        dsl::recording_path.eq(&recording_path),
                        dsl::status.eq("disconnected"),
                        dsl::disconnected_at.eq(now),
                    ))
                    .execute(&mut conn)
                    .await;

                    match update_result {
                        Ok(count) if count > 0 => {
                            debug!(session_id = %session_id, "SSH session recording metadata saved");
                            // PRIMARY hydration path: schedule the
                            // integrity bundle population after the
                            // configurable grace period so vauban-audit
                            // has time to flush meta.json (issue #29 v1.4).
                            std::mem::drop(
                                crate::services::recording_hydrator::enqueue_hydration_by_uuid(
                                    &state,
                                    session_uuid,
                                    std::time::Duration::from_secs(
                                        state.config.recording.hydration_enqueue_delay_secs,
                                    ),
                                ),
                            );
                            let _ = state
                                .broadcast
                                .send(
                                    &crate::services::broadcast::WsChannel::Notifications,
                                    crate::services::broadcast::WsMessage::signal(
                                        "jit-notification",
                                        &serde_json::json!({
                                            "type": "recording_ready",
                                            "session_uuid": session_id.to_string(),
                                        }),
                                    ),
                                )
                                .await;
                        }
                        Ok(_) => {
                            debug!(session_id = %session_id, "SSH session already in terminal state");
                        }
                        Err(e) => {
                            warn!(session_id = %session_id, error = %e, "Failed to update SSH session recording metadata");
                        }
                    }
                } else {
                    let update_result = diesel::update(
                        dsl::proxy_sessions
                            .filter(dsl::uuid.eq(session_uuid))
                            .filter(dsl::status.eq_any(SessionStatus::SSH_RDP_INFLIGHT_AS_STR)),
                    )
                    .set((dsl::status.eq("disconnected"), dsl::disconnected_at.eq(now)))
                    .execute(&mut conn)
                    .await;

                    match update_result {
                        Ok(count) if count > 0 => {
                            debug!(session_id = %session_id, "SSH session marked disconnected");
                            // Defensive: even though `is_recording` is
                            // false here, future config flips (or
                            // pre-existing recorded rows) could leave a
                            // pending integrity bundle. enqueue is a
                            // no-op when is_recorded=false (issue #29 v1.4).
                            std::mem::drop(
                                crate::services::recording_hydrator::enqueue_hydration_by_uuid(
                                    &state,
                                    session_uuid,
                                    std::time::Duration::from_secs(
                                        state.config.recording.hydration_enqueue_delay_secs,
                                    ),
                                ),
                            );
                        }
                        Ok(_) => {
                            debug!(session_id = %session_id, "SSH session already in terminal state");
                        }
                        Err(e) => {
                            warn!(session_id = %session_id, error = %e, "Failed to mark SSH session disconnected");
                        }
                    }
                }
            }
        }
    }

    // Detach from the observation hub last, once the session row says
    // what became of the session: an observer that re-checks its right
    // on the detachment reads the final state.
    drop(observation);

    info!(channel = %channel_label, user = %user.username,
          session_id = %session_id, "WebSocket disconnected");
}

/// Whether the cause that closed an owner socket also ended the session
/// (as opposed to the socket merely going away).
fn owner_close_ends_session(close_cause: &str) -> bool {
    matches!(
        close_cause,
        "close" | "server_close" | "auth_expired" | "access_revoked"
    )
}

/// Terminal resize message from client.
#[derive(serde::Deserialize)]
pub struct TerminalResize {
    pub cols: u16,
    pub rows: u16,
}

// ============================================================================
// RDP WebSocket handler
// ============================================================================

/// RDP input commands received from the frontend.
#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum RdpCommand {
    MouseMove {
        x: u16,
        y: u16,
    },
    MouseButton {
        button: u8,
        pressed: bool,
        x: u16,
        y: u16,
    },
    MouseWheel {
        delta_x: i16,
        delta_y: i16,
    },
    Key {
        code: String,
        key: String,
        pressed: bool,
        shift: bool,
        ctrl: bool,
        alt: bool,
        meta: bool,
        // Lock-key states (KeyboardEvent.getModifierState). Default to
        // false so older frontends without these fields still decode.
        #[serde(default)]
        caps_lock: bool,
        #[serde(default)]
        num_lock: bool,
        #[serde(default)]
        scroll_lock: bool,
    },
    /// Release every held key/button on the RDP session (stuck-modifier
    /// fix). Sent by the frontend on canvas blur / tab switch / WS open.
    ReleaseKeys,
    Resize {
        width: u16,
        height: u16,
    },
    Capabilities {
        video_codecs: Vec<String>,
        /// The browser can recombine the main and auxiliary H.264
        /// streams into a full-chroma picture. Defaults to false so
        /// older frontends still decode.
        #[serde(default)]
        avc444: bool,
    },
    /// The page displayed the observation notice of this generation.
    /// A technical signal: it is not user activity and is never
    /// forwarded to the RDP proxy.
    ObservationAck {
        generation: u64,
    },
}

/// Handle RDP WebSocket upgrade.
///
/// GET /ws/rdp/{session_id}
///
/// Security: mounted behind [`ws_session_owner_guard`]. Only the session
/// owner reaches this handler; `sessions:supervise` is not honored on
/// the interactive data plane (supervisors use `/ws/session/{id}`).
pub async fn rdp_ws(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
    Path(session_id): Path<String>,
    // SECURITY: see `middleware::auth::WsAuthUser`.
    user: WsAuthUser,
    // Login-session uuid, used to keep `last_activity` fresh on input.
    auth_session: AuthSessionId,
    ws_guard: WsGuard,
) -> impl IntoResponse {
    let user = user.0;
    let channel = WsChannel::SessionLive(session_id.clone());
    let channel_label = channel.as_str();
    info!(channel = %channel_label, user = %user.username, user_uuid = %user.uuid,
          session_id = %session_id, "WebSocket connection requested");

    ws.on_upgrade(move |socket| {
        handle_rdp_socket(socket, state, session_id, user, auth_session, ws_guard)
    })
}

/// Handle RDP WebSocket connection.
async fn handle_rdp_socket(
    socket: WebSocket,
    state: AppState,
    session_id: String,
    user: AuthUser,
    auth_session: AuthSessionId,
    _ws_guard: WsGuard,
) {
    use shared::messages::RdpInputEvent;

    let (mut sender, mut receiver) = socket.split();
    let channel = WsChannel::SessionLive(session_id.clone());
    let channel_label = channel.as_str();
    let mut close_cause: &'static str = "unknown";

    // Keep the login session alive while the user is interacting (keyboard
    // / mouse) over the RDP socket. Refreshes `auth_sessions.last_activity`
    // at most once per ACTIVITY_REFRESH_MIN_INTERVAL_SECS; cookie renewal
    // is handled by the front-end `/htmx/empty` heartbeat. See
    // handle_terminal_socket for rationale.
    let mut activity_throttle = ActivityThrottle::new(Duration::from_secs(
        crate::services::session_activity::ACTIVITY_REFRESH_MIN_INTERVAL_SECS,
    ));

    info!(channel = %channel_label, user = %user.username, user_uuid = %user.uuid,
          session_id = %session_id, "WebSocket connected");

    let proxy_client = match &state.rdp_proxy {
        Some(client) => client.clone(),
        None => {
            error!(session_id = %session_id, "RDP proxy client not available");
            let _ = sender
                .send(Message::Text(
                    r#"{"error":"RDP proxy not available"}"#.to_string().into(),
                ))
                .await;
            return;
        }
    };

    let mut display_rx = proxy_client.subscribe_session(&session_id).await;

    // Live observation: see handle_terminal_socket. `None` while the
    // feature is off.
    let mut observation = ::uuid::Uuid::parse_str(&session_id).ok().and_then(|uuid| {
        state
            .live_observation
            .attach_owner(uuid, ObservedProtocol::Rdp)
    });
    // Complete pictures asked for operators who start watching: this
    // loop is the only one that talks to the proxy, and it spaces them.
    let mut sync_pacer = live_observation::pacer::SyncPacer::new(Duration::from_millis(
        state.config.live_observation.keyframe_cooldown_ms,
    ));
    let mut sync_wanted: Option<u64> = None;
    let mut sync_at: Option<tokio::time::Instant> = None;

    // Activate session: transition connecting -> active, set connected_at and expires_at
    activate_proxy_session(&state, &session_id).await;

    let mut ping_interval = interval(Duration::from_secs(PING_INTERVAL_SECS));
    // Periodically re-validate the login session (see handle_terminal_socket).
    // Consume the immediate first tick: validated at the handshake.
    let mut reval_interval = interval(Duration::from_secs(REVALIDATE_INTERVAL_SECS));
    reval_interval.tick().await;
    let mut should_close = false;
    let mut traffic = crate::services::session_end::Traffic::default();
    let mut video_mode = false;

    loop {
        tokio::select! {
            msg = receiver.next() => {
                match msg {
                    Some(Ok(Message::Text(text))) => {
                        traffic.received(text.len());
                        if let Ok(cmd) = serde_json::from_str::<RdpCommand>(&text) {
                            match cmd {
                                RdpCommand::Capabilities { video_codecs, avc444 } => {
                                    let supports_h264 = video_codecs.iter().any(|c| c.starts_with("avc1"));
                                    // The auxiliary chroma stream needs both the
                                    // browser and `[rdp] video_encoding = "avc444"`.
                                    let use_avc444 = supports_h264
                                        && avc444
                                        && state.config.rdp.video_encoding
                                            == shared::messages::RdpVideoEncoding::Avc444;
                                    debug!(session_id = %session_id, ?video_codecs, supports_h264, use_avc444, "RDP capabilities received");
                                    if supports_h264 {
                                        video_mode = true;
                                        let pc = proxy_client.clone();
                                        let sid = session_id.clone();
                                        if let Err(e) = tokio::task::spawn_blocking(move || {
                                            // Aux first: the proxy reads it when
                                            // video mode starts the encoder.
                                            pc.set_video_aux(&sid, use_avc444)?;
                                            pc.set_video_mode(&sid, true)
                                        }).await.unwrap_or_else(|e| Err(crate::error::AppError::Ipc(e.to_string()))) {
                                            warn!(session_id = %session_id, error = %e, "Failed to enable video mode");
                                            video_mode = false;
                                        }
                                        let confirm = if use_avc444 {
                                            r#"{"type":"mode","video":true,"avc444":true}"#
                                        } else {
                                            r#"{"type":"mode","video":true}"#
                                        };
                                        let _ = sender.send(Message::Text(confirm.to_string().into())).await;
                                    }
                                    // Those who watch decode what the owner's
                                    // page negotiated, never the reverse.
                                    if let Some(owner) = &observation {
                                        owner.rdp_mode(video_mode, video_mode && use_avc444);
                                    }
                                }
                                RdpCommand::ObservationAck { generation } => {
                                    // The page showed the observation notice.
                                    // Not user activity: the login session is
                                    // not refreshed, and nothing goes to the
                                    // RDP proxy.
                                    if let Some(owner) = &observation {
                                        owner.ack(generation);
                                    }
                                }
                                RdpCommand::Resize { width, height } => {
                                    debug!(session_id = %session_id, width, height, "RDP resize requested");
                                    let pc = proxy_client.clone();
                                    let sid = session_id.clone();
                                    if let Err(e) = tokio::task::spawn_blocking(move || {
                                        pc.resize(&sid, width, height)
                                    }).await.unwrap_or_else(|e| Err(crate::error::AppError::Ipc(e.to_string()))) {
                                        warn!(session_id = %session_id, error = %e, "Failed to send RDP resize");
                                    }
                                }
                                RdpCommand::ReleaseKeys => {
                                    // Stuck-modifier fix: fired on canvas blur /
                                    // tab switch / WS open. Deliberately does NOT
                                    // refresh the login-session activity: a blur
                                    // is the user leaving, not interacting.
                                    debug!(session_id = %session_id, "RDP release-keys requested");
                                    let pc = proxy_client.clone();
                                    let sid = session_id.clone();
                                    if let Err(e) = tokio::task::spawn_blocking(move || {
                                        pc.send_input(&sid, RdpInputEvent::ReleaseAll)
                                    }).await.unwrap_or_else(|e| Err(crate::error::AppError::Ipc(e.to_string()))) {
                                        error!(session_id = %session_id, error = %e, "Failed to send RDP release-keys");
                                        should_close = true;
                                    }
                                }
                                _ => {
                                    // Real keyboard/mouse input -> keep the login
                                    // session alive (throttled). Resize,
                                    // Capabilities and ReleaseKeys above are
                                    // excluded.
                                    if activity_throttle.should_fire(Instant::now()) {
                                        crate::services::session_activity::touch_login_session(&state, auth_session.0).await;
                                    }
                                    let input = match cmd {
                                        RdpCommand::MouseMove { x, y } => {
                                            RdpInputEvent::MouseMove { x, y }
                                        }
                                        RdpCommand::MouseButton { button, pressed, x, y } => {
                                            RdpInputEvent::MouseButton { button, pressed, x, y }
                                        }
                                        RdpCommand::MouseWheel { delta_x, delta_y } => {
                                            RdpInputEvent::MouseWheel { delta_x, delta_y }
                                        }
                                        RdpCommand::Key {
                                            code, key, pressed, shift, ctrl, alt, meta,
                                            caps_lock, num_lock, scroll_lock,
                                        } => {
                                            RdpInputEvent::Keyboard {
                                                code, key, pressed, shift, ctrl, alt, meta,
                                                caps_lock, num_lock, scroll_lock,
                                            }
                                        }
                                        RdpCommand::Resize { .. }
                                        | RdpCommand::Capabilities { .. }
                                        | RdpCommand::ObservationAck { .. }
                                        | RdpCommand::ReleaseKeys => unreachable!(),
                                    };
                                    let pc = proxy_client.clone();
                                    let sid = session_id.clone();
                                    if let Err(e) = tokio::task::spawn_blocking(move || {
                                        pc.send_input(&sid, input)
                                    }).await.unwrap_or_else(|e| Err(crate::error::AppError::Ipc(e.to_string()))) {
                                        error!(session_id = %session_id, error = %e, "Failed to send RDP input");
                                        should_close = true;
                                    }
                                }
                            }
                        }
                    }
                    Some(Ok(Message::Ping(_))) | Some(Ok(Message::Pong(_))) => {}
                    Some(Ok(Message::Close(_))) => {
                        let pc = proxy_client.clone();
                        let sid = session_id.clone();
                        if let Err(e) = tokio::task::spawn_blocking(move || {
                            pc.close_session(&sid)
                        }).await.unwrap_or_else(|e| Err(crate::error::AppError::Ipc(e.to_string()))) {
                            warn!(channel = %channel_label, session_id = %session_id,
                                  error = %e, "Failed to close RDP session");
                        }
                        close_cause = "close";
                        should_close = true;
                    }
                    Some(Err(e)) => {
                        warn!(channel = %channel_label, session_id = %session_id,
                              error = %e, "WebSocket recv error");
                        close_cause = "error";
                        should_close = true;
                    }
                    None => {
                        close_cause = "stream_end";
                        should_close = true;
                    }
                    _ => {}
                }
            }

            // Events from RDP proxy -> send to client
            result = display_rx.recv() => {
                match result {
                    Some(crate::ipc::proxy_rdp::RdpSessionEvent::DisplayUpdate { x, y, width, height, png_data }) => {
                        let mut buf = Vec::with_capacity(8 + png_data.len());
                        buf.extend_from_slice(&x.to_le_bytes());
                        buf.extend_from_slice(&y.to_le_bytes());
                        buf.extend_from_slice(&width.to_le_bytes());
                        buf.extend_from_slice(&height.to_le_bytes());
                        buf.extend_from_slice(&png_data);
                        trace!(
                            session_id = %session_id,
                            x, y, w = width, h = height,
                            ws_bytes = buf.len(),
                            "Sending RDP display update via WebSocket"
                        );
                        let buf = axum::body::Bytes::from(buf);
                        traffic.sent(buf.len());
                        if sender.send(Message::Binary(buf.clone())).await.is_err() {
                            warn!(session_id = %session_id, "Failed to send RDP display to WebSocket");
                            should_close = true;
                        }
                        if let Some(owner) = &observation {
                            owner.publish_rdp_region(&buf);
                        }
                    }
                    Some(crate::ipc::proxy_rdp::RdpSessionEvent::DesktopResize { width, height }) => {
                        let json = format!(r#"{{"type":"desktop_resize","width":{},"height":{}}}"#, width, height);
                        trace!(session_id = %session_id, width, height, "Sending desktop resize to WebSocket");
                        if sender.send(Message::Text(json.into())).await.is_err() {
                            warn!(session_id = %session_id, "Failed to send desktop resize to WebSocket");
                            should_close = true;
                        }
                        if let Some(owner) = &observation {
                            owner.rdp_desktop_resize(width, height);
                        }
                    }
                    Some(crate::ipc::proxy_rdp::RdpSessionEvent::VideoFrame { timestamp_us, is_keyframe, width, height, data }) => {
                        // Binary header (10 bytes): type(1) + flags(1) + timestamp_ms(4 LE) + width(2 LE) + height(2 LE) + H.264 NAL data
                        let timestamp_ms = (timestamp_us / 1000) as u32;
                        let mut buf = Vec::with_capacity(10 + data.len());
                        buf.push(0x01); // video frame marker
                        buf.push(if is_keyframe { 0x01 } else { 0x00 });
                        buf.extend_from_slice(&timestamp_ms.to_le_bytes());
                        buf.extend_from_slice(&width.to_le_bytes());
                        buf.extend_from_slice(&height.to_le_bytes());
                        buf.extend_from_slice(&data);
                        trace!(
                            session_id = %session_id,
                            is_keyframe, width, height,
                            ws_bytes = buf.len(),
                            "Sending H.264 video frame via WebSocket"
                        );
                        let buf = axum::body::Bytes::from(buf);
                        traffic.sent(buf.len());
                        if sender.send(Message::Binary(buf.clone())).await.is_err() {
                            warn!(session_id = %session_id, "Failed to send video frame to WebSocket");
                            should_close = true;
                        }
                        if let Some(owner) = &observation {
                            owner.publish_rdp_video(is_keyframe, width, height, &buf);
                        }
                    }
                    Some(crate::ipc::proxy_rdp::RdpSessionEvent::VideoAuxFrame { timestamp_us, is_keyframe, data }) => {
                        // Binary header (6 bytes): type(1) + flags(1) + timestamp_ms(4 LE) + H.264 NAL data.
                        // Same timestamp as the main frame it completes.
                        let timestamp_ms = (timestamp_us / 1000) as u32;
                        let mut buf = Vec::with_capacity(6 + data.len());
                        buf.push(0x02); // auxiliary chroma frame marker
                        buf.push(if is_keyframe { 0x01 } else { 0x00 });
                        buf.extend_from_slice(&timestamp_ms.to_le_bytes());
                        buf.extend_from_slice(&data);
                        let buf = axum::body::Bytes::from(buf);
                        traffic.sent(buf.len());
                        if sender.send(Message::Binary(buf.clone())).await.is_err() {
                            warn!(session_id = %session_id, "Failed to send auxiliary video frame to WebSocket");
                            should_close = true;
                        }
                        if let Some(owner) = &observation {
                            owner.publish_rdp_aux(&buf);
                        }
                    }
                    Some(crate::ipc::proxy_rdp::RdpSessionEvent::SnapshotTile { sync_id, x, y, width, height, png_data, last }) => {
                        // A complete picture asked for an operator who
                        // starts watching. For the hub only: the owner's
                        // page already has this content and gets nothing.
                        if let Some(owner) = &observation {
                            let mut buf = Vec::with_capacity(8 + png_data.len());
                            buf.extend_from_slice(&x.to_le_bytes());
                            buf.extend_from_slice(&y.to_le_bytes());
                            buf.extend_from_slice(&width.to_le_bytes());
                            buf.extend_from_slice(&height.to_le_bytes());
                            buf.extend_from_slice(&png_data);
                            owner.publish_rdp_tile(sync_id, last, &buf);
                        }
                    }
                    None => {
                        // Channel closed - session ended (admin termination or proxy exit).
                        // Send Close(1000) so the browser does NOT auto-reconnect.
                        warn!(channel = %channel_label, session_id = %session_id,
                              "RDP display channel closed");
                        // Said first: the close carries a code, not a reason.
                        if let Some(said) =
                            crate::services::session_end::farewell(&state, &session_id).await
                        {
                            let _ = sender.send(Message::Text(said.into())).await;
                        }
                        let _ = sender.send(Message::Close(Some(
                            axum::extract::ws::CloseFrame {
                                code: 1000,
                                reason: "Session ended".into(),
                            },
                        ))).await;
                        close_cause = "server_close";
                        should_close = true;
                    }
                }
            }

            event = live_observation::next_owner_event(&mut observation) => {
                match event {
                    // Tell the owner's page how many operators are watching.
                    live_observation::OwnerEvent::Notice(notice) => {
                        if sender.send(Message::Text(notice.to_json().into())).await.is_err() {
                            warn!(channel = %channel_label, session_id = %session_id,
                                  "Failed to send the observation notice to WebSocket");
                            close_cause = "send_fail";
                            should_close = true;
                        }
                    }
                    // An operator who starts watching needs a complete
                    // picture: asked from the proxy below, cooldown allowing.
                    live_observation::OwnerEvent::SyncRequested(sync_id) => {
                        sync_wanted = Some(sync_id);
                    }
                }
            }

            // The cooldown of a deferred complete picture ended.
            () = tokio::time::sleep_until(
                sync_at.unwrap_or_else(|| tokio::time::Instant::now() + Duration::from_secs(3600)),
            ), if sync_at.is_some() => {
                sync_at = None;
            }

            _ = ping_interval.tick() => {
                if sender.send(Message::Ping(vec![].into())).await.is_err() {
                    warn!(channel = %channel_label, session_id = %session_id,
                          "Ping send failed");
                    close_cause = "ping_fail";
                    should_close = true;
                }
            }

            // Periodically re-validate BOTH liveness invariants:
            //   1. the login session (idle timeout / max-duration /
            //      reaped) -> close 4401, browser bounces to /login;
            //   2. the proxy session row (JIT grant revoked -> cascade
            //      terminated, admin terminate race, expires_at horizon
            //      reached) -> close 4403, browser shows "access
            //      revoked" and does NOT redirect to /login.
            _ = reval_interval.tick() => {
                traffic.keep(&state, &session_id).await;
                if !crate::services::session_activity::is_login_session_live(&state, auth_session.0).await {
                    let pc = proxy_client.clone();
                    let sid = session_id.clone();
                    if let Err(e) = tokio::task::spawn_blocking(move || {
                        pc.close_session(&sid)
                    }).await.unwrap_or_else(|e| Err(crate::error::AppError::Ipc(e.to_string()))) {
                        warn!(channel = %channel_label, session_id = %session_id,
                              error = %e, "Failed to close RDP session after auth expiry");
                    }
                    let _ = sender.send(Message::Close(Some(
                        axum::extract::ws::CloseFrame {
                            code: WS_CLOSE_AUTH_EXPIRED,
                            reason: "auth-expired".into(),
                        },
                    ))).await;
                    close_cause = "auth_expired";
                    should_close = true;
                } else if !crate::services::session_activity::is_proxy_session_live(&state, &session_id).await {
                    let pc = proxy_client.clone();
                    let sid = session_id.clone();
                    if let Err(e) = tokio::task::spawn_blocking(move || {
                        pc.close_session(&sid)
                    }).await.unwrap_or_else(|e| Err(crate::error::AppError::Ipc(e.to_string()))) {
                        warn!(channel = %channel_label, session_id = %session_id,
                              error = %e, "Failed to close RDP session after access revocation");
                    }
                    let _ = sender.send(Message::Close(Some(
                        axum::extract::ws::CloseFrame {
                            code: WS_CLOSE_ACCESS_REVOKED,
                            reason: "access-revoked".into(),
                        },
                    ))).await;
                    close_cause = "access_revoked";
                    should_close = true;
                }
            }
        }

        // Ask the proxy for the complete picture that is wanted, unless
        // its cooldown runs: a burst of arrivals costs one picture.
        if sync_at.is_none()
            && let Some(sync_id) = sync_wanted
        {
            match sync_pacer.poll(Instant::now()) {
                live_observation::pacer::Pace::SendNow => {
                    sync_wanted = None;
                    let pc = proxy_client.clone();
                    let sid = session_id.clone();
                    if let Err(e) =
                        tokio::task::spawn_blocking(move || pc.request_display_sync(&sid, sync_id))
                            .await
                            .unwrap_or_else(|e| Err(crate::error::AppError::Ipc(e.to_string())))
                    {
                        warn!(session_id = %session_id, error = %e, "Failed to request a display synchronisation");
                    }
                }
                live_observation::pacer::Pace::WaitUntil(at) => {
                    sync_at = Some(tokio::time::Instant::from_std(at));
                }
            }
        }

        if should_close {
            break;
        }
    }

    info!(channel = %channel_label, user = %user.username,
          session_id = %session_id, cause = %close_cause, "WebSocket closed");

    // See handle_terminal_socket.
    if owner_close_ends_session(close_cause)
        && let Some(owner) = &observation
    {
        owner.session_ended();
    }

    traffic.keep(&state, &session_id).await;
    proxy_client.unsubscribe_session(&session_id).await;

    // Always mark the session as disconnected when the WebSocket closes.
    // Only transition if the session is still "active" or "connecting" --
    // never overwrite a terminal status like "terminated".
    {
        use diesel::prelude::*;
        use diesel_async::RunQueryDsl;

        let now = chrono::Utc::now();
        let is_recording = state.config.recording.rdp_recording_enabled();

        if let Ok(mut conn) = state.db_pool.get().await {
            use crate::schema::proxy_sessions::dsl;
            if let Ok(session_uuid) = ::uuid::Uuid::parse_str(&session_id) {
                if is_recording {
                    // The proxy names the folder after the month the session
                    // began, which may not be the one it ends in.
                    let began = dsl::proxy_sessions
                        .filter(dsl::uuid.eq(session_uuid))
                        .select(dsl::connected_at)
                        .first::<Option<chrono::DateTime<chrono::Utc>>>(&mut conn)
                        .await;
                    let recording_path =
                        crate::services::recording_hydrator::recording_dir_for_session(
                            &state.config.recording.storage_path,
                            &session_id,
                            began.ok().flatten().unwrap_or(now),
                        );
                    let update_result = diesel::update(
                        dsl::proxy_sessions
                            .filter(dsl::uuid.eq(session_uuid))
                            .filter(dsl::status.eq_any(SessionStatus::SSH_RDP_INFLIGHT_AS_STR)),
                    )
                    .set((
                        dsl::is_recorded.eq(true),
                        dsl::recording_path.eq(&recording_path),
                        dsl::status.eq("disconnected"),
                        dsl::disconnected_at.eq(now),
                    ))
                    .execute(&mut conn)
                    .await;

                    match update_result {
                        Ok(count) if count > 0 => {
                            debug!(session_id = %session_id, "RDP session recording metadata saved");
                            // PRIMARY hydration path (issue #29 v1.4).
                            std::mem::drop(
                                crate::services::recording_hydrator::enqueue_hydration_by_uuid(
                                    &state,
                                    session_uuid,
                                    std::time::Duration::from_secs(
                                        state.config.recording.hydration_enqueue_delay_secs,
                                    ),
                                ),
                            );
                            let _ = state
                                .broadcast
                                .send(
                                    &crate::services::broadcast::WsChannel::Notifications,
                                    crate::services::broadcast::WsMessage::signal(
                                        "jit-notification",
                                        &serde_json::json!({
                                            "type": "recording_ready",
                                            "session_uuid": session_id.to_string(),
                                        }),
                                    ),
                                )
                                .await;
                        }
                        Ok(_) => {
                            debug!(session_id = %session_id, "RDP session already in terminal state");
                        }
                        Err(e) => {
                            warn!(session_id = %session_id, error = %e, "Failed to update RDP session recording metadata");
                        }
                    }
                } else {
                    let update_result = diesel::update(
                        dsl::proxy_sessions
                            .filter(dsl::uuid.eq(session_uuid))
                            .filter(dsl::status.eq_any(SessionStatus::SSH_RDP_INFLIGHT_AS_STR)),
                    )
                    .set((dsl::status.eq("disconnected"), dsl::disconnected_at.eq(now)))
                    .execute(&mut conn)
                    .await;

                    match update_result {
                        Ok(count) if count > 0 => {
                            debug!(session_id = %session_id, "RDP session marked disconnected");
                            // Defensive enqueue (no-op for non-recorded
                            // sessions; covers config-flip + pre-existing
                            // recorded rows). See issue #29 v1.4.
                            std::mem::drop(
                                crate::services::recording_hydrator::enqueue_hydration_by_uuid(
                                    &state,
                                    session_uuid,
                                    std::time::Duration::from_secs(
                                        state.config.recording.hydration_enqueue_delay_secs,
                                    ),
                                ),
                            );
                        }
                        Ok(_) => {
                            debug!(session_id = %session_id, "RDP session already in terminal state");
                        }
                        Err(e) => {
                            warn!(session_id = %session_id, error = %e, "Failed to mark RDP session disconnected");
                        }
                    }
                }
            }
        }
    }

    // See handle_terminal_socket: detach last.
    drop(observation);

    info!(channel = %channel_label, user = %user.username,
          session_id = %session_id, "WebSocket disconnected");
}

/// Hop-2 tunnel. Unauthenticated: the `vbw_` ticket travels inside the
/// inner TLS records, which this socket only forwards.
pub async fn mcp_tunnel_ws(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    client_addr: crate::middleware::client_addr::ClientAddr,
) -> Response {
    // A browser always sends `Origin` on a WebSocket upgrade; the
    // `vauban-mcp` shim never does. A web page cannot drive a tunnel from a
    // victim's browser (behind the IP allow-list).
    if headers.contains_key(axum::http::header::ORIGIN) {
        warn!("MCP tunnel upgrade refused: browser Origin header");
        return StatusCode::FORBIDDEN.into_response();
    }
    let Some(data) = state.proxy_mcp.as_ref().and_then(|proxy| proxy.data()) else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let client_ip = crate::handlers::mcp_relay::hop2_client_ip(&state, &headers, client_addr.0);
    let tunnel = McpTunnelCtx {
        tunnel_id: data.reserve_tunnel_id(),
        client_ip: client_ip.to_string(),
        limits: crate::handlers::mcp_relay::tunnel_limits(&state),
        data,
    };
    let channel = WsChannel::McpTunnel(tunnel.tunnel_id.to_string()).as_str();
    info!(channel = %channel, "WebSocket connection requested");
    let chunk = shared::messages::MCP_PIPE_CHUNK_BYTES;
    ws.max_message_size(chunk)
        .max_frame_size(chunk)
        .on_upgrade(move |socket| handle_mcp_tunnel_socket(socket, tunnel, channel))
}

/// Longest wait for the client to take one frame of a tunnel.
const MCP_TUNNEL_SEND_TIMEOUT: Duration = Duration::from_secs(10);

struct McpTunnelCtx {
    data: Arc<crate::ipc::proxy_mcp_data::ProxyMcpDataClient>,
    tunnel_id: u64,
    client_ip: String,
    limits: crate::ipc::proxy_mcp_data::TunnelLimits,
}

/// The tunnel is registered only once the upgrade has succeeded.
async fn handle_mcp_tunnel_socket(socket: WebSocket, tunnel: McpTunnelCtx, channel_label: String) {
    let McpTunnelCtx {
        data,
        tunnel_id,
        client_ip,
        limits,
    } = tunnel;
    let (mut sender, mut receiver) = socket.split();
    let opened = data.open_tunnel(tunnel_id, client_ip, limits);
    info!(channel = %channel_label, "WebSocket connected");
    // Initial value is overwritten at every break. Clippy cannot see that.
    #[allow(unused_assignments)]
    let mut close_cause: &'static str = "unknown";
    let mut inbound = match opened {
        Ok(inbound) => inbound,
        Err(refused) => {
            warn!(channel = %channel_label, ?refused, "MCP tunnel refused at registration");
            let _ = sender.send(Message::Close(None)).await;
            close_cause = "server_close";
            info!(channel = %channel_label, cause = %close_cause, "WebSocket closed");
            info!(channel = %channel_label, "WebSocket disconnected");
            return;
        }
    };
    let mut ping_interval = interval(Duration::from_secs(30));
    loop {
        tokio::select! {
            msg = receiver.next() => {
                match msg {
                    Some(Ok(Message::Binary(bytes))) => {
                        if data.send_tunnel(tunnel_id, bytes.to_vec()).is_err() {
                            close_cause = "send_fail";
                            break;
                        }
                    }
                    Some(Ok(Message::Close(_))) => {
                        close_cause = "close";
                        break;
                    }
                    Some(Err(e)) => {
                        warn!(channel = %channel_label, error = %e, "WebSocket recv error");
                        close_cause = "error";
                        break;
                    }
                    None => {
                        close_cause = "stream_end";
                        break;
                    }
                    _ => {}
                }
            }
            chunk = inbound.recv() => {
                match chunk {
                    Some(bytes) => {
                        // A client that stops reading (zero TCP window) is
                        // dropped instead of blocking this task forever.
                        match tokio::time::timeout(
                            MCP_TUNNEL_SEND_TIMEOUT,
                            sender.send(Message::Binary(bytes.into())),
                        )
                        .await
                        {
                            Ok(Ok(())) => {}
                            Ok(Err(_)) => {
                                close_cause = "send_fail";
                                break;
                            }
                            Err(_) => {
                                // A client that stops reading counts as a failed send.
                                close_cause = "send_fail";
                                break;
                            }
                        }
                    }
                    None => {
                        close_cause = "server_close";
                        break;
                    }
                }
            }
            _ = ping_interval.tick() => {
                if !matches!(
                    tokio::time::timeout(
                        MCP_TUNNEL_SEND_TIMEOUT,
                        sender.send(Message::Ping(vec![].into())),
                    )
                    .await,
                    Ok(Ok(()))
                ) {
                    warn!(channel = %channel_label, "Ping send failed");
                    close_cause = "ping_fail";
                    break;
                }
            }
        }
    }
    info!(channel = %channel_label, cause = %close_cause, "WebSocket closed");
    data.close_tunnel(tunnel_id, close_cause);
    info!(channel = %channel_label, "WebSocket disconnected");
}

// ============================================================================
// Live observation: passive view of an SSH / RDP session in progress
// ============================================================================

/// Subprotocol of the live observation socket.
pub const LIVE_SUBPROTOCOL: &str = "vauban-live.v1";

/// The single-use ticket travels as a second offered subprotocol, with
/// this prefix. A browser cannot set headers on a WebSocket, and a URL
/// ends up in logs and history: `Sec-WebSocket-Protocol` is the one
/// place left. The server never echoes it back; it selects
/// [`LIVE_SUBPROTOCOL`].
pub const LIVE_TICKET_PREFIX: &str = "vauban-live.ticket.";

/// Longest wait between the announcement of a new initial state and its
/// first frame.
const LIVE_SYNC_TIMEOUT: Duration = Duration::from_secs(10);

/// Largest message read from an operator's page.
const LIVE_MAX_INBOUND_BYTES: usize = 1024;

/// Budget of the farewell (the `ended` message and the close frame).
const LIVE_CLOSE_TIMEOUT: Duration = Duration::from_secs(5);

/// Longest time one write to the operator's socket may take. Beyond it
/// the operator cannot follow the session and is let go; the hub's own
/// bounded queue protects everyone else in the meantime.
const LIVE_SEND_TIMEOUT: Duration = Duration::from_secs(10);

/// The ticket offered with the handshake, if the offer is well formed:
/// [`LIVE_SUBPROTOCOL`] and exactly one ticket of 64 lowercase
/// hexadecimal digits.
pub(crate) fn live_ticket_from_protocols(headers: &axum::http::HeaderMap) -> Option<String> {
    let mut versioned = false;
    let mut ticket: Option<&str> = None;
    for value in headers.get_all(axum::http::header::SEC_WEBSOCKET_PROTOCOL) {
        for offered in value.to_str().ok()?.split(',').map(str::trim) {
            if offered == LIVE_SUBPROTOCOL {
                versioned = true;
            } else if let Some(token) = offered.strip_prefix(LIVE_TICKET_PREFIX) {
                if ticket.is_some() {
                    return None;
                }
                ticket = Some(token);
            }
        }
    }
    let ticket = ticket?;
    let well_formed = ticket.len() == 64
        && ticket
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    (versioned && well_formed).then(|| ticket.to_owned())
}

/// Middleware guard of `/ws/sessions/{uuid}/live`: the outer layer.
///
/// Runs before the `WebSocketUpgrade` extractor, like
/// [`ws_admin_view_guard`], so a caller without the rights gets its
/// refusal whether or not the request is an upgrade. Requires an
/// MFA-verified login, the feature switched on (404 otherwise: it does
/// not exist), and both `admin:view` and `sessions:observe` (403, like
/// the other role gates: the answer does not depend on the session).
///
/// The handler repeats these checks (inner layer) and adds the ticket
/// and the session-access seam.
pub async fn ws_live_observe_guard(
    State(state): State<AppState>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let Some(user) = request.extensions().get::<AuthUser>().cloned() else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    if !user.mfa_verified {
        warn!(
            user = %user.username,
            path = %request.uri().path(),
            "ws_live_observe_guard: rejecting pre-MFA token"
        );
        return StatusCode::FORBIDDEN.into_response();
    }
    if !state.live_observation.enabled() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let perms = request
        .extensions()
        .get::<crate::auth::PermissionContext>()
        .cloned()
        .unwrap_or_default();
    if !(perms.admin_view && perms.sessions_observe) {
        warn!(
            user = %user.username,
            path = %request.uri().path(),
            "WebSocket live observation gate denied: admin:view and sessions:observe required"
        );
        return StatusCode::FORBIDDEN.into_response();
    }
    next.run(request).await
}

/// What the operator's page may send. Anything else is ignored: this
/// socket carries nothing towards the observed session.
#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum LiveCommand {
    /// The operator stops watching.
    Stop,
}

/// Everything the socket task needs, settled before the upgrade.
struct LiveObservation {
    session: ::uuid::Uuid,
    operator: ::uuid::Uuid,
    user: AuthUser,
    auth_session: ::uuid::Uuid,
    source_ip: std::net::IpAddr,
    admission: live_observation::Admission,
}

/// Live observation WebSocket: a passive, announced view of one SSH or
/// RDP session.
///
/// Before the upgrade: feature switch, rights, the single-use ticket
/// (bound to this session, this operator and this login session; spent
/// even when what follows refuses), then the session-access seam with
/// the `Observe` intent. After it, see
/// [`handle_live_observation_socket`].
#[allow(clippy::too_many_arguments)]
pub async fn live_observation_ws(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
    Path(session_id): Path<String>,
    // SECURITY: see `middleware::auth::WsAuthUser`.
    user: WsAuthUser,
    auth_session: AuthSessionId,
    perms: crate::auth::PermissionContext,
    client_addr: crate::middleware::client_addr::ClientAddr,
    headers: axum::http::HeaderMap,
    ws_guard: WsGuard,
) -> Response {
    use crate::services::live_observation::journal;
    use crate::services::session_access::{self, SessionAccessOutcome};
    use shared::messages::SessionAccessIntent;

    let user = user.0;
    let channel_label = format!("session-observe:{session_id}");
    info!(channel = %channel_label, user = %user.username, user_uuid = %user.uuid,
          session_id = %session_id, "WebSocket connection requested");

    // Inner layer of the route's gates.
    if !state.live_observation.enabled() || !(perms.admin_view && perms.sessions_observe) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let (Ok(session), Ok(operator)) = (
        ::uuid::Uuid::parse_str(&session_id),
        ::uuid::Uuid::parse_str(&user.uuid),
    ) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let trusted = state.config.security.parsed_trusted_proxies();
    let source_ip =
        crate::middleware::resolve_client_ip(&headers, client_addr.addr().ip(), &trusted);

    // The ticket is spent here, whatever follows.
    let admission = live_ticket_from_protocols(&headers)
        .ok_or(live_observation::EndCause::TicketInvalid)
        .and_then(|token| {
            state
                .live_observation
                .redeem_ticket(&token, session, operator, auth_session.0)
        });
    let admission = match admission {
        Ok(admission) => admission,
        Err(cause) => {
            warn!(channel = %channel_label, user = %user.username,
                  end_cause = cause.as_str(), "live observation refused before upgrade");
            let observer = journal::Observer {
                observation_id: ::uuid::Uuid::new_v4(),
                operator,
                operator_username: user.username.clone(),
                source_ip: Some(source_ip),
                reason: String::new(),
            };
            journal::write_denied(
                &state,
                operator,
                session,
                journal::denied(&observer, session, None, cause),
            );
            return StatusCode::FORBIDDEN.into_response();
        }
    };

    // Re-check of the decision taken when the ticket was issued. A
    // refusal drops the admission, which gives the reserved place back.
    match session_access::verify(
        &state,
        &session_id,
        &user,
        &perms,
        SessionAccessIntent::Observe,
    )
    .await
    {
        SessionAccessOutcome::Allowed => {}
        SessionAccessOutcome::DeniedGone => return StatusCode::GONE.into_response(),
        SessionAccessOutcome::Denied404 => return StatusCode::NOT_FOUND.into_response(),
    }

    let observation = LiveObservation {
        session,
        operator,
        user,
        auth_session: auth_session.0,
        source_ip,
        admission,
    };
    // The operator's page only ever says "stop": nothing larger is read.
    ws.protocols([LIVE_SUBPROTOCOL])
        .max_message_size(LIVE_MAX_INBOUND_BYTES)
        .max_frame_size(LIVE_MAX_INBOUND_BYTES)
        .on_upgrade(move |socket| {
            handle_live_observation_socket(socket, state, observation, ws_guard)
        })
        .into_response()
}

/// Write one frame to the operator's page, in bounded time.
async fn live_send(
    sender: &mut futures_util::stream::SplitSink<WebSocket, Message>,
    message: Message,
) -> Result<(), live_observation::EndCause> {
    match tokio::time::timeout(crate::waits::wait(LIVE_SEND_TIMEOUT), sender.send(message)).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(_)) => Err(live_observation::EndCause::OperatorDisconnected),
        Err(_) => Err(live_observation::EndCause::SlowObserver),
    }
}

/// Tell the operator's page why the view ends, then close the socket.
///
/// A page that stopped reading, or that is gone, is told nothing: the
/// socket is simply dropped. The others get the whole farewell within
/// [`LIVE_CLOSE_TIMEOUT`].
async fn live_close(
    sender: &mut futures_util::stream::SplitSink<WebSocket, Message>,
    cause: live_observation::EndCause,
) {
    use live_observation::EndCause;
    if matches!(
        cause,
        EndCause::SlowObserver | EndCause::OperatorDisconnected
    ) {
        return;
    }
    let _ = tokio::time::timeout(LIVE_CLOSE_TIMEOUT, live_farewell(sender, cause)).await;
}

async fn live_farewell(
    sender: &mut futures_util::stream::SplitSink<WebSocket, Message>,
    cause: live_observation::EndCause,
) {
    let ended = serde_json::json!({
        "type": "ended",
        "cause": cause.as_str(),
        "message": cause.message(),
    })
    .to_string();
    if live_send(sender, Message::Text(ended.into())).await.is_ok() {
        let _ = live_send(
            sender,
            Message::Close(Some(axum::extract::ws::CloseFrame {
                code: cause.close_code(),
                reason: cause.as_str().into(),
            })),
        )
        .await;
    }
}

/// The canonical `cause` of the `WebSocket closed` line for an
/// observation that the server ended. The precise reason is logged
/// next to it as `end_cause`.
const fn live_server_close_cause(cause: live_observation::EndCause) -> &'static str {
    use live_observation::EndCause;
    match cause {
        EndCause::AuthExpired => "auth_expired",
        EndCause::PermissionRevoked
        | EndCause::AccessRevoked
        | EndCause::RevalidationUnavailable => "access_revoked",
        EndCause::OperatorDisconnected | EndCause::SlowObserver => "send_fail",
        _ => "server_close",
    }
}

/// Resolve to the verdict of a re-validation in flight; never resolves
/// when there is none.
async fn live_revalidation(
    pending: &mut Option<
        std::pin::Pin<
            Box<dyn std::future::Future<Output = Option<live_observation::EndCause>> + Send>,
        >,
    >,
) -> Option<live_observation::EndCause> {
    match pending {
        Some(revalidation) => revalidation.await,
        None => std::future::pending().await,
    }
}

/// Run one observation, from the redeemed ticket to the end-of-cycle
/// audit event.
///
/// Order of the admission, each step refusing with a stable cause:
/// description of the session, audit journal reachable, place in the
/// hub (which announces the operator to the owner's page), the page's
/// acknowledgement, the operator's rights once more, the durable `SessionObservationStarted` event, and
/// only then the first image.
///
/// PASSIVE: this task writes to the operator's socket and to the audit
/// journal, nothing else. It holds no proxy client. What the operator's
/// page sends is read only to notice a stop or a disconnection.
async fn handle_live_observation_socket(
    socket: WebSocket,
    state: AppState,
    observation: LiveObservation,
    _ws_guard: WsGuard,
) {
    use crate::services::live_observation::revalidate::{REVALIDATE_INTERVAL, revalidate};
    use crate::services::live_observation::{EndCause, ObserverEvent, journal, target};

    let LiveObservation {
        session,
        operator,
        user,
        auth_session,
        source_ip,
        admission,
    } = observation;
    let (mut sender, mut receiver) = socket.split();
    let channel_label = format!("session-observe:{session}");
    let mut close_cause: &'static str = "unknown";
    let observation_id = admission.observation_id();
    let observer_identity = journal::Observer {
        observation_id,
        operator,
        operator_username: user.username.clone(),
        source_ip: Some(source_ip),
        reason: admission.reason().to_owned(),
    };

    info!(channel = %channel_label, user = %user.username, user_uuid = %user.uuid,
          session_id = %session, observation_id = %observation_id, "WebSocket connected");

    // ---- Admission: nothing is shown until every step passed ----------
    let config = state.live_observation.config().clone();
    let mut described: Option<journal::Target> = None;
    // The opening event was sent and its fate is unknown: the journal
    // may hold it although the view is refused.
    let mut started_uncertain = false;
    let admitted = async {
        let target = match target::load(&state, session).await {
            Ok(Some(target)) => target,
            Ok(None) => return Err(EndCause::AccessRevoked),
            Err(_) => return Err(EndCause::RevalidationUnavailable),
        };
        described = Some(target.clone());
        // Asked before the owner is told anything: an observation that
        // cannot be journaled must not even be announced.
        if state.audit_client.is_none() {
            return Err(EndCause::AuditUnavailable);
        }
        // Counted in the owner's notice from here on. Dropping the
        // handle on any later refusal takes the operator out of it.
        let mut observer = state.live_observation.join(admission)?;
        observer
            .wait_owner_ack(Duration::from_millis(config.notice_ack_timeout_ms))
            .await?;
        // A right withdrawn since the ticket was spent found no view to
        // cut. From the place taken above on, the hub cuts this one.
        if let Some(cause) = revalidate(&state, session, &user, auth_session).await {
            return Err(cause);
        }
        if let Err(cause) =
            journal::write_started(&state, journal::started(&observer_identity, &target)).await
        {
            started_uncertain = cause == EndCause::AuditUnavailable;
            return Err(cause);
        }
        Ok((observer, target))
    }
    .await;

    let (mut observer, target) = match admitted {
        Ok(admitted) => admitted,
        Err(cause) => {
            warn!(channel = %channel_label, user = %user.username,
                  observation_id = %observation_id, end_cause = cause.as_str(),
                  "live observation refused");
            journal::write_denied(
                &state,
                operator,
                session,
                journal::denied(&observer_identity, session, described.as_ref(), cause),
            );
            // A late write of the opening event must not stay open in
            // the journal: close the cycle, without holding the socket.
            if started_uncertain && let Some(target) = described.as_ref() {
                journal::close_uncertain_start(
                    &state,
                    journal::ended(&observer_identity, target, cause, Duration::ZERO),
                    observation_id,
                );
            }
            live_close(&mut sender, cause).await;
            close_cause = live_server_close_cause(cause);
            info!(channel = %channel_label, user = %user.username, cause = %close_cause,
                  end_cause = cause.as_str(), "WebSocket closed");
            info!(channel = %channel_label, user = %user.username, "WebSocket disconnected");
            return;
        }
    };

    // ---- The observation is journaled: from here it always ends with
    // ---- exactly one Stopped / Revoked event ---------------------------
    let started_at = Instant::now();
    let max_deadline =
        tokio::time::Instant::now() + Duration::from_secs(config.max_duration_seconds);
    let detach_grace = Duration::from_secs(config.owner_detach_grace_seconds);
    let mut sync_deadline: Option<tokio::time::Instant> = None;
    let mut pause_deadline: Option<tokio::time::Instant> = None;
    let mut revalidation = None;
    let mut revalidate_interval = tokio::time::interval_at(
        tokio::time::Instant::now() + REVALIDATE_INTERVAL,
        REVALIDATE_INTERVAL,
    );
    let mut ping_interval = interval(Duration::from_secs(30));

    // The initial state and the place in the stream are taken in one
    // step, so no output falls between the two.
    let mut end: Option<EndCause> = observer.go_live().err();

    while end.is_none() {
        let mut revalidate_now = false;
        let next_deadline = [sync_deadline, pause_deadline]
            .into_iter()
            .flatten()
            .fold(max_deadline, std::cmp::min);

        tokio::select! {
            msg = receiver.next() => {
                match msg {
                    Some(Ok(Message::Text(text))) => {
                        // Read for one thing only: a stop. Nothing the
                        // page sends goes anywhere else.
                        if let Ok(LiveCommand::Stop) = serde_json::from_str(&text) {
                            close_cause = "close";
                            end = Some(EndCause::OperatorStopped);
                        }
                    }
                    Some(Ok(Message::Close(_))) => {
                        close_cause = "close";
                        end = Some(EndCause::OperatorDisconnected);
                    }
                    Some(Err(e)) => {
                        warn!(channel = %channel_label, error = %e, "WebSocket recv error");
                        close_cause = "error";
                        end = Some(EndCause::OperatorDisconnected);
                    }
                    None => {
                        close_cause = "stream_end";
                        end = Some(EndCause::OperatorDisconnected);
                    }
                    // Binary, ping, pong: ignored.
                    Some(Ok(_)) => {}
                }
            }

            event = observer.next_event() => {
                let sent = match event {
                    ObserverEvent::Sync(json) => {
                        // A new initial state follows: the owner is
                        // there and its page showed the notice.
                        pause_deadline = None;
                        sync_deadline = Some(tokio::time::Instant::now() + LIVE_SYNC_TIMEOUT);
                        live_send(&mut sender, Message::Text(json.into())).await
                    }
                    ObserverEvent::Paused => {
                        // The owner's socket went away. The session may
                        // also be over: ask now instead of at the next
                        // period.
                        sync_deadline = None;
                        pause_deadline
                            .get_or_insert(tokio::time::Instant::now() + detach_grace);
                        revalidate_now = true;
                        live_send(
                            &mut sender,
                            Message::Text(
                                r#"{"type":"paused","cause":"owner_disconnected"}"#.into(),
                            ),
                        )
                        .await
                    }
                    ObserverEvent::Frame(bytes) => {
                        sync_deadline = None;
                        live_send(&mut sender, Message::Binary(bytes)).await
                    }
                    ObserverEvent::Ended(cause) => Err(cause),
                };
                if let Err(cause) = sent {
                    end = Some(cause);
                }
            }

            () = tokio::time::sleep_until(next_deadline) => {
                let now = tokio::time::Instant::now();
                end = Some(if now >= max_deadline {
                    EndCause::MaxDuration
                } else if sync_deadline.is_some_and(|deadline| now >= deadline) {
                    EndCause::SyncTimeout
                } else if observer.owner_attached() {
                    // A socket took the session back but its page never
                    // showed the notice.
                    EndCause::OwnerClientUnsupported
                } else {
                    EndCause::OwnerDetached
                });
            }

            verdict = live_revalidation(&mut revalidation) => {
                revalidation = None;
                end = verdict;
            }

            _ = revalidate_interval.tick() => {
                revalidate_now = true;
            }

            _ = ping_interval.tick() => {
                if let Err(cause) = live_send(&mut sender, Message::Ping(vec![].into())).await {
                    end = Some(cause);
                }
            }
        }

        // Re-validation runs beside the stream, never in its way: a slow
        // answer must not fill this operator's queue.
        if revalidate_now && revalidation.is_none() && end.is_none() {
            let state = state.clone();
            let user = user.clone();
            revalidation = Some(Box::pin(async move {
                revalidate(&state, session, &user, auth_session).await
            }));
        }
    }

    let cause = end.unwrap_or(EndCause::SessionEnded);
    let lasted = started_at.elapsed();

    // Leave the hub first: the owner's notice is corrected at once, even
    // if the operator's socket is slow to close.
    drop(observer);
    if close_cause == "unknown" {
        close_cause = live_server_close_cause(cause);
    }

    // The one end-of-cycle event. The view is already cut: a journal
    // that fails now is reported, it cannot bring the view back. It is
    // written beside the farewell, not after it: an operator's page
    // that is slow to take its last message does not delay the journal.
    tokio::join!(
        live_close(&mut sender, cause),
        journal::write_ended(
            &state,
            journal::ended(&observer_identity, &target, cause, lasted),
            observation_id,
        ),
    );
    info!(channel = %channel_label, user = %user.username, cause = %close_cause,
          end_cause = cause.as_str(), observation_id = %observation_id, "WebSocket closed");

    info!(channel = %channel_label, user = %user.username,
          session_id = %session, "WebSocket disconnected");
}

#[cfg(test)]
mod tests {
    use super::*;

    // ==================== Live observation socket ====================

    fn protocols(values: &[&str]) -> axum::http::HeaderMap {
        let mut headers = axum::http::HeaderMap::new();
        for value in values {
            headers.append(
                axum::http::header::SEC_WEBSOCKET_PROTOCOL,
                unwrap_ok!(axum::http::HeaderValue::from_str(value)),
            );
        }
        headers
    }

    const TICKET: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn gwt_ticket_is_read_from_the_offered_subprotocols() {
        // One header, comma separated: what a browser sends.
        let one = protocols(&[&format!("vauban-live.v1, vauban-live.ticket.{TICKET}")]);
        assert_eq!(live_ticket_from_protocols(&one).as_deref(), Some(TICKET));
        // Or one header per protocol, in any order.
        let two = protocols(&[&format!("vauban-live.ticket.{TICKET}"), "vauban-live.v1"]);
        assert_eq!(live_ticket_from_protocols(&two).as_deref(), Some(TICKET));
    }

    #[test]
    fn forged_ticket_offers_are_rejected() {
        let upper = TICKET.to_uppercase();
        let short = &TICKET[..63];
        let long = format!("{TICKET}0");
        let not_hex = format!("{}g", &TICKET[..63]);
        let cases: Vec<Vec<String>> = vec![
            // No ticket, or no version.
            vec![],
            vec!["vauban-live.v1".into()],
            vec![format!("vauban-live.ticket.{TICKET}")],
            vec![format!("vauban-live.v2, vauban-live.ticket.{TICKET}")],
            // Malformed tickets.
            vec![format!("vauban-live.v1, vauban-live.ticket.{upper}")],
            vec![format!("vauban-live.v1, vauban-live.ticket.{short}")],
            vec![format!("vauban-live.v1, vauban-live.ticket.{long}")],
            vec![format!("vauban-live.v1, vauban-live.ticket.{not_hex}")],
            vec!["vauban-live.v1, vauban-live.ticket.".into()],
            // Two tickets: which one was meant is not ours to guess.
            vec![format!(
                "vauban-live.v1, vauban-live.ticket.{TICKET}, vauban-live.ticket.{TICKET}"
            )],
            // The prefix must start the protocol name.
            vec![format!("vauban-live.v1, x-vauban-live.ticket.{TICKET}")],
        ];
        for case in cases {
            let refs: Vec<&str> = case.iter().map(String::as_str).collect();
            assert_eq!(
                live_ticket_from_protocols(&protocols(&refs)),
                None,
                "{case:?} must not yield a ticket"
            );
        }
    }

    #[test]
    fn live_viewer_can_only_ask_to_stop() {
        assert!(matches!(
            serde_json::from_str::<LiveCommand>(r#"{"type":"stop"}"#),
            Ok(LiveCommand::Stop)
        ));
        // Everything an interactive page would send is not a command.
        for other in [
            r#"{"type":"data","data":"id\n"}"#,
            r#"{"type":"resize","cols":80,"rows":24}"#,
            r#"{"type":"key","code":"KeyA","key":"a","pressed":true}"#,
            r#"{"type":"mouse_move","x":1,"y":1}"#,
            r#"{"type":"observation_ack","generation":1}"#,
            r#"{"type":"capabilities","video_codecs":[]}"#,
            "id\n",
            "",
        ] {
            assert!(
                serde_json::from_str::<LiveCommand>(other).is_err(),
                "{other} must be ignored"
            );
        }
    }

    #[test]
    fn live_socket_is_passive_by_construction() {
        // The observation task holds no proxy client and refreshes no
        // login session: it has no way to act on the observed session.
        let body = function_body("handle_live_observation_socket");
        for forbidden in [
            "ssh_proxy",
            "rdp_proxy",
            "proxy_client",
            "send_data",
            "send_input",
            "close_session",
            "subscribe_session",
            "touch_login_session",
            "activate_proxy_session",
            "attach_owner",
        ] {
            assert!(
                !body.contains(forbidden),
                "the live observation socket must not use `{forbidden}`"
            );
        }
    }

    #[test]
    fn live_socket_shows_nothing_before_the_durable_audit_event() {
        let body = function_body("handle_live_observation_socket");
        let pos = |needle: &str| unwrap_some!(body.find(needle), "missing {needle}");
        let audit_reachable = pos("state.audit_client.is_none()");
        let join = pos("live_observation.join(admission)");
        let ack = pos(".wait_owner_ack(");
        let started = pos("journal::write_started(");
        let go_live = pos("observer.go_live()");
        let first_frame = pos("Message::Binary(bytes)");
        // The journal is asked before the owner is told anything; the
        // owner's page acknowledges before the event is written; the
        // event is durable before the stream is opened.
        assert!(audit_reachable < join);
        assert!(join < ack && ack < started && started < go_live);
        assert!(go_live < first_frame);
    }

    #[test]
    fn live_socket_writes_exactly_one_end_event() {
        let body = function_body("handle_live_observation_socket");
        assert_eq!(body.matches("journal::write_ended(").count(), 1);
        assert_eq!(body.matches("journal::write_started(").count(), 1);
        // The refusal path returns before the cycle is opened: it writes
        // a Denied event and no end event, except to close an opening
        // event whose fate is unknown.
        let refused = unwrap_some!(body.find("journal::write_denied("));
        let returned = unwrap_some!(body[refused..].find("return;"));
        let ended = unwrap_some!(body.find("journal::write_ended("));
        assert!(refused + returned < ended);
        assert_eq!(body.matches("journal::close_uncertain_start(").count(), 1);
        let uncertain = unwrap_some!(body.find("if started_uncertain"));
        assert!(refused < uncertain && uncertain < refused + returned);
        assert!(body.contains("started_uncertain = cause == EndCause::AuditUnavailable;"));
        // The operator leaves the hub (owner's notice corrected) before
        // the socket is closed and the event written.
        let leave = unwrap_some!(body.find("drop(observer);"));
        assert!(leave < ended);
    }

    #[test]
    fn live_upgrade_spends_the_ticket_then_asks_the_seam() {
        let body = function_body("live_observation_ws");
        let pos = |needle: &str| unwrap_some!(body.find(needle), "missing {needle}");
        let rights = pos("perms.admin_view && perms.sessions_observe");
        let ticket = pos(".redeem_ticket(");
        let seam = pos("session_access::verify(");
        let upgrade = pos(".on_upgrade(");
        assert!(rights < ticket && ticket < seam && seam < upgrade);
        assert!(body.contains("SessionAccessIntent::Observe"));
        // The ticket is never echoed: the server selects the version.
        assert!(body.contains("ws.protocols([LIVE_SUBPROTOCOL])"));
    }

    #[test]
    fn live_close_cause_stays_in_the_canonical_set() {
        use live_observation::EndCause;
        for cause in EndCause::ALL {
            let label = live_server_close_cause(cause);
            assert!(
                [
                    "auth_expired",
                    "access_revoked",
                    "send_fail",
                    "server_close"
                ]
                .contains(&label),
                "{cause:?} -> {label}"
            );
            // A withdrawn right is logged as such.
            if cause.is_revocation() {
                assert!(label == "auth_expired" || label == "access_revoked");
            }
        }
    }

    // ==================== Observation notice acknowledgement ====================

    #[test]
    fn terminal_command_observation_ack_is_recognised() {
        let cmd: TerminalCommand = unwrap_ok!(serde_json::from_str(
            r#"{"type":"observation_ack","generation":7}"#
        ));
        assert!(matches!(
            cmd,
            TerminalCommand::ObservationAck { generation: 7 }
        ));
    }

    #[test]
    fn forged_terminal_observation_ack_is_not_a_command() {
        // A malformed acknowledgement is not a command: like any other
        // unknown JSON, it stays terminal input and never reaches the hub.
        for forged in [
            r#"{"type":"observation_ack"}"#,
            r#"{"type":"observation_ack","generation":-1}"#,
            r#"{"type":"observation_ack","generation":"7"}"#,
            r#"{"type":"observation_ack","generation":18446744073709551616}"#,
            r#"{"type":"ObservationAck","generation":7}"#,
        ] {
            assert!(
                serde_json::from_str::<TerminalCommand>(forged).is_err(),
                "{forged} must not parse"
            );
        }
    }

    #[test]
    fn rdp_command_observation_ack_is_recognised() {
        let cmd: RdpCommand = unwrap_ok!(serde_json::from_str(
            r#"{"type":"observation_ack","generation":3}"#
        ));
        assert!(matches!(cmd, RdpCommand::ObservationAck { generation: 3 }));
    }

    /// Body of a function of this file, from its signature to the next
    /// top-level item.
    fn function_body(name: &str) -> &'static str {
        let source = include_str!("websocket.rs");
        let production = source
            .split("\n#[cfg(test)]\nmod tests {")
            .next()
            .unwrap_or("");
        let start = unwrap_some!(production.find(&format!("async fn {name}(")));
        let rest = &production[start..];
        let end = rest.find("\n}\n").map_or(rest.len(), |i| i + 3);
        &rest[..end]
    }

    #[test]
    fn terminal_observation_ack_never_reaches_the_pty_nor_refreshes_the_login() {
        // Structural contract: the acknowledgement is handled before
        // the activity refresh and before any write to the SSH proxy,
        // whether or not the feature is enabled.
        let body = function_body("handle_terminal_socket");
        let text_arm = unwrap_some!(body.find("Some(Ok(Message::Text(text))) =>"));
        let binary_arm = unwrap_some!(body.find("Some(Ok(Message::Binary(data))) =>"));
        let arm = &body[text_arm..binary_arm];
        let ack = unwrap_some!(arm.find("TerminalCommand::ObservationAck { generation }"));
        let touch = unwrap_some!(arm.find("touch_login_session"));
        let send = unwrap_some!(arm.find("proxy_client.send_data"));
        assert!(ack < touch, "the ack must be told apart before the refresh");
        assert!(
            ack < send,
            "the ack must be told apart before the PTY write"
        );
        let ack_end = unwrap_some!(arm[ack..].find("} else {"));
        let ack_branch = &arm[ack..ack + ack_end];
        assert!(ack_branch.contains("owner.ack(generation)"));
        assert!(!ack_branch.contains("send_data"));
        assert!(!ack_branch.contains("touch_login_session"));
    }

    #[test]
    fn rdp_observation_ack_never_reaches_the_proxy() {
        let body = function_body("handle_rdp_socket");
        let ack = unwrap_some!(body.find("RdpCommand::ObservationAck { generation } =>"));
        let next_arm = unwrap_some!(body[ack..].find("RdpCommand::Resize { width, height } =>"));
        let branch = &body[ack..ack + next_arm];
        assert!(branch.contains("owner.ack(generation)"));
        assert!(!branch.contains("proxy_client"));
        assert!(!branch.contains("pc."));
        assert!(!branch.contains("touch_login_session"));
    }

    #[test]
    fn snapshot_tiles_are_never_sent_to_the_owner() {
        let body = function_body("handle_rdp_socket");
        let tile = unwrap_some!(body.find("RdpSessionEvent::SnapshotTile {"));
        let branch_end = unwrap_some!(body[tile..].find("None =>"));
        let branch = &body[tile..tile + branch_end];
        assert!(branch.contains("publish_rdp_tile"));
        assert!(!branch.contains("sender.send"));
    }

    #[test]
    fn owner_close_cause_tells_a_session_end_from_a_lost_socket() {
        for ended in ["close", "server_close", "auth_expired", "access_revoked"] {
            assert!(owner_close_ends_session(ended), "{ended}");
        }
        for lost in ["error", "stream_end", "send_fail", "ping_fail", ""] {
            assert!(!owner_close_ends_session(lost), "{lost}");
        }
    }

    // ==================== WsChannel Tests ====================

    #[test]
    fn test_ws_channel_session_live() {
        let channel = WsChannel::SessionLive("test-123".to_string());
        assert_eq!(channel.as_str(), "session:test-123");
    }

    #[test]
    fn test_ws_channel_dashboard_stats() {
        let channel = WsChannel::DashboardStats;
        assert_eq!(channel.as_str(), "dashboard:stats");
    }

    #[test]
    fn test_ws_channel_active_sessions() {
        let channel = WsChannel::ActiveSessions;
        assert_eq!(channel.as_str(), "dashboard:active-sessions");
    }

    #[test]
    fn test_ws_channel_active_sessions_list() {
        let channel = WsChannel::ActiveSessionsList;
        assert_eq!(channel.as_str(), "sessions:active-list");
    }

    #[test]
    fn test_ws_channel_recent_activity() {
        let channel = WsChannel::RecentActivity;
        assert_eq!(channel.as_str(), "dashboard:recent-activity");
    }

    #[test]
    fn test_ws_channel_notifications() {
        let channel = WsChannel::Notifications;
        assert_eq!(channel.as_str(), "notifications");
    }

    #[test]
    fn test_ws_channel_user_auth_sessions() {
        let channel = WsChannel::UserAuthSessions("user-uuid-123".to_string());
        assert_eq!(channel.as_str(), "user:user-uuid-123:auth-sessions");
    }

    #[test]
    fn test_ws_channel_user_api_keys() {
        let channel = WsChannel::UserApiKeys("user-uuid-456".to_string());
        assert_eq!(channel.as_str(), "user:user-uuid-456:api-keys");
    }

    // ==================== PING_INTERVAL Tests ====================

    #[test]
    fn test_ping_interval_value() {
        assert_eq!(PING_INTERVAL_SECS, 30);
    }

    #[test]
    fn test_ping_interval_as_duration() {
        let duration = Duration::from_secs(PING_INTERVAL_SECS);
        assert_eq!(duration.as_secs(), 30);
        assert_eq!(duration.as_millis(), 30_000);
    }

    #[test]
    fn test_ping_interval_reasonable() {
        // Should be between 10 seconds and 2 minutes
        assert!((10..=120).contains(&PING_INTERVAL_SECS));
    }

    // ==================== WsChannel Additional Tests ====================

    #[test]
    fn test_ws_channel_clone() {
        let channel = WsChannel::SessionLive("session-123".to_string());
        let cloned = channel.clone();

        assert_eq!(channel.as_str(), cloned.as_str());
    }

    #[test]
    fn test_ws_channel_debug() {
        let channel = WsChannel::DashboardStats;
        let debug_str = format!("{:?}", channel);

        assert!(debug_str.contains("DashboardStats"));
    }

    #[test]
    fn test_ws_channel_hash_eq() {
        use std::collections::HashSet;

        let mut set = HashSet::new();
        set.insert(WsChannel::DashboardStats);
        set.insert(WsChannel::ActiveSessions);
        set.insert(WsChannel::DashboardStats); // duplicate

        assert_eq!(set.len(), 2);
    }

    #[test]
    fn test_ws_channel_session_live_different_ids() {
        let channel1 = WsChannel::SessionLive("abc".to_string());
        let channel2 = WsChannel::SessionLive("xyz".to_string());

        assert_ne!(channel1.as_str(), channel2.as_str());
    }

    #[test]
    fn test_ws_channel_user_channels_different_users() {
        let auth1 = WsChannel::UserAuthSessions("user-1".to_string());
        let auth2 = WsChannel::UserAuthSessions("user-2".to_string());
        let api1 = WsChannel::UserApiKeys("user-1".to_string());

        assert_ne!(auth1.as_str(), auth2.as_str());
        assert_ne!(auth1.as_str(), api1.as_str());
    }

    #[test]
    fn test_ws_channel_from_str() {
        assert_eq!(
            WsChannel::parse("dashboard:stats"),
            Some(WsChannel::DashboardStats)
        );
        assert_eq!(
            WsChannel::parse("dashboard:active-sessions"),
            Some(WsChannel::ActiveSessions)
        );
        assert_eq!(
            WsChannel::parse("dashboard:recent-activity"),
            Some(WsChannel::RecentActivity)
        );
        assert_eq!(
            WsChannel::parse("notifications"),
            Some(WsChannel::Notifications)
        );
        assert_eq!(WsChannel::parse("invalid"), None);
    }

    #[test]
    fn test_ws_channel_roundtrip() {
        let channels = vec![
            WsChannel::DashboardStats,
            WsChannel::ActiveSessions,
            WsChannel::RecentActivity,
            WsChannel::Notifications,
            WsChannel::SessionLive("test-id".to_string()),
            WsChannel::UserAuthSessions("user-uuid".to_string()),
            WsChannel::UserApiKeys("user-uuid".to_string()),
        ];

        for channel in channels {
            let str_val = channel.as_str();
            let parsed = WsChannel::parse(&str_val);
            assert!(parsed.is_some(), "Failed to parse: {}", str_val);
        }
    }

    // ==================== Token Hash Tests ====================

    #[test]
    fn test_sha3_256_hash_length() {
        use sha3::{Digest, Sha3_256};

        let mut hasher = Sha3_256::new();
        hasher.update(b"test-token");
        let hash = format!("{:x}", hasher.finalize());

        assert_eq!(hash.len(), 64);
    }

    #[test]
    fn test_sha3_256_hash_deterministic() {
        use sha3::{Digest, Sha3_256};

        let compute_hash = |input: &[u8]| {
            let mut hasher = Sha3_256::new();
            hasher.update(input);
            format!("{:x}", hasher.finalize())
        };

        let hash1 = compute_hash(b"same-token");
        let hash2 = compute_hash(b"same-token");

        assert_eq!(hash1, hash2);
    }

    #[test]
    fn test_sha3_256_hash_different_inputs() {
        use sha3::{Digest, Sha3_256};

        let compute_hash = |input: &[u8]| {
            let mut hasher = Sha3_256::new();
            hasher.update(input);
            format!("{:x}", hasher.finalize())
        };

        let hash1 = compute_hash(b"token-a");
        let hash2 = compute_hash(b"token-b");

        assert_ne!(hash1, hash2);
    }

    // ==================== Duration Tests ====================

    #[test]
    fn test_duration_from_secs() {
        let duration = Duration::from_secs(30);
        assert_eq!(duration.as_secs(), 30);
    }

    #[tokio::test]
    async fn test_interval_tick_immediate() {
        // Verify interval creation doesn't panic
        let mut ticker = interval(Duration::from_secs(1));
        // First tick is immediate
        ticker.tick().await;
    }

    // ==================== RdpCommand Deserialization Tests ====================

    #[test]
    fn test_rdp_command_mouse_move() {
        let json = r#"{"type": "mouse_move", "x": 100, "y": 200}"#;
        let cmd: RdpCommand = serde_json::from_str(json).unwrap();
        if let RdpCommand::MouseMove { x, y } = cmd {
            assert_eq!(x, 100);
            assert_eq!(y, 200);
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_rdp_command_mouse_button_pressed() {
        let json = r#"{"type": "mouse_button", "button": 0, "pressed": true, "x": 50, "y": 60}"#;
        let cmd: RdpCommand = serde_json::from_str(json).unwrap();
        if let RdpCommand::MouseButton {
            button,
            pressed,
            x,
            y,
        } = cmd
        {
            assert_eq!(button, 0);
            assert!(pressed);
            assert_eq!(x, 50);
            assert_eq!(y, 60);
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_rdp_command_mouse_button_released() {
        let json = r#"{"type": "mouse_button", "button": 2, "pressed": false, "x": 300, "y": 400}"#;
        let cmd: RdpCommand = serde_json::from_str(json).unwrap();
        if let RdpCommand::MouseButton {
            button, pressed, ..
        } = cmd
        {
            assert_eq!(button, 2);
            assert!(!pressed);
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_rdp_command_mouse_wheel() {
        let json = r#"{"type": "mouse_wheel", "delta_x": 0, "delta_y": -120}"#;
        let cmd: RdpCommand = serde_json::from_str(json).unwrap();
        if let RdpCommand::MouseWheel { delta_x, delta_y } = cmd {
            assert_eq!(delta_x, 0);
            assert_eq!(delta_y, -120);
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_rdp_command_key_pressed() {
        let json = r#"{"type": "key", "code": "KeyA", "key": "a", "pressed": true, "shift": false, "ctrl": false, "alt": false, "meta": false}"#;
        let cmd: RdpCommand = serde_json::from_str(json).unwrap();
        if let RdpCommand::Key {
            code,
            key,
            pressed,
            shift,
            ctrl,
            alt,
            meta,
            caps_lock,
            num_lock,
            scroll_lock,
        } = cmd
        {
            assert_eq!(code, "KeyA");
            assert_eq!(key, "a");
            assert!(pressed);
            assert!(!shift);
            assert!(!ctrl);
            assert!(!alt);
            assert!(!meta);
            assert!(!caps_lock);
            assert!(!num_lock);
            assert!(!scroll_lock);
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_rdp_command_key_with_modifiers() {
        let json = r#"{"type": "key", "code": "KeyC", "key": "c", "pressed": true, "shift": false, "ctrl": true, "alt": false, "meta": false}"#;
        let cmd: RdpCommand = serde_json::from_str(json).unwrap();
        if let RdpCommand::Key { ctrl, .. } = cmd {
            assert!(ctrl);
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_rdp_command_key_released() {
        let json = r#"{"type": "key", "code": "Space", "key": " ", "pressed": false, "shift": false, "ctrl": false, "alt": false, "meta": false}"#;
        let cmd: RdpCommand = serde_json::from_str(json).unwrap();
        if let RdpCommand::Key { pressed, .. } = cmd {
            assert!(!pressed);
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_rdp_command_key_lock_states() {
        let json = r#"{"type": "key", "code": "KeyA", "key": "A", "pressed": true, "shift": false, "ctrl": false, "alt": false, "meta": false, "caps_lock": true, "num_lock": true, "scroll_lock": false}"#;
        let cmd: RdpCommand = serde_json::from_str(json).unwrap();
        if let RdpCommand::Key {
            caps_lock,
            num_lock,
            scroll_lock,
            ..
        } = cmd
        {
            assert!(caps_lock);
            assert!(num_lock);
            assert!(!scroll_lock);
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_rdp_command_key_without_lock_states_defaults_false() {
        // Backward compatibility: older frontends do not send lock fields.
        let json = r#"{"type": "key", "code": "KeyA", "key": "a", "pressed": true, "shift": false, "ctrl": false, "alt": false, "meta": false}"#;
        let cmd: RdpCommand = serde_json::from_str(json).unwrap();
        if let RdpCommand::Key {
            caps_lock,
            num_lock,
            scroll_lock,
            ..
        } = cmd
        {
            assert!(!caps_lock);
            assert!(!num_lock);
            assert!(!scroll_lock);
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_rdp_command_release_keys() {
        // Stuck-modifier fix: fired on canvas blur / tab switch / WS open.
        let json = r#"{"type": "release_keys"}"#;
        let cmd: RdpCommand = serde_json::from_str(json).unwrap();
        assert!(matches!(cmd, RdpCommand::ReleaseKeys));
    }

    #[test]
    fn test_rdp_command_invalid_type() {
        let json = r#"{"type": "invalid_command"}"#;
        let result = serde_json::from_str::<RdpCommand>(json);
        assert!(result.is_err());
    }

    #[test]
    fn test_rdp_command_missing_fields() {
        let json = r#"{"type": "mouse_move"}"#;
        let result = serde_json::from_str::<RdpCommand>(json);
        assert!(result.is_err());
    }

    #[test]
    fn test_rdp_command_mouse_wheel_positive() {
        let json = r#"{"type": "mouse_wheel", "delta_x": 100, "delta_y": 50}"#;
        let cmd: RdpCommand = serde_json::from_str(json).unwrap();
        if let RdpCommand::MouseWheel { delta_x, delta_y } = cmd {
            assert_eq!(delta_x, 100);
            assert_eq!(delta_y, 50);
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_rdp_command_mouse_move_origin() {
        let json = r#"{"type": "mouse_move", "x": 0, "y": 0}"#;
        let cmd: RdpCommand = serde_json::from_str(json).unwrap();
        if let RdpCommand::MouseMove { x, y } = cmd {
            assert_eq!(x, 0);
            assert_eq!(y, 0);
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_rdp_command_mouse_move_max_coords() {
        let json = r#"{"type": "mouse_move", "x": 65535, "y": 65535}"#;
        let cmd: RdpCommand = serde_json::from_str(json).unwrap();
        if let RdpCommand::MouseMove { x, y } = cmd {
            assert_eq!(x, u16::MAX);
            assert_eq!(y, u16::MAX);
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_rdp_command_key_all_modifiers() {
        let json = r#"{"type": "key", "code": "KeyA", "key": "A", "pressed": true, "shift": true, "ctrl": true, "alt": true, "meta": true}"#;
        let cmd: RdpCommand = serde_json::from_str(json).unwrap();
        if let RdpCommand::Key {
            shift,
            ctrl,
            alt,
            meta,
            ..
        } = cmd
        {
            assert!(shift);
            assert!(ctrl);
            assert!(alt);
            assert!(meta);
        } else {
            panic!("Wrong variant");
        }
    }

    // ==================== RDP Display Update Binary Packing Tests ====================

    #[test]
    fn test_rdp_display_update_binary_header_format() {
        let x: u16 = 100;
        let y: u16 = 200;
        let w: u16 = 640;
        let h: u16 = 480;
        let png_data = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];

        let mut buf = Vec::with_capacity(8 + png_data.len());
        buf.extend_from_slice(&x.to_le_bytes());
        buf.extend_from_slice(&y.to_le_bytes());
        buf.extend_from_slice(&w.to_le_bytes());
        buf.extend_from_slice(&h.to_le_bytes());
        buf.extend_from_slice(&png_data);

        assert_eq!(buf.len(), 16); // 8 header + 8 PNG magic
        // Verify header can be decoded correctly (matching JS DataView logic)
        let dv_x = u16::from_le_bytes([buf[0], buf[1]]);
        let dv_y = u16::from_le_bytes([buf[2], buf[3]]);
        let dv_w = u16::from_le_bytes([buf[4], buf[5]]);
        let dv_h = u16::from_le_bytes([buf[6], buf[7]]);
        assert_eq!(dv_x, 100);
        assert_eq!(dv_y, 200);
        assert_eq!(dv_w, 640);
        assert_eq!(dv_h, 480);
        assert_eq!(&buf[8..], &png_data);
    }

    #[test]
    fn test_rdp_display_update_origin_packing() {
        let x: u16 = 0;
        let y: u16 = 0;
        let w: u16 = 1280;
        let h: u16 = 720;

        let mut buf = Vec::with_capacity(8);
        buf.extend_from_slice(&x.to_le_bytes());
        buf.extend_from_slice(&y.to_le_bytes());
        buf.extend_from_slice(&w.to_le_bytes());
        buf.extend_from_slice(&h.to_le_bytes());

        assert_eq!(buf[0..2], [0, 0]); // x=0
        assert_eq!(buf[2..4], [0, 0]); // y=0
        assert_eq!(u16::from_le_bytes([buf[4], buf[5]]), 1280);
        assert_eq!(u16::from_le_bytes([buf[6], buf[7]]), 720);
    }

    #[test]
    fn test_rdp_display_update_max_coords() {
        let x: u16 = u16::MAX;
        let y: u16 = u16::MAX;
        let w: u16 = 1;
        let h: u16 = 1;

        let mut buf = Vec::new();
        buf.extend_from_slice(&x.to_le_bytes());
        buf.extend_from_slice(&y.to_le_bytes());
        buf.extend_from_slice(&w.to_le_bytes());
        buf.extend_from_slice(&h.to_le_bytes());

        assert_eq!(u16::from_le_bytes([buf[0], buf[1]]), u16::MAX);
        assert_eq!(u16::from_le_bytes([buf[2], buf[3]]), u16::MAX);
    }

    #[test]
    fn test_rdp_command_roundtrip_all_types() {
        let commands = vec![
            r#"{"type":"mouse_move","x":500,"y":300}"#,
            r#"{"type":"mouse_button","button":0,"pressed":true,"x":100,"y":200}"#,
            r#"{"type":"mouse_button","button":2,"pressed":false,"x":100,"y":200}"#,
            r#"{"type":"mouse_wheel","delta_x":0,"delta_y":-120}"#,
            r#"{"type":"key","code":"KeyA","key":"a","pressed":true,"shift":false,"ctrl":false,"alt":false,"meta":false}"#,
            r#"{"type":"key","code":"Enter","key":"Enter","pressed":false,"shift":false,"ctrl":false,"alt":false,"meta":false}"#,
            r#"{"type":"resize","width":1920,"height":1080}"#,
        ];

        for json in &commands {
            let result: Result<RdpCommand, _> = serde_json::from_str(json);
            assert!(result.is_ok(), "Failed to parse: {}", json);
        }
    }

    #[test]
    fn test_rdp_command_resize() {
        let json = r#"{"type": "resize", "width": 1920, "height": 1080}"#;
        let cmd: RdpCommand = serde_json::from_str(json).unwrap();
        if let RdpCommand::Resize { width, height } = cmd {
            assert_eq!(width, 1920);
            assert_eq!(height, 1080);
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_rdp_command_resize_default_resolution() {
        let json = r#"{"type": "resize", "width": 1280, "height": 720}"#;
        let cmd: RdpCommand = serde_json::from_str(json).unwrap();
        if let RdpCommand::Resize { width, height } = cmd {
            assert_eq!(width, 1280);
            assert_eq!(height, 720);
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_rdp_command_resize_odd_dimensions_accepted() {
        let json = r#"{"type": "resize", "width": 1921, "height": 1079}"#;
        let cmd: RdpCommand = serde_json::from_str(json).unwrap();
        if let RdpCommand::Resize { width, height } = cmd {
            assert_eq!(width, 1921);
            assert_eq!(height, 1079);
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_rdp_command_capabilities_h264() {
        let json = r#"{"type":"capabilities","video_codecs":["avc1.42001f"]}"#;
        let cmd: RdpCommand = serde_json::from_str(json).unwrap();
        if let RdpCommand::Capabilities { video_codecs, .. } = cmd {
            assert_eq!(video_codecs.len(), 1);
            assert!(video_codecs[0].starts_with("avc1"));
        } else {
            panic!("Expected Capabilities");
        }
    }

    #[test]
    fn test_rdp_capabilities_avc444_defaults_to_false() {
        let cmd: RdpCommand =
            serde_json::from_str(r#"{"type":"capabilities","video_codecs":["avc1.42001f"]}"#)
                .expect("older frontend");
        assert!(matches!(
            cmd,
            RdpCommand::Capabilities { avc444: false, .. }
        ));
        let cmd: RdpCommand = serde_json::from_str(
            r#"{"type":"capabilities","video_codecs":["avc1.42001f"],"avc444":true}"#,
        )
        .expect("avc444 frontend");
        assert!(matches!(cmd, RdpCommand::Capabilities { avc444: true, .. }));
    }

    #[test]
    fn test_rdp_command_capabilities_empty() {
        let json = r#"{"type":"capabilities","video_codecs":[]}"#;
        let cmd: RdpCommand = serde_json::from_str(json).unwrap();
        if let RdpCommand::Capabilities { video_codecs, .. } = cmd {
            assert!(video_codecs.is_empty());
            assert!(!video_codecs.iter().any(|c| c.starts_with("avc1")));
        } else {
            panic!("Expected Capabilities");
        }
    }

    #[test]
    fn test_rdp_command_capabilities_multiple_codecs() {
        let json = r#"{"type":"capabilities","video_codecs":["avc1.42001f","hev1.1.6.L93.B0"]}"#;
        let cmd: RdpCommand = serde_json::from_str(json).unwrap();
        if let RdpCommand::Capabilities { video_codecs, .. } = cmd {
            assert_eq!(video_codecs.len(), 2);
            assert!(video_codecs.iter().any(|c| c.starts_with("avc1")));
        } else {
            panic!("Expected Capabilities");
        }
    }

    #[test]
    fn test_rdp_command_roundtrip_includes_capabilities() {
        let commands = vec![
            r#"{"type":"mouse_move","x":500,"y":300}"#,
            r#"{"type":"mouse_button","button":0,"pressed":true,"x":100,"y":200}"#,
            r#"{"type":"mouse_wheel","delta_x":0,"delta_y":-120}"#,
            r#"{"type":"key","code":"KeyA","key":"a","pressed":true,"shift":false,"ctrl":false,"alt":false,"meta":false}"#,
            r#"{"type":"resize","width":1920,"height":1080}"#,
            r#"{"type":"capabilities","video_codecs":["avc1.42001f"]}"#,
        ];
        for json in &commands {
            let result: Result<RdpCommand, _> = serde_json::from_str(json);
            assert!(result.is_ok(), "Failed to parse: {}", json);
        }
    }

    #[test]
    fn test_video_frame_binary_header_packing() {
        let timestamp_us: u64 = 16666;
        let is_keyframe = true;
        let width: u16 = 1920;
        let height: u16 = 1080;
        let nal_data = vec![0x00, 0x00, 0x00, 0x01, 0x67];

        let timestamp_ms = (timestamp_us / 1000) as u32;
        let mut buf = Vec::with_capacity(10 + nal_data.len());
        buf.push(0x01);
        buf.push(if is_keyframe { 0x01 } else { 0x00 });
        buf.extend_from_slice(&timestamp_ms.to_le_bytes());
        buf.extend_from_slice(&width.to_le_bytes());
        buf.extend_from_slice(&height.to_le_bytes());
        buf.extend_from_slice(&nal_data);

        assert_eq!(buf[0], 0x01);
        assert_eq!(buf[1], 0x01);
        assert_eq!(u32::from_le_bytes([buf[2], buf[3], buf[4], buf[5]]), 16);
        assert_eq!(u16::from_le_bytes([buf[6], buf[7]]), 1920);
        assert_eq!(u16::from_le_bytes([buf[8], buf[9]]), 1080);
        assert_eq!(&buf[10..], &nal_data);
    }

    #[test]
    fn test_video_frame_binary_header_delta() {
        let mut buf = Vec::with_capacity(10);
        buf.push(0x01);
        buf.push(0x00); // P-frame
        buf.extend_from_slice(&33u32.to_le_bytes());
        buf.extend_from_slice(&1280u16.to_le_bytes());
        buf.extend_from_slice(&720u16.to_le_bytes());

        assert_eq!(buf[0], 0x01);
        assert_eq!(buf[1], 0x00);
        assert_eq!(u16::from_le_bytes([buf[6], buf[7]]), 1280);
        assert_eq!(u16::from_le_bytes([buf[8], buf[9]]), 720);
    }

    #[test]
    fn test_video_frame_discriminated_from_png() {
        // PNG region header: first 2 bytes are x position as u16 LE
        // Video frame header: first byte is 0x01 marker
        // They overlap when x=0x0001 (1 pixel offset), but the second byte
        // of a PNG header is 0x00 (high byte of x) while video has flags.
        // The discrimination relies on byte 0 == 0x01 + video_mode flag.
        let video_buf: [u8; 10] = [0x01, 0x01, 0, 0, 0, 0, 0x80, 0x07, 0x38, 0x04];
        assert_eq!(video_buf[0], 0x01);
        let is_video = video_buf[0] == 0x01;
        assert!(is_video);

        // PNG region at x=256, y=128 -> first bytes: 0x00, 0x01, 0x80, 0x00
        let png_x: u16 = 256;
        let png_buf = png_x.to_le_bytes();
        assert_eq!(png_buf[0], 0x00); // low byte
        assert_ne!(png_buf[0], 0x01);
    }

    #[test]
    fn test_ssh_terminal_disconnect_updates_recording_path() {
        let source = include_str!("websocket.rs");
        let terminal_fn_start = source
            .find("fn handle_terminal_socket")
            .expect("handle_terminal_socket must exist");
        let terminal_fn_source = &source[terminal_fn_start..];
        assert!(
            terminal_fn_source.contains("recording_path"),
            "handle_terminal_socket must update recording_path on disconnect"
        );
        assert!(
            terminal_fn_source.contains("is_recorded.eq(true)"),
            "handle_terminal_socket must set is_recorded = true"
        );
        assert!(
            terminal_fn_source.contains("recording.ssh"),
            "handle_terminal_socket must check recording.ssh config"
        );
    }

    // ==================== Recording Broadcast Tests ====================

    #[test]
    fn test_ssh_broadcasts_recording_ready_on_success() {
        let source = include_str!("websocket.rs");
        let terminal_fn_start = source
            .find("fn handle_terminal_socket")
            .expect("handle_terminal_socket must exist");
        let rdp_fn_start = source
            .find("fn handle_rdp_socket")
            .expect("handle_rdp_socket must exist");
        let terminal_body = &source[terminal_fn_start..rdp_fn_start];
        assert!(
            terminal_body.contains("recording_ready"),
            "handle_terminal_socket must broadcast recording_ready after saving"
        );
        assert!(
            terminal_body.contains("WsChannel::Notifications"),
            "handle_terminal_socket must broadcast on Notifications channel"
        );
        assert!(
            terminal_body.contains("WsMessage::signal("),
            "handle_terminal_socket must send an escaped WsMessage::signal"
        );
    }

    #[test]
    fn test_rdp_broadcasts_recording_ready_on_success() {
        let source = include_str!("websocket.rs");
        let rdp_fn_start = source
            .find("fn handle_rdp_socket")
            .expect("handle_rdp_socket must exist");
        let rdp_body = &source[rdp_fn_start..];
        let tests_start = rdp_body.find("#[cfg(test)]").unwrap_or(rdp_body.len());
        let rdp_fn_body = &rdp_body[..tests_start];
        assert!(
            rdp_fn_body.contains("recording_ready"),
            "handle_rdp_socket must broadcast recording_ready after saving"
        );
        assert!(
            rdp_fn_body.contains("WsChannel::Notifications"),
            "handle_rdp_socket must broadcast on Notifications channel"
        );
        assert!(
            rdp_fn_body.contains("WsMessage::signal("),
            "handle_rdp_socket must send an escaped WsMessage::signal"
        );
    }

    #[test]
    fn test_ssh_recording_broadcast_inside_success_branch() {
        let source = include_str!("websocket.rs");
        let terminal_fn_start = source
            .find("fn handle_terminal_socket")
            .expect("handle_terminal_socket must exist");
        let rdp_fn_start = source
            .find("fn handle_rdp_socket")
            .expect("handle_rdp_socket must exist");
        let terminal_body = &source[terminal_fn_start..rdp_fn_start];

        let success_marker = "SSH session recording metadata saved";
        let success_pos = terminal_body
            .find(success_marker)
            .expect("success log must exist in handle_terminal_socket");
        let broadcast_pos = terminal_body
            .find("recording_ready")
            .expect("recording_ready broadcast must exist");
        assert!(
            broadcast_pos > success_pos,
            "recording_ready broadcast must come after success log"
        );
    }

    #[test]
    fn test_rdp_recording_broadcast_inside_success_branch() {
        let source = include_str!("websocket.rs");
        let rdp_fn_start = source
            .find("fn handle_rdp_socket")
            .expect("handle_rdp_socket must exist");
        let rdp_body = &source[rdp_fn_start..];

        let success_marker = "RDP session recording metadata saved";
        let success_pos = rdp_body
            .find(success_marker)
            .expect("success log must exist in handle_rdp_socket");
        let broadcast_pos = rdp_body
            .find("recording_ready")
            .expect("recording_ready broadcast must exist");
        assert!(
            broadcast_pos > success_pos,
            "recording_ready broadcast must come after success log"
        );
    }

    #[test]
    fn test_recording_broadcast_message_format() {
        let source = include_str!("websocket.rs");
        let occurrences: Vec<_> = source.match_indices("recording_ready").collect();
        assert!(
            occurrences.len() >= 2,
            "recording_ready must appear at least twice (SSH + RDP), found {}",
            occurrences.len()
        );
    }

    #[test]
    fn test_rdp_disconnect_updates_recording_metadata() {
        let source = include_str!("websocket.rs");
        let rdp_fn_start = source
            .find("fn handle_rdp_socket")
            .expect("handle_rdp_socket must exist");
        let rdp_body = &source[rdp_fn_start..];
        assert!(
            rdp_body.contains("recording_path"),
            "handle_rdp_socket must update recording_path on disconnect"
        );
        assert!(
            rdp_body.contains("is_recorded.eq(true)"),
            "handle_rdp_socket must set is_recorded = true"
        );
    }

    /// Dropping the mpsc::Sender must cause the Receiver to return None,
    /// which is how `unsubscribe_session` breaks the WebSocket loop.
    #[tokio::test]
    async fn test_mpsc_sender_drop_closes_receiver() {
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(16);

        tx.send(b"hello".to_vec()).await.unwrap();
        let msg = rx.recv().await;
        assert!(msg.is_some(), "Should receive the message before drop");

        drop(tx);

        let after_drop = rx.recv().await;
        assert!(
            after_drop.is_none(),
            "recv() must return None after all senders are dropped -- \
             this is the mechanism that breaks the WebSocket loop on session termination"
        );
    }

    /// Dropping sender inside a HashMap (same as unsubscribe_session) closes receiver
    /// even when a select! loop is reading it -- simulates the real terminate flow.
    #[tokio::test]
    async fn test_hashmap_remove_sender_closes_receiver_in_select() {
        use std::collections::HashMap;
        use tokio::sync::Mutex;

        let map: Arc<Mutex<HashMap<String, tokio::sync::mpsc::Sender<Vec<u8>>>>> =
            Arc::new(Mutex::new(HashMap::new()));

        let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(16);
        map.lock().await.insert("session-1".to_string(), tx);

        let map_clone = Arc::clone(&map);
        let reader = tokio::spawn(async move {
            let mut ping = tokio::time::interval(Duration::from_millis(500));
            loop {
                tokio::select! {
                    data = rx.recv() => {
                        match data {
                            Some(_) => {}
                            None => return "closed",
                        }
                    }
                    _ = ping.tick() => {}
                }
            }
        });

        // Simulate unsubscribe_session (remove sender from map -> drop -> channel closes)
        map_clone.lock().await.remove("session-1");

        let result = tokio::time::timeout(Duration::from_secs(2), reader)
            .await
            .expect("reader must finish within 2s")
            .expect("reader must not panic");
        assert_eq!(
            result, "closed",
            "select! loop must break when sender is dropped via HashMap::remove"
        );
    }

    // ==================== verify_session_ownership Tests ====================

    #[test]
    fn test_verify_ownership_checks_session_status() {
        let source = include_str!("websocket.rs");
        let fn_start = source
            .find("fn verify_session_ownership")
            .expect("verify_session_ownership must exist");
        let fn_body = &source[fn_start..];
        let fn_end = fn_body
            .find("\n/// ")
            .or_else(|| fn_body.find("\npub async fn "))
            .unwrap_or(fn_body.len());
        let fn_body = &fn_body[..fn_end];

        assert!(
            fn_body.contains("terminated"),
            "verify_session_ownership must reject terminated sessions"
        );
        assert!(
            fn_body.contains("expired"),
            "verify_session_ownership must reject expired sessions"
        );
        assert!(
            fn_body.contains("GONE") || fn_body.contains("410"),
            "verify_session_ownership must return 410 GONE for dead sessions"
        );
    }

    // ==================== Status Overwrite Protection Tests ====================

    #[test]
    fn test_ssh_cleanup_does_not_overwrite_terminated() {
        let source = include_str!("websocket.rs");
        let fn_start = source
            .find("fn handle_terminal_socket")
            .expect("handle_terminal_socket must exist");
        let fn_body = &source[fn_start..];
        let cfg_test = fn_body.find("#[cfg(test)]").unwrap_or(fn_body.len());
        let fn_body = &fn_body[..cfg_test];

        assert!(
            fn_body.contains("eq_any") && fn_body.contains(r#""active""#),
            "SSH cleanup must use eq_any filter to avoid overwriting terminal statuses"
        );
    }

    #[test]
    fn test_rdp_cleanup_does_not_overwrite_terminated() {
        let source = include_str!("websocket.rs");
        let fn_start = source
            .find("fn handle_rdp_socket")
            .expect("handle_rdp_socket must exist");
        let fn_body = &source[fn_start..];
        let cfg_test = fn_body.find("#[cfg(test)]").unwrap_or(fn_body.len());
        let fn_body = &fn_body[..cfg_test];

        assert!(
            fn_body.contains("eq_any") && fn_body.contains(r#""active""#),
            "RDP cleanup must use eq_any filter to avoid overwriting terminal statuses"
        );
    }

    // ==================== Close Frame Tests ====================

    #[test]
    fn test_ssh_sends_close_1000_on_channel_close() {
        let source = include_str!("websocket.rs");
        let fn_start = source
            .find("fn handle_terminal_socket")
            .expect("handle_terminal_socket must exist");
        let fn_body = &source[fn_start..];
        let cfg_test = fn_body.find("#[cfg(test)]").unwrap_or(fn_body.len());
        let fn_body = &fn_body[..cfg_test];

        assert!(
            fn_body.contains("CloseFrame") && fn_body.contains("code: 1000"),
            "SSH handler must send Close(1000) when data channel closes"
        );
    }

    #[test]
    fn test_rdp_sends_close_1000_on_channel_close() {
        let source = include_str!("websocket.rs");
        let fn_start = source
            .find("fn handle_rdp_socket")
            .expect("handle_rdp_socket must exist");
        let fn_body = &source[fn_start..];
        let cfg_test = fn_body.find("#[cfg(test)]").unwrap_or(fn_body.len());
        let fn_body = &fn_body[..cfg_test];

        assert!(
            fn_body.contains("CloseFrame") && fn_body.contains("code: 1000"),
            "RDP handler must send Close(1000) when display channel closes"
        );
    }

    // ==================== Session List WebSocket Tests ====================

    #[test]
    fn test_session_list_ws_handler_exists() {
        let source = include_str!("websocket.rs");
        assert!(
            source.contains("pub async fn session_list_ws"),
            "session_list_ws handler must exist"
        );
    }

    #[test]
    fn test_session_list_ws_subscribes_to_sessions_list_channel() {
        let source = include_str!("websocket.rs");
        let fn_start = source
            .find("fn handle_session_list_socket")
            .expect("handle_session_list_socket must exist");
        let fn_body = &source[fn_start..];
        let cfg_test = fn_body.find("#[cfg(test)]").unwrap_or(fn_body.len());
        let fn_body = &fn_body[..cfg_test];

        assert!(
            fn_body.contains("WsChannel::SessionsList"),
            "session_list handler must subscribe to SessionsList channel"
        );
    }

    #[test]
    fn test_session_list_ws_sends_initial_data() {
        let source = include_str!("websocket.rs");
        let fn_start = source
            .find("fn handle_session_list_socket")
            .expect("handle_session_list_socket must exist");
        let fn_body = &source[fn_start..];
        let cfg_test = fn_body.find("#[cfg(test)]").unwrap_or(fn_body.len());
        let fn_body = &fn_body[..cfg_test];

        assert!(
            fn_body.contains("send_initial_session_list_data"),
            "session_list handler must send initial data on connect"
        );
    }

    #[test]
    fn test_fetch_session_list_data_exists() {
        let source = include_str!("websocket.rs");
        assert!(
            source.contains("fn fetch_session_list_data"),
            "fetch_session_list_data function must exist"
        );
    }

    #[test]
    fn test_session_list_content_widget_target_id() {
        let source = include_str!("websocket.rs");
        assert!(
            source.contains("ws-session-list-content"),
            "session list WS must target ws-session-list-content div"
        );
    }

    // ==================== Active Sessions List Structural Tests ====================

    #[test]
    fn test_fetch_active_sessions_list_uses_join() {
        let source = include_str!("websocket.rs");
        let fn_start = source
            .find("fn fetch_active_sessions_list")
            .expect("fetch_active_sessions_list must exist");
        let fn_body = &source[fn_start..];
        let cfg_test = fn_body.find("#[cfg(test)]").unwrap_or(fn_body.len());
        let fn_body = &fn_body[..cfg_test];

        assert!(
            fn_body.contains("inner_join(schema_assets::table)"),
            "fetch_active_sessions_list must join assets table"
        );
        assert!(
            fn_body.contains("inner_join(users::table"),
            "fetch_active_sessions_list must join users table"
        );
    }

    #[test]
    fn test_fetch_active_sessions_list_no_mock_data() {
        let source = include_str!("websocket.rs");
        let fn_start = source
            .find("fn fetch_active_sessions_list")
            .expect("fetch_active_sessions_list must exist");
        let fn_body = &source[fn_start..];
        let cfg_test = fn_body.find("#[cfg(test)]").unwrap_or(fn_body.len());
        let fn_body = &fn_body[..cfg_test];

        assert!(
            !fn_body.contains("format!(\"User"),
            "fetch_active_sessions_list must not use mock User placeholders"
        );
        assert!(
            !fn_body.contains("format!(\"Asset"),
            "fetch_active_sessions_list must not use mock Asset placeholders"
        );
    }

    #[test]
    fn test_fetch_active_sessions_list_filters_connected_at() {
        let source = include_str!("websocket.rs");
        let fn_start = source
            .find("fn fetch_active_sessions_list")
            .expect("fetch_active_sessions_list must exist");
        let fn_body = &source[fn_start..];
        let cfg_test = fn_body.find("#[cfg(test)]").unwrap_or(fn_body.len());
        let fn_body = &fn_body[..cfg_test];

        assert!(
            fn_body.contains("connected_at.is_not_null()"),
            "fetch_active_sessions_list must filter on connected_at IS NOT NULL"
        );
    }

    #[test]
    fn test_fetch_active_sessions_list_orders_by_connected_at() {
        let source = include_str!("websocket.rs");
        let fn_start = source
            .find("fn fetch_active_sessions_list")
            .expect("fetch_active_sessions_list must exist");
        let fn_body = &source[fn_start..];
        let fn_end = fn_body[1..]
            .find("\npub")
            .or_else(|| fn_body[1..].find("\nasync fn "))
            .or_else(|| fn_body[1..].find("\n/// "))
            .unwrap_or(fn_body.len());
        let fn_body = &fn_body[..fn_end];

        assert!(
            fn_body.contains("connected_at.desc()"),
            "fetch_active_sessions_list must order by connected_at desc"
        );
        assert!(
            !fn_body.contains("created_at.desc()"),
            "fetch_active_sessions_list must not order by created_at"
        );
    }

    #[test]
    fn test_fetch_active_sessions_list_selects_id() {
        let source = include_str!("websocket.rs");
        let fn_start = source
            .find("fn fetch_active_sessions_list")
            .expect("fetch_active_sessions_list must exist");
        let fn_body = &source[fn_start..];
        let cfg_test = fn_body.find("#[cfg(test)]").unwrap_or(fn_body.len());
        let fn_body = &fn_body[..cfg_test];

        assert!(
            fn_body.contains("proxy_sessions::id"),
            "fetch_active_sessions_list must select proxy_sessions::id"
        );
    }

    // ==================== Unconditional Disconnect Tests ====================

    #[test]
    fn test_ssh_always_marks_disconnected() {
        let source = include_str!("websocket.rs");
        let fn_start = source
            .find("fn handle_terminal_socket")
            .expect("handle_terminal_socket must exist");
        let fn_body = &source[fn_start..];
        let cfg_test = fn_body.find("#[cfg(test)]").unwrap_or(fn_body.len());
        let fn_body = &fn_body[..cfg_test];

        let has_else_branch =
            fn_body.contains("} else {") && fn_body.contains("status.eq(\"disconnected\")");
        assert!(
            has_else_branch,
            "SSH handler must always mark session as disconnected, even when recording is disabled"
        );
    }

    #[test]
    fn test_rdp_always_marks_disconnected() {
        let source = include_str!("websocket.rs");
        let fn_start = source
            .find("fn handle_rdp_socket")
            .expect("handle_rdp_socket must exist");
        let fn_body = &source[fn_start..];
        let cfg_test = fn_body.find("#[cfg(test)]").unwrap_or(fn_body.len());
        let fn_body = &fn_body[..cfg_test];

        let has_else_branch =
            fn_body.contains("} else {") && fn_body.contains("status.eq(\"disconnected\")");
        assert!(
            has_else_branch,
            "RDP handler must always mark session as disconnected, even when recording is disabled"
        );
    }

    // ==================== WebSocket MFA Enforcement Tests ====================
    //
    // These tests guard the three layers of WebSocket MFA enforcement.
    // A regression in any of them would let a pre-MFA token open a
    // WebSocket connection (the historical Finding #3 bypass).

    /// Source-level guard: every public WebSocket handler in this file MUST
    /// take `WsAuthUser` (not `AuthUser`). The list is derived from the
    /// `pub async fn ..._ws(` pattern, so adding a new handler automatically
    /// puts it under guard.
    #[test]
    fn test_no_ws_handler_uses_raw_auth_user() {
        let source = include_str!("websocket.rs");
        // Strip the test module so we only inspect production handlers.
        let prod = source
            .find("#[cfg(test)]")
            .map(|i| &source[..i])
            .unwrap_or(source);

        // Extract a balanced parenthesised slice starting at byte index
        // `start` of `s` (which must point at '('). Returns the slice
        // including both the opening and the matching closing paren.
        fn balanced_parens(s: &str, start: usize) -> &str {
            let bytes = s.as_bytes();
            assert_eq!(bytes[start], b'(');
            let mut depth = 0i32;
            for (i, &b) in bytes[start..].iter().enumerate() {
                match b {
                    b'(' => depth += 1,
                    b')' => {
                        depth -= 1;
                        if depth == 0 {
                            return &s[start..start + i + 1];
                        }
                    }
                    _ => {}
                }
            }
            panic!("unbalanced parentheses starting at byte {}", start);
        }

        let handler_pattern = "pub async fn ";
        let mut offset = 0;
        let mut handler_count = 0;
        while let Some(pos) = prod[offset..].find(handler_pattern) {
            let abs = offset + pos;
            let after = &prod[abs..];
            let paren_open_rel = after.find('(').expect("function header must contain '('");
            let header_name = &after[handler_pattern.len()..paren_open_rel];
            // Advance past this match for the next loop iteration.
            offset = abs + paren_open_rel + 1;

            // Only enforce on `_ws` handlers (not middlewares like
            // ws_session_guard or helpers like ws_connection_limit).
            if !header_name.ends_with("_ws") {
                continue;
            }

            let signature = balanced_parens(after, paren_open_rel);

            // Hop-2 `GET /mcp/tunnel` has no browser session. The `vbw_`
            // ticket travels inside the inner TLS records, and the stdio
            // shim cannot present a cookie. Putting `WsAuthUser` here
            // would reject that client.
            if header_name == "mcp_tunnel_ws" {
                assert!(
                    !signature.contains(": AuthUser") && !signature.contains(": WsAuthUser"),
                    "mcp_tunnel_ws stays unauthenticated at the HTTP layer. Signature was:\n{}",
                    signature
                );
                handler_count += 1;
                continue;
            }

            assert!(
                !signature.contains(": AuthUser"),
                "WebSocket handler `{}` must not accept raw `AuthUser` -- use `WsAuthUser` so \
                 pre-MFA tokens are rejected at the extractor boundary. Signature was:\n{}",
                header_name,
                signature
            );
            assert!(
                signature.contains(": WsAuthUser"),
                "WebSocket handler `{}` must accept `WsAuthUser`. Signature was:\n{}",
                header_name,
                signature
            );
            handler_count += 1;
        }

        // Sanity check: we expect at least the historical 7 handlers
        // (dashboard, session, notifications, active_sessions, session_list,
        // terminal, rdp). If this drops below 7 it likely means the
        // signature pattern changed and the test is no longer scanning.
        assert!(
            handler_count >= 7,
            "expected at least 7 _ws handlers under guard, found {}",
            handler_count
        );
    }

    /// `ws_connection_limit` middleware MUST reject pre-MFA tokens (layer 1).
    /// This test inspects the source so we don't accidentally drop the check.
    #[test]
    fn test_ws_connection_limit_rejects_pre_mfa() {
        let source = include_str!("websocket.rs");
        let fn_start = source
            .find("pub async fn ws_connection_limit")
            .expect("ws_connection_limit must exist");
        // Stop at the next pub item or the test module.
        let after = &source[fn_start..];
        let next_item = after[20..]
            .find("\npub ")
            .map(|o| 20 + o)
            .unwrap_or(after.len());
        let cfg_test = after.find("#[cfg(test)]").unwrap_or(after.len());
        let end = next_item.min(cfg_test);
        let fn_body = &after[..end];

        assert!(
            fn_body.contains("mfa_verified"),
            "ws_connection_limit MUST check `mfa_verified` to reject pre-MFA tokens"
        );
        assert!(
            fn_body.contains("FORBIDDEN"),
            "ws_connection_limit MUST return 403 FORBIDDEN for pre-MFA tokens \
             (no redirect: WS clients cannot follow HTML redirects)"
        );
    }

    /// `ws_session_guard` middleware MUST reject pre-MFA tokens (layer 2).
    #[test]
    fn test_ws_session_guard_rejects_pre_mfa() {
        let source = include_str!("websocket.rs");
        let fn_start = source
            .find("pub async fn ws_session_guard")
            .expect("ws_session_guard must exist");
        let after = &source[fn_start..];
        let next_item = after[20..]
            .find("\npub ")
            .map(|o| 20 + o)
            .unwrap_or(after.len());
        let cfg_test = after.find("#[cfg(test)]").unwrap_or(after.len());
        let end = next_item.min(cfg_test);
        let fn_body = &after[..end];

        assert!(
            fn_body.contains("mfa_verified"),
            "ws_session_guard MUST check `mfa_verified` (defence in depth: layer 2)"
        );
        assert!(
            fn_body.contains("FORBIDDEN"),
            "ws_session_guard MUST return 403 FORBIDDEN for pre-MFA tokens"
        );
    }
}
