//! Live view of a session in progress: the pages.
//!
//! - `GET /sessions/{uuid}/live`: asks the operator why they want to
//!   watch.
//! - `POST /sessions/{uuid}/live/start`: checks the request, reserves a
//!   place and answers with the viewer page carrying a single-use
//!   ticket. The reason travels in the request body and stays on the
//!   server; neither it nor the ticket ever appears in a URL.
//!
//! The viewer then opens `GET /ws/sessions/{uuid}/live`
//! ([`crate::handlers::websocket::live_observation_ws`]), which redeems
//! the ticket and re-checks everything.
//!
//! Every denial that would tell an unauthorized caller whether a
//! session exists is the same 404.

use super::*;
use crate::middleware::auth::AuthSessionId;
use crate::middleware::client_addr::ClientAddr;
use crate::services::live_observation::journal::{self, Observer, Target};
use crate::services::live_observation::reason::{
    REASON_MAX_CHARS, REASON_MIN_CHARS, validate_reason,
};
use crate::services::live_observation::{TicketRequest, target};
use crate::services::session_access::{self, SessionAccessOutcome};
use crate::templates::sessions::session_live::{LiveView, SessionLiveTemplate};
use shared::messages::SessionAccessIntent;

/// Where an operator lands when a live view cannot be offered.
const ACTIVE_SESSIONS: &str = "/sessions/active";

fn not_found() -> Response {
    AppError::NotFound("Session not found".to_string()).into_response()
}

/// Gates shared by both pages, once the handler has checked the
/// operator's rights: feature switch, the session-access seam (which
/// requires the same rights again for the `Observe` intent), then the
/// description of the session.
///
/// `Err` is the response to send.
async fn authorize(
    state: &AppState,
    auth_user: &AuthUser,
    perms: &crate::auth::PermissionContext,
    session_id: &str,
    flash: crate::middleware::flash::Flash,
) -> Result<(::uuid::Uuid, Target, crate::middleware::flash::Flash), Response> {
    // Off: the feature does not exist. Same answer as an unknown session.
    if !state.live_observation.enabled() {
        return Err(not_found());
    }
    let Ok(session) = ::uuid::Uuid::parse_str(session_id) else {
        return Err(not_found());
    };

    match session_access::verify(
        state,
        session_id,
        auth_user,
        perms,
        SessionAccessIntent::Observe,
    )
    .await
    {
        SessionAccessOutcome::Allowed => {}
        SessionAccessOutcome::DeniedGone => {
            return Err(flash_redirect(
                flash.error("This session is no longer active."),
                ACTIVE_SESSIONS,
            ));
        }
        SessionAccessOutcome::Denied404 => {
            tracing::warn!(
                session_id = %session_id,
                user = %auth_user.username,
                "live view denied (collapsed to 404)"
            );
            return Err(not_found());
        }
    }

    // Read only now that the seam allowed it.
    match target::load(state, session).await {
        Ok(Some(target)) => Ok((session, target, flash)),
        Ok(None) => Err(not_found()),
        Err(_) => Err(flash_redirect(
            flash.error("Database error. Please try again."),
            ACTIVE_SESSIONS,
        )),
    }
}

#[allow(clippy::too_many_arguments)]
async fn render(
    state: &AppState,
    auth_user: &WebAuthUser,
    browser_tz: BrowserTz,
    incoming_flash: &IncomingFlash,
    target: &Target,
    can_terminate: bool,
    ticket: Option<String>,
) -> Result<String, askama::Error> {
    let user = Some(user_context_from_auth(auth_user));
    let base = BaseTemplate::new(
        format!("Live View - {}", target.asset_name),
        user,
        browser_tz.0,
    )
    .with_current_path(ACTIVE_SESSIONS)
    .with_messages(flash_messages_for_template(incoming_flash));
    let (title, user_ctx, vauban, messages, language_code, sidebar_content, header_user) =
        apply_sidebar_rbac(state, auth_user, base)
            .await
            .into_fields();

    SessionLiveTemplate {
        title,
        user: user_ctx,
        vauban,
        messages,
        language_code,
        sidebar_content,
        header_user,
        live: LiveView {
            session_uuid: target.session.to_string(),
            owner_username: target.owner_username.clone(),
            asset_name: target.asset_name.clone(),
            asset_hostname: target.asset_hostname.clone(),
            session_type: target.protocol.as_str().to_owned(),
            connected_at: crate::utils::format_local_with_seconds_opt(
                target.connected_at,
                browser_tz.0,
                "N/A",
            ),
            elapsed_seconds: target.connected_at.map_or(0, |since| {
                chrono::Utc::now()
                    .signed_duration_since(since)
                    .num_seconds()
                    .max(0)
            }),
            can_terminate,
            ticket,
            reason_min_chars: REASON_MIN_CHARS,
            reason_max_chars: REASON_MAX_CHARS,
        },
    }
    .render()
}

/// Live view page: asks for the reason.
///
/// GET /sessions/{uuid}/live
pub async fn session_live_page(
    State(state): State<AppState>,
    incoming_flash: IncomingFlash,
    auth_user: WebAuthUser,
    perms: crate::auth::PermissionContext,
    browser_tz: BrowserTz,
    axum::extract::Path(session_id): axum::extract::Path<String>,
) -> Response {
    // Inner Casbin gate; the route layer is the outer one.
    if !(perms.admin_view && perms.sessions_observe) {
        return not_found();
    }

    let (_, target, flash) = match authorize(
        &state,
        &auth_user.0,
        &perms,
        &session_id,
        incoming_flash.flash(),
    )
    .await
    {
        Ok(allowed) => allowed,
        Err(response) => return response,
    };

    match render(
        &state,
        &auth_user,
        browser_tz,
        &incoming_flash,
        &target,
        perms.sessions_write,
        None,
    )
    .await
    {
        Ok(html) => Html(html).into_response(),
        Err(e) => {
            tracing::error!("Failed to render the live view page: {}", e);
            flash_redirect(flash.error("Failed to render page"), ACTIVE_SESSIONS)
        }
    }
}

/// Form of the live view page.
#[derive(Debug, serde::Deserialize)]
pub struct LiveStartForm {
    pub csrf_token: String,
    #[serde(default)]
    pub reason: String,
}

/// Start a live view: check, reserve, hand the viewer its ticket.
///
/// POST /sessions/{uuid}/live/start
#[allow(clippy::too_many_arguments)]
pub async fn session_live_start(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    incoming_flash: IncomingFlash,
    auth_user: WebAuthUser,
    auth_session: AuthSessionId,
    perms: crate::auth::PermissionContext,
    browser_tz: BrowserTz,
    client_addr: ClientAddr,
    jar: CookieJar,
    axum::extract::Path(session_id): axum::extract::Path<String>,
    Form(form): Form<LiveStartForm>,
) -> Response {
    let secret = state.config.secret_key.expose_secret().as_bytes();
    let csrf_cookie = jar.get(crate::middleware::csrf::CSRF_COOKIE_NAME);
    if !crate::middleware::csrf::validate_double_submit(
        secret,
        csrf_cookie.map(|c| c.value()),
        &form.csrf_token,
    ) {
        return (axum::http::StatusCode::BAD_REQUEST, "Invalid CSRF token").into_response();
    }

    // Inner Casbin gate; the route layer is the outer one.
    if !(perms.admin_view && perms.sessions_observe) {
        return not_found();
    }

    let (session, target, flash) = match authorize(
        &state,
        &auth_user.0,
        &perms,
        &session_id,
        incoming_flash.flash(),
    )
    .await
    {
        Ok(allowed) => allowed,
        Err(response) => return response,
    };
    let form_page = format!("/sessions/{session}/live");

    let reason = match validate_reason(&form.reason) {
        Ok(reason) => reason,
        Err(e) => return flash_redirect(flash.error(e.message()), &form_page),
    };
    let Ok(operator) = ::uuid::Uuid::parse_str(&auth_user.uuid) else {
        return not_found();
    };

    let issued = state.live_observation.issue_ticket(TicketRequest {
        session,
        operator,
        auth_session: auth_session.0,
        reason: reason.clone(),
    });
    let ticket = match issued {
        Ok(ticket) => ticket,
        Err(cause) => {
            let trusted = state.config.security.parsed_trusted_proxies();
            let source_ip =
                crate::middleware::resolve_client_ip(&headers, client_addr.addr().ip(), &trusted);
            let observer = Observer {
                observation_id: ::uuid::Uuid::new_v4(),
                operator,
                operator_username: auth_user.username.clone(),
                source_ip: Some(source_ip),
                reason,
            };
            journal::write_denied(
                &state,
                operator,
                session,
                journal::denied(&observer, session, Some(&target), cause),
            );
            tracing::warn!(
                session_id = %session,
                user = %auth_user.username,
                cause = cause.as_str(),
                "live view refused"
            );
            return flash_redirect(flash.error(cause.message()), &form_page);
        }
    };

    match render(
        &state,
        &auth_user,
        browser_tz,
        &incoming_flash,
        &target,
        perms.sessions_write,
        Some(ticket.token),
    )
    .await
    {
        // The page carries a secret that works once: no cache may keep it.
        Ok(html) => (
            [
                (axum::http::header::CACHE_CONTROL, "no-store"),
                (axum::http::header::PRAGMA, "no-cache"),
            ],
            Html(html),
        )
            .into_response(),
        Err(e) => {
            tracing::error!("Failed to render the live view page: {}", e);
            flash_redirect(flash.error("Failed to render page"), ACTIVE_SESSIONS)
        }
    }
}

#[cfg(test)]
mod tests {

    /// Body of a handler of this file.
    fn handler_body(name: &str) -> &'static str {
        let source = include_str!("live.rs");
        let production = source.split("\n#[cfg(test)]").next().unwrap_or("");
        let start = production
            .find(&format!("async fn {name}("))
            .unwrap_or(production.len());
        let rest = &production[start..];
        let end = rest.find("\n}\n").map_or(rest.len(), |i| i + 3);
        &rest[..end]
    }

    #[test]
    fn both_pages_check_the_rights_then_the_shared_gates() {
        for handler in ["session_live_page", "session_live_start"] {
            let body = handler_body(handler);
            let rights = body
                .find("perms.admin_view && perms.sessions_observe")
                .unwrap_or(usize::MAX);
            let gates = body.find("authorize(").unwrap_or(0);
            assert!(rights < gates, "{handler}: rights first, then authorize");
        }
    }

    #[test]
    fn gates_run_in_order_and_the_row_is_read_last() {
        let body = handler_body("authorize");
        let pos = |needle: &str| body.find(needle).unwrap_or(usize::MAX);
        let enabled = pos("live_observation.enabled()");
        let seam = pos("session_access::verify(");
        let read = pos("target::load(");
        assert!(enabled < seam && seam < read && read != usize::MAX);
        assert!(body.contains("SessionAccessIntent::Observe"));
    }

    #[test]
    fn start_checks_csrf_before_anything_else() {
        let body = handler_body("session_live_start");
        let csrf = body.find("validate_double_submit").unwrap_or(usize::MAX);
        let gates = body.find("authorize(").unwrap_or(0);
        let ticket = body.find("issue_ticket").unwrap_or(0);
        assert!(csrf < gates && gates < ticket);
    }

    #[test]
    fn ticket_page_is_never_cached() {
        let body = handler_body("session_live_start");
        assert!(body.contains("CACHE_CONTROL, \"no-store\""));
    }

    #[test]
    fn reason_and_ticket_never_travel_in_a_url() {
        let source = include_str!("live.rs");
        let production = source.split("\n#[cfg(test)]").next().unwrap_or("");
        assert!(!production.contains("?reason="));
        assert!(!production.contains("?ticket="));
        assert!(!production.contains("Query<"));
    }
}
