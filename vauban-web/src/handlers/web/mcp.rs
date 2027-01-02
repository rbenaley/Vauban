//! MCP asset connect — control plane.
//!
//! Opens a time-boxed MCP session: mints `vbw_`, persists `proxy_sessions`,
//! registers the session on `vauban-proxy-mcp` (HTTP bridge in local/dev),
//! and shows the operator the one-time bearer + gateway URL.

use super::*;
use crate::auth::permissions::PermissionContext;
use crate::error::AppError;
use crate::models::asset::{Asset, AssetType};
use crate::models::session::{NewProxySession, SessionType};
use crate::services::access_request::{
    APPROVAL_REQUIRED_MESSAGE, ApprovalGate, request_modal_response,
};
use crate::services::mcp_session::{
    MCP_PROTOCOL_VERSIONS, NotedGrant, RuleAsks, approval, clamp_ttl_capped,
    effective_tools_from_access, granted_by, insert_opening_visit, open_on_proxy,
    rule_cap_beside_grant, under_approval, visit_metadata,
};
use askama::Template;
use axum::http::HeaderMap;
use chrono::{Duration, Utc};
use serde::Deserialize;
use uuid::Uuid;

#[derive(Debug, Deserialize)]
pub struct ConnectMcpForm {
    pub csrf_token: String,
    pub justification: Option<String>,
    pub requested_duration_seconds: Option<i64>,
}

#[derive(Template)]
#[template(path = "assets/mcp_session.html")]
struct McpSessionTemplate {
    title: String,
    user: Option<UserContext>,
    vauban: crate::templates::base::VaubanConfig,
    messages: Vec<crate::templates::base::FlashMessage>,
    language_code: String,
    sidebar_content: Option<crate::templates::partials::sidebar_content::SidebarContentTemplate>,
    header_user: Option<UserContext>,
    session_id: String,
    url: String,
    bearer: String,
    expires_at: String,
    asset_name: String,
    mcp_protocol_versions: Vec<&'static str>,
    allowed_tools: Vec<String>,
}

/// HTMX error toast — same contract as `connect_ssh` / `connect_rdp`
/// (`200` + `HX-Trigger: showToast`). A non-2xx body is invisible when
/// the client uses `hx-swap="none"` (justification modal / asset list).
fn htmx_toast_error(message: &str) -> Response {
    let payload = serde_json::json!({
        "showToast": { "message": message, "type": "error" }
    });
    // HeaderValue is visible ASCII. serde_json leaves non-ASCII as UTF-8
    // (the empty-whitelist toast contains U+2229), which makes the whole
    // response fail with "failed to parse header value".
    let trigger_json = json_ascii_header(&payload.to_string());
    (
        axum::http::StatusCode::OK,
        [
            ("HX-Trigger", trigger_json),
            ("Content-Type", "text/html".to_string()),
        ],
        "",
    )
        .into_response()
}

/// Rewrite non-ASCII scalar values as JSON `\u` escapes so the result is
/// a legal `HX-Trigger` value. HTMX parses the header as JSON and restores
/// the original characters.
fn json_ascii_header(json: &str) -> String {
    let mut out = String::with_capacity(json.len());
    for ch in json.chars() {
        if ch.is_ascii() {
            out.push(ch);
        } else {
            let mut units = [0u16; 2];
            for unit in ch.encode_utf16(&mut units) {
                out.push_str(&format!("\\u{unit:04x}"));
            }
        }
    }
    out
}

fn fail_connect(
    is_htmx: bool,
    flash: crate::middleware::flash::Flash,
    msg: impl Into<String>,
) -> Response {
    let msg = msg.into();
    if is_htmx {
        return htmx_toast_error(&msg);
    }
    flash_redirect(flash.error(msg), "/assets")
}

/// Prefer the root cause for operator toasts (TCP refused, access deny),
/// not the `Internal server error:` Display wrapper.
fn operator_message(err: &AppError) -> String {
    match err {
        AppError::Internal(inner) => inner.to_string(),
        AppError::Validation(m)
        | AppError::Authorization(m)
        | AppError::NotFound(m)
        | AppError::Auth(m)
        | AppError::Conflict(m)
        | AppError::NotImplemented(m)
        | AppError::Config(m)
        | AppError::Ipc(m) => m.clone(),
        // An open given up says so; any other wait names its cause.
        AppError::Unavailable { sentence, .. }
            if *sentence == shared::mcp_policy::OPEN_TOO_SLOW =>
        {
            (*sentence).to_string()
        }
        AppError::Unavailable { cause, .. } => cause.clone(),
        other => other.to_string(),
    }
}

/// Every response that shows or carries a `vbw_` ticket is sent with this
/// `Cache-Control`: no browser or proxy may keep the ticket.
pub const TICKET_CACHE_CONTROL: &str = "no-store";

/// POST `/assets/{uuid}/connect-mcp`
#[allow(clippy::too_many_arguments)] // axum extractors, not a data clump
pub async fn connect_mcp(
    State(state): State<AppState>,
    auth_user: WebAuthUser,
    perms: PermissionContext,
    browser_tz: BrowserTz,
    flash: IncomingFlash,
    headers: HeaderMap,
    jar: CookieJar,
    client_addr: crate::middleware::ClientAddr,
    axum::extract::Path(asset_uuid): axum::extract::Path<Uuid>,
    Form(form): Form<ConnectMcpForm>,
) -> Response {
    let is_htmx = headers.get("HX-Request").is_some();
    let flash = flash.flash();

    let csrf_cookie = jar.get(crate::middleware::csrf::CSRF_COOKIE_NAME);
    if !crate::middleware::csrf::validate_double_submit(
        state.config.secret_key.expose_secret().as_bytes(),
        csrf_cookie.map(|c| c.value()),
        &form.csrf_token,
    ) {
        return fail_connect(is_htmx, flash, "Invalid CSRF token");
    }

    if !perms.assets_connect_mcp {
        return fail_connect(
            is_htmx,
            flash,
            "You do not have permission to open MCP sessions",
        );
    }

    // Always required for MCP (agents); length matches SSH/RDP SEC-03
    // modal (min 10 / max 1000), independent of require_justification flag.
    let justification = form.justification.unwrap_or_default();
    if !crate::handlers::api::mcp_sessions::mcp_justification_accepted(&justification) {
        return fail_connect(
            is_htmx,
            flash,
            "Justification is required for MCP sessions (10..1000 characters)",
        );
    }
    let justification = justification.trim().to_string();

    let mut conn = match state.db_pool.get().await {
        Ok(c) => c,
        Err(e) => {
            tracing::error!(error = %e, "DB pool for connect_mcp");
            return fail_connect(is_htmx, flash, "Database unavailable");
        }
    };

    let asset: Asset = match crate::schema::assets::table
        .filter(crate::schema::assets::uuid.eq(asset_uuid))
        .filter(crate::schema::assets::is_deleted.eq(false))
        .first(&mut conn)
        .await
    {
        Ok(a) => a,
        Err(diesel::result::Error::NotFound) => {
            return fail_connect(is_htmx, flash, "Asset not found");
        }
        Err(e) => {
            tracing::error!(error = %e, "asset for connect_mcp");
            return fail_connect(is_htmx, flash, "Database unavailable");
        }
    };

    if asset.asset_type != AssetType::Mcp {
        return fail_connect(
            is_htmx,
            flash,
            format!("Asset type '{}' is not MCP", asset.asset_type),
        );
    }

    let user_uuid = match Uuid::parse_str(&auth_user.uuid) {
        Ok(u) => u,
        Err(_) => return fail_connect(is_htmx, flash, "Invalid user"),
    };
    let (user_id, is_active): (i32, bool) = match crate::schema::users::table
        .filter(crate::schema::users::uuid.eq(user_uuid))
        .select((crate::schema::users::id, crate::schema::users::is_active))
        .first(&mut conn)
        .await
    {
        Ok(row) => row,
        Err(diesel::result::Error::NotFound) => {
            return fail_connect(is_htmx, flash, "User not found");
        }
        Err(e) => {
            tracing::error!(error = %e, "user for connect_mcp");
            return fail_connect(is_htmx, flash, "Database unavailable");
        }
    };
    if !is_active {
        return fail_connect(is_htmx, flash, "Account deactivated");
    }

    let access_result =
        match crate::services::access::can_open_mcp(&state.access_client, conn, user_id, asset.id)
            .await
        {
            Ok(r) if r.allowed => r,
            Ok(_) => {
                return fail_connect(
                    is_htmx,
                    flash,
                    "No access rule grants you MCP access to this asset",
                );
            }
            Err(e) => {
                tracing::error!(error = %e, "access check failed for MCP");
                return fail_connect(is_htmx, flash, "Access check failed");
            }
        };
    if access_result.require_mfa && !auth_user.mfa_verified {
        return fail_connect(is_htmx, flash, "MFA verification required for this asset");
    }

    let mut conn = match state.db_pool.get().await {
        Ok(c) => c,
        Err(e) => {
            tracing::error!(error = %e, "DB pool for the approval of connect_mcp");
            return fail_connect(is_htmx, flash, "Database unavailable");
        }
    };
    // "Require approval" on the rule: read before any row or token.
    let gate = match approval(&mut conn, user_id, asset.id, access_result.require_approval).await {
        Ok(gate) => gate,
        Err(e) => {
            tracing::error!(error = %e, "connect_mcp: approval not read");
            return fail_connect(
                is_htmx,
                flash,
                crate::services::access_request::APPROVAL_UNREAD,
            );
        }
    };
    if gate == ApprovalGate::RequestNeeded {
        tracing::info!(user = %auth_user.username, asset = %asset.name, "connect_mcp: approval required and no live approved request");
        return if is_htmx {
            request_modal_response(
                &asset.uuid.to_string(),
                &asset.asset_type.to_string(),
                access_result.require_mfa,
            )
        } else {
            fail_connect(is_htmx, flash, APPROVAL_REQUIRED_MESSAGE)
        };
    }
    let granted_by = granted_by(&gate);
    let grant = NotedGrant::of(&gate);
    let rule_cap = rule_cap_beside_grant(&gate, access_result.max_session_duration);
    let (duration_cap, justification) =
        under_approval(gate, access_result.max_session_duration, justification);

    let ttl = clamp_ttl_capped(
        form.requested_duration_seconds,
        duration_cap,
        Some(state.config.mcp.session_ttl_clamped()),
    );
    let expires_at = Utc::now() + Duration::seconds(ttl);
    // No connection is held while vauban-access answers.
    drop(conn);
    let allowed_tools = match effective_tools_from_access(&state, &auth_user.uuid, &asset).await {
        Ok(t) => t,
        Err(e) => {
            tracing::error!(error = %e, "access ComputeMcpEffectiveTools failed");
            return fail_connect(is_htmx, flash, "Failed to resolve MCP tool whitelist");
        }
    };
    if allowed_tools.is_empty() {
        return fail_connect(
            is_htmx,
            flash,
            format!(
                "No MCP tools granted for asset '{}': access-rule allow-list ∩ this asset's approved catalogue is empty (Off tools are not granted)",
                asset.name
            ),
        );
    }
    // The page around the ticket, before the visit opens: nothing is waited
    // for after it, so a browser that leaves never leaves it open.
    let base = BaseTemplate::new(
        "MCP session".to_string(),
        Some(user_context_from_auth(&auth_user)),
        browser_tz.0,
    )
    .with_current_path("/assets");
    let (title, user, vauban, messages, language_code, sidebar_content, header_user) =
        apply_sidebar_rbac(&state, &auth_user, base)
            .await
            .into_fields();

    let mut conn = match state.db_pool.get().await {
        Ok(c) => c,
        Err(e) => {
            tracing::error!(error = %e, "DB pool for connect_mcp");
            return fail_connect(is_htmx, flash, "Database unavailable");
        }
    };

    // VAU-012: same caps as SSH, RDP, and IACS. After access is granted,
    // before the proxy_sessions INSERT, so a denial allocates no row.
    match crate::services::session_limits::enforce_session_creation(
        &state,
        &mut conn,
        user_id,
        asset.id,
        client_addr.addr().ip(),
    )
    .await
    {
        Ok(Ok(())) => {}
        Ok(Err(denied)) => {
            return crate::services::session_limits::connect_limit_response(
                &headers,
                &denied.message,
            );
        }
        Err(e) => {
            tracing::error!(error = %e, "Failed to evaluate session-creation limits");
            return fail_connect(is_htmx, flash, "Unable to start session");
        }
    }

    let trusted = state.config.security.parsed_trusted_proxies();
    let client_ip_network =
        crate::middleware::extract_client_ip(&headers, client_addr.addr(), &trusted);

    let session_uuid = Uuid::new_v4();
    let connected_at = Utc::now();
    let new_session = NewProxySession {
        uuid: session_uuid,
        user_id,
        asset_id: asset.id,
        credential_id: "mcp".to_string(),
        credential_username: "mcp".to_string(),
        session_type: SessionType::Mcp,
        status: "active".to_string(),
        client_ip: client_ip_network,
        client_user_agent: None,
        proxy_instance: Some("proxy_mcp".to_string()),
        justification: Some(justification.clone()),
        is_recorded: true,
        // Connect UI: no API token — omit api_key_id (M7).
        metadata: visit_metadata(
            &asset,
            None,
            rule_cap,
            RuleAsks {
                mfa: access_result.require_mfa,
                approval: access_result.require_approval,
            },
            grant,
        ),
        max_session_duration: Some(ttl as i32),
        expires_at: Some(expires_at),
        industrial_protocol: None,
        ews_uuid: None,
        tunnel_target_addr: None,
        connected_at: Some(connected_at),
    };

    match insert_opening_visit(&state, &mut conn, &new_session, granted_by).await {
        Ok(Ok(())) => {}
        Ok(Err(denied)) => {
            return crate::services::session_limits::connect_limit_response(
                &headers,
                &denied.message,
            );
        }
        Err(e) => {
            tracing::error!(error = %e, "insert MCP proxy_session failed");
            return fail_connect(is_htmx, flash, "Failed to create session");
        }
    }
    // Given back before the proxy opens the visit (see `open_on_proxy`).
    drop(conn);

    let gateway_url = state.config.public_mcp_url();

    let opened = match open_on_proxy(
        &state,
        &auth_user.uuid,
        None, // Connect UI: human JWT, no api_key_id (M7)
        &asset,
        session_uuid,
        expires_at,
        &justification,
        connected_at,
        auth_user.mfa_verified,
    )
    .await
    {
        Ok(opened) => opened,
        Err(e) => {
            tracing::error!(error = %e, "connect_mcp: failed to open session on proxy-mcp");
            // Surface supervisor TCP detail verbatim (SSH parity), e.g.
            // "Connection to 127.0.0.1:19001 failed: Connection refused …".
            return fail_connect(is_htmx, flash, operator_message(&e));
        }
    };

    let tmpl = McpSessionTemplate {
        title,
        user,
        vauban,
        messages,
        language_code,
        sidebar_content,
        header_user,
        session_id: session_uuid.to_string(),
        url: gateway_url,
        bearer: opened.bearer,
        expires_at: opened
            .expires_at
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        asset_name: asset.name,
        mcp_protocol_versions: MCP_PROTOCOL_VERSIONS.to_vec(),
        allowed_tools: opened.tools,
    };

    match tmpl.render() {
        Ok(html) => {
            if is_htmx {
                // Justification modal uses `htmx.ajax(..., {swap:'none'})`;
                // asset-list MCP form may also use swap none. Override so
                // the one-time bearer page still replaces the document.
                // innerHTML keeps <body ws-connect> and its live socket.
                return (
                    axum::http::StatusCode::OK,
                    [
                        ("HX-Retarget", "body"),
                        ("HX-Reswap", "innerHTML"),
                        ("Content-Type", "text/html; charset=utf-8"),
                        ("Cache-Control", TICKET_CACHE_CONTROL),
                    ],
                    html,
                )
                    .into_response();
            }
            ([("Cache-Control", TICKET_CACHE_CONTROL)], Html(html)).into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "render mcp_session.html");
            fail_connect(is_htmx, flash, "Session opened but page render failed")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The operator reads the cause itself, never the error's wrapper.
    #[test]
    fn operator_messages_show_the_cause_not_the_wrapper() {
        for err in [
            AppError::Validation("cause".into()),
            AppError::Authorization("cause".into()),
            AppError::NotFound("cause".into()),
            AppError::Auth("cause".into()),
            AppError::Conflict("cause".into()),
            AppError::NotImplemented("cause".into()),
            AppError::Config("cause".into()),
            AppError::Ipc("cause".into()),
            AppError::Internal(anyhow::anyhow!("cause")),
        ] {
            assert_eq!(operator_message(&err), "cause", "{err:?}");
        }
        let other = AppError::AuthRedirect;
        assert_eq!(operator_message(&other), other.to_string());
    }

    #[test]
    fn htmx_toast_error_emits_show_toast_trigger() {
        let resp = htmx_toast_error(r#"Connection to 127.0.0.1:19001 failed: "refused""#);
        assert_eq!(resp.status(), axum::http::StatusCode::OK);
        let trigger = resp
            .headers()
            .get("HX-Trigger")
            .expect("HX-Trigger")
            .to_str()
            .unwrap();
        assert!(trigger.contains("showToast"));
        assert!(trigger.contains("Connection to 127.0.0.1:19001 failed"));
        assert!(trigger.contains(r#"\"refused\""#) || trigger.contains("refused"));
    }

    #[test]
    fn htmx_toast_error_escapes_non_ascii_for_the_header() {
        let resp = htmx_toast_error(
            "No MCP tools granted for asset 'srv': allow-list \u{2229} catalogue is empty",
        );
        assert_eq!(resp.status(), axum::http::StatusCode::OK);
        let trigger = resp
            .headers()
            .get("HX-Trigger")
            .expect("HX-Trigger")
            .to_str()
            .expect("header must be visible ASCII");
        assert!(trigger.is_ascii(), "{trigger}");
        assert!(trigger.contains("No MCP tools granted"));
        let parsed: serde_json::Value = serde_json::from_str(trigger).expect("json");
        let message = parsed["showToast"]["message"].as_str().expect("message");
        assert!(message.contains('\u{2229}'));
    }

    #[test]
    fn operator_message_strips_internal_wrapper() {
        let err = AppError::Internal(anyhow::anyhow!(
            "Connection to 127.0.0.1:19001 failed: Connection refused (os error 61)"
        ));
        let msg = operator_message(&err);
        assert!(msg.starts_with("Connection to 127.0.0.1:19001"));
        assert!(!msg.contains("Internal server error"));
    }

    /// The literal a browser or proxy reads, frozen; and both ticket-page
    /// responses of Connect (full page and HTMX) carry it.
    #[test]
    fn the_ticket_page_is_sent_no_store() {
        assert_eq!(TICKET_CACHE_CONTROL, "no-store");
        let src = include_str!("mcp.rs");
        let start = src.find("match tmpl.render()").expect("render");
        let rest = &src[start..];
        let body = &rest[..rest.find("Err(e) =>").expect("render error arm")];
        assert_eq!(
            body.matches(r#"("Cache-Control", TICKET_CACHE_CONTROL)"#)
                .count(),
            2,
            "full page and HTMX ticket responses are no-store"
        );
        let api = include_str!("../api/mcp_sessions.rs");
        assert!(
            api.contains("[(header::CACHE_CONTROL, ticket_cache)]"),
            "hop 1 returns the bearer no-store by itself"
        );
    }

    #[test]
    fn connect_always_evaluates_access_rules() {
        let src = include_str!("mcp.rs");
        let start = src.find("pub async fn connect_mcp").expect("connect_mcp");
        let rest = &src[start..];
        let end = rest.find("\n#[cfg(test)]").unwrap_or(rest.len());
        let body = &rest[..end];
        assert!(body.contains("can_open_mcp("));
        assert!(body.contains("assets_connect_mcp"));
        assert!(
            body.contains("require_mfa") && body.contains("mfa_verified"),
            "connect-mcp must apply the same per-asset MFA gate as /api/v1/sessions"
        );
        assert!(
            body.contains("clamp_ttl_capped") && body.contains("max_session_duration"),
            "connect-mcp must honour the access-rule session cap"
        );
        assert!(
            body.contains("validate_double_submit"),
            "connect-mcp must validate CSRF like connect_ssh"
        );
        assert!(!body.contains("is_superuser"));
        assert!(!body.contains("sessions_bypass_access_rules"));
        assert!(justification_bounds_match_sec03());
    }

    /// Same seam as the API open: characters, not bytes, after trim.
    fn justification_bounds_match_sec03() -> bool {
        use crate::handlers::api::mcp_sessions::mcp_justification_accepted;
        let src = include_str!("mcp.rs");
        src.contains("mcp_justification_accepted(&justification)")
            && !src.contains(concat!("justification", ".len()"))
            && mcp_justification_accepted(&"é".repeat(10))
            && mcp_justification_accepted(&"é".repeat(1000))
            && !mcp_justification_accepted(&"é".repeat(9))
            && !mcp_justification_accepted(&format!("  {}  ", "é".repeat(1001)))
    }
}
