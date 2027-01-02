//! VAUBAN Web - Web page handlers.
//!
//! Handlers for serving HTML pages using Askama templates.
//!
//! # SQL Query Guidelines
//!
//! This module uses Diesel DSL for all database operations. Triple JOINs, inet/uuid
//! type conversions and LEFT JOINs are all expressed via the DSL, with Rust-side
//! `.to_string()` for `IpNetwork` and `Uuid` values. Explicit `.on()` clauses are
//! used for `proxy_sessions -> users` joins since both `user_id` and `approved_by_id`
//! reference the `users` table (no `joinable!` macro).
//!
//! Raw SQL (`diesel::sql_query`) may still exist in other sub-modules for correlated
//! subqueries or PostgreSQL-native functions. When using raw SQL:
//!
//! - Always use parameterized queries (`$1`, `$2`) with `.bind()` to prevent SQL injection
//! - Document why raw SQL is necessary with a `// NOTE:` comment before each `sql_query`
//! - Test all raw SQL queries thoroughly as they are not compile-time checked

// ============================================================================
// Shared imports — re-exported for sub-modules via `use super::*;`
// ============================================================================

pub(crate) use axum::{
    extract::{Form, Query, State},
    response::{Html, IntoResponse, Redirect, Response},
};
pub(crate) use axum_extra::extract::CookieJar;
pub(crate) use diesel::prelude::*;
pub(crate) use diesel_async::RunQueryDsl;
pub(crate) use secrecy::ExposeSecret;
pub(crate) use std::collections::HashMap;
pub(crate) use zeroize::Zeroize;

pub(crate) use crate::AppState;
pub(crate) use crate::error::{AppError, AppResult};
pub(crate) use crate::middleware::auth::{AuthUser, WebAuthUser};
pub(crate) use crate::middleware::browser_tz::BrowserTz;
pub(crate) use crate::middleware::flash::{IncomingFlash, flash_redirect, htmx_or_flash_redirect};

/// Incoming flash messages in the shape `BaseTemplate::with_messages`
/// expects. Every page a `flash_redirect` lands on must render them: the
/// flash middleware clears the cookie on any response, read or not.
pub(crate) fn flash_messages_for_template(
    incoming: &IncomingFlash,
) -> Vec<crate::templates::base::FlashMessage> {
    incoming
        .messages()
        .iter()
        .map(|m| crate::templates::base::FlashMessage {
            level: m.level.clone(),
            message: m.message.clone(),
        })
        .collect()
}
pub(crate) use crate::schema::{api_keys, assets as schema_assets, auth_sessions, proxy_sessions};
pub(crate) use crate::templates::accounts::{
    ApiKeyItem, ApikeyListTemplate, AuthSessionItem, GroupDetailTemplate, GroupListTemplate,
    LoginTemplate, MfaSetupTemplate, ProfileDetail, ProfileSession, ProfileTemplate,
    SessionListTemplate as AccountSessionListTemplate, UserDetailTemplate, UserListTemplate,
};
pub(crate) use crate::templates::assets::asset_list::AssetListItem;
pub(crate) use crate::templates::assets::{
    AccessListTemplate, AssetEditTemplate, AssetGroupDetailTemplate, AssetGroupEditTemplate,
    AssetGroupListTemplate, AssetListTemplate,
};
pub(crate) use crate::templates::base::{BaseTemplate, UserContext};
pub(crate) use crate::templates::dashboard::AdminTemplate;
pub(crate) use crate::templates::sessions::{
    ActiveListTemplate, ApprovalDetailTemplate, ApprovalListTemplate, RecordingDetailTemplate,
    RecordingListTemplate, SessionListTemplate as WebSessionListTemplate,
};
pub(crate) use askama::Template;

// ============================================================================
// Sub-modules
// ============================================================================

mod access_contestation;
mod access_rules;
mod asset_groups;
mod assets;
mod audit;
mod dashboard;
pub mod directory_holds;
mod groups;
pub mod iacs;
mod iacs_tunnel;
mod live;
mod manage_assets;
mod mcp;
mod mcp_access;
mod mcp_discover;
mod mcp_hitl;
pub(crate) mod rule_form;
pub use access_contestation::*;
pub use mcp::*;
pub use mcp_access::*;
pub use mcp_discover::*;
pub use mcp_hitl::*;

pub(crate) async fn broadcast_mcp_hitl_badge(state: &crate::AppState) {
    broadcast_mcp_badges(state).await;
}

/// Sidebar sum plus the HITL and contestation tab pills.
///
/// Pages outside the MCP zone have no tab spans; HTMX ignores those swaps,
/// as for the IACS badge.
pub(crate) async fn broadcast_mcp_badges(state: &crate::AppState) {
    let hitl = state
        .proxy_mcp
        .as_ref()
        .map(|p| p.list_hitl_pendings().len() as i64)
        .unwrap_or(0);
    let contestations = crate::services::access_contestation::count_reviewable(state, None)
        .await
        .unwrap_or(0);
    let html = mcp_badge_html(hitl, contestations);
    let _ = state.broadcast.send_raw("notifications", html).await;
}

/// `#sidebar-mcp-badge` is the sum. `#mcp-tab-hitl-badge` and
/// `#mcp-tab-contestation-badge` are each queue. A zero leaves an empty
/// span so a later OOB swap still finds the node.
pub(crate) fn mcp_badge_html(hitl: i64, contestations: i64) -> String {
    const SIDEBAR: &str = "ml-auto inline-flex items-center rounded-full bg-vauban-600 px-2 py-0.5 text-xs font-medium text-white";
    const TAB: &str = "ml-2 inline-flex items-center rounded-full bg-white px-2 py-0.5 text-xs font-medium text-vauban-700 ring-1 ring-inset ring-vauban-600 dark:bg-gray-900 dark:text-white";
    format!(
        "{}{}{}",
        mcp_badge_span(
            "sidebar-mcp-badge",
            hitl.saturating_add(contestations),
            SIDEBAR
        ),
        mcp_badge_span("mcp-tab-hitl-badge", hitl, TAB),
        mcp_badge_span("mcp-tab-contestation-badge", contestations, TAB),
    )
}

fn mcp_badge_span(id: &str, count: i64, class_when_set: &str) -> String {
    if count > 0 {
        format!(
            r#"<span id="{id}" hx-swap-oob="outerHTML" data-testid="{id}" class="{class_when_set}">{count}</span>"#
        )
    } else {
        format!(r#"<span id="{id}" hx-swap-oob="outerHTML" data-testid="{id}"></span>"#)
    }
}

/// Same MCP queue signal as [`broadcast_mcp_hitl_badge`].
pub(crate) async fn broadcast_contestation_badge(state: &crate::AppState) {
    broadcast_mcp_hitl_badge(state).await;
}
/// Body of the two requests that pin a trust anchor on an asset: the SSH
/// host key (`fetch-host-key`) and the RDP server certificate
/// (`fetch-rdp-cert`).
///
/// Both change what the bastion will accept as the identity of a target,
/// so both need the double-submit CSRF token like every other mutation.
/// `confirm` replaces a pin that no longer matches. It travels in the
/// body, next to the token: as a query parameter it could be set by a
/// link, and a link carries no token.
#[derive(Debug, serde::Deserialize)]
pub struct PinTrustAnchorForm {
    pub csrf_token: String,
    #[serde(default)]
    pub confirm: Option<String>,
    /// The fingerprint of the stored pin, as the warning showed it.
    #[serde(default)]
    pub shown_old: Option<String>,
    /// The fingerprint the target presented, as the warning showed it.
    #[serde(default)]
    pub shown_new: Option<String>,
}

impl PinTrustAnchorForm {
    /// Whether the operator confirmed the replacement of a changed pin.
    pub fn confirmed(&self) -> bool {
        self.confirm.as_deref() == Some("true")
    }

    /// Whether the operator confirmed THIS replacement: the stored pin
    /// `old_fingerprint` by the identity `new_fingerprint`.
    ///
    /// The confirming request reads the pin and asks the target again.
    /// What it finds may not be what the warning showed: another
    /// administrator may have pinned something else, or the target (or
    /// whoever answers in its place) may now present a third identity.
    /// A bare `confirm=true` would accept that unseen. The warning
    /// therefore sends back the two fingerprints it displayed, and a
    /// confirmation counts only for exactly that pair; otherwise the
    /// handler shows the warning again, with what it found.
    pub fn confirms_change(&self, old_fingerprint: &str, new_fingerprint: &str) -> bool {
        crate::models::asset::confirms_pin_change(
            self.confirmed(),
            self.shown_old.as_deref(),
            self.shown_new.as_deref(),
            old_fingerprint,
            new_fingerprint,
        )
    }
}

/// Text placed into an HTML fragment by string substitution.
///
/// The pin fragments are plain files with `__PLACEHOLDER__` markers, not
/// Askama templates, so nothing escapes for them. Every value put into
/// one goes through this function. A fingerprint comes from a proxy
/// (and, once stored, from the database): it is not markup, whatever it
/// contains.
pub(crate) fn html_text(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            '`' => out.push_str("&#x60;"),
            other => out.push(other),
        }
    }
    out
}

/// Check the double-submit CSRF token of a pin request.
pub(crate) fn pin_request_csrf_is_valid(
    state: &AppState,
    jar: &CookieJar,
    form: &PinTrustAnchorForm,
) -> bool {
    use secrecy::ExposeSecret;
    let cookie = jar.get(crate::middleware::csrf::CSRF_COOKIE_NAME);
    crate::middleware::csrf::validate_double_submit(
        state.config.secret_key.expose_secret().as_bytes(),
        cookie.map(|c| c.value()),
        &form.csrf_token,
    )
}

mod db_mandate;
mod rdp;
mod secret_access_rules;
mod secret_groups;
mod sessions;
mod sftp;
mod ssh;
mod users;
mod vault_secrets;

pub use access_rules::*;
pub use asset_groups::*;
pub use assets::*;
pub use audit::*;
pub use dashboard::*;
pub use db_mandate::*;
pub use groups::*;
pub use iacs::*;
pub use iacs_tunnel::*;
pub use live::*;
pub use manage_assets::*;
pub use rdp::*;
pub use secret_access_rules::*;
pub use secret_groups::*;
pub use sessions::*;
pub use sftp::*;
pub use ssh::*;
pub use users::*;
pub use vault_secrets::*;

pub const ACCOUNT_DEACTIVATED_MSG: &str = "Your account has been deactivated";

#[cfg(test)]
mod tests;

// ============================================================================
// Shared helpers
// ============================================================================

/// Helper to convert AuthUser to UserContext for templates.
pub(crate) fn user_context_from_auth(auth_user: &AuthUser) -> UserContext {
    UserContext {
        uuid: auth_user.uuid.clone(),
        username: auth_user.username.clone(),
        display_name: auth_user.username.clone(), // TODO: Get full name from database
        // allow-role-gate: copied verbatim into UserContext for template display (badges, formulaires); not used as a gate.
        is_superuser: auth_user.is_superuser,
        // allow-role-gate: copied verbatim into UserContext for template display (badges, formulaires); not used as a gate.
        is_staff: auth_user.is_staff,
    }
}

/// Apply RBAC-based sidebar permissions to a `BaseTemplate`.
///
/// Loads the canonical [`crate::auth::PermissionContext`] for the user (one
/// parallel `tokio::join!` of every tracked Casbin permission) and:
///
/// 1. Injects it into the sidebar so templates can gate on `sc.perms.*`
///    rather than the `is_staff || is_superuser` shortcut. This is the **only**
///    sidebar RBAC path: there is no longer a parallel set of legacy
///    `can_view_*` booleans to keep in sync.
/// 2. Loads the pending-approval counter when the user is allowed to view
///    the administration section.
pub(crate) async fn apply_sidebar_rbac(
    state: &AppState,
    auth_user: &crate::middleware::auth::AuthUser,
    base: crate::templates::base::BaseTemplate,
) -> crate::templates::base::BaseTemplate {
    let perms = crate::auth::PermissionContext::load(state, auth_user).await;
    let admin = perms.admin_view;
    let iacs_manage = perms.iacs_manage;
    let supervise = perms.sessions_supervise;
    let mut base = base.with_perms(perms);

    if supervise {
        let hitl = state
            .proxy_mcp
            .as_ref()
            .map(|p| p.list_hitl_pendings().len() as i64)
            .unwrap_or(0);
        let contestations = crate::services::access_contestation::count_reviewable(state, None)
            .await
            .unwrap_or(0);
        base = base.with_pending_mcp_counts(hitl, contestations);
    }

    if iacs_manage && let Ok(mut conn) = state.db_pool.get().await {
        use crate::schema::ews_onboarding_requests;
        let count: i64 = ews_onboarding_requests::table
            .filter(ews_onboarding_requests::status.eq("pending"))
            .count()
            .get_result(&mut conn)
            .await
            .unwrap_or(0);
        base = base.with_pending_iacs_count(count);
    }

    if admin && let Ok(mut conn) = state.db_pool.get().await {
        // Exclude the viewer's own pending requests from the badge:
        // separation of duties forbids self-approval, so a number
        // that included them would be misleading ("you have N to
        // review", when really you can only review N - own).
        use crate::schema::users;
        let viewer_db_id: Option<i32> = match ::uuid::Uuid::parse_str(&auth_user.uuid) {
            Ok(uuid) => users::table
                .filter(users::uuid.eq(uuid))
                .select(users::id)
                .first::<i32>(&mut conn)
                .await
                .ok(),
            Err(_) => None,
        };

        let count: i64 = if let Some(id) = viewer_db_id {
            proxy_sessions::table
                .filter(proxy_sessions::status.eq("pending"))
                .filter(proxy_sessions::user_id.ne(id))
                .count()
                .get_result(&mut conn)
                .await
                .unwrap_or(0)
        } else {
            proxy_sessions::table
                .filter(proxy_sessions::status.eq("pending"))
                .count()
                .get_result(&mut conn)
                .await
                .unwrap_or(0)
        };
        base = base.with_pending_approval_count(count);
    }

    base
}

/// Strip ALL HTML tags from a string to prevent stored XSS.
/// Uses ammonia with an empty tag allowlist so every tag is removed,
/// keeping only the text content.
pub(crate) fn sanitize(value: &str) -> String {
    ammonia::Builder::new()
        .tags(std::collections::HashSet::new())
        .clean(value)
        .to_string()
}

/// An identifier of an address as the audit log writes it: one spelling for
/// every line about one thing.
pub(crate) fn canonical(uuid: &str) -> String {
    ::uuid::Uuid::parse_str(uuid).map_or_else(|_| uuid.to_string(), |u| u.to_string())
}

/// Strip ALL HTML tags from an optional string to prevent stored XSS.
pub(crate) fn sanitize_opt(value: Option<String>) -> Option<String> {
    value.map(|s| sanitize(&s))
}

/// Strip ALL HTML tags from an optional string reference to prevent stored XSS.
pub(crate) fn sanitize_opt_ref(value: Option<&String>) -> Option<String> {
    value.map(|s| sanitize(s))
}

// ============================================================================
// Input-format validation (closed-format fields)
// ============================================================================
//
// Thin flash-message adapters over the canonical validators in
// `shared::validation` (single source of truth, re-checked fail-closed
// by vauban-access and pinned by DB CHECK constraints). Every web
// handler that persists one of these fields MUST call the matching
// helper BEFORE any DB/IPC write and surface the `Err` message via
// flash PRG. Pinned by `tests/web/input_format_pin_test.rs` and
// `scripts/check_input_format_validation.sh`.

/// User-facing contract for slug-shaped identifiers (group slugs,
/// vault secret names).
pub(crate) const SLUG_FORMAT_HINT: &str = "must be 1-100 characters: lowercase letters, digits, hyphens and underscores, \
     starting and ending with a letter or digit";

/// Validate a URL-friendly slug. `label` names the field in the error
/// message (e.g. "Group slug", "Secret name").
pub(crate) fn validate_slug_format(label: &str, slug: &str) -> Result<(), String> {
    if shared::validation::is_valid_slug(slug) {
        Ok(())
    } else {
        Err(format!("{label} {SLUG_FORMAT_HINT}"))
    }
}

/// Validate a `#RRGGBB` hex color.
pub(crate) fn validate_hex_color_format(color: &str) -> Result<(), String> {
    if shared::validation::is_valid_hex_color(color) {
        Ok(())
    } else {
        Err("Color must be a 6-digit hex value like #3b82f6".to_string())
    }
}

/// Validate an icon identifier against the closed catalog.
pub(crate) fn validate_icon_choice(icon: &str) -> Result<(), String> {
    if shared::validation::is_valid_icon(icon) {
        Ok(())
    } else {
        Err(format!(
            "Unknown icon: must be one of {}",
            shared::validation::ICON_CATALOG.join(", ")
        ))
    }
}

/// Validate a connection hostname (DNS name, IPv4 or IPv6 literal).
pub(crate) fn validate_hostname_format(hostname: &str) -> Result<(), String> {
    if shared::validation::is_valid_hostname(hostname) {
        Ok(())
    } else {
        Err(
            "Hostname must be 1-255 characters: letters, digits, dots, colons, \
             hyphens and underscores (no spaces)"
                .to_string(),
        )
    }
}

/// Validate an already-normalized username against the SAME charset
/// rule as the API zone (`models::user::RE_USERNAME`), plus the 3-50
/// length bound the web forms have always enforced. Keeping both zones
/// on one regex is pinned by `tests/web/input_format_proptest.rs`.
pub(crate) fn validate_username_format(username: &str) -> Result<(), String> {
    if username.len() < 3 || username.len() > 50 {
        return Err("Username must be between 3 and 50 characters".to_string());
    }
    if crate::models::user::RE_USERNAME.is_match(username) {
        Ok(())
    } else {
        Err("Username contains invalid characters \
             (use letters, numbers, dots, underscores, hyphens)"
            .to_string())
    }
}

/// Validate an e-mail address with the same rule as the API zone's
/// `#[validate(email)]` (the `validator` crate's HTML5-compatible
/// checker).
pub(crate) fn validate_email_format(email: &str) -> Result<(), String> {
    use validator::ValidateEmail;
    if email.validate_email() {
        Ok(())
    } else {
        Err("Invalid email address".to_string())
    }
}

// Credentials of an asset: one implementation for the forms and the API.
pub use crate::services::asset_credentials::{
    MCP_UPSTREAM_SECRET_CONTROL_CHARS, MCP_UPSTREAM_SECRET_NEEDS_VAULT,
    MCP_UPSTREAM_SECRET_REMOVE_AND_SET,
};
pub(crate) use crate::services::asset_credentials::{
    apply_mcp_tls_spki, apply_mcp_upstream_secret_removal, build_connection_config,
    compute_updated_connection_config, form_password, normalize_rdp_auth_mode,
    validate_auth_inputs, validate_required_credentials,
};

/// Check whether a value looks like an encrypted ciphertext from vauban-vault.
///
/// Thin alias of [`shared::vault_envelope::is_vault_envelope`] (single
/// definition). Kept as `fn is_encrypted` so security source pins and
/// call sites in this module tree stay stable.
pub(crate) fn is_encrypted(value: &str) -> bool {
    shared::vault_envelope::is_vault_envelope(value)
}

// ============================================================================
// Generic handlers
// ============================================================================

/// Empty response for HTMX modal close and similar use cases.
/// Returns an empty HTML fragment to clear a target element.
pub async fn htmx_empty() -> Html<&'static str> {
    Html("")
}

/// Fallback handler for unmatched routes: a page for a person, JSON for a
/// program (`middleware::error_page`).
pub async fn fallback_handler() -> AppError {
    AppError::NotFound("There is no such page.".to_string())
}

/// Query string for the login page.
///
/// `reason` is set by the session-expiry / revoke / deactivate redirects
/// (`/login?reason=session_expired`, ...). Its presence is the signal that
/// the previous browser session is over, so we force a fresh CSRF token
/// instead of reusing a possibly-stale one (defense against the post-expiry
/// CSRF desync loop; the self-heal in `login_web` is the primary fix).
#[derive(Debug, Default, serde::Deserialize)]
pub struct LoginPageQuery {
    #[serde(default)]
    pub reason: Option<String>,
}

/// Canonical redirect reasons that warrant a forced CSRF rotation. Kept in
/// lockstep with the `force_logout_oob` taxonomy and the login-page banners.
fn is_canonical_login_reason(reason: &str) -> bool {
    matches!(
        reason,
        "session_expired" | "session_revoked" | "account_deactivated" | "account_deleted"
    )
}

/// Login page.
pub async fn login_page(
    State(state): State<AppState>,
    jar: CookieJar,
    Query(query): Query<LoginPageQuery>,
    incoming_flash: IncomingFlash,
    browser_tz: BrowserTz,
) -> Result<impl IntoResponse, AppError> {
    let base = BaseTemplate::new("Login".to_string(), None, browser_tz.0)
        .with_messages(flash_messages_for_template(&incoming_flash));
    let (title, user_ctx, vauban, messages, language_code, sidebar_content, header_user) =
        base.into_fields();

    // Get or generate CSRF token. When the page is reached via a canonical
    // post-expiry redirect (`?reason=...`), always mint a fresh token so the
    // cookie and the form's hidden field start aligned for the new sign-in.
    let secret = state.config.secret_key.expose_secret().as_bytes();
    let force_rotate = query
        .reason
        .as_deref()
        .is_some_and(is_canonical_login_reason);
    let (csrf_token, new_cookie) = if force_rotate {
        let (token, cookie) = mint_csrf_token(secret);
        (token, Some(cookie))
    } else {
        get_or_create_csrf_token(&jar, secret)
    };

    let template = LoginTemplate {
        title,
        user: user_ctx,
        vauban,
        messages,
        language_code,
        sidebar_content,
        header_user,
        csrf_token,
    };

    let html = template
        .render()
        .map_err(|e| AppError::Internal(anyhow::anyhow!("Template render error: {}", e)))?;

    // Return response with updated cookie if a new token was generated
    if let Some(cookie) = new_cookie {
        Ok((jar.add(cookie), Html(html)).into_response())
    } else {
        Ok(Html(html).into_response())
    }
}

/// Get the CSRF token from cookie or generate a new one.
/// Returns the token and optionally a new cookie to set.
fn get_or_create_csrf_token(
    jar: &CookieJar,
    secret: &[u8],
) -> (String, Option<axum_extra::extract::cookie::Cookie<'static>>) {
    use crate::middleware::csrf::{
        CSRF_COOKIE_NAME, build_csrf_cookie, generate_csrf_token, verify_csrf_token,
    };

    // Check if we have a valid existing token
    if let Some(cookie) = jar.get(CSRF_COOKIE_NAME)
        && verify_csrf_token(secret, cookie.value())
    {
        return (cookie.value().to_string(), None);
    }

    // Generate new token
    let token = generate_csrf_token(secret);
    let cookie = build_csrf_cookie(&token);
    (token, Some(cookie))
}

/// Unconditionally mint a fresh CSRF token and its cookie, ignoring any
/// existing one. Used by `login_page` on a canonical post-expiry redirect so
/// the new sign-in starts from a clean, aligned double-submit pair.
fn mint_csrf_token(secret: &[u8]) -> (String, axum_extra::extract::cookie::Cookie<'static>) {
    use crate::middleware::csrf::{build_csrf_cookie, generate_csrf_token};
    let token = generate_csrf_token(secret);
    let cookie = build_csrf_cookie(&token);
    (token, cookie)
}
