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
mod groups;
pub mod iacs;
mod iacs_tunnel;
mod live;
mod manage_assets;
mod mcp;
mod mcp_access;
mod mcp_discover;
mod mcp_hitl;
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

/// Reject combinations of `asset_type` + auth fields that are nonsensical
/// for the chosen protocol. Returns the user-facing error message that
/// should be surfaced via flash redirect.
///
/// Currently the only forbidden combination is RDP + private-key auth:
///
/// - RDP does not understand SSH key material; storing one would leave a
///   dormant secret on the row that the proxy would never use, and would
///   silently reactivate on the next operator looking at the form (see
///   the SEC-11 carryover scenario closed in this same change).
/// - SSH accepts both `password` and `private_key`, no further check
///   needed at this layer (length validation lives elsewhere).
///
/// We refuse rather than silently strip so an operator who pasted a key
/// learns immediately that the field will not be honoured, instead of
/// discovering the mistake during a later session establishment.
pub(crate) fn validate_auth_inputs(
    asset_type: crate::models::asset::AssetType,
    auth_type: Option<&str>,
    private_key: Option<&str>,
    passphrase: Option<&str>,
) -> Result<(), String> {
    use crate::models::asset::AssetType;

    if asset_type == AssetType::Rdp {
        if matches!(auth_type, Some("ssh_key")) {
            return Err("Key-based authentication is not supported for RDP assets. \
                 Use password authentication instead."
                .to_string());
        }
        if private_key.is_some_and(|s| !s.is_empty()) {
            return Err(
                "Private key field is not allowed for RDP assets. Clear it and \
                 retry with password authentication."
                    .to_string(),
            );
        }
        if passphrase.is_some_and(|s| !s.is_empty()) {
            return Err(
                "Passphrase field is not allowed for RDP assets. Clear it and \
                 retry with password authentication."
                    .to_string(),
            );
        }
    }

    // IACS assets carry NO per-asset credentials (auth lives on EWS
    // public keys). Reject any tampered submission that smuggles
    // `private_key`, `passphrase`, or a non-default `auth_type` so
    // the form cannot be used to seed credentials on an IACS row.
    if asset_type.is_iacs() {
        if auth_type.is_some_and(|s| !s.trim().is_empty()) {
            return Err("Authentication type must not be set on IACS assets. \
                 Authentication is handled by EWS public keys."
                .to_string());
        }
        if private_key.is_some_and(|s| !s.is_empty()) {
            return Err("Private key is not allowed on IACS assets. \
                 Authentication is handled by EWS public keys."
                .to_string());
        }
        if passphrase.is_some_and(|s| !s.is_empty()) {
            return Err("Passphrase is not allowed on IACS assets. \
                 Authentication is handled by EWS public keys."
                .to_string());
        }
    }

    Ok(())
}

/// Validate that the credential fields required by the FA `ASS-02`
/// (SSH) and `ASS-03` (RDP) acceptance criteria are actually present.
///
/// `validate_auth_inputs` only catches **forbidden** combinations (e.g.
/// RDP + private key); this helper catches the dual case of
/// **missing** credentials, which `build_connection_config` would
/// otherwise silently drop because every credential field is optional
/// at the JSON layer.
///
/// Per FA §4.4:
///
/// - `ASS-03` (RDP): a row is only operational when it carries a
///   non-empty `password`. Without it, the proxy will either fail the
///   first NLA handshake confusingly or — worse — succeed against an
///   anonymous-allow host, creating an audit gap.
/// - `ASS-02` (SSH): a row needs *either* a non-empty `password` (when
///   `auth_type=password`) *or* a non-empty `private_key` (when
///   `auth_type=private_key`). The default `auth_type` when absent is
///   `password`.
///
/// Trimmed-empty values count as missing on purpose: a single space
/// is never a usable secret and accepting it would let an operator
/// bypass the check by accident.
pub(crate) fn validate_required_credentials(
    asset_type: crate::models::asset::AssetType,
    auth_type: Option<&str>,
    password: Option<&str>,
    private_key: Option<&str>,
    ssh_key_source: Option<&str>,
    public_key: Option<&str>,
) -> Result<(), String> {
    use crate::models::asset::AssetType;

    let is_blank = |o: Option<&str>| o.map(str::trim).is_none_or(str::is_empty);

    match asset_type {
        AssetType::Rdp => {
            if is_blank(password) {
                return Err("Password is required for RDP assets (ASS-03).".to_string());
            }
        }
        AssetType::Ssh => {
            // The form omits `auth_type` only on RDP; an SSH submit
            // without it is a tampered request, but treat it as the
            // documented default for backwards compatibility rather
            // than 500-ing the operator.
            let mode = auth_type.unwrap_or("password");
            match mode {
                "password" => {
                    if is_blank(password) {
                        return Err("Password is required for SSH assets when authentication \
                             type is 'password' (ASS-02)."
                            .to_string());
                    }
                }
                "ssh_key" => {
                    // `generated` source: vauban-web mints the key pair
                    // server-side, so no key material is submitted. EVERY
                    // other source -- the canonical `existing` import AND
                    // any tampered/unknown value -- requires the operator
                    // to paste BOTH halves: the public key (stored in
                    // clear) and the private key (sealed in the vault).
                    // Anchoring on `!= "generated"` (rather than
                    // `== "existing"`) is deliberate: a forged
                    // `ssh_key_source=bogus` must NOT slip past the
                    // key-material requirement. The handler's
                    // `verify_public_private_pair` is the second line of
                    // defence; this is the first.
                    let source = ssh_key_source.unwrap_or("existing");
                    if source != "generated" {
                        if is_blank(private_key) {
                            return Err(
                                "Private key is required when importing an existing SSH key \
                                 pair (ASS-02)."
                                    .to_string(),
                            );
                        }
                        if is_blank(public_key) {
                            return Err(
                                "Public key is required when importing an existing SSH key \
                                 pair (ASS-02)."
                                    .to_string(),
                            );
                        }
                    }
                }
                other => {
                    return Err(format!(
                        "Unknown SSH authentication type '{}'. Expected 'password' or 'ssh_key'.",
                        other
                    ));
                }
            }
        }
        // IACS assets do NOT require any credentials on the asset row
        // (the EWS holds the SSH key pair; Vauban only stores the
        // public half on `ews.public_key`). The `validate_auth_inputs`
        // counterpart already rejects tampered credential fields, so
        // this branch is intentionally a no-op.
        AssetType::IacsModbus
        | AssetType::IacsOpcua
        | AssetType::IacsProfinet
        | AssetType::IacsIec104
        | AssetType::IacsEnip
        | AssetType::IacsBacnetSc
        | AssetType::IacsDnp3
        | AssetType::IacsIec61850
        | AssetType::IacsTcp
        | AssetType::Mcp => {}
        // The proxy signs in to the engine with this password; the
        // developer's client sends none.
        AssetType::Mysql | AssetType::Postgres => {
            if is_blank(password) {
                return Err("Password of the SQL role is required for SQL assets.".to_string());
            }
        }
    }

    Ok(())
}

/// Build connection_config JSON from credential form fields.
///
/// Protocol-aware: the shape of the resulting JSON depends on
/// `asset_type` so the persisted blob never contains keys that the
/// matching proxy would not consume.
///
/// - `Ssh` -> may contain `username`, `auth_type`, `password` (when
///   `auth_type=password`), `private_key` + `passphrase` (when
///   `auth_type=private_key`). `domain` is ignored.
/// - `Rdp` -> may contain `username`, `password`, `domain`. The
///   `auth_type`, `private_key` and `passphrase` arguments are ignored
///   on purpose: callers should have rejected those upstream via
///   `validate_auth_inputs`, and accepting them here would only
///   re-introduce the SEC-11 carryover risk.
///
/// When the `vault_client` is wired in, credential fields are
/// encrypted at rest via `encrypt_connection_config` after this helper
/// returns.
#[allow(clippy::too_many_arguments)]
/// Canonical, closed-set wire form of an RDP NLA auth-mode string, for
/// WRITING `connection_config`: an unknown / absent value collapses to
/// `ntlm`, so no arbitrary string ever lands on the row.
///
/// This is not the validation. The handlers refuse an unknown mode first
/// ([`crate::services::rdp_auth_mode::resolve`]); by the time a value
/// reaches this function it is canonical, blank, or read back from a
/// stored row.
pub(crate) fn normalize_rdp_auth_mode(mode: Option<&str>) -> String {
    mode.map(str::trim)
        .and_then(shared::messages::RdpAuthMode::parse)
        .unwrap_or_default()
        .as_str()
        .to_string()
}

/// Store the MCP upstream SPKI pin from the asset form
/// (`connection_config.mcp_upstream_tls_spki`). Blank keeps the stored
/// value. Sessions and discover refuse an MCP asset without a pin (ADR 010).
pub(crate) fn apply_mcp_tls_spki(
    config: &mut serde_json::Value,
    input: Option<&str>,
) -> Result<(), String> {
    use base64::Engine as _;
    let Some(pin) = input.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(());
    };
    let digest = pin
        .strip_prefix("SHA256:")
        .and_then(|b| base64::engine::general_purpose::STANDARD.decode(b).ok());
    if digest.is_none_or(|d| d.len() != 32) {
        return Err(
            "MCP upstream TLS pin must be SHA256:<base64> of the server SPKI (32 bytes)"
                .to_string(),
        );
    }
    if let Some(obj) = config.as_object_mut() {
        obj.insert(
            "mcp_upstream_tls_spki".to_string(),
            serde_json::Value::String(pin.to_string()),
        );
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_connection_config(
    asset_type: crate::models::asset::AssetType,
    username: Option<&str>,
    auth_type: Option<&str>,
    password: Option<&str>,
    private_key: Option<&str>,
    passphrase: Option<&str>,
    domain: Option<&str>,
    ssh_key_source: Option<&str>,
    ssh_public_key: Option<&str>,
    rdp_auth_mode: Option<&str>,
) -> serde_json::Value {
    use crate::models::asset::AssetType;

    let mut config = serde_json::Map::new();

    if let Some(u) = username.filter(|s| !s.trim().is_empty()) {
        config.insert(
            "username".to_string(),
            serde_json::Value::String(u.trim().to_string()),
        );
    }

    match asset_type {
        AssetType::Ssh => {
            if let Some(at) = auth_type.filter(|s| !s.trim().is_empty()) {
                config.insert(
                    "auth_type".to_string(),
                    serde_json::Value::String(at.to_string()),
                );

                match at {
                    "password" => {
                        if let Some(p) = password.filter(|s| !s.is_empty()) {
                            config.insert(
                                "password".to_string(),
                                serde_json::Value::String(p.to_string()),
                            );
                        }
                    }
                    "ssh_key" => {
                        // `ssh_public_key` is clear OpenSSH text and is the
                        // ONLY half ever shown back to the UI. The private
                        // key + passphrase are inserted in clear here and
                        // sealed downstream by `encrypt_connection_config`.
                        // Normalise to the closed {generated, existing}
                        // set so a tampered request can never persist an
                        // arbitrary `ssh_key_source` string on the row.
                        let source = if ssh_key_source.map(str::trim) == Some("generated") {
                            "generated"
                        } else {
                            "existing"
                        };
                        config.insert(
                            "ssh_key_source".to_string(),
                            serde_json::Value::String(source.to_string()),
                        );
                        if source == "generated" {
                            // UX flag for the "Push public key" button.
                            config.insert(
                                "ssh_pubkey_pushed".to_string(),
                                serde_json::Value::Bool(false),
                            );
                        }
                        if let Some(pub_key) = ssh_public_key.filter(|s| !s.trim().is_empty()) {
                            config.insert(
                                "ssh_public_key".to_string(),
                                serde_json::Value::String(pub_key.trim().to_string()),
                            );
                        }
                        if let Some(pk) = private_key.filter(|s| !s.is_empty()) {
                            config.insert(
                                "private_key".to_string(),
                                serde_json::Value::String(pk.to_string()),
                            );
                        }
                        if let Some(pp) = passphrase.filter(|s| !s.is_empty()) {
                            config.insert(
                                "passphrase".to_string(),
                                serde_json::Value::String(pp.to_string()),
                            );
                        }
                    }
                    _ => {}
                }
            }
        }
        AssetType::Rdp => {
            // RDP only knows username + password (+ optional Windows
            // domain). `auth_type`, `private_key`, `passphrase` are
            // intentionally dropped here as a defence-in-depth layer
            // behind `validate_auth_inputs` -- a tampered request that
            // bypassed validation still cannot persist SSH key material
            // on an RDP row.
            if let Some(p) = password.filter(|s| !s.is_empty()) {
                config.insert(
                    "password".to_string(),
                    serde_json::Value::String(p.to_string()),
                );
            }
            if let Some(d) = domain.filter(|s| !s.trim().is_empty()) {
                config.insert(
                    "domain".to_string(),
                    serde_json::Value::String(d.trim().to_string()),
                );
            }
            // NLA auth mode: normalise to the closed set of
            // `RdpAuthMode` (default ntlm) so a
            // tampered request cannot persist an arbitrary string.
            config.insert(
                "rdp_auth_mode".to_string(),
                serde_json::Value::String(normalize_rdp_auth_mode(rdp_auth_mode)),
            );
        }
        // IACS assets carry NO per-asset credentials -- authentication
        // is handled by EWS public keys (see `ews` table). Any
        // password / private_key / domain field on a tampered request
        // is silently dropped here.
        AssetType::IacsModbus
        | AssetType::IacsOpcua
        | AssetType::IacsProfinet
        | AssetType::IacsIec104
        | AssetType::IacsEnip
        | AssetType::IacsBacnetSc
        | AssetType::IacsDnp3
        | AssetType::IacsIec61850
        | AssetType::IacsTcp => {}
        AssetType::Mcp => {
            config.insert(
                "auth_type".to_string(),
                serde_json::Value::String("none".to_string()),
            );
            config.insert(
                "allowed_tools".to_string(),
                serde_json::Value::Array(Vec::new()),
            );
            // The upstream secret (sent as `Authorization: Bearer`), in
            // clear here and sealed for the asset in `mcp_credentials` by
            // `encrypt_connection_config`. Key material and a domain are
            // never kept on an MCP row.
            if let Some(p) = password.filter(|s| !s.is_empty()) {
                config.insert(
                    "password".to_string(),
                    serde_json::Value::String(p.to_string()),
                );
            }
        }
        // A SQL asset keeps the password of its role, sealed
        // downstream like any other. Its route is not here: it lives
        // in typed columns. Its TLS anchors and its initial database
        // are added by the caller, which holds the route form.
        AssetType::Mysql | AssetType::Postgres => {
            if let Some(p) = password.filter(|s| !s.is_empty()) {
                config.insert(
                    "password".to_string(),
                    serde_json::Value::String(p.to_string()),
                );
            }
        }
    }

    serde_json::Value::Object(config)
}

/// The `password` the connection-config builders get from an asset form.
///
/// An MCP asset's comes only from its own "Upstream secret" field
/// (`mcp_upstream_secret`); the generic Secret field (`ssh_password`) is
/// ignored, so a value typed for SSH or RDP never becomes an upstream
/// bearer. Every other asset type ignores `mcp_upstream_secret`. Blank or
/// spaces only is no value (on edit: keep the stored one). A control
/// character (a line break, for example) cannot travel in an HTTP header
/// and is refused.
pub(crate) fn form_password<'a>(
    asset_type: crate::models::asset::AssetType,
    ssh_password: Option<&'a str>,
    mcp_upstream_secret: Option<&'a str>,
) -> Result<Option<&'a str>, String> {
    if asset_type != crate::models::asset::AssetType::Mcp {
        return Ok(ssh_password);
    }
    let Some(secret) = mcp_upstream_secret.filter(|s| !s.trim().is_empty()) else {
        return Ok(None);
    };
    if secret.chars().any(|c| c.is_control() && c != '\t') {
        return Err(MCP_UPSTREAM_SECRET_CONTROL_CHARS.to_string());
    }
    Ok(Some(secret))
}

/// Refusal of an upstream secret that cannot be sent in a header.
pub const MCP_UPSTREAM_SECRET_CONTROL_CHARS: &str =
    "The upstream secret cannot contain line breaks or other control characters.";

/// Refusal of an upstream secret when no vault can seal it.
pub const MCP_UPSTREAM_SECRET_NEEDS_VAULT: &str =
    "The upstream secret cannot be saved: the vault is not available to seal it.";

/// Refusal of an edit that both types a new upstream secret and removes it.
pub const MCP_UPSTREAM_SECRET_REMOVE_AND_SET: &str =
    "Type a new upstream secret or remove the current one, not both.";

/// The "Remove upstream secret" box of the MCP edit form (`on` when
/// ticked): drops `password` from an MCP asset's `connection_config`.
/// Ticked together with a new secret, the edit is refused. Ignored for
/// every other asset type.
pub(crate) fn apply_mcp_upstream_secret_removal(
    config: &mut serde_json::Value,
    asset_type: crate::models::asset::AssetType,
    remove: Option<&str>,
    new_secret: Option<&str>,
) -> Result<(), String> {
    if asset_type != crate::models::asset::AssetType::Mcp || remove.map(str::trim) != Some("on") {
        return Ok(());
    }
    if new_secret.is_some() {
        return Err(MCP_UPSTREAM_SECRET_REMOVE_AND_SET.to_string());
    }
    if let Some(obj) = config.as_object_mut() {
        obj.remove("password");
    }
    Ok(())
}

/// Compute the new `connection_config` for an asset UPDATE, starting
/// from the existing row and overlaying ONLY the fields the operator
/// explicitly re-submitted via the edit form.
///
/// # Why not `build_connection_config` + a narrow patch-back?
///
/// `build_connection_config` was designed for the CREATE flow: it
/// emits a fresh JSON object containing only the fields present on
/// the form. Reusing it for UPDATE forces a "rebuild from scratch
/// then patch back the few fields we care about" pattern, which is
/// fundamentally fragile: every field that the edit form does NOT
/// re-render (today: the entire SSH host-key state — `ssh_host_key`,
/// `ssh_host_key_fingerprint`, `ssh_host_key_mismatch`) is silently
/// dropped on every edit.
///
/// In security terms this destroys host-key pinning (next connection
/// re-pins whatever the server offers, defeating the TOFU guarantee)
/// AND clears any `ssh_host_key_mismatch=true` block previously set
/// by `verify_ssh_host_key` on a suspected MITM — without
/// confirmation, without audit, even when the operator only meant
/// to fix a typo in the description. See GitHub issue #20.
///
/// The fix here is structural: start from `existing` and overlay,
/// instead of build-from-scratch and patch-back. Any field absent
/// from the form (whether because we don't render it today, or
/// because a future schema migration adds a new key) round-trips
/// untouched by construction.
///
/// # Form-field semantics (matches `asset_edit.html`)
///
/// - `username`, `auth_type`: **present-but-empty ⇒ keep existing**
///   (option A; the form always renders these inputs).
/// - `password`, `private_key`, `passphrase`: **present-but-empty ⇒
///   keep existing** (option A; the stored ciphertext is never
///   round-tripped through the browser, so the input is intentionally
///   rendered blank with a "Leave blank to keep current" hint).
/// - `domain` (RDP): **`Some("")` ⇒ clear it** (it's a regular text
///   input the operator can deliberately empty to remove a domain);
///   **`None` ⇒ keep existing** (defensive: a non-browser client
///   may not send the field at all).
///
/// # Cross-protocol cleanup (defense in depth)
///
/// - SSH ⇒ strip `domain` (RDP-only).
/// - RDP ⇒ strip `auth_type`, `private_key`, `passphrase` (SSH-only).
///
/// This mirrors the protocol-purity guarantee `build_connection_config`
/// provided behind `validate_auth_inputs`: a tampered request that
/// smuggles cross-protocol fields cannot persist them.
///
/// # Encryption
///
/// Plaintext credentials inserted here are encrypted downstream by
/// `encrypt_connection_config`; existing ciphertext copied from
/// `existing` round-trips untouched via `is_encrypted`, so a
/// description-only edit does not re-encrypt (and therefore does not
/// rotate) any credential.
#[allow(clippy::too_many_arguments)]
pub(crate) fn compute_updated_connection_config(
    existing: &serde_json::Value,
    asset_type: crate::models::asset::AssetType,
    username: Option<&str>,
    auth_type: Option<&str>,
    password: Option<&str>,
    private_key: Option<&str>,
    passphrase: Option<&str>,
    domain: Option<&str>,
    ssh_key_source: Option<&str>,
    ssh_public_key: Option<&str>,
    rdp_auth_mode: Option<&str>,
) -> serde_json::Value {
    use crate::models::asset::AssetType;

    // Start from the existing config so any field NOT mentioned below
    // (notably `ssh_host_key`, `ssh_host_key_fingerprint`,
    // `ssh_host_key_mismatch`, the VAU-001 RDP cert-pinning keys
    // `rdp_server_cert_fingerprint`, `rdp_server_cert_spki`,
    // `rdp_server_cert_mismatch`, plus any forward-compat keys we don't
    // yet know about) round-trips untouched.
    let mut obj = existing.as_object().cloned().unwrap_or_default();

    let trimmed_nonempty = |o: Option<&str>| {
        o.map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };

    // username: option A (blank or absent ⇒ keep existing).
    if let Some(u) = trimmed_nonempty(username) {
        obj.insert("username".to_string(), serde_json::Value::String(u));
    }

    match asset_type {
        AssetType::Ssh => {
            // RDP-only field must not exist on an SSH row.
            obj.remove("domain");

            // auth_type: option A.
            if let Some(at) = trimmed_nonempty(auth_type) {
                obj.insert("auth_type".to_string(), serde_json::Value::String(at));
            }

            // Effective auth_type after the overlay: drive the
            // cross-mode cleanup (switching password <-> ssh_key must
            // not leave dormant secrets of the other mode on the row).
            let effective_auth = obj
                .get("auth_type")
                .and_then(|v| v.as_str())
                .unwrap_or("password")
                .to_string();

            // password / private_key / passphrase: option A.
            // Non-empty values are inserted as plaintext here and
            // encrypted downstream by `encrypt_connection_config`.
            if let Some(p) = password.filter(|s| !s.is_empty()) {
                obj.insert(
                    "password".to_string(),
                    serde_json::Value::String(p.to_string()),
                );
            }
            if let Some(pk) = private_key.filter(|s| !s.is_empty()) {
                obj.insert(
                    "private_key".to_string(),
                    serde_json::Value::String(pk.to_string()),
                );
            }
            if let Some(pp) = passphrase.filter(|s| !s.is_empty()) {
                obj.insert(
                    "passphrase".to_string(),
                    serde_json::Value::String(pp.to_string()),
                );
            }

            // ssh_key_source / ssh_public_key: option A. Normalise the
            // source to the closed {generated, existing} set so a tampered
            // edit cannot persist an arbitrary string.
            if let Some(src) = trimmed_nonempty(ssh_key_source) {
                let normalised = if src == "generated" {
                    "generated"
                } else {
                    "existing"
                };
                obj.insert(
                    "ssh_key_source".to_string(),
                    serde_json::Value::String(normalised.to_string()),
                );
            }
            if let Some(pubk) = trimmed_nonempty(ssh_public_key) {
                // Rotating the public key invalidates the "pushed to
                // target" state: the freshly stored key is NOT yet in the
                // target's authorized_keys, so the operator must push it
                // again. Reset the flag when the key actually changes
                // (a description-only edit overlays no public key and
                // therefore preserves the flag).
                let prev_pubkey = obj
                    .get("ssh_public_key")
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
                if prev_pubkey.as_deref() != Some(pubk.as_str()) {
                    obj.insert(
                        "ssh_pubkey_pushed".to_string(),
                        serde_json::Value::Bool(false),
                    );
                }
                obj.insert(
                    "ssh_public_key".to_string(),
                    serde_json::Value::String(pubk),
                );
            }

            // Cross-mode cleanup: strip the unused mode's secrets so a
            // mode switch never carries a dormant credential.
            if effective_auth == "ssh_key" {
                obj.remove("password");
            } else {
                obj.remove("private_key");
                obj.remove("passphrase");
                obj.remove("ssh_public_key");
                obj.remove("ssh_key_source");
                obj.remove("ssh_pubkey_pushed");
            }
        }
        AssetType::Rdp => {
            // SSH-only fields must not exist on an RDP row.
            obj.remove("auth_type");
            obj.remove("private_key");
            obj.remove("passphrase");
            obj.remove("ssh_public_key");
            obj.remove("ssh_key_source");
            obj.remove("ssh_pubkey_pushed");

            // password: option A.
            if let Some(p) = password.filter(|s| !s.is_empty()) {
                obj.insert(
                    "password".to_string(),
                    serde_json::Value::String(p.to_string()),
                );
            }

            // domain: `Some("")` ⇒ clear; `None` ⇒ keep existing.
            if let Some(d) = domain {
                let trimmed = d.trim();
                if trimmed.is_empty() {
                    obj.remove("domain");
                } else {
                    obj.insert(
                        "domain".to_string(),
                        serde_json::Value::String(trimmed.to_string()),
                    );
                }
            }

            // rdp_auth_mode: option A (blank or absent ⇒ keep existing,
            // defaulting to ntlm when the row predates this field). A
            // present value is normalised to the closed set.
            if let Some(mode) = rdp_auth_mode.map(str::trim).filter(|s| !s.is_empty()) {
                obj.insert(
                    "rdp_auth_mode".to_string(),
                    serde_json::Value::String(normalize_rdp_auth_mode(Some(mode))),
                );
            } else if !obj.contains_key("rdp_auth_mode") {
                obj.insert(
                    "rdp_auth_mode".to_string(),
                    serde_json::Value::String(normalize_rdp_auth_mode(None)),
                );
            }
        }
        // IACS assets carry no per-asset credentials at this stage
        // (auth lives on `ews.public_key` and the EWS owns its private
        // half). Strip every credential / domain field that may have
        // sneaked in via a tampered form, and leave the rest of
        // `connection_config` (free-form metadata, host-key pinning if
        // ever introduced) untouched.
        AssetType::IacsModbus
        | AssetType::IacsOpcua
        | AssetType::IacsProfinet
        | AssetType::IacsIec104
        | AssetType::IacsEnip
        | AssetType::IacsBacnetSc
        | AssetType::IacsDnp3
        | AssetType::IacsIec61850
        | AssetType::IacsTcp => {
            obj.remove("auth_type");
            obj.remove("password");
            obj.remove("private_key");
            obj.remove("passphrase");
            obj.remove("domain");
            obj.remove("ssh_public_key");
            obj.remove("ssh_key_source");
            obj.remove("ssh_pubkey_pushed");
        }
        AssetType::Mcp => {
            obj.remove("auth_type");
            obj.remove("private_key");
            obj.remove("passphrase");
            obj.remove("domain");
            obj.remove("ssh_public_key");
            obj.remove("ssh_key_source");
            obj.remove("ssh_pubkey_pushed");

            // The upstream secret: option A (blank keeps the stored one).
            // A new value goes in clear and is sealed for the asset by
            // `encrypt_connection_config`.
            if let Some(p) = password.filter(|s| !s.is_empty()) {
                obj.insert(
                    "password".to_string(),
                    serde_json::Value::String(p.to_string()),
                );
            }
        }
        AssetType::Mysql | AssetType::Postgres => {
            // Keys of other protocols must not exist on a SQL row.
            obj.remove("auth_type");
            obj.remove("private_key");
            obj.remove("passphrase");
            obj.remove("domain");
            obj.remove("ssh_public_key");
            obj.remove("ssh_key_source");
            obj.remove("ssh_pubkey_pushed");
            obj.remove("rdp_auth_mode");

            // password: option A (blank or absent keeps the stored one).
            if let Some(p) = password.filter(|s| !s.is_empty()) {
                obj.insert(
                    "password".to_string(),
                    serde_json::Value::String(p.to_string()),
                );
            }
        }
    }

    serde_json::Value::Object(obj)
}

/// Encrypt credential fields in a connection_config JSON via vault.
///
/// Encrypts the `CREDENTIAL_FIELDS` in-place. Non-credential fields
/// (username, auth_type, host_key, etc.) are left as-is.
///
/// An MCP asset's secrets are sealed for the asset (`asset_uuid`): the
/// upstream bearer in `mcp_credentials`, the identity signing seed in
/// `mcp_identity`. The MCP proxy can open only those, for the asset its
/// session token names, so no SSH / RDP secret (shared `credentials`
/// domain) or other asset's secret can ever be sent to an MCP upstream.
pub(crate) async fn encrypt_connection_config(
    vault: &crate::ipc::VaultCryptoClient,
    config: &mut serde_json::Value,
    asset_type: crate::models::asset::AssetType,
    asset_uuid: &::uuid::Uuid,
) -> crate::error::AppResult<()> {
    let credential_fields = crate::models::asset::CREDENTIAL_FIELDS;
    let asset_id = asset_uuid.to_string();
    if let Some(obj) = config.as_object_mut() {
        for field in &credential_fields {
            if let Some(serde_json::Value::String(val)) = obj.get(*field)
                && !val.is_empty()
                && !is_encrypted(val)
            {
                let encrypted = match mcp_secret_domain(asset_type, field) {
                    Some(domain) => vault.encrypt_bound(domain, &asset_id, val).await?,
                    None => vault.encrypt("credentials", val).await?,
                };
                obj.insert(field.to_string(), serde_json::Value::String(encrypted));
            }
        }
    }
    Ok(())
}

/// The domain bound to assets a credential field of an MCP asset is sealed
/// in, or `None` for the shared `credentials` domain (every other asset).
pub(crate) fn mcp_secret_domain(
    asset_type: crate::models::asset::AssetType,
    field: &str,
) -> Option<&'static str> {
    use shared::vault_envelope::{DOMAIN_MCP_CREDENTIALS, DOMAIN_MCP_IDENTITY};
    match (asset_type, field) {
        (
            crate::models::asset::AssetType::Mcp,
            crate::services::mcp_identity_key::SIGNING_KEY_FIELD,
        ) => Some(DOMAIN_MCP_IDENTITY),
        (crate::models::asset::AssetType::Mcp, _) => Some(DOMAIN_MCP_CREDENTIALS),
        _ => None,
    }
}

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

/// Fallback handler for unmatched routes.
/// Redirects to the home page instead of returning a 404.
pub async fn fallback_handler() -> Redirect {
    Redirect::to("/")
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
    browser_tz: BrowserTz,
) -> Result<impl IntoResponse, AppError> {
    let base = BaseTemplate::new("Login".to_string(), None, browser_tz.0);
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
