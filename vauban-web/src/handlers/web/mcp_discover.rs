//! Admin MCP tool discovery — web handlers.
//!
//! `POST /assets/manage/{uuid}/discover-mcp-tools` talks to the
//! upstream MCP server, persists the catalogue on the asset, then
//! redirects back to the edit page.

use super::*;
use crate::error::AppResult;
use crate::models::asset::{Asset, AssetType};
use crate::schema::{asset_asset_groups, asset_groups, assets};
use crate::services::mcp_discover::{
    DiscoveredTool, GroupCatalogTool, ToolCatalogStatus, apply_discovered_catalog,
    apply_discovered_instructions_at, apply_discovered_server_card, approval_audit_details,
    approval_is_current, approve_all_catalog, approve_tool_in_catalog, catalog_from_asset,
    disapprove_tool_in_catalog, discover_tools_from_upstream, merge_approved_group_catalog,
};
use crate::services::mcp_lost_answer::answer_lost;
use crate::services::mcp_rule_prune::prune_after_asset_change;
use diesel::{ExpressionMethods, OptionalExtension, QueryDsl};
use diesel_async::RunQueryDsl;

const VIRTUAL_ALL_ASSETS_UUID: &str = "00000000-0000-0000-0000-000000000a11";

/// The asset an action names, on a connection given back at once: none of
/// these actions holds one while it asks the server, the audit,
/// vauban-access or the proxy.
/// No connection is kept. `Err` is the sentence for the page; the cause is
/// logged.
async fn asset_of_action(
    state: &AppState,
    uuid: ::uuid::Uuid,
) -> Result<Option<Asset>, &'static str> {
    let mut conn = state.db_pool.get().await.map_err(|e| {
        tracing::error!(error = %e, "MCP catalogue action: no database connection");
        "Database connection error"
    })?;
    assets::table
        .filter(assets::uuid.eq(uuid))
        .filter(assets::is_deleted.eq(false))
        .first(&mut conn)
        .await
        .optional()
        .map_err(|e| {
            tracing::error!(error = %e, "MCP catalogue action: asset unreadable");
            "Database error"
        })
}

/// Waits between two tries of a catalogue write: the action is audited, so
/// a database away for a moment does not undo it.
const STORE_WAITS: [std::time::Duration; 3] = [
    std::time::Duration::from_millis(200),
    std::time::Duration::from_secs(1),
    std::time::Duration::from_secs(3),
];

/// Write an audited catalogue change into the document as it is now, and
/// only while the asset still names the server `asset` had (its host, port
/// and certificate pin): what an administrator saw of one server is never
/// stored on another.
async fn store_catalogue(
    state: &AppState,
    asset: &Asset,
    next: impl Fn(&serde_json::Value) -> Option<serde_json::Value>,
) -> Result<Stored, String> {
    use crate::models::asset::{ConfigUpdate, update_connection_config_on};
    use crate::services::mcp_session::mcp_upstream_tls_pin;
    use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
    let pin = mcp_upstream_tls_pin(&asset.connection_config).ok();
    let moved = AtomicBool::new(false);
    // What the last try sent, and whether the answer of one was lost: such a
    // write may have been made.
    let sent = std::sync::Mutex::new(None::<serde_json::Value>);
    let (landed, lost) = (AtomicBool::new(false), AtomicBool::new(false));
    let guarded = |current: &serde_json::Value, host: &str, port: i32| {
        if host != asset.hostname || port != asset.port || mcp_upstream_tls_pin(current).ok() != pin
        {
            moved.store(true, Relaxed);
            return None;
        }
        let mut sent = sent.lock().unwrap_or_else(|e| e.into_inner());
        if AtomicBool::load(&lost, Relaxed) && sent.as_ref() == Some(current) {
            landed.store(true, Relaxed);
            return None;
        }
        sent.clone_from(&next(current));
        sent.clone()
    };
    let (guarded, lost_ref) = (&guarded, &lost);
    let done =
        crate::services::mcp_persist::until_done("MCP catalogue", &STORE_WAITS, || async move {
            let mut conn = state.db_pool.get().await.map_err(|e| e.to_string())?;
            update_connection_config_on(&mut conn, asset.id, guarded)
                .await
                .map_err(|e| {
                    lost_ref.fetch_or(answer_lost(&e), Relaxed);
                    e.to_string()
                })
        })
        .await;
    let in_doubt = lost.into_inner();
    let done = match done {
        Ok(done) => done,
        Err(_) if in_doubt => return Ok(Stored::Unknown),
        Err(e) => return Err(e),
    };
    Ok(match done {
        ConfigUpdate::Unchanged if landed.into_inner() => Stored::Written,
        ConfigUpdate::Unchanged | ConfigUpdate::Conflict if in_doubt => Stored::Unknown,
        ConfigUpdate::Unchanged if moved.into_inner() => Stored::ServerChanged,
        ConfigUpdate::Unchanged => Stored::Unchanged,
        ConfigUpdate::Conflict => Stored::Conflict,
        ConfigUpdate::Stored(_) => Stored::Written,
    })
}

/// How [`store_catalogue`] ended.
enum Stored {
    Written,
    /// Nothing to write in the catalogue as it is now.
    Unchanged,
    /// The document kept changing under the write.
    Conflict,
    /// The asset names another server since it was read.
    ServerChanged,
    /// The answer of a write was lost, and the catalogue does not say.
    Unknown,
}

#[derive(Debug, serde::Deserialize)]
pub struct DiscoverMcpToolsForm {
    pub csrf_token: String,
}

/// POST `/assets/manage/{uuid}/discover-mcp-tools`
pub async fn discover_mcp_tools_web(
    State(state): State<AppState>,
    auth_user: WebAuthUser,
    perms: crate::auth::PermissionContext,
    incoming_flash: IncomingFlash,
    jar: CookieJar,
    axum::extract::Path(uuid_str): axum::extract::Path<String>,
    Form(form): Form<DiscoverMcpToolsForm>,
) -> Response {
    let flash = incoming_flash.flash();
    let edit_url = format!("/assets/manage/{uuid_str}/edit");

    let csrf_cookie = jar.get(crate::middleware::csrf::CSRF_COOKIE_NAME);
    if !crate::middleware::csrf::validate_double_submit(
        state.config.secret_key.expose_secret().as_bytes(),
        csrf_cookie.map(|c| c.value()),
        &form.csrf_token,
    ) {
        return flash_redirect(flash.error("Invalid CSRF token"), &edit_url);
    }

    if !perms.assets_manage {
        return flash_redirect(
            flash.error("Only administrators can discover MCP tools"),
            "/assets/manage",
        );
    }

    let asset_uuid = match ::uuid::Uuid::parse_str(&uuid_str) {
        Ok(u) => u,
        Err(_) => return flash_redirect(flash.error("Invalid asset identifier"), "/assets/manage"),
    };

    let asset = match asset_of_action(&state, asset_uuid).await {
        Ok(Some(a)) => a,
        Ok(None) => return flash_redirect(flash.error("Asset not found"), "/assets/manage"),
        Err(said) => return flash_redirect(flash.error(said), &edit_url),
    };

    if asset.asset_type != AssetType::Mcp {
        return flash_redirect(
            flash.error("Tool discovery is only available for MCP assets"),
            &edit_url,
        );
    }

    let discovered =
        match discover_tools_from_upstream(&state, &asset, &auth_user.uuid, &auth_user.username)
            .await
        {
            Ok(t) => t,
            Err(e) => {
                // The cause can be text chosen by the upstream server
                // (a JSON-RPC error message) or by another service: it
                // goes to the log, the browser gets a constant sentence.
                tracing::warn!(asset = %uuid_str, error = %e, "MCP tool discovery failed");
                if discovery_failed_sentence(&e) == shared::mcp_policy::SERVER_CERTIFICATE_CHANGED {
                    crate::services::target_identity::mark(
                        &state,
                        asset.uuid,
                        crate::models::asset::TrustAnchorFlag::McpServerCertMismatch,
                        &asset.connection_config,
                    )
                    .await;
                }
                return flash_redirect(flash.error(discovery_failed_sentence(&e)), &edit_url);
            }
        };

    crate::services::target_identity::seen_again(
        &state,
        asset.uuid,
        crate::models::asset::TrustAnchorFlag::McpServerCertMismatch,
        &asset.connection_config,
    )
    .await;
    let tools = discovered.tools;
    if tools.is_empty() {
        return flash_redirect(
            flash.error("Upstream MCP server returned no tools"),
            &edit_url,
        );
    }

    // Audited before anything is written: refused, the catalogue stays.
    let details = serde_json::json!({
        "asset": uuid_str,
        "action": "mcp_discover",
        "tools": tools.len(),
    });
    if !audited_first(&state, &auth_user.uuid, &details).await {
        return flash_redirect(flash.error(AUDIT_REFUSED_MESSAGE), &edit_url);
    }

    // The catalogue is merged into the document as it is NOW, not into
    // the copy read before the round trip to the upstream server: a
    // change stored meanwhile (an approval, a drift notice) is kept.
    let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let merge = |current: &serde_json::Value| {
        Some(apply_discovered_server_card(
            apply_discovered_instructions_at(
                apply_discovered_catalog(current.clone(), &tools),
                discovered.instructions.as_deref(),
                &now,
            ),
            discovered.server_card.as_ref(),
        ))
    };
    match store_catalogue(&state, &asset, merge).await {
        Ok(Stored::Unknown) => {
            nobody_knows(&state, &auth_user.uuid, &details).await;
            tools_changed(&state, &auth_user.uuid).await;
            return flash_redirect(flash.error(OUTCOME_UNKNOWN_MESSAGE), &edit_url);
        }
        Ok(Stored::Conflict) => {
            tracing::warn!(asset = %uuid_str, "MCP catalogue changed concurrently; not saved");
            not_applied(&state, &auth_user.uuid, &details, NOT_APPLIED_CONFLICT).await;
            return flash_redirect(
                flash.error("The asset changed while tools were being discovered. Try again."),
                &edit_url,
            );
        }
        Ok(Stored::ServerChanged) => {
            tracing::warn!(asset = %uuid_str, "the asset names another MCP server since; not saved");
            not_applied(
                &state,
                &auth_user.uuid,
                &details,
                NOT_APPLIED_SERVER_CHANGED,
            )
            .await;
            return flash_redirect(flash.error(SERVER_CHANGED_MESSAGE), &edit_url);
        }
        Ok(Stored::Written | Stored::Unchanged) => {}
        Err(e) => {
            tracing::error!(error = %e, "persist MCP catalogue failed");
            not_applied(&state, &auth_user.uuid, &details, NOT_APPLIED_DATABASE).await;
            return flash_redirect(flash.error("Failed to save discovered tools"), &edit_url);
        }
    }
    prune_after_asset_change(&state, asset.id, "mcp_discover").await;
    tools_changed(&state, &auth_user.uuid).await;

    // The names are upstream text and there can be hundreds: the flash
    // is a cookie. The panel below lists them.
    let found = tools.len();
    flash_redirect(
        flash.success(format!(
            "Discovery found {found} tool(s). New or changed tools are pending: review and approve them before sessions can use them."
        )),
        &edit_url,
    )
}

#[derive(Debug, serde::Deserialize)]
pub struct ApproveMcpToolsForm {
    pub csrf_token: String,
    /// When set, approve only this tool; otherwise approve all pending.
    pub tool_name: Option<String>,
    /// What the page showed for this approval: the fingerprint of the
    /// tool (or of the instructions), or the pending digest for
    /// "Approve all" (`mcp_discover::approval_is_current`).
    pub shown: Option<String>,
}

/// Shown when a discovery fails, whatever the cause.
pub const DISCOVERY_FAILED_MESSAGE: &str =
    "Tool discovery failed. The cause is in the vauban-web log.";

/// What the administrator reads of a failed discovery: a sentence of
/// Vauban's own when the cause is one they can act on, else the constant.
fn discovery_failed_sentence(e: &AppError) -> &'static str {
    match e {
        AppError::Validation(m) => shared::mcp_policy::discover_sentence(m),
        AppError::Unavailable { sentence, .. } => Some(*sentence),
        _ => None,
    }
    .unwrap_or(DISCOVERY_FAILED_MESSAGE)
}

/// Shown when the asset was given another server while the action ran.
pub const SERVER_CHANGED_MESSAGE: &str = "Nothing was saved: the asset now points to another MCP server than the one this action was about. Open it again and run Discover.";

/// Shown when the audit service did not confirm a catalogue action:
/// nothing is written until it is audited.
pub const AUDIT_REFUSED_MESSAGE: &str =
    "Nothing was saved: the audit log did not confirm this action. Try again.";

/// `reason` of a correction: the catalogue kept changing under the write.
pub const NOT_APPLIED_CONFLICT: &str = "conflict";
/// `reason` of a correction: the catalogue no longer matched what was
/// approved (or held nothing left to disapprove) when the write came.
pub const NOT_APPLIED_STALE: &str = "stale";
/// `reason` of a correction: the asset names another server than the one
/// the action was about.
pub const NOT_APPLIED_SERVER_CHANGED: &str = "server_changed";
/// `reason` of a correction: the database failed a read or the write.
pub const NOT_APPLIED_DATABASE: &str = "database_error";
/// `reason` of a correction: the access rules could not be pruned first.
pub const NOT_APPLIED_PRUNE_FAILED: &str = "rule_prune_failed";

/// Send the critical audit event of an administrator's catalogue action
/// before it is written. `false`: the audit service did not confirm it,
/// and the caller writes nothing.
async fn audited_first(state: &AppState, user: &str, details: &serde_json::Value) -> bool {
    let event = crate::ipc::AuditEvent::new(
        shared::messages::AuditEventType::AssetUpdated,
        details.to_string(),
    )
    .user(user.to_string());
    let correction = || correction_of(user, details, NOT_APPLIED_AUDIT);
    match crate::services::audit::announce(state, event, correction).await {
        Ok(()) => true,
        Err(e) => {
            tracing::error!(error = %e, "MCP catalogue action refused: audit not confirmed");
            false
        }
    }
}

/// `reason` of a correction: the audit confirmed the line too late, and
/// the action was refused.
pub const NOT_APPLIED_AUDIT: &str = "audit_not_confirmed";

/// The open visits lose at once the tools a discovery sent back to be
/// approved, or that the server no longer has.
async fn tools_changed(state: &AppState, actor: &str) {
    let by = crate::services::session_termination::decided_by(state, actor).await;
    crate::services::mcp_recheck::notify_policy_changed(state, by).await;
}

/// The line of a catalogue action whose write may have been made.
async fn nobody_knows(state: &AppState, user: &str, details: &serde_json::Value) {
    let line = crate::services::mcp_drift::outcome_unknown(details);
    let event = crate::ipc::AuditEvent::new(
        shared::messages::AuditEventType::AssetUpdated,
        line.to_string(),
    )
    .user(user.to_string());
    // Not waited for: the visits a lost disapproval cuts end next.
    crate::services::audit::correct_apart(state, event);
}

/// Shown when the database went away before it said whether a catalogue
/// action was saved.
pub const OUTCOME_UNKNOWN_MESSAGE: &str = "The database went away before it answered: this action may have been saved. Open the asset again to see its tools.";

/// Correct an audited catalogue action whose write did not land: the same
/// details, `action` suffixed `_not_applied` and the `reason`, through the
/// confirmed path, so the log never keeps an approval, a disapproval or a
/// discovery that did not happen.
async fn not_applied(state: &AppState, user: &str, details: &serde_json::Value, reason: &str) {
    crate::services::audit::correct(state, correction_of(user, details, reason)).await;
}

fn correction_of(user: &str, details: &serde_json::Value, reason: &str) -> crate::ipc::AuditEvent {
    crate::ipc::AuditEvent::new(
        shared::messages::AuditEventType::AssetUpdated,
        not_applied_details(details, reason).to_string(),
    )
    .user(user.to_string())
}

/// The details of the correcting line for `details`.
pub fn not_applied_details(details: &serde_json::Value, reason: &str) -> serde_json::Value {
    let mut out = details.clone();
    let action = details["action"].as_str().unwrap_or("mcp_catalogue");
    out["action"] = format!("{action}_not_applied").into();
    out["reason"] = reason.into();
    out
}

/// Shown when an approval no longer matches the catalogue.
pub const APPROVAL_STALE_MESSAGE: &str = "The catalogue changed since this page was shown. Nothing was approved: review it and approve again.";

/// POST `/assets/manage/{uuid}/approve-mcp-tools`
pub async fn approve_mcp_tools_web(
    State(state): State<AppState>,
    auth_user: WebAuthUser,
    perms: crate::auth::PermissionContext,
    incoming_flash: IncomingFlash,
    jar: CookieJar,
    axum::extract::Path(uuid_str): axum::extract::Path<String>,
    Form(form): Form<ApproveMcpToolsForm>,
) -> Response {
    let flash = incoming_flash.flash();
    let edit_url = format!("/assets/manage/{uuid_str}/edit");

    let csrf_cookie = jar.get(crate::middleware::csrf::CSRF_COOKIE_NAME);
    if !crate::middleware::csrf::validate_double_submit(
        state.config.secret_key.expose_secret().as_bytes(),
        csrf_cookie.map(|c| c.value()),
        &form.csrf_token,
    ) {
        return flash_redirect(flash.error("Invalid CSRF token"), &edit_url);
    }

    if !perms.assets_manage {
        return flash_redirect(
            flash.error("Only administrators can approve MCP tools"),
            "/assets/manage",
        );
    }

    let asset_uuid = match ::uuid::Uuid::parse_str(&uuid_str) {
        Ok(u) => u,
        Err(_) => return flash_redirect(flash.error("Invalid asset identifier"), "/assets/manage"),
    };

    let asset = match asset_of_action(&state, asset_uuid).await {
        Ok(Some(a)) => a,
        Ok(None) => return flash_redirect(flash.error("Asset not found"), "/assets/manage"),
        Err(said) => return flash_redirect(flash.error(said), &edit_url),
    };

    if asset.asset_type != AssetType::Mcp {
        return flash_redirect(
            flash.error("Tool approval is only available for MCP assets"),
            &edit_url,
        );
    }

    let tool_name = form
        .tool_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let shown = form.shown.as_deref().unwrap_or_default();
    // A page that no longer matches is refused before anything is
    // recorded; the write below checks again against the catalogue then.
    if !approval_is_current(&asset.connection_config, tool_name, shown) {
        return flash_redirect(flash.error(APPROVAL_STALE_MESSAGE), &edit_url);
    }
    let details = approval_audit_details(&uuid_str, tool_name, &asset.connection_config);
    if !audited_first(&state, &auth_user.uuid, &details).await {
        return flash_redirect(flash.error(AUDIT_REFUSED_MESSAGE), &edit_url);
    }

    // Rules first: names left there for a tool not yet approved must be
    // gone before the approval turns them into grants.
    if let Err(e) =
        crate::services::mcp_rule_prune::prune_before_asset_change(&state, asset.id).await
    {
        tracing::error!(asset = %uuid_str, error = %e, "MCP approve refused: rule prune failed");
        not_applied(&state, &auth_user.uuid, &details, NOT_APPLIED_PRUNE_FAILED).await;
        return flash_redirect(flash.error(APPROVAL_PRUNE_FAILED_MESSAGE), &edit_url);
    }

    // Approve in the document as it is now, not in the copy read above.
    let approve = |current: &serde_json::Value| {
        // An approval counts only for what the page showed.
        if !approval_is_current(current, tool_name, shown) {
            return None;
        }
        Some(match tool_name {
            Some(name) => approve_tool_in_catalog(current.clone(), name),
            None => approve_all_catalog(current.clone()),
        })
    };
    match store_catalogue(&state, &asset, approve).await {
        Ok(Stored::Unknown) => {
            nobody_knows(&state, &auth_user.uuid, &details).await;
            return flash_redirect(flash.error(OUTCOME_UNKNOWN_MESSAGE), &edit_url);
        }
        Ok(Stored::Conflict) => {
            tracing::warn!(asset = %uuid_str, "MCP catalogue changed concurrently; approval not saved");
            not_applied(&state, &auth_user.uuid, &details, NOT_APPLIED_CONFLICT).await;
            return flash_redirect(
                flash.error("The asset changed while the approval was being saved. Try again."),
                &edit_url,
            );
        }
        Ok(Stored::Unchanged) => {
            tracing::warn!(asset = %uuid_str, "MCP approval does not match the catalogue; not saved");
            not_applied(&state, &auth_user.uuid, &details, NOT_APPLIED_STALE).await;
            return flash_redirect(flash.error(APPROVAL_STALE_MESSAGE), &edit_url);
        }
        Ok(Stored::ServerChanged) => {
            tracing::warn!(asset = %uuid_str, "the asset names another MCP server since; not saved");
            not_applied(
                &state,
                &auth_user.uuid,
                &details,
                NOT_APPLIED_SERVER_CHANGED,
            )
            .await;
            return flash_redirect(flash.error(SERVER_CHANGED_MESSAGE), &edit_url);
        }
        Ok(Stored::Written) => {}
        Err(e) => {
            tracing::error!(error = %e, "persist MCP tool approval failed");
            not_applied(&state, &auth_user.uuid, &details, NOT_APPLIED_DATABASE).await;
            return flash_redirect(flash.error("Failed to save approvals"), &edit_url);
        }
    }
    prune_after_asset_change(&state, asset.id, "mcp_approve").await;

    flash_redirect(
        flash.success("MCP tool catalogue updated (approved tools available for sessions)"),
        &edit_url,
    )
}

#[derive(Debug, serde::Deserialize)]
pub struct DisapproveMcpToolForm {
    pub csrf_token: String,
    pub tool_name: String,
}

/// Shown when the access rules could not be cleaned before an approval.
pub const APPROVAL_PRUNE_FAILED_MESSAGE: &str =
    "Nothing was approved: the access rules could not be checked first. Try again.";

/// Shown when the named tool cannot be disapproved (unknown, gone from the
/// server, or already disapproved).
pub const DISAPPROVE_NOTHING_MESSAGE: &str =
    "Nothing was disapproved: the tool is not approved or pending on this asset.";

/// POST `/assets/manage/{uuid}/disapprove-mcp-tool`
///
/// No `shown` value: taking a tool away never grants anything, and a
/// refusal must not fail because a drift notice arrived meanwhile.
pub async fn disapprove_mcp_tool_web(
    State(state): State<AppState>,
    auth_user: WebAuthUser,
    perms: crate::auth::PermissionContext,
    incoming_flash: IncomingFlash,
    jar: CookieJar,
    axum::extract::Path(uuid_str): axum::extract::Path<String>,
    Form(form): Form<DisapproveMcpToolForm>,
) -> Response {
    let flash = incoming_flash.flash();
    let edit_url = format!("/assets/manage/{uuid_str}/edit");

    let csrf_cookie = jar.get(crate::middleware::csrf::CSRF_COOKIE_NAME);
    if !crate::middleware::csrf::validate_double_submit(
        state.config.secret_key.expose_secret().as_bytes(),
        csrf_cookie.map(|c| c.value()),
        &form.csrf_token,
    ) {
        return flash_redirect(flash.error("Invalid CSRF token"), &edit_url);
    }

    if !perms.assets_manage {
        return flash_redirect(
            flash.error("Only administrators can disapprove MCP tools"),
            "/assets/manage",
        );
    }

    let asset_uuid = match ::uuid::Uuid::parse_str(&uuid_str) {
        Ok(u) => u,
        Err(_) => return flash_redirect(flash.error("Invalid asset identifier"), "/assets/manage"),
    };

    let asset = match asset_of_action(&state, asset_uuid).await {
        Ok(Some(a)) => a,
        Ok(None) => return flash_redirect(flash.error("Asset not found"), "/assets/manage"),
        Err(said) => return flash_redirect(flash.error(said), &edit_url),
    };

    if asset.asset_type != AssetType::Mcp {
        return flash_redirect(
            flash.error("Tool approval is only available for MCP assets"),
            &edit_url,
        );
    }

    let tool_name = form.tool_name.trim();
    // Nothing to take away: refused before anything is recorded.
    if disapprove_tool_in_catalog(asset.connection_config.clone(), tool_name).is_none() {
        return flash_redirect(flash.error(DISAPPROVE_NOTHING_MESSAGE), &edit_url);
    }
    // Built as JSON, not by format: the tool name is form input.
    let details = serde_json::json!({
        "asset": uuid_str,
        "action": "mcp_disapprove_tool",
        "tool": tool_name,
    });
    if !audited_first(&state, &auth_user.uuid, &details).await {
        return flash_redirect(flash.error(AUDIT_REFUSED_MESSAGE), &edit_url);
    }
    // The visits this takes a grant from, read while the tool still counts.
    let granted =
        match crate::services::rule_revoke::visits_granted_tool(&state, &asset, tool_name).await {
            Ok(v) => v,
            Err(e) => {
                tracing::error!(error = %e, "list visits granted the tool failed");
                not_applied(&state, &auth_user.uuid, &details, NOT_APPLIED_DATABASE).await;
                return flash_redirect(flash.error("Database error"), &edit_url);
            }
        };
    let disapprove =
        |current: &serde_json::Value| disapprove_tool_in_catalog(current.clone(), tool_name);
    let mut in_doubt = false;
    match store_catalogue(&state, &asset, disapprove).await {
        // The tool may be gone: the visits that had it end all the same.
        Ok(Stored::Unknown) => {
            nobody_knows(&state, &auth_user.uuid, &details).await;
            in_doubt = true;
        }
        Ok(Stored::Conflict) => {
            tracing::warn!(asset = %uuid_str, "MCP catalogue changed concurrently; disapproval not saved");
            not_applied(&state, &auth_user.uuid, &details, NOT_APPLIED_CONFLICT).await;
            return flash_redirect(
                flash.error("The asset changed while the disapproval was being saved. Try again."),
                &edit_url,
            );
        }
        Ok(Stored::Unchanged) => {
            not_applied(&state, &auth_user.uuid, &details, NOT_APPLIED_STALE).await;
            return flash_redirect(flash.error(DISAPPROVE_NOTHING_MESSAGE), &edit_url);
        }
        Ok(Stored::ServerChanged) => {
            tracing::warn!(asset = %uuid_str, "the asset names another MCP server since; not saved");
            not_applied(
                &state,
                &auth_user.uuid,
                &details,
                NOT_APPLIED_SERVER_CHANGED,
            )
            .await;
            return flash_redirect(flash.error(SERVER_CHANGED_MESSAGE), &edit_url);
        }
        Ok(Stored::Written) => {}
        Err(e) => {
            tracing::error!(error = %e, "persist MCP tool disapproval failed");
            not_applied(&state, &auth_user.uuid, &details, NOT_APPLIED_DATABASE).await;
            return flash_redirect(flash.error("Failed to save the disapproval"), &edit_url);
        }
    }
    prune_after_asset_change(&state, asset.id, "mcp_disapprove").await;
    // An administrator took a grant away: like an access-rule change, the
    // visits that held it end, with a sentence that names the tool. A new
    // visit gets the narrower grant. Visits that never had the tool go on.
    let ended = crate::services::rule_revoke::revoke_sessions_for_tool_disapproval(
        &state,
        &granted,
        tool_name,
        &asset.name,
        crate::services::session_termination::decided_by(&state, &auth_user.uuid).await,
    )
    .await;
    // Safety net for anything the list above missed (a visit opened in
    // between): the recheck pushes the narrower allow-list.
    crate::services::mcp_recheck::notify_policy_changed(
        &state,
        crate::services::session_termination::decided_by(&state, &auth_user.uuid).await,
    )
    .await;
    let owners = crate::services::mcp_tool_drift::owners_of(&state, &ended).await;
    let html = crate::services::mcp_tool_drift::disapproved_notice_html(&asset.name, tool_name);
    for owner in &owners {
        state
            .user_connections
            .send_personalized(owner, |_| html.clone())
            .await;
    }

    if in_doubt {
        return flash_redirect(flash.error(OUTCOME_UNKNOWN_MESSAGE), &edit_url);
    }
    let n = ended.len();
    flash_redirect(
        flash.success(format!(
            "MCP tool disapproved. {n} open session(s) that used it were closed."
        )),
        &edit_url,
    )
}

async fn mcp_assets_in_group(
    conn: &mut crate::db::DbConnection,
    asset_group_id: i32,
) -> AppResult<Vec<Asset>> {
    let virtual_uuid = ::uuid::Uuid::parse_str(VIRTUAL_ALL_ASSETS_UUID)
        .map_err(|e| AppError::Internal(anyhow::anyhow!("virtual uuid: {e}")))?;

    let is_virtual: bool = asset_groups::table
        .filter(asset_groups::id.eq(asset_group_id))
        .filter(asset_groups::uuid.eq(virtual_uuid))
        .select(asset_groups::id)
        .first::<i32>(conn)
        .await
        .optional()?
        .is_some();

    if is_virtual {
        Ok(assets::table
            .filter(assets::is_deleted.eq(false))
            .filter(assets::asset_type.eq(AssetType::Mcp))
            .load(conn)
            .await?)
    } else {
        Ok(assets::table
            .inner_join(asset_asset_groups::table.on(asset_asset_groups::asset_id.eq(assets::id)))
            .filter(asset_asset_groups::asset_group_id.eq(asset_group_id))
            .filter(assets::is_deleted.eq(false))
            .filter(assets::asset_type.eq(AssetType::Mcp))
            .select(assets::all_columns)
            .load(conn)
            .await?)
    }
}

/// Union of **approved** MCP tools for every MCP asset in an
/// asset group, with the asset names that expose each tool.
// allow-ungated: catalogue helper; callers already gate assets:manage or access_rules:read
pub async fn load_mcp_group_catalog(
    conn: &mut crate::db::DbConnection,
    asset_group_id: i32,
) -> AppResult<Vec<GroupCatalogTool>> {
    let mcp_assets = mcp_assets_in_group(conn, asset_group_id).await?;
    let pairs: Vec<(String, Vec<DiscoveredTool>)> = mcp_assets
        .iter()
        .map(|a| (a.name.clone(), catalog_from_asset(a)))
        .collect();
    Ok(merge_approved_group_catalog(&pairs))
}

/// Union of **approved** MCP tools for every MCP asset in an
/// asset group (virtual "All assets" → every non-deleted MCP asset).
// allow-ungated: catalogue helper; callers already gate assets:manage or access_rules:read
pub async fn load_mcp_tools_for_asset_group(
    conn: &mut crate::db::DbConnection,
    asset_group_id: i32,
) -> AppResult<Vec<DiscoveredTool>> {
    Ok(load_mcp_group_catalog(conn, asset_group_id)
        .await?
        .into_iter()
        .map(|t| DiscoveredTool {
            name: t.name,
            description: t.description,
            status: Some(ToolCatalogStatus::Approved),
            ..Default::default()
        })
        .collect())
}

#[cfg(test)]
mod tests {
    /// Every handler here that writes the catalogue sends its critical
    /// audit event first, never falls back to the fire-and-forget audit,
    /// and corrects the audited line on every way out that leaves the
    /// catalogue unwritten.
    #[test]
    fn every_catalogue_write_is_audited_first() {
        let src = include_str!("mcp_discover.rs");
        let prod = src.split("#[cfg(test)]").next().unwrap();
        let handlers: Vec<&str> = prod.split("\npub async fn ").skip(1).collect();
        let mut writers = 0;
        for body in handlers {
            let name = body.split('(').next().unwrap();
            let Some(write) = body.find("store_catalogue(&state") else {
                continue;
            };
            writers += 1;
            let audit = body.find("audited_first(&state").unwrap_or(usize::MAX);
            assert!(audit < write, "{name} writes before its audit");
            assert!(
                !body.contains("crate::services::emit_audit("),
                "{name} audits after the write"
            );
            let after_audit = &body[audit..];
            let refused = after_audit
                .find("AUDIT_REFUSED_MESSAGE")
                .expect("the audit refusal returns");
            let after_refusal = &after_audit[refused..];
            let after_refusal = &after_refusal[after_refusal.find('}').unwrap()..];
            let exits: Vec<&str> = after_refusal.split("return flash_redirect(").collect();
            assert!(exits.len() > 1, "{name} has lost-write exits");
            let mut in_doubt = 0;
            for (i, pair) in exits.windows(2).enumerate() {
                // The one that cannot tell says so in the log, and only there.
                let doubt = pair[1].starts_with("flash.error(OUTCOME_UNKNOWN_MESSAGE)");
                in_doubt += usize::from(doubt);
                let corrected = if doubt {
                    exits[..=i].concat().contains(" nobody_knows(&state")
                } else {
                    pair[0].contains(" not_applied(")
                };
                assert!(
                    corrected,
                    "{name}: exit {i} after the audit leaves the audited line uncorrected"
                );
            }
            assert_eq!(in_doubt, 1, "{name}: one exit in doubt");
            assert_eq!(body.matches(" nobody_knows(&state").count(), 1, "{name}");
        }
        assert_eq!(writers, 3, "discover, approve, disapprove");
    }

    /// No action here keeps a database connection while it asks something of
    /// another process or of the pool again.
    #[test]
    fn no_catalogue_action_holds_a_connection() {
        let src = include_str!("mcp_discover.rs");
        let prod = src.split("#[cfg(test)]").next().unwrap();
        assert_eq!(prod.matches("db_pool.get()").count(), 2);
        assert!(!prod.contains("&mut conn, asset.id, approve"));
    }

    /// Text chosen by the server never reaches the page; a cause Vauban
    /// names does.
    #[test]
    fn attack_a_failed_discovery_shows_only_vauban_sentences() {
        use super::{DISCOVERY_FAILED_MESSAGE, discovery_failed_sentence};
        use crate::error::AppError;
        use shared::mcp_policy as p;
        for (cause, want) in [
            (
                "MCP upstream error: <b>pay here</b>",
                DISCOVERY_FAILED_MESSAGE,
            ),
            (p::DISCOVER_TOO_SLOW, p::DISCOVER_TOO_SLOW),
            (p::DISCOVER_UNKNOWN_VERSION, p::DISCOVER_UNKNOWN_VERSION),
            (p::DISCOVER_LIST_TOO_LARGE, p::DISCOVER_LIST_TOO_LARGE),
            (p::DISCOVER_TEXT_TOO_LARGE, p::DISCOVER_TEXT_TOO_LARGE),
            (p::OPEN_CERTIFICATE_CHANGED, p::SERVER_CERTIFICATE_CHANGED),
        ] {
            let got = discovery_failed_sentence(&AppError::Validation(cause.into()));
            assert_eq!(got, want, "{cause}");
        }
        let other = AppError::Ipc("secret detail".into());
        assert_eq!(discovery_failed_sentence(&other), DISCOVERY_FAILED_MESSAGE);
    }

    /// Wire: an auditor reads these; they are frozen literally.
    #[test]
    fn a_correction_names_the_action_and_the_reason() {
        let details = serde_json::json!({"asset": "a", "action": "mcp_approve_tools", "tool": "t"});
        assert_eq!(
            super::not_applied_details(&details, super::NOT_APPLIED_STALE).to_string(),
            r#"{"action":"mcp_approve_tools_not_applied","asset":"a","reason":"stale","tool":"t"}"#
        );
        assert_eq!(
            [
                super::NOT_APPLIED_CONFLICT,
                super::NOT_APPLIED_STALE,
                super::NOT_APPLIED_DATABASE,
                super::NOT_APPLIED_PRUNE_FAILED,
            ],
            ["conflict", "stale", "database_error", "rule_prune_failed"]
        );
        assert_eq!(super::NOT_APPLIED_SERVER_CHANGED, "server_changed");
        assert_eq!(super::NOT_APPLIED_AUDIT, "audit_not_confirmed");
        assert_eq!(
            super::AUDIT_REFUSED_MESSAGE,
            "Nothing was saved: the audit log did not confirm this action. Try again."
        );
    }
}
