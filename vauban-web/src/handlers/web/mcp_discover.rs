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
use crate::services::mcp_rule_prune::prune_after_asset_change;
use diesel::{ExpressionMethods, OptionalExtension, QueryDsl};
use diesel_async::RunQueryDsl;

const VIRTUAL_ALL_ASSETS_UUID: &str = "00000000-0000-0000-0000-000000000a11";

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

    let mut conn = match state.db_pool.get().await {
        Ok(c) => c,
        Err(_) => {
            return flash_redirect(flash.error("Database connection error"), &edit_url);
        }
    };

    let asset: Asset = match assets::table
        .filter(assets::uuid.eq(asset_uuid))
        .filter(assets::is_deleted.eq(false))
        .first(&mut conn)
        .await
    {
        Ok(a) => a,
        Err(diesel::result::Error::NotFound) => {
            return flash_redirect(flash.error("Asset not found"), "/assets/manage");
        }
        Err(e) => {
            tracing::error!(error = %e, "load asset for MCP discover failed");
            return flash_redirect(flash.error("Database error"), &edit_url);
        }
    };

    if asset.asset_type != AssetType::Mcp {
        return flash_redirect(
            flash.error("Tool discovery is only available for MCP assets"),
            &edit_url,
        );
    }

    let discovered =
        match discover_tools_from_upstream(&state, &asset, &auth_user.uuid.to_string()).await {
            Ok(t) => t,
            Err(e) => {
                // The cause can be text chosen by the upstream server
                // (a JSON-RPC error message) or by another service: it
                // goes to the log, the browser gets a constant sentence.
                tracing::warn!(asset = %uuid_str, error = %e, "MCP tool discovery failed");
                return flash_redirect(flash.error(DISCOVERY_FAILED_MESSAGE), &edit_url);
            }
        };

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
    match crate::models::asset::update_connection_config_with(&mut conn, asset.id, merge).await {
        Ok(crate::models::asset::ConfigUpdate::Conflict) => {
            tracing::warn!(asset = %uuid_str, "MCP catalogue changed concurrently; not saved");
            not_applied(&state, &auth_user.uuid, &details, NOT_APPLIED_CONFLICT).await;
            return flash_redirect(
                flash.error("The asset changed while tools were being discovered. Try again."),
                &edit_url,
            );
        }
        Ok(_) => {}
        Err(e) => {
            tracing::error!(error = %e, "persist MCP catalogue failed");
            not_applied(&state, &auth_user.uuid, &details, NOT_APPLIED_DATABASE).await;
            return flash_redirect(flash.error("Failed to save discovered tools"), &edit_url);
        }
    }
    prune_after_asset_change(&state, &mut conn, asset.id, "mcp_discover").await;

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

/// Shown when the audit service did not confirm a catalogue action:
/// nothing is written until it is audited.
pub const AUDIT_REFUSED_MESSAGE: &str =
    "Nothing was saved: the audit log did not confirm this action. Try again.";

/// `reason` of a correction: the catalogue kept changing under the write.
pub const NOT_APPLIED_CONFLICT: &str = "conflict";
/// `reason` of a correction: the catalogue no longer matched what was
/// approved (or held nothing left to disapprove) when the write came.
pub const NOT_APPLIED_STALE: &str = "stale";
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
    match crate::services::emit_audit_critical(state, event).await {
        Ok(()) => true,
        Err(e) => {
            tracing::error!(error = %e, "MCP catalogue action refused: audit not confirmed");
            false
        }
    }
}

/// Correct an audited catalogue action whose write did not land: the same
/// details, `action` suffixed `_not_applied` and the `reason`, through the
/// confirmed path, so the log never keeps an approval, a disapproval or a
/// discovery that did not happen. A refusal is logged: the catalogue as
/// it is now stays the truth.
async fn not_applied(state: &AppState, user: &str, details: &serde_json::Value, reason: &str) {
    let event = crate::ipc::AuditEvent::new(
        shared::messages::AuditEventType::AssetUpdated,
        not_applied_details(details, reason).to_string(),
    )
    .user(user.to_string());
    if let Err(e) = crate::services::emit_audit_critical(state, event).await {
        tracing::error!(error = %e, reason, "MCP catalogue correction not confirmed by the audit");
    }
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

    let mut conn = match state.db_pool.get().await {
        Ok(c) => c,
        Err(_) => {
            return flash_redirect(flash.error("Database connection error"), &edit_url);
        }
    };

    let asset: Asset = match assets::table
        .filter(assets::uuid.eq(asset_uuid))
        .filter(assets::is_deleted.eq(false))
        .first(&mut conn)
        .await
    {
        Ok(a) => a,
        Err(diesel::result::Error::NotFound) => {
            return flash_redirect(flash.error("Asset not found"), "/assets/manage");
        }
        Err(e) => {
            tracing::error!(error = %e, "load asset for MCP approve failed");
            return flash_redirect(flash.error("Database error"), &edit_url);
        }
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
        crate::services::mcp_rule_prune::prune_before_asset_change(&state, &mut conn, asset.id)
            .await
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
    match crate::models::asset::update_connection_config_with(&mut conn, asset.id, approve).await {
        Ok(crate::models::asset::ConfigUpdate::Conflict) => {
            tracing::warn!(asset = %uuid_str, "MCP catalogue changed concurrently; approval not saved");
            not_applied(&state, &auth_user.uuid, &details, NOT_APPLIED_CONFLICT).await;
            return flash_redirect(
                flash.error("The asset changed while the approval was being saved. Try again."),
                &edit_url,
            );
        }
        Ok(crate::models::asset::ConfigUpdate::Unchanged) => {
            tracing::warn!(asset = %uuid_str, "MCP approval does not match the catalogue; not saved");
            not_applied(&state, &auth_user.uuid, &details, NOT_APPLIED_STALE).await;
            return flash_redirect(flash.error(APPROVAL_STALE_MESSAGE), &edit_url);
        }
        Ok(_) => {}
        Err(e) => {
            tracing::error!(error = %e, "persist MCP tool approval failed");
            not_applied(&state, &auth_user.uuid, &details, NOT_APPLIED_DATABASE).await;
            return flash_redirect(flash.error("Failed to save approvals"), &edit_url);
        }
    }
    prune_after_asset_change(&state, &mut conn, asset.id, "mcp_approve").await;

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

    let mut conn = match state.db_pool.get().await {
        Ok(c) => c,
        Err(_) => {
            return flash_redirect(flash.error("Database connection error"), &edit_url);
        }
    };

    let asset: Asset = match assets::table
        .filter(assets::uuid.eq(asset_uuid))
        .filter(assets::is_deleted.eq(false))
        .first(&mut conn)
        .await
    {
        Ok(a) => a,
        Err(diesel::result::Error::NotFound) => {
            return flash_redirect(flash.error("Asset not found"), "/assets/manage");
        }
        Err(e) => {
            tracing::error!(error = %e, "load asset for MCP disapprove failed");
            return flash_redirect(flash.error("Database error"), &edit_url);
        }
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
    match crate::models::asset::update_connection_config_with(&mut conn, asset.id, disapprove).await
    {
        Ok(crate::models::asset::ConfigUpdate::Conflict) => {
            tracing::warn!(asset = %uuid_str, "MCP catalogue changed concurrently; disapproval not saved");
            not_applied(&state, &auth_user.uuid, &details, NOT_APPLIED_CONFLICT).await;
            return flash_redirect(
                flash.error("The asset changed while the disapproval was being saved. Try again."),
                &edit_url,
            );
        }
        Ok(crate::models::asset::ConfigUpdate::Unchanged) => {
            not_applied(&state, &auth_user.uuid, &details, NOT_APPLIED_STALE).await;
            return flash_redirect(flash.error(DISAPPROVE_NOTHING_MESSAGE), &edit_url);
        }
        Ok(_) => {}
        Err(e) => {
            tracing::error!(error = %e, "persist MCP tool disapproval failed");
            not_applied(&state, &auth_user.uuid, &details, NOT_APPLIED_DATABASE).await;
            return flash_redirect(flash.error("Failed to save the disapproval"), &edit_url);
        }
    }
    prune_after_asset_change(&state, &mut conn, asset.id, "mcp_disapprove").await;
    drop(conn);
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
            let Some(write) = body.find("update_connection_config_with(") else {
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
            for (i, before) in exits[..exits.len() - 1].iter().enumerate() {
                assert!(
                    before.contains("not_applied(&state"),
                    "{name}: exit {i} after the audit leaves the audited line uncorrected"
                );
            }
        }
        assert_eq!(writers, 3, "discover, approve, disapprove");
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
        assert_eq!(
            super::AUDIT_REFUSED_MESSAGE,
            "Nothing was saved: the audit log did not confirm this action. Try again."
        );
    }
}
