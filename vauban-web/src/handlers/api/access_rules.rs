/// VAUBAN Web - Access rules API handlers.
///
/// CRUD endpoints for managing access rules that link user groups
/// to asset groups with protocol and time constraints.
///
/// All DB operations are delegated to vauban-access via IPC. vauban-web has
/// no standalone mode, so there is no SQL fallback.
use ::uuid::Uuid;
use axum::{
    Json,
    extract::{Path, State},
};
use shared::messages::{AccessRuleData, AccessRuleInfo};

use crate::AppState;
use crate::auth::PermissionContext;
use crate::error::{AppError, AppResult};
use crate::handlers::web::{rule_description_refusal, rule_name_refusal};
use crate::middleware::api_json::ApiJson;
use crate::middleware::auth::AuthUser;
use crate::models::access_rule::{
    AccessRuleResponse, CreateAccessRuleRequest, UpdateAccessRuleRequest,
};
use crate::services::mcp_rule_audit::RuleChange;
use shared::rule_validity::{duration_refusal, window_refusal};

fn sanitize(s: &str) -> String {
    ammonia::Builder::new()
        .tags(std::collections::HashSet::new())
        .clean(s)
        .to_string()
}

fn info_to_response(info: AccessRuleInfo) -> AccessRuleResponse {
    AccessRuleResponse {
        uuid: info.uuid,
        name: info.name,
        description: info.description,
        user_group_uuid: info.user_group_uuid,
        user_group_name: info.user_group_name,
        asset_group_uuid: info.asset_group_uuid,
        asset_group_name: info.asset_group_name,
        allowed_protocols: info.allowed_protocols,
        valid_from: info.valid_from.and_then(|s| {
            chrono::DateTime::parse_from_rfc3339(&s)
                .ok()
                .map(|d| d.with_timezone(&chrono::Utc))
        }),
        valid_until: info.valid_until.and_then(|s| {
            chrono::DateTime::parse_from_rfc3339(&s)
                .ok()
                .map(|d| d.with_timezone(&chrono::Utc))
        }),
        require_mfa: info.require_mfa,
        require_approval: info.require_approval,
        max_session_duration: info.max_session_duration,
        is_active: info.is_active,
        priority: info.priority,
        created_at: chrono::DateTime::parse_from_rfc3339(&info.created_at)
            .map(|d| d.with_timezone(&chrono::Utc))
            .unwrap_or_default(),
        updated_at: chrono::DateTime::parse_from_rfc3339(&info.updated_at)
            .map(|d| d.with_timezone(&chrono::Utc))
            .unwrap_or_default(),
    }
}

/// A date as PostgreSQL keeps it, to the microsecond: what is asked and
/// what is read back are then the same words, and a rule that was made is
/// recognised when its answer is lost.
fn as_stored(date: chrono::DateTime<chrono::Utc>) -> String {
    use chrono::SubsecRound;
    date.trunc_subsecs(6).to_rfc3339()
}

fn map_not_found(e: AppError, what: &'static str) -> AppError {
    if let AppError::Ipc(ref msg) = e
        && msg.to_lowercase().contains("not found")
    {
        return AppError::NotFound(format!("{what} not found"));
    }
    e
}

/// Whether a rule grants MCP and nothing else.
fn only_mcp(protocols: &[String]) -> bool {
    !protocols.is_empty() && protocols.iter().all(|p| p == "mcp")
}

/// Refused before anything is announced: a duration of zero or less, unless
/// it is the one the rule `held` already, and dates that make no sense.
/// vauban-access refuses them too.
fn check_validity(data: &AccessRuleData, held: Option<&AccessRuleInfo>) -> AppResult<()> {
    let window = |from: &Option<String>, until: &Option<String>| {
        let read = |s: &Option<String>| {
            s.as_deref()
                .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
        };
        (read(from), read(until))
    };
    let (from, until) = window(&data.valid_from, &data.valid_until);
    let now = held.is_none().then(|| chrono::Utc::now().fixed_offset());
    let dates = window_refusal(from.as_ref(), until.as_ref(), now.as_ref())
        .filter(|_| held.is_none_or(|h| window(&h.valid_from, &h.valid_until) != (from, until)));
    let duration = duration_refusal(data.max_session_duration)
        .filter(|_| held.is_none_or(|h| h.max_session_duration != data.max_session_duration));
    match dates.or(duration) {
        Some(why) => Err(AppError::Validation(why.to_string())),
        None => Ok(()),
    }
}

/// Refused before anything is announced: the name of a rule as it is
/// stored, where an escaped character counts for more than one.
fn check_name(name: Option<&str>) -> AppResult<()> {
    match name.and_then(rule_name_refusal) {
        Some(why) => Err(AppError::Validation(why)),
        None => Ok(()),
    }
}

/// The audit line that names an MCP rule created through the API.
fn audit_rule(
    state: &AppState,
    user: &AuthUser,
    event: shared::messages::AuditEventType,
    details: String,
) {
    crate::services::emit_audit(
        state,
        crate::ipc::AuditEvent::new(event, details).user(user.uuid.clone()),
    );
}

/// Announce the change of an MCP rule; `None`: a rule of other protocols.
async fn announce(state: &AppState, change: Option<&RuleChange>) -> AppResult<()> {
    let Some(change) = change else {
        return Ok(());
    };
    change
        .announce(state)
        .await
        .map_err(|sentence| AppError::Unavailable {
            sentence,
            cause: "audit did not confirm an MCP access rule".into(),
        })
}

/// The description too, but the one the rule `held` already.
fn check_description(data: &AccessRuleData, held: Option<&str>) -> AppResult<()> {
    match rule_description_refusal(data.description.as_deref(), held) {
        Some(refusal) => Err(AppError::Validation(refusal)),
        None => Ok(()),
    }
}

/// `written`; when it failed, the audit is told what became of its
/// announced change, and the visits are looked at if it may have been made:
/// the ones it ends are `user`'s decision.
async fn corrected<T>(
    state: &AppState,
    user: &AuthUser,
    change: Option<&RuleChange>,
    written: AppResult<T>,
) -> AppResult<T> {
    if let (Err(e), Some(change)) = (&written, change) {
        change.failed_rule(state, e, &user.uuid).await;
    }
    written
}

/// List all access rules with enriched group names.
pub async fn list_access_rules(
    State(state): State<AppState>,
    _user: AuthUser,
    perms: PermissionContext,
) -> AppResult<Json<Vec<AccessRuleResponse>>> {
    if !perms.access_rules_read {
        return Err(AppError::forbidden("access_rules:read"));
    }

    let list = state.access_client.list_access_rules().await?;
    Ok(Json(list.into_iter().map(info_to_response).collect()))
}

/// Get a single access rule by UUID.
pub async fn get_access_rule(
    State(state): State<AppState>,
    _user: AuthUser,
    perms: PermissionContext,
    Path(rule_uuid_str): Path<String>,
) -> AppResult<Json<AccessRuleResponse>> {
    if !perms.access_rules_read {
        return Err(AppError::forbidden("access_rules:read"));
    }

    Uuid::parse_str(&rule_uuid_str)
        .map_err(|_| AppError::Validation("Invalid UUID format".to_string()))?;

    let info = state
        .access_client
        .get_access_rule(&rule_uuid_str)
        .await
        .map_err(|e| map_not_found(e, "Access rule"))?;
    Ok(Json(info_to_response(info)))
}

/// Create a new access rule.
pub async fn create_access_rule(
    State(state): State<AppState>,
    user: AuthUser,
    perms: PermissionContext,
    ApiJson(request): ApiJson<CreateAccessRuleRequest>,
) -> AppResult<Json<AccessRuleResponse>> {
    if !perms.access_rules_write {
        return Err(AppError::forbidden("access_rules:write"));
    }

    validator::Validate::validate(&request)
        .map_err(|e| AppError::Validation(crate::error::validation_message(&e)))?;

    Uuid::parse_str(&request.user_group_uuid)
        .map_err(|_| AppError::Validation("Invalid user_group_uuid format".to_string()))?;
    Uuid::parse_str(&request.asset_group_uuid)
        .map_err(|_| AppError::Validation("Invalid asset_group_uuid format".to_string()))?;

    let ug = state
        .access_client
        .get_vauban_group(&request.user_group_uuid)
        .await
        .map_err(|e| map_not_found(e, "User group"))?;
    let ag = state
        .access_client
        .get_asset_group(&request.asset_group_uuid)
        .await
        .map_err(|e| map_not_found(e, "Asset group"))?;

    let protocols = request
        .allowed_protocols
        .unwrap_or_else(|| vec!["ssh".to_string(), "rdp".to_string()]);
    let mcp = protocols.iter().any(|p| p == "mcp");
    check_name(Some(&request.name))?;

    let data = AccessRuleData {
        name: sanitize(&request.name),
        description: request.description.map(|d| sanitize(&d)),
        user_group_id: ug.id,
        asset_group_id: ag.id,
        allowed_protocols: protocols,
        valid_from: request.valid_from.map(as_stored),
        valid_until: request.valid_until.map(as_stored),
        require_mfa: request.require_mfa,
        require_approval: request.require_approval,
        max_session_duration: request.max_session_duration,
        is_active: true,
        priority: request.priority,
        mcp_allowed_tools: None,
        mcp_hitl_tools: None,
        mcp_require_plan_tools: None,
        mcp_drift_iam: "suspend_group".to_string(),
    };

    check_description(&data, None)?;
    check_validity(&data, None)?;
    let change = mcp.then(|| RuleChange::creation(&data, &user.uuid));
    announce(&state, change.as_ref()).await?;
    let created = state
        .access_client
        .create_access_rule(data.clone(), Some(user.uuid.clone()))
        .await;
    let info = corrected(&state, &user, change.as_ref(), created)
        .await
        .map_err(|e| {
            if let AppError::Ipc(ref msg) = e
                && (msg.to_lowercase().contains("already exists")
                    || msg.to_lowercase().contains("unique"))
            {
                return AppError::Validation(
                    "An access rule for this user group and asset group already exists".to_string(),
                );
            }
            e
        })?;
    if mcp {
        audit_rule(
            &state,
            &user,
            shared::messages::AuditEventType::AccessRuleCreated,
            crate::services::mcp_attribute_diff::mcp_rule_whole_details(&info.uuid, &data),
        );
        crate::services::rule_revoke::revoke_sessions_for_rule_change(
            &state,
            &info.name,
            &[crate::services::rule_revoke::RuleCohort {
                user_group_id: info.user_group_id,
                asset_group_id: info.asset_group_id,
            }],
            crate::services::session_termination::decided_by(&state, &user.uuid).await,
        )
        .await;
    }
    // SSH, RDP and the others end now, not at the next periodic check.
    if !only_mcp(&data.allowed_protocols) {
        crate::services::mcp_recheck::notify_policy_changed(
            &state,
            crate::services::session_termination::decided_by(&state, &user.uuid).await,
        )
        .await;
    }
    Ok(Json(info_to_response(info)))
}

/// Update an existing access rule.
pub async fn update_access_rule(
    State(state): State<AppState>,
    user: AuthUser,
    perms: PermissionContext,
    Path(rule_uuid_str): Path<String>,
    ApiJson(request): ApiJson<UpdateAccessRuleRequest>,
) -> AppResult<Json<AccessRuleResponse>> {
    if !perms.access_rules_write {
        return Err(AppError::forbidden("access_rules:write"));
    }

    validator::Validate::validate(&request)
        .map_err(|e| AppError::Validation(crate::error::validation_message(&e)))?;

    Uuid::parse_str(&rule_uuid_str)
        .map_err(|_| AppError::Validation("Invalid UUID format".to_string()))?;

    let info = state
        .access_client
        .get_access_rule(&rule_uuid_str)
        .await
        .map_err(|e| map_not_found(e, "Access rule"))?;
    let held = info.clone();
    let was_mcp = info.allowed_protocols.iter().any(|p| p == "mcp");
    let user_group_id = info.user_group_id;
    let asset_group_id = info.asset_group_id;

    check_name(request.name.as_deref())?;

    let data = AccessRuleData {
        name: request
            .name
            .as_deref()
            .map(sanitize)
            .unwrap_or_else(|| info.name.clone()),
        description: request
            .description
            .map(|d| sanitize(&d))
            .or(info.description),
        user_group_id: info.user_group_id,
        asset_group_id: info.asset_group_id,
        allowed_protocols: request.allowed_protocols.unwrap_or(info.allowed_protocols),
        valid_from: request.valid_from.map(as_stored).or(info.valid_from),
        valid_until: request.valid_until.map(as_stored).or(info.valid_until),
        require_mfa: request.require_mfa.unwrap_or(info.require_mfa),
        require_approval: request.require_approval.unwrap_or(info.require_approval),
        max_session_duration: request.max_session_duration.or(info.max_session_duration),
        is_active: request.is_active.unwrap_or(info.is_active),
        priority: request.priority.unwrap_or(info.priority),
        mcp_allowed_tools: info.mcp_allowed_tools,
        mcp_hitl_tools: info.mcp_hitl_tools,
        mcp_require_plan_tools: info.mcp_require_plan_tools,
        mcp_drift_iam: info.mcp_drift_iam,
    };

    let is_mcp = was_mcp || data.allowed_protocols.iter().any(|p| p == "mcp");
    check_description(&data, held.description.as_deref())?;
    check_validity(&data, Some(&held))?;
    let change = is_mcp.then(|| RuleChange::edit(&held, &data, &user.uuid));
    announce(&state, change.as_ref()).await?;
    let actor = Some(user.uuid.clone());
    let access = &state.access_client;
    let written = access
        .update_access_rule(
            &rule_uuid_str,
            data.clone(),
            actor,
            Some(held.updated_at.clone()),
        )
        .await;
    let updated = corrected(&state, &user, change.as_ref(), written)
        .await
        .map_err(|e| map_not_found(e, "Access rule"))?;
    if was_mcp || updated.allowed_protocols.iter().any(|p| p == "mcp") {
        crate::services::rule_revoke::revoke_sessions_for_rule_change(
            &state,
            &updated.name,
            &[crate::services::rule_revoke::RuleCohort {
                user_group_id,
                asset_group_id,
            }],
            crate::services::session_termination::decided_by(&state, &user.uuid).await,
        )
        .await;
    }
    // SSH, RDP and the others end now, not at the next periodic check.
    if !(only_mcp(&held.allowed_protocols) && only_mcp(&data.allowed_protocols)) {
        crate::services::mcp_recheck::notify_policy_changed(
            &state,
            crate::services::session_termination::decided_by(&state, &user.uuid).await,
        )
        .await;
    }
    Ok(Json(info_to_response(updated)))
}

/// Delete an access rule.
pub async fn delete_access_rule(
    State(state): State<AppState>,
    user: AuthUser,
    perms: PermissionContext,
    Path(rule_uuid_str): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    if !perms.access_rules_write {
        return Err(AppError::forbidden("access_rules:write"));
    }

    Uuid::parse_str(&rule_uuid_str)
        .map_err(|_| AppError::Validation("Invalid UUID format".to_string()))?;

    let previous = state
        .access_client
        .get_access_rule(&rule_uuid_str)
        .await
        .map_err(|e| map_not_found(e, "Access rule"))?;
    let mcp = previous.allowed_protocols.iter().any(|p| p == "mcp");

    let change = mcp.then(|| RuleChange::deletion(&previous, &user.uuid));
    announce(&state, change.as_ref()).await?;
    let deleted = state
        .access_client
        .delete_access_rule(
            &rule_uuid_str,
            change.as_ref().and_then(RuleChange::announced_rule),
        )
        .await;
    corrected(&state, &user, change.as_ref(), deleted)
        .await
        .map_err(|e| map_not_found(e, "Access rule"))?;
    if mcp {
        crate::services::rule_revoke::revoke_sessions_for_rule_change(
            &state,
            &previous.name,
            &[crate::services::rule_revoke::RuleCohort {
                user_group_id: previous.user_group_id,
                asset_group_id: previous.asset_group_id,
            }],
            crate::services::session_termination::decided_by(&state, &user.uuid).await,
        )
        .await;
    }
    // SSH, RDP and the others end now, not at the next periodic check.
    if !only_mcp(&previous.allowed_protocols) {
        crate::services::mcp_recheck::notify_policy_changed(
            &state,
            crate::services::session_termination::decided_by(&state, &user.uuid).await,
        )
        .await;
    }
    Ok(Json(serde_json::json!({
        "status": "deleted",
        "uuid": rule_uuid_str,
    })))
}
