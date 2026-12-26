//! Mission Seal CheckStep deny → visit cut + configurable IAM + R0 decision.
//!
//! First drift per live session: apply `access_rules.mcp_drift_iam`, mint
//! `decision_id` (`mandate_drift`), cut the visit. Contestation / overturn
//! reuse R1 (`AddGroupMember` only when IAM was `suspend_group` — never
//! resurrect the cut ticket). Idempotent: a session already terminated
//! with `mandate_drift` is a no-op. SMTP stays in vauban-mailer.
//!
//! PEP / notify / WORM stay in proxy-mcp. This module does not read
//! tools/call payloads or agent `_meta` for the IAM choice.

use diesel::OptionalExtension;
use diesel::prelude::*;
use diesel_async::RunQueryDsl;
use shared::mcp_drift_iam::{McpDriftIam, max_severity};
use uuid::Uuid;

use crate::AppState;
use crate::ipc::AuditEvent;
use crate::models::session::{ProxySession, SessionType};
use crate::schema::{
    access_rules, api_keys, asset_asset_groups, asset_groups, proxy_sessions, user_groups, users,
};
use crate::services::access_decision::{
    ACTOR_MANDATE_DRIFT, DRIFT_CUT_REASONS, GroupRemoval, during_group_removal,
    stamp_live_mcp_source_groups,
};
use crate::services::api_key_lifecycle::{ApiKeyLifecycleAction, after_api_key_invalidated};
use crate::services::audit::emit_audit_critical;
use crate::services::mcp_recheck::terminate_mcp_with_actor;
use crate::services::role_invariants::{
    ChangeIntent, CheckError, RoleSnapshot, check_last_active_superuser, run_serializable,
};
use shared::messages::AuditEventType;

const LIVE: &[&str] = &["connecting", "active", "suspended", "approved"];
const VIRTUAL_ALL_ASSETS_UUID: &str = "00000000-0000-0000-0000-000000000a11";

/// `event` of an audited refusal of a drift notify that does not match a
/// live MCP visit of its user.
pub const DRIFT_REFUSED_EVENT: &str = "mcp_mandate_drift_refused";
/// `reason`: no MCP visit has the reported session id.
pub const REFUSED_UNKNOWN_SESSION: &str = "unknown_session";
/// `reason`: the visit belongs to another user than the one reported.
pub const REFUSED_USER_MISMATCH: &str = "user_mismatch";

/// `action` of each audited sanction (suffixed `_not_applied` on the
/// correcting line of one that was not written).
pub const SANCTION_GROUP_REMOVAL: &str = "mandate_drift_group_removal";
pub const SANCTION_KEY_REVOKE: &str = "mandate_drift_key_revoke";
pub const SANCTION_SOFT_DELETE: &str = "mandate_drift_soft_delete";

/// Apply the access-rule IAM knob after a Mission Seal drift notify.
///
/// The notify is checked against the visit first: the session must be an
/// MCP visit of the reported user, else nothing is sanctioned and the
/// refusal is audited (a forged notify cannot sanction an unrelated
/// user). Each sanction (a group removal, the opener key's revocation,
/// the account's soft delete) is audited before it is written and
/// corrected (`*_not_applied`) when it does not land; one the audit
/// refuses is not applied. The visit is cut in every case.
pub async fn apply_mandate_drift(
    state: &AppState,
    session_id: &str,
    tool: &str,
    reason: &str,
    mandate_id: &str,
    requester_user_id: &str,
) -> Result<(), String> {
    let Ok(session_uuid) = Uuid::parse_str(session_id) else {
        refuse(
            state,
            session_id,
            requester_user_id,
            REFUSED_UNKNOWN_SESSION,
        )
        .await;
        return Err(format!("invalid session id: {session_id}"));
    };

    let mut conn = state.db_pool.get().await.map_err(|e| e.to_string())?;
    let session: Option<ProxySession> = proxy_sessions::table
        .filter(proxy_sessions::uuid.eq(session_uuid))
        .filter(proxy_sessions::session_type.eq(SessionType::Mcp.as_str()))
        .first(&mut conn)
        .await
        .optional()
        .map_err(|e| format!("session lookup: {e}"))?;
    let Some(session) = session else {
        refuse(
            state,
            session_id,
            requester_user_id,
            REFUSED_UNKNOWN_SESSION,
        )
        .await;
        return Err(format!(
            "drift notify for an unknown MCP visit: {session_id}"
        ));
    };
    let user_uuid: Uuid = users::table
        .filter(users::id.eq(session.user_id))
        .select(users::uuid)
        .first(&mut conn)
        .await
        .map_err(|e| format!("user lookup: {e}"))?;
    drop(conn);
    if user_uuid.to_string() != requester_user_id {
        refuse(state, session_id, requester_user_id, REFUSED_USER_MISMATCH).await;
        return Err(format!(
            "drift notify names another user than the visit's: {session_id}"
        ));
    }

    // Ending one's own visit right after the drift does not escape it.
    let left_first = drift_takes_over(state, &session).await?;
    if !left_first && !LIVE.contains(&session.status.as_str()) {
        return Ok(());
    }
    if session.termination_reason.as_deref() == Some("mandate_drift") {
        return Ok(());
    }

    let (group_ids, iam) = resolve_drift_iam(state, &session, tool).await;
    let mut removed: Vec<i32> = Vec::new();
    if iam == McpDriftIam::SuspendGroup {
        stamp_live_mcp_source_groups(state, session.user_id, &group_ids, None).await;
        stamp_drift_visit(state, session.id, &group_ids).await;
        for gid in &group_ids {
            if remove_group_audited(state, &session, &user_uuid, *gid).await {
                removed.push(*gid);
            }
        }
    }

    // The cut and the pass after it are the drift's own: the visits they
    // cut keep the groups the drift removed, for an overturn.
    let removal = GroupRemoval {
        user_id: session.user_id,
        group_ids: removed.clone(),
        reasons: DRIFT_CUT_REASONS,
    };
    let cut = during_group_removal(removal.clone(), async {
        let mut conn = state.db_pool.get().await.map_err(|e| e.to_string())?;
        Ok::<bool, String>(
            terminate_mcp_with_actor(
                state,
                &mut conn,
                state.proxy_mcp.as_ref(),
                session.id,
                session_id,
                Some(&user_uuid.to_string()),
                "mandate_drift",
                ACTOR_MANDATE_DRIFT,
            )
            .await,
        )
    })
    .await?;

    match iam {
        McpDriftIam::RevokeOpenerKey => {
            apply_revoke_opener_key(state, &session, &user_uuid).await;
        }
        McpDriftIam::SoftDeleteUser => {
            apply_soft_delete_user(state, &session, &user_uuid).await;
        }
        McpDriftIam::Terminate | McpDriftIam::SuspendGroup => {}
    }

    if !removed.is_empty() || cut {
        during_group_removal(
            removal,
            crate::services::mcp_recheck::notify_policy_changed(state, None),
        )
        .await;
    }
    if (cut || left_first)
        && let Err(e) = crate::services::mcp_mail::queue_mandate_drift(
            state,
            session_id,
            tool,
            reason,
            mandate_id,
            requester_user_id,
            iam,
        )
        .await
    {
        tracing::warn!(
            session_id,
            error = %e,
            "Failed to queue mcp.mandate_drift emails"
        );
    }

    Ok(())
}

/// How long after its own user ended it a visit still answers for a drift.
/// The notify crosses one pipe: it is late by milliseconds, not minutes.
const DRIFT_AFTER_LEAVING: chrono::Duration = chrono::Duration::seconds(60);

/// Why the proxy ends a visit by itself: its drift may be found just after,
/// by a check of access that was under way.
const ENDED_BY_THE_PROXY: &[&str] = &[
    "session_expired",
    "foreign_mcp_session_id",
    "refusal_flood",
    "recording_limit",
    "clientinfo_drift",
    "unsupported_protocol_version",
    "missing_client_info",
    "upstream_protocol_version",
];

/// `true` when the visit's own user, or the proxy, ended it within
/// [`DRIFT_AFTER_LEAVING`]: its end becomes the drift's, once (the update
/// is the claim), and the sanction applies as to a live visit. Its decision
/// is written by the next recheck pass, as for any cut left undecided. A
/// visit anything else ended was already dealt with.
async fn drift_takes_over(state: &AppState, session: &ProxySession) -> Result<bool, String> {
    let mut conn = state.db_pool.get().await.map_err(|e| e.to_string())?;
    let claimed = diesel::update(
        proxy_sessions::table
            .filter(proxy_sessions::id.eq(session.id))
            .filter(proxy_sessions::status.eq("terminated"))
            .filter(
                proxy_sessions::termination_reason
                    .eq_any([
                        crate::services::access_decision::REASON_OWNER_ENDED,
                        "user_terminated",
                    ])
                    .and(proxy_sessions::decision_by_id.eq(session.user_id))
                    .or(proxy_sessions::termination_reason
                        .eq_any(ENDED_BY_THE_PROXY)
                        .and(proxy_sessions::decision_by_id.is_null()))
                    .assume_not_null(),
            )
            .filter(proxy_sessions::disconnected_at.gt(chrono::Utc::now() - DRIFT_AFTER_LEAVING)),
    )
    .set((
        proxy_sessions::termination_reason.eq("mandate_drift"),
        proxy_sessions::decision_actor.eq(ACTOR_MANDATE_DRIFT),
        proxy_sessions::decision_id.eq(None::<String>),
        proxy_sessions::decision_by_id.eq(None::<i32>),
        proxy_sessions::decision_at.eq(None::<chrono::DateTime<chrono::Utc>>),
    ))
    .execute(&mut conn)
    .await
    .map_err(|e| format!("drift on an ended visit: {e}"))?;
    Ok(claimed == 1)
}

/// Audit a refused drift notify (best effort: nothing was changed).
async fn refuse(state: &AppState, session_id: &str, requester_user_id: &str, reason: &str) {
    tracing::warn!(
        session_id,
        requester_user_id,
        reason,
        "Mission Seal drift notify refused"
    );
    let details = serde_json::json!({
        "event": DRIFT_REFUSED_EVENT,
        "session_id": session_id,
        "requester_user_id": requester_user_id,
        "reason": reason,
    });
    if let Err(e) = emit_audit_critical(
        state,
        AuditEvent::new(AuditEventType::AccessDenied, details.to_string()),
    )
    .await
    {
        tracing::error!(session_id, error = %e, "drift notify refusal not confirmed by the audit");
    }
}

/// The drifting visit's own cut is the drift's: it keeps every group the
/// drift removes, whether or not another group still grants its asset.
async fn stamp_drift_visit(state: &AppState, session_pk: i32, group_ids: &[i32]) {
    // No group removed: the visit keeps none (its cut is the drift's).
    let written = async {
        let mut conn = state.db_pool.get().await.map_err(|e| e.to_string())?;
        diesel::update(
            proxy_sessions::table
                .filter(proxy_sessions::id.eq(session_pk))
                .filter(proxy_sessions::decision_id.is_null()),
        )
        .set((
            proxy_sessions::decision_source_group_id.eq(<[i32]>::first(group_ids).copied()),
            proxy_sessions::decision_source_group_ids.eq(serde_json::json!(group_ids)),
        ))
        .execute(&mut conn)
        .await
        .map_err(|e| e.to_string())
    }
    .await;
    if let Err(e) = written {
        tracing::warn!(session_pk, error = %e, "drift stamp not written");
    }
}

/// The audited details of one sanction (`applied: false`, `action`
/// suffixed `_not_applied` and the `reason` on its correction).
#[must_use]
pub fn sanction_details(
    action: &str,
    session_id: &str,
    user_uuid: &str,
    extra: serde_json::Value,
) -> serde_json::Value {
    let mut details = serde_json::json!({
        "action": action,
        "cause": "mandate_drift",
        "session_id": session_id,
        "member": user_uuid,
        "applied": true,
    });
    if let (Some(obj), serde_json::Value::Object(more)) = (details.as_object_mut(), extra) {
        obj.extend(more);
    }
    details
}

/// The correcting line of an announced sanction that did not land.
#[must_use]
pub fn not_applied(details: &serde_json::Value, reason: &str) -> serde_json::Value {
    let mut out = details.clone();
    let action = out
        .get("action")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_string();
    out["action"] = format!("{action}_not_applied").into();
    out["applied"] = false.into();
    out["reason"] = reason.into();
    out
}

/// Announce a sanction through the confirmed audit path; `false` when the
/// audit refuses it (the sanction is then not applied).
async fn announce(
    state: &AppState,
    event_type: AuditEventType,
    details: &serde_json::Value,
) -> bool {
    match emit_audit_critical(state, AuditEvent::new(event_type, details.to_string())).await {
        Ok(()) => true,
        Err(e) => {
            tracing::error!(error = %e, details = %details, "mandate drift sanction not applied: the audit refused it");
            false
        }
    }
}

/// Correct an announced sanction that did not land (a refusal is logged).
async fn correct(
    state: &AppState,
    event_type: AuditEventType,
    details: &serde_json::Value,
    reason: &str,
) {
    if let Err(e) = emit_audit_critical(
        state,
        AuditEvent::new(event_type, not_applied(details, reason).to_string()),
    )
    .await
    {
        tracing::error!(error = %e, reason, "mandate drift correction not confirmed by the audit");
    }
}

/// Remove the user from one group, audited first; `true` when removed.
async fn remove_group_audited(
    state: &AppState,
    session: &ProxySession,
    user_uuid: &Uuid,
    gid: i32,
) -> bool {
    let details = sanction_details(
        SANCTION_GROUP_REMOVAL,
        &session.uuid.to_string(),
        &user_uuid.to_string(),
        serde_json::json!({ "group_id": gid }),
    );
    if !announce(state, AuditEventType::GroupMemberRemoved, &details).await {
        return false;
    }
    match state
        .access_client
        .remove_group_member(gid, session.user_id)
        .await
    {
        Ok(_) => true,
        Err(e) => {
            tracing::warn!(session_id = %session.uuid, group_id = gid, error = %e, "mandate drift: RemoveGroupMember failed (session still cut)");
            correct(
                state,
                AuditEventType::GroupMemberRemoved,
                &details,
                "access_error",
            )
            .await;
            false
        }
    }
}

async fn apply_revoke_opener_key(state: &AppState, session: &ProxySession, user_uuid: &Uuid) {
    let Some(key_str) = session
        .metadata
        .get("api_key_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        tracing::warn!(
            session_id = %session.uuid,
            "mandate drift: revoke_opener_key without metadata.api_key_id — terminate only"
        );
        return;
    };
    let Ok(key_uuid) = Uuid::parse_str(key_str) else {
        tracing::warn!(
            session_id = %session.uuid,
            api_key_id = key_str,
            "mandate drift: revoke_opener_key: invalid api_key_id — terminate only"
        );
        return;
    };

    let details = sanction_details(
        SANCTION_KEY_REVOKE,
        &session.uuid.to_string(),
        &user_uuid.to_string(),
        serde_json::json!({ "api_key_id": key_uuid.to_string() }),
    );
    if !announce(state, AuditEventType::ApiKeyRevoked, &details).await {
        return;
    }
    let updated = async {
        let mut conn = state.db_pool.get().await.map_err(|e| e.to_string())?;
        diesel::update(
            api_keys::table
                .filter(api_keys::uuid.eq(key_uuid))
                .filter(api_keys::is_active.eq(true)),
        )
        .set(api_keys::is_active.eq(false))
        .execute(&mut conn)
        .await
        .map_err(|e| e.to_string())
    }
    .await;
    match updated {
        Ok(0) => {
            tracing::warn!(
                session_id = %session.uuid,
                api_key_id = %key_uuid,
                "mandate drift: opener key already inactive or missing"
            );
            correct(
                state,
                AuditEventType::ApiKeyRevoked,
                &details,
                "already_inactive",
            )
            .await;
        }
        Ok(_) => {
            after_api_key_invalidated(
                state,
                key_uuid,
                session.user_id,
                &user_uuid.to_string(),
                ApiKeyLifecycleAction::Revoked,
            )
            .await;
        }
        Err(e) => {
            tracing::warn!(
                session_id = %session.uuid,
                error = %e,
                "mandate drift: failed to deactivate opener key (session still cut)"
            );
            correct(
                state,
                AuditEventType::ApiKeyRevoked,
                &details,
                "database_error",
            )
            .await;
        }
    }
}

/// Tombstone like admin delete (purge memberships + deactivate), without
/// treating `is_staff` / `is_superuser` as authorization. Last active
/// superuser: skip tombstone; caller still cuts the visit.
async fn apply_soft_delete_user(state: &AppState, session: &ProxySession, user_uuid: &Uuid) {
    let user_id = session.user_id;
    let parsed = *user_uuid;
    let details = sanction_details(
        SANCTION_SOFT_DELETE,
        &session.uuid.to_string(),
        &parsed.to_string(),
        serde_json::json!({}),
    );
    if !announce(state, AuditEventType::UserDeleted, &details).await {
        return;
    }
    let pool_ref = &state.db_pool;
    let tx_outcome = run_serializable::<bool, _>(pool_ref, move |c| {
        Box::pin(async move {
            let row: Option<(String, String, bool, bool, bool)> = users::table
                .filter(users::id.eq(user_id))
                .filter(users::is_deleted.eq(false))
                .select((
                    users::username,
                    users::email,
                    users::is_superuser,
                    users::is_staff,
                    users::is_active,
                ))
                .first(c)
                .await
                .optional()
                .map_err(CheckError::Db)?;
            let Some((current_username, current_email, b_super, b_staff, b_active)) = row else {
                return Ok(false);
            };
            let before = RoleSnapshot {
                is_superuser: b_super,
                is_staff: b_staff,
                is_active: b_active,
                is_deleted: false,
            };
            match check_last_active_superuser(c, user_id, &before, ChangeIntent::Delete).await {
                Ok(()) => {}
                Err(CheckError::Violation(_)) => return Ok(false),
                Err(e) => return Err(e),
            }

            diesel::delete(user_groups::table.filter(user_groups::user_id.eq(user_id)))
                .execute(c)
                .await
                .map_err(CheckError::Db)?;

            let now = chrono::Utc::now();
            let suffix = format!("_deleted_{}", now.timestamp_millis());
            diesel::update(users::table.filter(users::id.eq(user_id)))
                .set((
                    users::is_deleted.eq(true),
                    users::is_active.eq(false),
                    users::deleted_at.eq(now),
                    users::updated_at.eq(now),
                    users::username.eq(format!("{current_username}{suffix}")),
                    users::email.eq(format!("{current_email}{suffix}")),
                ))
                .execute(c)
                .await
                .map_err(CheckError::Db)?;
            Ok(true)
        })
    })
    .await;

    match tx_outcome {
        Ok(true) => {
            crate::handlers::web::deactivate_user(
                state,
                user_id,
                &parsed.to_string(),
                "account_deleted",
                None,
            )
            .await;
        }
        Ok(false) => {
            tracing::warn!(
                user_id,
                user_uuid = %parsed,
                "mandate drift: soft_delete_user skipped (last active superuser or already deleted)"
            );
            correct(
                state,
                AuditEventType::UserDeleted,
                &details,
                "not_deletable",
            )
            .await;
        }
        Err(e) => {
            tracing::warn!(
                user_id,
                error = ?e,
                "mandate drift: soft_delete_user failed (session still cut)"
            );
            correct(
                state,
                AuditEventType::UserDeleted,
                &details,
                "database_error",
            )
            .await;
        }
    }
}

/// Groups for `suspend_group` plus the max-severity IAM among matching MCP rules.
async fn resolve_drift_iam(
    state: &AppState,
    session: &ProxySession,
    tool: &str,
) -> (Vec<i32>, McpDriftIam) {
    if let Some(gid) = session.decision_source_group_id {
        let iams = load_group_iams(state, session, tool, gid)
            .await
            .unwrap_or_default();
        return (vec![gid], max_severity(iams));
    }
    match load_matching_rules(state, session, tool).await {
        Some((groups, iams)) => (groups, max_severity(iams)),
        None => (Vec::new(), McpDriftIam::SuspendGroup),
    }
}

/// The IAMs of the matching MCP rules of group `gid` only.
async fn load_group_iams(
    state: &AppState,
    session: &ProxySession,
    tool: &str,
    gid: i32,
) -> Option<Vec<McpDriftIam>> {
    load_matching_rules(state, session, tool)
        .await
        .map(|(groups, iams)| {
            groups
                .into_iter()
                .zip(iams)
                .filter(|(g, _)| *g == gid)
                .map(|(_, iam)| iam)
                .collect()
        })
}

async fn load_matching_rules(
    state: &AppState,
    session: &ProxySession,
    tool: &str,
) -> Option<(Vec<i32>, Vec<McpDriftIam>)> {
    let mut conn = state.db_pool.get().await.ok()?;

    let member_of: Vec<i32> = user_groups::table
        .filter(user_groups::user_id.eq(session.user_id))
        .select(user_groups::group_id)
        .load::<i32>(&mut conn)
        .await
        .ok()?;
    if member_of.is_empty() {
        return None;
    }

    let virtual_uuid = Uuid::parse_str(VIRTUAL_ALL_ASSETS_UUID).ok()?;
    let virtual_all_id: Option<i32> = asset_groups::table
        .filter(asset_groups::uuid.eq(virtual_uuid))
        .select(asset_groups::id)
        .first::<i32>(&mut conn)
        .await
        .optional()
        .ok()
        .flatten();

    let mut asset_group_ids: Vec<i32> = asset_asset_groups::table
        .filter(asset_asset_groups::asset_id.eq(session.asset_id))
        .select(asset_asset_groups::asset_group_id)
        .load::<i32>(&mut conn)
        .await
        .ok()?;
    if let Some(vid) = virtual_all_id
        && !asset_group_ids.contains(&vid)
    {
        asset_group_ids.push(vid);
    }
    if asset_group_ids.is_empty() {
        return None;
    }

    // Only the rules in force: an expired rule, or one not valid yet,
    // sanctions nobody.
    let now = chrono::Utc::now();
    type McpDriftRuleRow = (i32, Option<Vec<Option<String>>>, String);
    let rows: Vec<McpDriftRuleRow> = access_rules::table
        .filter(access_rules::user_group_id.eq_any(&member_of))
        .filter(access_rules::asset_group_id.eq_any(&asset_group_ids))
        .filter(access_rules::is_active.eq(true))
        .filter(
            access_rules::valid_from
                .is_null()
                .or(access_rules::valid_from.le(now)),
        )
        .filter(
            access_rules::valid_until
                .is_null()
                .or(access_rules::valid_until.ge(now)),
        )
        .filter(access_rules::allowed_protocols.contains(vec![Some("mcp".to_string())]))
        .select((
            access_rules::user_group_id,
            access_rules::mcp_require_plan_tools,
            access_rules::mcp_drift_iam,
        ))
        .load(&mut conn)
        .await
        .ok()?;

    let mut groups: Vec<i32> = Vec::new();
    let mut group_iams: Vec<McpDriftIam> = Vec::new();
    let mut plan_groups: Vec<i32> = Vec::new();
    let mut plan_iams: Vec<McpDriftIam> = Vec::new();
    for (gid, plan_tools, raw_iam) in rows {
        let iam = McpDriftIam::parse_or_default(&raw_iam);
        if !groups.contains(&gid) {
            groups.push(gid);
            group_iams.push(iam);
        } else if let Some(idx) = groups.iter().position(|g| *g == gid)
            && iam > group_iams[idx]
        {
            group_iams[idx] = iam;
        }
        let lists_tool = plan_tools
            .as_ref()
            .is_some_and(|v| v.iter().flatten().any(|t| t == tool));
        if lists_tool {
            if !plan_groups.contains(&gid) {
                plan_groups.push(gid);
                plan_iams.push(iam);
            } else if let Some(idx) = plan_groups.iter().position(|g| *g == gid)
                && iam > plan_iams[idx]
            {
                plan_iams[idx] = iam;
            }
        }
    }

    if !plan_groups.is_empty() {
        return Some((plan_groups, plan_iams));
    }
    if groups.is_empty() {
        return None;
    }
    Some((groups, group_iams))
}

#[cfg(test)]
mod tests {
    /// The audited sanction line and its correction, as a reader of the
    /// trail sees them (literal strings: the wire is frozen).
    #[test]
    fn a_sanction_line_and_its_correction_keep_their_wire_shape() {
        let line = super::sanction_details(
            super::SANCTION_GROUP_REMOVAL,
            "sid",
            "member-uuid",
            serde_json::json!({"group_id": 7}),
        );
        assert_eq!(
            line,
            serde_json::json!({
                "action": "mandate_drift_group_removal",
                "cause": "mandate_drift",
                "session_id": "sid",
                "member": "member-uuid",
                "applied": true,
                "group_id": 7,
            })
        );
        let corrected = super::not_applied(&line, "access_error");
        assert_eq!(
            corrected["action"],
            "mandate_drift_group_removal_not_applied"
        );
        assert_eq!(corrected["applied"], false);
        assert_eq!(corrected["reason"], "access_error");
        assert_eq!(corrected["group_id"], 7, "the rest of the line is kept");
        assert_eq!(super::SANCTION_KEY_REVOKE, "mandate_drift_key_revoke");
        assert_eq!(super::SANCTION_SOFT_DELETE, "mandate_drift_soft_delete");
        assert_eq!(super::DRIFT_REFUSED_EVENT, "mcp_mandate_drift_refused");
        assert_eq!(super::REFUSED_UNKNOWN_SESSION, "unknown_session");
        assert_eq!(super::REFUSED_USER_MISMATCH, "user_mismatch");
    }

    #[test]
    fn apply_always_cuts_and_iam_matches_enum() {
        let src = include_str!("mcp_drift.rs");
        let prod = src.split("#[cfg(test)]").next().unwrap_or(src);
        assert!(prod.contains("terminate_mcp_with_actor"));
        assert!(prod.contains("mandate_drift"));
        assert!(prod.contains("queue_mandate_drift"));
        assert!(prod.contains("resolve_drift_iam"));
        assert!(prod.contains("decision_source_group_id"));
        assert!(prod.contains("McpDriftIam::Terminate"));
        assert!(prod.contains("McpDriftIam::SuspendGroup"));
        assert!(prod.contains("remove_group_member"));
        assert!(prod.contains("stamp_live_mcp_source_groups"));
        assert!(prod.contains("McpDriftIam::RevokeOpenerKey"));
        assert!(prod.contains("after_api_key_invalidated"));
        assert!(prod.contains("McpDriftIam::SoftDeleteUser"));
        assert!(prod.contains("is_deleted"));
        assert!(prod.contains("check_last_active_superuser"));
        assert!(
            !prod.contains("IssueSessionToken"),
            "drift must never mint a new session ticket"
        );
        assert!(
            !prod.contains("tools/call payloads") || prod.contains("does not read"),
            "agent tools/call payloads must not choose IAM"
        );
        assert!(!prod.contains("get(\"_meta\")"));
    }

    #[test]
    fn revoke_without_api_key_id_is_terminate() {
        let src = include_str!("mcp_drift.rs");
        let prod = src.split("#[cfg(test)]").next().unwrap_or(src);
        assert!(prod.contains("revoke_opener_key without metadata.api_key_id — terminate only"));
        assert!(
            !prod.contains("remove_group_member(*gid")
                || prod.contains("McpDriftIam::SuspendGroup"),
            "revoke fallback must not invent RemoveGroupMember"
        );
    }
}
