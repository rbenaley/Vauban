//! MCP mid-session policy recheck (M9 / Borne).
//!
//! **Primary path (instant):** [`notify_policy_changed`] runs when a grant
//! changes but the ticket stays (group membership, asset group, a non-MCP
//! access rule). It recomputes ∩ tools and pushes `McpSessionUpdate` over
//! IPC **immediately** — the proxy refuses a removed tool on the next
//! `tools/call` (`-32001`). Creating, editing or deleting an MCP access
//! rule does not come here: those visits are revoked by
//! [`crate::services::rule_revoke`]. No 30 s wait.
//!
//! **Safety net:** a background loop still runs every
//! [`RECHECK_INTERVAL_SECS`] for external / missed mutations.

use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use diesel::prelude::*;
use diesel_async::RunQueryDsl;
use uuid::Uuid;

use crate::AppState;
use crate::ipc::{McpSessionUpdateRequest, ProxyMcpClient};
use crate::models::asset::Asset;
use crate::models::session::SessionType;
use crate::services::mcp_discover::{catalog_from_asset, tool_constraints_json_for_session_extra};
use crate::services::mcp_session::{
    ENVELOPE_MAX_CALLS, ENVELOPE_WINDOW_SECONDS, resolve_rule_hitl_tools,
    resolve_rule_require_plan_tools,
};

tokio::task_local! {
    /// Author of the change a policy pass is running for (see
    /// [`notify_policy_changed`]).
    static DECIDED_BY: Option<i32>;
}

/// The user whose change the current policy pass runs for; `None` in the
/// background tick or an automatic pass.
pub(crate) fn pass_decided_by() -> Option<i32> {
    DECIDED_BY.try_with(|d| *d).ok().flatten()
}

/// Background safety-net interval (not the primary revocation path).
pub const RECHECK_INTERVAL_SECS: u64 = 30;

/// Instant push after an access-rule mutation (preferred UX path).
///
/// 1. V-8: [`policy_recheck::run_once_shared`] — Access deny / expire /
///    MFA-approval (false→true delta) / duration shrink for
///    IACS+SSH+RDP+MCP (immediate, not waiting 30 s).
/// 2. MCP V-7: tool ∩ shrink via IPC (+ api_key inactive / empty tools).
///
/// `decided_by` is the user whose change triggers this pass (`None` for
/// automatic changes): every visit this pass cuts keeps that user as the
/// author of its decision (`proxy_sessions.decision_by_id`), so the user
/// can never review a contestation of it. The background tick runs
/// without an author.
pub async fn notify_policy_changed(state: &AppState, decided_by: Option<i32>) {
    let (cut, filled, updated, terminated) = DECIDED_BY
        .scope(decided_by, async {
            let mut failures = crate::services::policy_recheck::FailureTracker::default();
            let (cut, filled) =
                crate::services::policy_recheck::run_once_shared(state, &mut failures).await;
            let (updated, terminated) = run_once(state).await;
            (cut, filled, updated, terminated)
        })
        .await;
    if cut > 0 || filled > 0 || updated > 0 || terminated > 0 {
        tracing::info!(
            access_cut = cut,
            soft_filled = filled,
            mcp_updated = updated,
            mcp_terminated = terminated,
            "policy: live sessions refreshed after access-rule change (immediate)"
        );
    }
}

/// One pass over active MCP sessions.
///
/// Returns `(updated, terminated)`.
pub async fn run_once(state: &AppState) -> (usize, usize) {
    let pool = &state.db_pool;
    let proxy_mcp = state.proxy_mcp.as_ref();
    let mut conn = match pool.get().await {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!(error = %e, "mcp recheck: DB pool unavailable, skipping tick");
            return (0, 0);
        }
    };

    use crate::schema::{assets, proxy_sessions, users};

    #[derive(Queryable)]
    struct LiveMcp {
        id: i32,
        uuid: Uuid,
        user_id: i32,
        user_uuid: Uuid,
        asset_id: i32,
        expires_at: Option<chrono::DateTime<Utc>>,
        user_active: bool,
        user_deleted: bool,
        metadata: serde_json::Value,
    }

    // P6-2b: include ops-paused `suspended` so IAM suspension/revocation
    // still cuts visits that are not `active`.
    let rows: Vec<LiveMcp> = match proxy_sessions::table
        .inner_join(users::table.on(users::id.eq(proxy_sessions::user_id)))
        .filter(proxy_sessions::session_type.eq(SessionType::Mcp.as_str()))
        .filter(proxy_sessions::status.eq_any(["active", "suspended"]))
        .select((
            proxy_sessions::id,
            proxy_sessions::uuid,
            proxy_sessions::user_id,
            users::uuid,
            proxy_sessions::asset_id,
            proxy_sessions::expires_at,
            users::is_active,
            users::is_deleted,
            proxy_sessions::metadata,
        ))
        .load::<LiveMcp>(&mut conn)
        .await
    {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(error = %e, "mcp recheck: list sessions failed");
            return (0, 0);
        }
    };

    if rows.is_empty() {
        return (0, 0);
    }

    let now = Utc::now();
    let mut updated = 0usize;
    let mut terminated = 0usize;

    for row in rows {
        let session_id = row.uuid.to_string();
        let reason_expire = row.expires_at.is_some_and(|e| e <= now);
        if row.user_deleted || !row.user_active || reason_expire {
            let reason = if row.user_deleted {
                "user_deleted"
            } else if !row.user_active {
                "user_inactive"
            } else {
                "session_expired"
            };
            if terminate_mcp(
                state,
                &mut conn,
                proxy_mcp,
                row.id,
                &session_id,
                Some(&row.user_uuid.to_string()),
                reason,
            )
            .await
            {
                terminated += 1;
            }
            continue;
        }

        // Agent sessions: inactive / expired API key → terminate (V-8).
        if let Some(key_id) = row
            .metadata
            .get("api_key_id")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
        {
            use crate::schema::api_keys;
            let key_status: Option<(bool, Option<chrono::DateTime<Utc>>)> =
                match Uuid::parse_str(key_id) {
                    Ok(kuuid) => api_keys::table
                        .filter(api_keys::uuid.eq(kuuid))
                        .select((api_keys::is_active, api_keys::expires_at))
                        .first::<(bool, Option<chrono::DateTime<Utc>>)>(&mut conn)
                        .await
                        .optional()
                        .unwrap_or(None),
                    Err(_) => None,
                };
            let key_dead = match key_status {
                None => true, // unknown / deleted key
                Some((false, _)) => true,
                Some((true, Some(exp))) if exp <= now => true,
                Some((true, _)) => false,
            };
            if key_dead {
                if terminate_mcp(
                    state,
                    &mut conn,
                    proxy_mcp,
                    row.id,
                    &session_id,
                    Some(&row.user_uuid.to_string()),
                    "api_key_inactive",
                )
                .await
                {
                    terminated += 1;
                }
                continue;
            }
        }

        let asset: Asset = match assets::table
            .filter(assets::id.eq(row.asset_id))
            .filter(assets::is_deleted.eq(false))
            .first(&mut conn)
            .await
        {
            Ok(a) => a,
            Err(_) => {
                if terminate_mcp(
                    state,
                    &mut conn,
                    proxy_mcp,
                    row.id,
                    &session_id,
                    Some(&row.user_uuid.to_string()),
                    "asset_gone",
                )
                .await
                {
                    terminated += 1;
                }
                continue;
            }
        };

        let tools = match state
            .access_client
            .compute_mcp_effective_tools(&row.user_uuid.to_string(), &asset.uuid.to_string())
            .await
        {
            Ok(t) => Some(t),
            Err(e) => {
                tracing::warn!(
                    session_id = %session_id,
                    error = %e,
                    "mcp recheck: Access ComputeMcpEffectiveTools failed — terminating (fail-closed)"
                );
                if terminate_mcp(
                    state,
                    &mut conn,
                    proxy_mcp,
                    row.id,
                    &session_id,
                    Some(&row.user_uuid.to_string()),
                    "access_check_failed",
                )
                .await
                {
                    terminated += 1;
                }
                continue;
            }
        };

        // Empty whitelist (no rules / ∩ empty / tool removed until none left)
        // → terminate now (V-8 style), do not leave a dead session.
        let Some(list) = tools.filter(|t| !t.is_empty()) else {
            if terminate_mcp(
                state,
                &mut conn,
                proxy_mcp,
                row.id,
                &session_id,
                Some(&row.user_uuid.to_string()),
                "no_tools_granted",
            )
            .await
            {
                terminated += 1;
            }
            continue;
        };

        // Instant shrink + HITL/constraint tighten: push ∩ + catalogue HITL
        // to proxy (T1 never-widen). Next tools/call for a removed tool → -32001;
        // newly HITL-flagged tools gate mid-session. Do NOT send
        // envelope_on_exceed=throttle (would clobber asset suspend mode).
        // Rules that cannot be read are not "no approval needed": the visit
        // ends, as when vauban-access cannot answer.
        let gates = async {
            let hitl = resolve_rule_hitl_tools(&mut conn, row.user_id, &asset).await?;
            let plan = resolve_rule_require_plan_tools(&mut conn, row.user_id, &asset).await?;
            Ok::<_, crate::error::AppError>((hitl, plan))
        }
        .await;
        let (rule_hitl, rule_plan) = match gates {
            Ok(gates) => gates,
            Err(e) => {
                tracing::warn!(
                    session_id = %session_id,
                    error = %e,
                    "mcp recheck: approval rules unreadable — terminating (fail-closed)"
                );
                if terminate_mcp(
                    state,
                    &mut conn,
                    proxy_mcp,
                    row.id,
                    &session_id,
                    Some(&row.user_uuid.to_string()),
                    "access_check_failed",
                )
                .await
                {
                    terminated += 1;
                }
                continue;
            }
        };
        let constraints = tool_constraints_json_for_session_extra(
            &catalog_from_asset(&asset),
            &rule_hitl,
            &rule_plan,
        );
        if push_update(state, proxy_mcp, &session_id, Some(list), &constraints).await {
            updated += 1;
        } else if terminate_mcp(
            state,
            &mut conn,
            proxy_mcp,
            row.id,
            &session_id,
            Some(&row.user_uuid.to_string()),
            "policy_update_failed",
        )
        .await
        {
            tracing::warn!(
                session_id = %session_id,
                "mcp policy: whitelist shrink did not reach proxy — session terminated"
            );
            terminated += 1;
        }
    }

    if updated > 0 || terminated > 0 {
        tracing::info!(updated, terminated, "mcp recheck tick");
    }
    (updated, terminated)
}

async fn push_update(
    _state: &AppState,
    proxy_mcp: Option<&Arc<ProxyMcpClient>>,
    session_id: &str,
    allowed_tools: Option<Vec<String>>,
    tool_constraints_json: &str,
) -> bool {
    // Production path: Capsicum IPC first (HTTP /sessions/*/update is lab-only).
    if let Some(proxy) = proxy_mcp {
        let req = McpSessionUpdateRequest {
            session_id: session_id.to_string(),
            allowed_tools: allowed_tools.clone(),
            tool_constraints_json: tool_constraints_json.to_string(),
            envelope_max_calls: ENVELOPE_MAX_CALLS,
            envelope_window_seconds: ENVELOPE_WINDOW_SECONDS,
            // Empty = leave live on_exceed unchanged (preserve suspend).
            envelope_on_exceed: String::new(),
            expires_at: None,
        };
        match proxy.update_session(req) {
            Ok(()) => {
                tracing::debug!(
                    session_id = %session_id,
                    "mcp policy: whitelist/HITL shrink pushed via IPC (immediate)"
                );
                return true;
            }
            Err(e) => {
                tracing::warn!(
                    session_id = %session_id,
                    error = %e,
                    "mcp policy: IPC update failed"
                );
            }
        }
    }

    tracing::warn!(
        session_id = %session_id,
        "mcp policy: no IPC update — skip"
    );
    false
}

async fn terminate_mcp(
    state: &AppState,
    conn: &mut crate::db::DbConnection,
    proxy_mcp: Option<&Arc<ProxyMcpClient>>,
    session_pk: i32,
    session_id: &str,
    user_uuid: Option<&str>,
    reason: &str,
) -> bool {
    terminate_mcp_with_actor(
        state,
        conn,
        proxy_mcp,
        session_pk,
        session_id,
        user_uuid,
        reason,
        crate::services::access_decision::ACTOR_MCP_RECHECK,
    )
    .await
}

/// Cut a live MCP row and mint an R0 `decision_id` (contestable).
///
/// Audit first: the decision is announced (`McpAccessDecision`, critical)
/// before it is written. A line the audit does not confirm still cuts the
/// visit (the access is gone) but leaves it undecided: no `decision_id`,
/// its actor (one of [`UNDECIDED_CUT_ACTORS`]), author and groups kept, so
/// [`decide_undecided_cuts`] gives it its decision once the audit
/// confirms. A confirmed decision whose write does not land (the visit
/// ended or was decided meanwhile, a database error) is corrected
/// ([`DECISION_NOT_APPLIED_EVENT`]).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn terminate_mcp_with_actor(
    state: &AppState,
    conn: &mut crate::db::DbConnection,
    proxy_mcp: Option<&Arc<ProxyMcpClient>>,
    session_pk: i32,
    session_id: &str,
    user_uuid: Option<&str>,
    reason: &str,
    actor: &str,
) -> bool {
    use crate::schema::proxy_sessions;
    use crate::services::access_decision::mint_decision_id;

    let now = Utc::now();
    let decision_id = mint_decision_id();
    type Stamp = (
        i32,
        Option<i32>,
        Option<serde_json::Value>,
        Option<chrono::DateTime<Utc>>,
    );
    let (user_id, stamped_first, stamped, connected_at): Stamp = proxy_sessions::table
        .filter(proxy_sessions::id.eq(session_pk))
        .select((
            proxy_sessions::user_id,
            proxy_sessions::decision_source_group_id,
            proxy_sessions::decision_source_group_ids,
            proxy_sessions::connected_at,
        ))
        .first::<Stamp>(conn)
        .await
        .unwrap_or((0, None, None, None));
    // The author of the change this pass runs for. The administrator whose
    // group removal took the visit's source away stays in
    // `decision_removal_by_id`: both are authors of this decision.
    let decided_by = pass_decided_by();
    // The removed groups stay on the visit only when this cut is that
    // removal's own; any other cut gives no group back on an overturn.
    let (source_group_id, source_group_ids) =
        crate::services::access_decision::source_groups_for_cut(
            user_id,
            reason,
            stamped.as_ref(),
            stamped_first,
        );
    let announced = announce_cut_decision(
        state,
        &decision_id,
        session_id,
        user_uuid,
        reason,
        actor,
        source_group_id,
    )
    .await;
    if let Err(e) = &announced {
        tracing::error!(
            session_id = %session_id,
            error = %e,
            "mcp recheck: the audit did not confirm the cut's decision; cut undecided"
        );
    }
    let (decision_ref, decision_at) = match announced {
        Ok(()) => (Some(&decision_id), Some(now)),
        Err(_) => (None, None),
    };
    // Only a visit still open and not yet decided is cut here: a stale
    // list never overwrites the decision (and its author) of an earlier cut.
    let open = proxy_sessions::table
        .filter(proxy_sessions::id.eq(session_pk))
        .filter(proxy_sessions::status.eq_any(["connecting", "approved", "active", "suspended"]))
        .filter(proxy_sessions::decision_id.is_null());
    let mcp_recording = state.config.recording.mcp_recording_enabled();
    let update = if mcp_recording {
        let rec_path = crate::services::recording_hydrator::recording_dir_for_session(
            &state.config.recording.storage_path,
            session_id,
            connected_at.unwrap_or(now),
        );
        diesel::update(open)
            .set((
                proxy_sessions::status.eq("terminated"),
                proxy_sessions::disconnected_at.eq(now),
                proxy_sessions::updated_at.eq(now),
                proxy_sessions::decision_by_id.eq(decided_by),
                proxy_sessions::decision_source_group_id.eq(source_group_id),
                proxy_sessions::decision_source_group_ids.eq(&source_group_ids),
                proxy_sessions::is_recorded.eq(true),
                proxy_sessions::recording_path.eq(&rec_path),
                proxy_sessions::decision_id.eq(decision_ref),
                proxy_sessions::termination_reason.eq(reason),
                proxy_sessions::decision_actor.eq(actor),
                proxy_sessions::decision_at.eq(decision_at),
            ))
            .execute(conn)
            .await
    } else {
        diesel::update(open)
            .set((
                proxy_sessions::status.eq("terminated"),
                proxy_sessions::disconnected_at.eq(now),
                proxy_sessions::updated_at.eq(now),
                proxy_sessions::decision_by_id.eq(decided_by),
                proxy_sessions::decision_source_group_id.eq(source_group_id),
                proxy_sessions::decision_source_group_ids.eq(&source_group_ids),
                proxy_sessions::decision_id.eq(decision_ref),
                proxy_sessions::termination_reason.eq(reason),
                proxy_sessions::decision_actor.eq(actor),
                proxy_sessions::decision_at.eq(decision_at),
            ))
            .execute(conn)
            .await
    };
    let not_applied = match &update {
        Err(e) => {
            tracing::warn!(session_id = %session_id, error = %e, "mcp recheck: DB terminate failed");
            Some(NOT_APPLIED_DATABASE)
        }
        // Already ended or decided meanwhile: nothing more to cut.
        Ok(0) => Some(NOT_APPLIED_ALREADY_DECIDED),
        Ok(_) => None,
    };
    // Only a decision whose line was confirmed has a line to correct.
    if let Some(why) = not_applied.filter(|_| decision_ref.is_some()) {
        correct_cut_decision(state, &decision_id, session_id, reason, actor, why).await;
    }
    if not_applied.is_some() {
        return false;
    }

    if mcp_recording {
        let grace = Duration::from_secs(state.config.recording.hydration_enqueue_delay_secs);
        std::mem::drop(crate::services::recording_hydrator::enqueue_hydration(
            state, session_pk, grace,
        ));
    }

    match proxy_mcp.map(|proxy| proxy.terminate_session(session_id, reason)) {
        Some(Ok(())) => {}
        Some(Err(e)) => tracing::warn!(
            session_id = %session_id,
            error = %e,
            actor,
            "mcp: terminate IPC failed after the DB cut"
        ),
        None => tracing::warn!(
            session_id = %session_id,
            actor,
            "mcp: no proxy-mcp link to send the terminate"
        ),
    }

    tracing::info!(
        session_id = %session_id,
        reason,
        decision_id = ?decision_ref,
        "mcp recheck: session terminated"
    );
    true
}

/// The actors of the cuts [`terminate_mcp_with_actor`] makes: a cut left
/// undecided keeps one of them in `decision_actor`, and only those are
/// decided later by [`decide_undecided_cuts`].
pub const UNDECIDED_CUT_ACTORS: &[&str] = &[
    crate::services::access_decision::ACTOR_MCP_RECHECK,
    crate::services::access_decision::ACTOR_MANDATE_DRIFT,
    crate::services::access_decision::ACTOR_MCP_PROXY_RESTART,
];

/// `event` of the line that corrects an announced cut decision that did
/// not land on the visit.
pub const DECISION_NOT_APPLIED_EVENT: &str = "mcp_access_decision_not_applied";
/// Why an announced decision did not land: the visit had ended or had its
/// decision already (the first one stays).
pub const NOT_APPLIED_ALREADY_DECIDED: &str = "already_decided";
/// Why an announced decision did not land: the database refused the write.
pub const NOT_APPLIED_DATABASE: &str = "database_error";

/// The details of a cut's `McpAccessDecision` line.
#[must_use]
pub fn cut_decision_details(
    decision_id: &str,
    session_uuid: &str,
    reason: &str,
    actor: &str,
    source_group_id: Option<i32>,
) -> serde_json::Value {
    serde_json::json!({
        "decision_id": decision_id,
        "session_id": session_uuid,
        "reason": reason,
        "actor": actor,
        "source_group_id": source_group_id,
    })
}

/// The line correcting an announced cut decision that did not land: the
/// announced details, `event` [`DECISION_NOT_APPLIED_EVENT`], `applied:
/// false` and why (`not_applied`).
#[must_use]
pub fn cut_decision_not_applied_details(
    decision_id: &str,
    session_uuid: &str,
    reason: &str,
    actor: &str,
    why: &str,
) -> serde_json::Value {
    let mut details = cut_decision_details(decision_id, session_uuid, reason, actor, None);
    details["event"] = DECISION_NOT_APPLIED_EVENT.into();
    details["applied"] = false.into();
    details["not_applied"] = why.into();
    details
}

async fn emit_cut_decision_line(
    state: &AppState,
    session_uuid: &str,
    user_uuid: Option<&str>,
    details: &serde_json::Value,
) -> Result<(), String> {
    let mut event = crate::ipc::AuditEvent::new(
        shared::messages::AuditEventType::McpAccessDecision,
        details.to_string(),
    )
    .session(session_uuid.to_string());
    if let Some(uid) = user_uuid {
        event = event.user(uid.to_string());
    }
    crate::services::emit_audit_critical(state, event).await
}

/// Announce a cut's decision through the confirmed audit path, before it
/// is written; `Err` when the audit did not confirm it.
async fn announce_cut_decision(
    state: &AppState,
    decision_id: &str,
    session_uuid: &str,
    user_uuid: Option<&str>,
    reason: &str,
    actor: &str,
    source_group_id: Option<i32>,
) -> Result<(), String> {
    let details = cut_decision_details(decision_id, session_uuid, reason, actor, source_group_id);
    emit_cut_decision_line(state, session_uuid, user_uuid, &details).await
}

/// Correct an announced cut decision that did not land (`why`); a
/// correction the audit does not confirm is logged.
async fn correct_cut_decision(
    state: &AppState,
    decision_id: &str,
    session_uuid: &str,
    reason: &str,
    actor: &str,
    why: &str,
) {
    let details = cut_decision_not_applied_details(decision_id, session_uuid, reason, actor, why);
    if let Err(e) = emit_cut_decision_line(state, session_uuid, None, &details).await {
        tracing::error!(decision_id, session_id = %session_uuid, why, error = %e, "correction of an MCP cut decision not confirmed by the audit");
    }
}

/// Most undecided cuts one pass of [`decide_undecided_cuts`] decides.
pub const UNDECIDED_PASS_MAX_ROWS: i64 = 100;

/// Give each MCP visit a cut left undecided (its decision line was not
/// confirmed) its decision, oldest first: announced through the confirmed
/// audit path, then written only if the visit is still undecided (else
/// corrected). The first line the audit refuses stops the pass; the rest
/// waits for the next one. Returns how many were decided.
pub async fn decide_undecided_cuts(state: &AppState) -> usize {
    use crate::schema::{proxy_sessions, users};
    use crate::services::access_decision::mint_decision_id;
    let Ok(mut conn) = state.db_pool.get().await else {
        return 0;
    };
    let undecided = || {
        proxy_sessions::table
            .filter(proxy_sessions::session_type.eq(SessionType::Mcp.as_str()))
            .filter(proxy_sessions::status.eq("terminated"))
            .filter(proxy_sessions::decision_id.is_null())
            .filter(proxy_sessions::decision_actor.eq_any(UNDECIDED_CUT_ACTORS))
    };
    type Undecided = (
        Uuid,
        Uuid,
        Option<String>,
        Option<String>,
        Option<i32>,
        Option<chrono::DateTime<Utc>>,
    );
    // An unreadable list is read again on the next pass.
    let rows: Vec<Undecided> = undecided()
        .inner_join(users::table.on(users::id.eq(proxy_sessions::user_id)))
        .select((
            proxy_sessions::uuid,
            users::uuid,
            proxy_sessions::termination_reason,
            proxy_sessions::decision_actor,
            proxy_sessions::decision_source_group_id,
            proxy_sessions::disconnected_at,
        ))
        .order((
            proxy_sessions::disconnected_at.asc(),
            proxy_sessions::id.asc(),
        ))
        .limit(UNDECIDED_PASS_MAX_ROWS)
        .load(&mut conn)
        .await
        .unwrap_or_default();
    let mut decided = 0usize;
    for (uuid, user_uuid, reason, actor, group, ended_at) in rows {
        let (sid, decision_id) = (uuid.to_string(), mint_decision_id());
        let (reason, actor) = (reason.unwrap_or_default(), actor.unwrap_or_default());
        let user = user_uuid.to_string();
        if let Err(e) = announce_cut_decision(
            state,
            &decision_id,
            &sid,
            Some(&user),
            &reason,
            &actor,
            group,
        )
        .await
        {
            tracing::error!(session_id = %sid, error = %e, "undecided MCP cut: the audit did not confirm its decision; the rest waits for the next pass");
            break;
        }
        let written = diesel::update(undecided().filter(proxy_sessions::uuid.eq(uuid)))
            .set((
                proxy_sessions::decision_id.eq(&decision_id),
                proxy_sessions::decision_at.eq(ended_at.unwrap_or_else(Utc::now)),
            ))
            .execute(&mut conn)
            .await;
        let why = match written {
            Ok(1) => {
                decided += 1;
                continue;
            }
            Ok(_) => NOT_APPLIED_ALREADY_DECIDED,
            Err(_) => NOT_APPLIED_DATABASE,
        };
        correct_cut_decision(state, &decision_id, &sid, &reason, &actor, why).await;
    }
    decided
}

/// Spawn the background safety-net loop.
pub fn spawn_recheck(state: AppState) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(RECHECK_INTERVAL_SECS));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        ticker.tick().await;
        loop {
            ticker.tick().await;
            run_once(&state).await;
            decide_undecided_cuts(&state).await;
        }
    })
}

/// Hop-2 RAM is empty (`McpProxyReady` / web boot / IPC death). Terminate
/// leftover MCP live rows. Do not resurrect `vbw_`.
pub async fn terminate_live_mcp_on_proxy_restart(state: &AppState) {
    use crate::schema::{proxy_sessions, users};

    let mut conn = match state.db_pool.get().await {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!(error = %e, "mcp proxy restart reap: DB pool unavailable");
            return;
        }
    };
    #[derive(Queryable)]
    struct Live {
        id: i32,
        uuid: Uuid,
        user_uuid: Uuid,
    }
    let rows: Vec<Live> = match proxy_sessions::table
        .inner_join(users::table.on(users::id.eq(proxy_sessions::user_id)))
        .filter(proxy_sessions::session_type.eq(SessionType::Mcp.as_str()))
        .filter(proxy_sessions::status.eq_any(["connecting", "active", "suspended"]))
        .select((proxy_sessions::id, proxy_sessions::uuid, users::uuid))
        .load::<Live>(&mut conn)
        .await
    {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(error = %e, "mcp proxy restart reap: list failed");
            return;
        }
    };
    if rows.is_empty() {
        return;
    }
    let proxy_mcp = state.proxy_mcp.as_ref();
    let mut n = 0usize;
    for row in rows {
        let sid = row.uuid.to_string();
        if terminate_mcp_with_actor(
            state,
            &mut conn,
            proxy_mcp,
            row.id,
            &sid,
            Some(&row.user_uuid.to_string()),
            "mcp_proxy_restart",
            crate::services::access_decision::ACTOR_MCP_PROXY_RESTART,
        )
        .await
        {
            n += 1;
            // A proxy that died left no seal: web seals the recording once
            // none can come any more.
            let wait = state.config.recording.hydration_missing_meta_grace_secs + 5;
            std::mem::drop(crate::services::recording_hydrator::enqueue_hydration(
                state,
                row.id,
                Duration::from_secs(wait),
            ));
        }
    }
    if n > 0 {
        tracing::info!(
            terminated = n,
            "mcp proxy restart: leftover live MCP sessions terminated"
        );
        crate::services::session_termination::broadcast_session_list_updates(state).await;
    }
}

#[cfg(test)]
mod tests {
    /// Wire: a cut's decision line and its correction, and the actors an
    /// undecided cut keeps (stored, then read by the deferred pass).
    #[test]
    fn cut_decision_lines_keep_their_wire_shape() {
        use super::*;
        assert_eq!(
            cut_decision_details(
                "D-1",
                "s-1",
                "access_revoked",
                "system:mcp_recheck",
                Some(4)
            ),
            serde_json::json!({"decision_id": "D-1", "session_id": "s-1",
                "reason": "access_revoked", "actor": "system:mcp_recheck",
                "source_group_id": 4})
        );
        assert_eq!(
            cut_decision_not_applied_details("D-1", "s-1", "r", "a", NOT_APPLIED_ALREADY_DECIDED),
            serde_json::json!({"decision_id": "D-1", "session_id": "s-1", "reason": "r",
                "actor": "a", "source_group_id": null,
                "event": "mcp_access_decision_not_applied", "applied": false,
                "not_applied": "already_decided"})
        );
        assert_eq!(NOT_APPLIED_DATABASE, "database_error");
        assert_eq!(
            UNDECIDED_CUT_ACTORS,
            [
                "system:mcp_recheck",
                "system:mandate_drift",
                "system:mcp_proxy_restart"
            ]
        );
        assert_eq!(UNDECIDED_PASS_MAX_ROWS, 100);
    }

    #[test]
    fn interval_is_thirty_seconds() {
        assert_eq!(super::RECHECK_INTERVAL_SECS, 30);
    }

    #[test]
    fn terminate_uses_ipc_not_lab_http() {
        let src = include_str!("mcp_recheck.rs");
        let prod = src.split("#[cfg(test)]").next().unwrap_or(src);
        assert!(
            prod.contains("proxy.terminate_session"),
            "recheck must cut the visit over proxy_mcp IPC"
        );
        assert!(
            !prod.contains("127.0.0.1:19443/session"),
            "recheck must not call the lab HTTP control plane"
        );
        assert!(
            !prod.contains(concat!("lab_http_", "control_plane_allowed")),
            "the lab HTTP gate must not be compiled"
        );
    }
}
