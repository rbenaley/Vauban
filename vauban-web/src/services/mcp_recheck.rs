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

use std::pin::Pin;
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
use crate::services::mcp_change;
use crate::services::mcp_discover::{catalog_from_asset, tool_constraints_json_for_session_extra};
use crate::services::mcp_lost_answer::{Fate, Seen, answer_lost, fate};
use crate::services::mcp_rule_audit::OUTCOME_UNKNOWN;
use crate::services::mcp_session::{
    ENVELOPE_MAX_CALLS, ENVELOPE_WINDOW_SECONDS, REASON_OPEN_NOT_CONFIRMED, rule_gates,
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
///
/// The pass of a change that has an author, or that takes a group from
/// somebody, ends the visits itself: it never leaves them to the change of
/// another ([`mcp_change`]).
pub async fn notify_policy_changed(state: &AppState, decided_by: Option<i32>) {
    // On the heap: actions of every kind end with this pass.
    let pass = Box::pin(policy_changed(state, decided_by));
    if somebody_decides(decided_by) || crate::services::access_decision::removes_a_group() {
        mcp_change::change(pass).await;
    } else {
        pass.await;
    }
}

/// Both halves of a pass, as the decision of `decided_by`:
/// `(cut, soft filled, the MCP half)`.
async fn both_halves(state: &AppState, decided_by: Option<i32>) -> (usize, usize, Pass) {
    let pass = cut_then_decide(state, async {
        let mut failures = crate::services::policy_recheck::FailureTracker::default();
        let (cut, filled) =
            crate::services::policy_recheck::run_once_shared(state, &mut failures).await;
        let mut pass = recheck_visits(state).await;
        pass.whole &= !failures.database_failed();
        (cut, filled, pass)
    });
    let (cut, filled, mut pass) = DECIDED_BY.scope(decided_by, pass).await;
    if let Some(author) = decided_by
        && let Err(e) = mcp_change::also_by(state, author).await
    {
        tracing::warn!(error = %e, "mcp: an author not noted on the visits cut meanwhile");
        pass.whole = false;
    }
    (cut, filled, pass)
}

/// Whether a pass runs for a change somebody made, known by their id or not.
fn somebody_decides(decided_by: Option<i32>) -> bool {
    decided_by.is_some() || super::session_termination::an_unread_author_acts()
}

async fn policy_changed(state: &AppState, decided_by: Option<i32>) {
    let (cut, filled, pass) = both_halves(state, decided_by).await;
    if !pass.whole && somebody_decides(decided_by) {
        // The database did not answer: tried again as their decision, and as
        // the same removal of a group, before the background check makes it
        // nobody's.
        let state = state.clone();
        let retry = async move {
            let again = || async {
                let whole = both_halves(&state, decided_by).await.2.whole;
                whole.then_some(()).ok_or("visits not read, or not ended")
            };
            let what = "MCP visits an administrator's change may close";
            super::mcp_persist::until_it_is(what, &mcp_change::AUTHOR_WAITS, again).await;
        };
        let retry = crate::services::access_decision::within_same_removal(retry);
        std::mem::drop(tokio::spawn(mcp_change::change(retry)));
    }
    let Pass {
        updated,
        terminated,
        ..
    } = pass;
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

/// What the recheck knows of one open MCP visit.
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

/// What a pass does with one visit.
enum Verdict {
    /// End it, for this reason.
    Cut(&'static str),
    /// Send it its tools and their constraints as they are now.
    Update(Vec<String>, String),
}

/// One pass over active MCP sessions.
///
/// Returns `(updated, terminated)`.
pub async fn run_once(state: &AppState) -> (usize, usize) {
    let pass = cut_then_decide(state, recheck_visits(state)).await;
    (pass.updated, pass.terminated)
}

/// What a pass over the open visits did.
#[derive(Default)]
struct Pass {
    updated: usize,
    terminated: usize,
    /// Every visit was read, and the database refused no cut.
    whole: bool,
}

/// The open MCP visits, or `only` one of them.
async fn open_visits(state: &AppState, only: Option<Uuid>) -> Result<Vec<LiveMcp>, String> {
    use crate::schema::{proxy_sessions, users};
    let mut conn = state.db_pool.get().await.map_err(|e| e.to_string())?;
    // P6-2b: include ops-paused `suspended` so IAM suspension/revocation
    // still cuts visits that are not `active`.
    let mut open = proxy_sessions::table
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
        .into_boxed();
    if let Some(visit) = only {
        open = open.filter(proxy_sessions::uuid.eq(visit));
    }
    open.load::<LiveMcp>(&mut conn)
        .await
        .map_err(|e| e.to_string())
}

/// Send a visit that just opened its rights as they are now, and return its
/// tools: a change made while it was opening found no visit in the proxy to
/// tell. `Err`: why it
/// must be closed, [`REASON_OPEN_NOT_CONFIRMED`] when its rights cannot be
/// read or sent. A visit that already ended is left as it is.
pub(crate) async fn refresh_opened(
    state: &AppState,
    visit: Uuid,
    opened: &[String],
) -> Result<Vec<String>, &'static str> {
    let mut held = Vec::new();
    let rows = open_visits(state, Some(visit)).await.map_err(|e| {
        tracing::warn!(session_id = %visit, error = %e, "mcp: the visit that just opened is unreadable");
        REASON_OPEN_NOT_CONFIRMED
    })?;
    for row in rows {
        match judge(state, &row).await {
            Verdict::Cut("access_check_failed") => return Err(REASON_OPEN_NOT_CONFIRMED),
            Verdict::Cut(reason) => return Err(reason),
            Verdict::Update(mut tools, constraints) => {
                // The proxy never gives a live visit a tool it did not open
                // with: one granted meanwhile is for the next visit.
                tools.retain(|tool| opened.contains(tool));
                if tools.is_empty() {
                    return Err("no_tools_granted");
                }
                let id = visit.to_string();
                held.clone_from(&tools);
                if !push_update(state.proxy_mcp.as_ref(), &id, tools, &constraints) {
                    return Err(REASON_OPEN_NOT_CONFIRMED);
                }
            }
        }
    }
    Ok(held)
}

async fn recheck_visits(state: &AppState) -> Pass {
    let rows = match open_visits(state, None).await {
        Ok(rows) => rows,
        Err(e) => {
            tracing::warn!(error = %e, "mcp recheck: open visits unreadable, skipping tick");
            return Pass::default();
        }
    };

    let mut updated = 0usize;
    let mut terminated = 0usize;
    let mut whole = true;
    for row in rows {
        let session_id = row.uuid.to_string();
        let reason = match judge(state, &row).await {
            Verdict::Cut(reason) => reason,
            Verdict::Update(tools, constraints) => {
                if push_update(state.proxy_mcp.as_ref(), &session_id, tools, &constraints) {
                    updated += 1;
                    continue;
                }
                "policy_update_failed"
            }
        };
        if mcp_change::left_to_a_change(state, reason) {
            continue;
        }
        let actor = crate::services::access_decision::ACTOR_MCP_RECHECK;
        match terminate_mcp_with_actor(state, row.id, row.uuid, reason, actor).await {
            Some(ended) => terminated += usize::from(ended),
            None => whole = false,
        }
    }

    if updated > 0 || terminated > 0 {
        tracing::info!(updated, terminated, "mcp recheck tick");
    }
    Pass {
        updated,
        terminated,
        whole,
    }
}

/// Judge one open visit against the state of now. What cannot be read ends
/// the visit (`access_check_failed`), and is never said to be an absence.
async fn judge(state: &AppState, row: &LiveMcp) -> Verdict {
    if row.user_deleted {
        return Verdict::Cut("user_deleted");
    }
    if !row.user_active {
        return Verdict::Cut("user_inactive");
    }
    if row.expires_at.is_some_and(|e| e <= Utc::now()) {
        return Verdict::Cut("session_expired");
    }
    let unreadable = |what: &str, e: String| {
        tracing::warn!(session_id = %row.uuid, error = %e, what, "mcp recheck: unreadable, terminating (fail-closed)");
        Verdict::Cut("access_check_failed")
    };
    let key = opener_key_state(state, &row.metadata).await;
    match key {
        Ok(None) => {}
        Ok(Some(reason)) => return Verdict::Cut(reason),
        Err(e) => return unreadable("API key", e),
    }
    let asset = match live_asset(state, row.asset_id).await {
        Ok(Some(asset)) => asset,
        Ok(None) => return Verdict::Cut("asset_gone"),
        Err(e) => return unreadable("asset", e),
    };
    match grant_of(state, &row.metadata).await {
        Ok(GrantNow::Holds) => {}
        Ok(GrantNow::Revoked) => return Verdict::Cut("access_revoked"),
        // Its end would be past already.
        Ok(GrantNow::Over) => return Verdict::Cut("duration_reduced"),
        Ok(GrantNow::Shorter(grant)) => {
            // Its push or its write was lost, or the visit was opening.
            crate::services::rule_revoke::shorten_visits_of_grant(state, grant, None).await;
        }
        Err(e) => return unreadable("access grant", e),
    }
    // Opened for another server than the asset names now: an edit that
    // landed while the visit was opening, or whose own cut was lost.
    if !crate::services::mcp_session::opened_for_this_server(&row.metadata, &asset) {
        return Verdict::Cut(crate::services::session_termination::REASON_ASSET_RECONFIGURED);
    }

    // The approvals are read before the grant and again after it: a rule
    // that ends in between takes its tools at the next pass, never the
    // approval of a tool it still grants in this one.
    let before = match rule_gates(state, row.user_id, &asset).await {
        Ok(gates) => gates,
        Err(e) => return unreadable("approval rules", e),
    };
    let tools = match state
        .access_client
        .compute_mcp_effective_tools(&row.user_uuid.to_string(), &asset.uuid.to_string())
        .await
    {
        Ok(tools) => tools,
        Err(e) => return unreadable("effective tools", e.to_string()),
    };
    // Empty whitelist (no rules / ∩ empty / tool removed until none left)
    // → terminate now (V-8 style), do not leave a dead session.
    if tools.is_empty() {
        return Verdict::Cut("no_tools_granted");
    }
    let mut gates = match rule_gates(state, row.user_id, &asset).await {
        Ok(gates) => gates,
        Err(e) => return unreadable("approval rules", e),
    };
    gates.add(before);

    // Instant shrink + HITL/constraint tighten: push ∩ + catalogue HITL
    // to proxy (T1 never-widen). Next tools/call for a removed tool → -32001;
    // newly HITL-flagged tools gate mid-session.
    let constraints = tool_constraints_json_for_session_extra(
        &catalog_from_asset(&asset),
        &gates.hitl,
        &gates.plan,
    );
    Verdict::Update(tools, constraints)
}

/// The access grant a session was opened under, as it is now.
pub(crate) enum GrantNow {
    /// None was needed, or it gives what it gave.
    Holds,
    Revoked,
    /// It gives less, and the visit may not know.
    Shorter(Uuid),
    /// It gives less than the visit already took.
    Over,
}

pub(crate) async fn grant_of(
    state: &AppState,
    metadata: &serde_json::Value,
) -> Result<GrantNow, String> {
    use crate::schema::proxy_sessions;
    let Some(noted) = crate::services::mcp_session::NotedGrant::at_open(metadata) else {
        return Ok(GrantNow::Holds);
    };
    let mut conn = state.db_pool.get().await.map_err(|e| e.to_string())?;
    type Now = (String, Option<i32>, Option<chrono::DateTime<Utc>>);
    let now: Option<Now> = proxy_sessions::table
        .filter(proxy_sessions::uuid.eq(noted.uuid))
        .select((
            proxy_sessions::status,
            proxy_sessions::max_session_duration,
            proxy_sessions::expires_at,
        ))
        .first(&mut conn)
        .await
        .optional()
        .map_err(|e| e.to_string())?;
    Ok(match now {
        Some((status, ..)) if status == "revoked" => GrantNow::Revoked,
        Some((_, secs, end)) if noted.shortened_to(secs) => {
            if end.is_some_and(|end| end <= Utc::now()) {
                GrantNow::Over
            } else {
                GrantNow::Shorter(noted.uuid)
            }
        }
        _ => GrantNow::Holds,
    })
}

/// Tell the proxy the earlier end of a visit: it keeps its own copy, and
/// only ever brings it forward.
pub(crate) fn push_end(state: &AppState, visit: Uuid, end: chrono::DateTime<Utc>) {
    let Some(proxy) = state.proxy_mcp.as_ref() else {
        return;
    };
    let sent = proxy.update_session(McpSessionUpdateRequest {
        session_id: visit.to_string(),
        allowed_tools: None,
        tool_constraints_json: "{}".to_string(),
        envelope_max_calls: ENVELOPE_MAX_CALLS,
        envelope_window_seconds: ENVELOPE_WINDOW_SECONDS,
        // Empty = leave live on_exceed unchanged (preserve suspend).
        envelope_on_exceed: String::new(),
        expires_at: Some(end.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)),
    });
    if let Err(e) = sent {
        tracing::warn!(session_id = %visit, error = %e, "mcp policy: earlier end not sent");
    }
}

/// Why the API key that opened a visit no longer carries it; `None` when it
/// still does, or when no key opened it.
pub(crate) async fn opener_key_state(
    state: &AppState,
    metadata: &serde_json::Value,
) -> Result<Option<&'static str>, String> {
    use crate::schema::api_keys;
    let Some(key_id) = metadata
        .get("api_key_id")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
    else {
        return Ok(None);
    };
    let Ok(key) = Uuid::parse_str(key_id) else {
        return Ok(Some(REASON_API_KEY_INACTIVE));
    };
    let mut conn = state.db_pool.get().await.map_err(|e| e.to_string())?;
    let found: Option<(bool, Option<chrono::DateTime<Utc>>)> = api_keys::table
        .filter(api_keys::uuid.eq(key))
        .select((api_keys::is_active, api_keys::expires_at))
        .first(&mut conn)
        .await
        .optional()
        .map_err(|e| e.to_string())?;
    Ok(key_verdict(found, Utc::now()))
}

/// `termination_reason` of a visit whose API key was revoked or rotated.
pub const REASON_API_KEY_INACTIVE: &str = "api_key_inactive";
/// `termination_reason` of a visit whose API key reached its end date.
pub const REASON_API_KEY_EXPIRED: &str = "api_key_expired";

/// Why a key (`is_active`, `expires_at`; `None`: no such key) no longer
/// carries a visit at `now`. One that reached its end date is expired even
/// once the cleanup marked it inactive: nobody revoked it.
#[must_use]
pub fn key_verdict(
    key: Option<(bool, Option<chrono::DateTime<Utc>>)>,
    now: chrono::DateTime<Utc>,
) -> Option<&'static str> {
    match key {
        None => Some(REASON_API_KEY_INACTIVE),
        Some((_, Some(end))) if end <= now => Some(REASON_API_KEY_EXPIRED),
        Some((false, _)) => Some(REASON_API_KEY_INACTIVE),
        Some((true, _)) => None,
    }
}

async fn live_asset(state: &AppState, asset_id: i32) -> Result<Option<Asset>, String> {
    use crate::schema::assets;
    let mut conn = state.db_pool.get().await.map_err(|e| e.to_string())?;
    assets::table
        .filter(assets::id.eq(asset_id))
        .filter(assets::is_deleted.eq(false))
        .first(&mut conn)
        .await
        .optional()
        .map_err(|e| e.to_string())
}

/// Send a visit its tools and constraints; `false` when the proxy cannot be
/// told (the visit is then ended).
fn push_update(
    proxy_mcp: Option<&Arc<ProxyMcpClient>>,
    session_id: &str,
    allowed_tools: Vec<String>,
    tool_constraints_json: &str,
) -> bool {
    let Some(proxy) = proxy_mcp else {
        tracing::warn!(session_id = %session_id, "mcp policy: no IPC update — skip");
        return false;
    };
    let sent = proxy.update_session(McpSessionUpdateRequest {
        session_id: session_id.to_string(),
        allowed_tools: Some(allowed_tools),
        tool_constraints_json: tool_constraints_json.to_string(),
        envelope_max_calls: ENVELOPE_MAX_CALLS,
        envelope_window_seconds: ENVELOPE_WINDOW_SECONDS,
        // Empty = leave live on_exceed unchanged (preserve suspend).
        envelope_on_exceed: String::new(),
        expires_at: None,
    });
    if let Err(e) = &sent {
        tracing::warn!(session_id = %session_id, error = %e, "mcp policy: IPC update failed");
    }
    sent.is_ok()
}

/// Cut a live MCP visit, then give the cut its R0 `decision_id`
/// (contestable).
///
/// The cut waits for nobody: the row is ended and the proxy told first,
/// then the decision is announced to the audit and written
/// ([`decide_cuts`]). A decision the audit does not confirm leaves the
/// visit undecided (its actor, author and groups kept) until
/// [`decide_undecided_cuts`] decides it. Returns whether this call ended
/// the visit; when it did not, nothing is announced. `None`: the database
/// refused, the visit still runs.
///
/// No database connection is held while the audit or the proxy answers.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn terminate_mcp_with_actor(
    state: &AppState,
    session_pk: i32,
    visit: Uuid,
    reason: &str,
    actor: &str,
) -> Option<bool> {
    let session_id = &visit.to_string();
    match cut_visit(state, session_pk, session_id, reason, actor).await {
        Ok(true) => {
            decide_or_defer(state, visit).await;
            Some(true)
        }
        Ok(false) => Some(false),
        Err(e) => {
            tracing::warn!(session_id = %session_id, error = %e, "mcp: the database refused the cut; it is tried again");
            None
        }
    }
}

/// End the visit's row (undecided) and tell the proxy, on a task of its own:
/// a row that ended without the proxy knowing would leave the visit open.
/// `Ok(false)`: it had ended already. `Err`: the database refused, the visit
/// still runs.
pub(crate) async fn cut_visit(
    state: &AppState,
    session_pk: i32,
    session_id: &str,
    reason: &str,
    actor: &str,
) -> Result<bool, String> {
    let (state, session_id) = (state.clone(), session_id.to_string());
    let (reason, actor) = (reason.to_string(), actor.to_string());
    whole_cut(
        async move { end_row_and_tell(&state, session_pk, &session_id, &reason, &actor).await },
    )
    .await?
}

/// Run the cut of one MCP visit on a task of its own, for the same batch,
/// author and group removal: once begun it ends, whoever waited for it.
pub(crate) async fn whole_cut<T: Send + 'static>(
    cut: impl Future<Output = T> + Send + 'static,
) -> Result<T, String> {
    // On the heap: a cut runs inside passes inside an action, and one stack
    // cannot hold all of them.
    let cut: Pin<Box<dyn Future<Output = T> + Send>> = Box::pin(cut);
    let author = pass_decided_by();
    let batch = DEFERRED.try_with(std::sync::Arc::clone).ok();
    let cut = crate::services::access_decision::within_same_removal(cut);
    let cut = DECIDED_BY.scope(author, cut);
    let task = match batch {
        Some(list) => tokio::spawn(DEFERRED.scope(list, cut)),
        None => tokio::spawn(cut),
    };
    task.await.map_err(|e| format!("cut of an MCP visit: {e}"))
}

/// Look at every MCP visit again, and at nothing else: an action of any kind
/// was left before its end and may have taken a right away.
pub async fn recheck_mcp_visits(state: &AppState) {
    let (_, cut) = cut_then_decide(state, run_once(state)).await;
    if cut > 0 {
        tracing::info!(cut, "mcp: visits ended after an action left before its end");
    }
}

async fn end_row_and_tell(
    state: &AppState,
    session_pk: i32,
    session_id: &str,
    reason: &str,
    actor: &str,
) -> Result<bool, String> {
    use crate::schema::proxy_sessions;

    let mut conn = state.db_pool.get().await.map_err(|e| e.to_string())?;
    let now = Utc::now();
    type Stamp = (
        i32,
        Option<i32>,
        Option<serde_json::Value>,
        Option<chrono::DateTime<Utc>>,
    );
    let stamp = proxy_sessions::table
        .filter(proxy_sessions::id.eq(session_pk))
        .select((
            proxy_sessions::user_id,
            proxy_sessions::decision_source_group_id,
            proxy_sessions::decision_source_group_ids,
            proxy_sessions::connected_at,
        ))
        .first::<Stamp>(&mut conn)
        .await
        .optional()
        .map_err(|e| e.to_string())?;
    let Some((user_id, stamped_first, stamped, connected_at)) = stamp else {
        return Ok(false);
    };
    // The removed groups stay on the visit only when this cut is that
    // removal's own; any other cut gives no group back on an overturn.
    let (source_group_id, source_group_ids) =
        crate::services::access_decision::source_groups_for_cut(
            user_id,
            reason,
            stamped.as_ref(),
            stamped_first,
        );
    let rec_path = crate::services::recording_hydrator::recording_dir_for_session(
        &state.config.recording.storage_path,
        session_id,
        connected_at.unwrap_or(now),
    );
    // Only a visit still open and not yet decided is cut here: a stale
    // list never overwrites the decision (and its author) of an earlier cut.
    let cut = diesel::update(
        proxy_sessions::table
            .filter(proxy_sessions::id.eq(session_pk))
            .filter(proxy_sessions::status.eq_any([
                "connecting",
                "approved",
                "active",
                "suspended",
            ]))
            .filter(proxy_sessions::decision_id.is_null()),
    )
    .set((
        proxy_sessions::status.eq("terminated"),
        proxy_sessions::disconnected_at.eq(now),
        proxy_sessions::updated_at.eq(now),
        // The author of the change this pass runs for. The administrator
        // whose group removal took the visit's source away stays in
        // `decision_removal_by_id`: both are authors of this decision.
        proxy_sessions::decision_by_id.eq(pass_decided_by()),
        proxy_sessions::metadata.eq(super::session_termination::metadata_with_unread()),
        proxy_sessions::decision_source_group_id.eq(source_group_id),
        proxy_sessions::decision_source_group_ids.eq(&source_group_ids),
        proxy_sessions::is_recorded.eq(true),
        proxy_sessions::recording_path.eq(&rec_path),
        proxy_sessions::termination_reason.eq(reason),
        proxy_sessions::decision_actor.eq(actor),
    ))
    .execute(&mut conn)
    .await
    .map_err(|e| e.to_string())?;
    drop(conn);
    if cut == 0 {
        return Ok(false);
    }

    match state
        .proxy_mcp
        .as_ref()
        .map(|proxy| proxy.terminate_session(session_id, reason))
    {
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
    crate::services::mcp_control::show_recording_of_ended_visit(state, session_pk);
    tracing::info!(session_id = %session_id, reason, actor, "mcp: visit cut");
    Ok(true)
}

tokio::task_local! {
    /// The visits cut by the batch under way, decided once it is over
    /// ([`cut_then_decide`]).
    static DEFERRED: std::sync::Arc<std::sync::Mutex<Vec<Uuid>>>;
}

/// Run `cuts`, a batch that may cut several MCP visits, and only then
/// decide them: no visit stays open while the audit answers for another.
/// Inside another batch, the outer one decides.
pub(crate) async fn cut_then_decide<F: std::future::Future>(
    state: &AppState,
    cuts: F,
) -> F::Output {
    let cuts = Box::pin(cuts);
    if DEFERRED.try_with(|_| ()).is_ok() {
        return cuts.await;
    }
    let list = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let out = DEFERRED.scope(std::sync::Arc::clone(&list), cuts).await;
    let cut = std::mem::take(&mut *list.lock().unwrap_or_else(|e| e.into_inner()));
    if !cut.is_empty() {
        decide_cuts(state, Some(cut)).await;
    }
    out
}

/// Run `cuts`, a pass of a background loop, and leave every undecided cut to
/// a task of its own: a slow audit never holds the next pass, which ends
/// what the clock alone ends. One such task at a time; what it does not take
/// waits for the next pass.
pub async fn cut_then_decide_apart<F: std::future::Future>(state: &AppState, cuts: F) -> F::Output {
    static ONE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let out = DEFERRED.scope(Default::default(), Box::pin(cuts)).await;
    let state = state.clone();
    std::mem::drop(tokio::spawn(async move {
        if let Ok(_one) = ONE.try_lock() {
            while decide_undecided_cuts(&state).await as i64 == UNDECIDED_PASS_MAX_ROWS {}
        }
    }));
    out
}

/// Decide the cut of one visit now, or at the end of the batch it is in.
pub(crate) async fn decide_or_defer(state: &AppState, uuid: Uuid) {
    let deferred = DEFERRED
        .try_with(|list| list.lock().unwrap_or_else(|e| e.into_inner()).push(uuid))
        .is_ok();
    if !deferred {
        decide_cuts(state, Some(vec![uuid])).await;
    }
}

/// The actors of the cuts [`terminate_mcp_with_actor`] makes: a cut left
/// undecided keeps one of them in `decision_actor`, and only those are
/// decided later by [`decide_undecided_cuts`].
pub const UNDECIDED_CUT_ACTORS: &[&str] = &[
    crate::services::access_decision::ACTOR_MCP_RECHECK,
    crate::services::access_decision::ACTOR_MANDATE_DRIFT,
    crate::services::access_decision::ACTOR_MCP_PROXY_RESTART,
    crate::services::access_decision::ACTOR_TERMINATE_LIVE,
];

/// `event` of the line that corrects an announced cut decision that did
/// not land on the visit.
pub const DECISION_NOT_APPLIED_EVENT: &str = "mcp_access_decision_not_applied";
/// Why an announced decision did not land: the visit had ended or had its
/// decision already (the first one stays).
pub const NOT_APPLIED_ALREADY_DECIDED: &str = "already_decided";
/// Why an announced decision did not land: the database refused the write.
pub const NOT_APPLIED_DATABASE: &str = "database_error";
/// Why an announced decision did not land: the audit did not confirm its
/// line in time. The line may be written all the same, so this one follows.
pub const NOT_APPLIED_AUDIT: &str = "audit_not_confirmed";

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
/// false` and why (`not_applied`). One nobody can tell the end of
/// ([`OUTCOME_UNKNOWN`]) is not denied: `applied` is null.
#[must_use]
pub fn cut_decision_not_applied_details(
    decision_id: &str,
    session_uuid: &str,
    reason: &str,
    actor: &str,
    why: &str,
) -> serde_json::Value {
    let mut details = cut_decision_details(decision_id, session_uuid, reason, actor, None);
    details["not_applied"] = why.into();
    if why == OUTCOME_UNKNOWN {
        details["applied"] = serde_json::Value::Null;
    } else {
        details["event"] = DECISION_NOT_APPLIED_EVENT.into();
        details["applied"] = false.into();
    }
    details
}

/// The `McpAccessDecision` line carrying `details`.
fn cut_decision_event(
    session_uuid: &str,
    user_uuid: &str,
    details: &serde_json::Value,
) -> crate::ipc::AuditEvent {
    crate::ipc::AuditEvent::new(
        shared::messages::AuditEventType::McpAccessDecision,
        details.to_string(),
    )
    .session(session_uuid.to_string())
    .user(user_uuid.to_string())
}

/// Most undecided cuts one pass of [`decide_undecided_cuts`] decides.
pub const UNDECIDED_PASS_MAX_ROWS: i64 = 100;

/// The visits whose decision a task of this process is writing.
static DECIDING: std::sync::Mutex<std::collections::BTreeSet<Uuid>> =
    std::sync::Mutex::new(std::collections::BTreeSet::new());

/// The right to decide one visit, held by one task at a time.
///
/// The lock is held only to add or remove a name, never while another
/// guard is dropped nor across a wait: a second task does not wait, it is
/// told no and leaves the visit to the first.
pub(crate) struct Deciding(Uuid);

impl Deciding {
    pub(crate) fn claim(visit: Uuid) -> Option<Self> {
        let first = DECIDING
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(visit);
        // Built only when the name was added: a refused claim owns nothing
        // to give back.
        first.then(|| Self(visit))
    }
}

impl Drop for Deciding {
    fn drop(&mut self) {
        DECIDING
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.0);
    }
}

/// Give each MCP visit a cut left undecided (its decision line was not
/// confirmed) its decision, oldest first: announced through the confirmed
/// audit path, then written only if the visit is still undecided (else
/// corrected). The first line the audit refuses stops the pass; the rest
/// waits for the next one. Returns how many were decided.
pub async fn decide_undecided_cuts(state: &AppState) -> usize {
    decide_cuts(state, None).await
}

/// Decide until no cut is left undecided, however long the audit or the
/// database is away: for a run without the background check.
async fn decide_every_cut(state: &AppState) {
    use crate::services::mcp_persist::{RETRY_WAITS, until_it_is};
    until_it_is("decision of the MCP cuts", &RETRY_WAITS, || async {
        while decide_undecided_cuts(state).await > 0 {}
        match list_undecided_cuts(state, None).await?.len() {
            0 => Ok(()),
            left => Err(format!("{left} left undecided")),
        }
    })
    .await;
}

type Undecided = (
    Uuid,
    Uuid,
    Option<String>,
    Option<String>,
    Option<i32>,
    Option<chrono::DateTime<Utc>>,
);

/// The undecided cuts among `only` (`None`: any, oldest first), but those
/// whose sanction still runs. An
/// unreadable list is empty: read again on the next pass.
async fn undecided_cuts(state: &AppState, only: Option<&[Uuid]>) -> Vec<Undecided> {
    list_undecided_cuts(state, only).await.unwrap_or_default()
}

async fn list_undecided_cuts(
    state: &AppState,
    only: Option<&[Uuid]>,
) -> Result<Vec<Undecided>, String> {
    use crate::schema::{proxy_sessions, users};
    let mut conn = state.db_pool.get().await.map_err(|e| e.to_string())?;
    let mut query = proxy_sessions::table
        .inner_join(users::table.on(users::id.eq(proxy_sessions::user_id)))
        .filter(proxy_sessions::session_type.eq(SessionType::Mcp.as_str()))
        .filter(proxy_sessions::status.eq("terminated"))
        .filter(proxy_sessions::decision_id.is_null())
        .filter(proxy_sessions::decision_actor.eq_any(UNDECIDED_CUT_ACTORS))
        // A drift whose sanction still runs is decided at its end, whoever
        // looks: only then are the groups it took known.
        .filter(
            diesel::dsl::sql::<diesel::sql_types::Bool>("jsonb_typeof(proxy_sessions.metadata->")
                .bind::<diesel::sql_types::Text, _>(
                    crate::services::mcp_drift::META_DRIFT_SANCTIONED,
                )
                .sql(") IS DISTINCT FROM 'object'"),
        )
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
        .into_boxed();
    query = match only {
        Some(visits) => query.filter(proxy_sessions::uuid.eq_any(visits.to_vec())),
        None => query.limit(UNDECIDED_PASS_MAX_ROWS),
    };
    query.load(&mut conn).await.map_err(|e| e.to_string())
}

async fn decide_cuts(state: &AppState, only: Option<Vec<Uuid>>) -> usize {
    use crate::schema::proxy_sessions;
    use crate::services::access_decision::mint_decision_id;
    let listed = undecided_cuts(state, only.as_deref()).await;
    let mut decided = 0usize;
    for (uuid, ..) in listed {
        let Some(_deciding) = Deciding::claim(uuid) else {
            continue;
        };
        // Read again under the claim: another task may have decided it
        // since the list was read.
        let Some((_, user_uuid, reason, actor, group, ended_at)) =
            undecided_cuts(state, Some(&[uuid])).await.pop()
        else {
            continue;
        };
        let (sid, decision_id) = (uuid.to_string(), mint_decision_id());
        let (reason, actor) = (reason.unwrap_or_default(), actor.unwrap_or_default());
        let user = user_uuid.to_string();
        let details = cut_decision_details(&decision_id, &sid, &reason, &actor, group);
        let correction = |why| {
            cut_decision_event(
                &sid,
                &user,
                &cut_decision_not_applied_details(&decision_id, &sid, &reason, &actor, why),
            )
        };
        if let Err(e) = crate::services::audit::announce(
            state,
            cut_decision_event(&sid, &user, &details),
            || correction(NOT_APPLIED_AUDIT),
        )
        .await
        {
            tracing::error!(session_id = %sid, error = %e, "undecided MCP cut: the audit did not confirm its decision; the rest waits for the next pass");
            break;
        }
        let mut lost = false;
        let written = async {
            let mut conn = state.db_pool.get().await.map_err(|e| e.to_string())?;
            diesel::update(
                proxy_sessions::table
                    .filter(proxy_sessions::uuid.eq(uuid))
                    .filter(proxy_sessions::decision_id.is_null())
                    // The cut announced, not one that took its place.
                    .filter(proxy_sessions::decision_actor.eq(&actor))
                    .filter(proxy_sessions::termination_reason.eq(&reason)),
            )
            .set((
                proxy_sessions::decision_id.eq(&decision_id),
                proxy_sessions::decision_at.eq(ended_at.unwrap_or_else(Utc::now)),
            ))
            .execute(&mut conn)
            .await
            .map_err(|e| {
                lost = answer_lost(&e);
                e.to_string()
            })
        }
        .await;
        let why = match written {
            Ok(1) => {
                decided += 1;
                continue;
            }
            Ok(_) => NOT_APPLIED_ALREADY_DECIDED,
            Err(_) => {
                let kept = || async {
                    let mut conn = state.db_pool.get().await.map_err(|e| e.to_string())?;
                    let kept: Option<String> = proxy_sessions::table
                        .filter(proxy_sessions::uuid.eq(uuid))
                        .select(proxy_sessions::decision_id)
                        .first(&mut conn)
                        .await
                        .map_err(|e| e.to_string())?;
                    // One taken by another decision was never this one's.
                    let ours = kept.filter(|id| *id == decision_id);
                    Ok(Seen::made_or_before(ours))
                };
                match fate("decision of a cut", lost, kept).await {
                    Fate::Made(_) => {
                        decided += 1;
                        continue;
                    }
                    Fate::NotMade => NOT_APPLIED_DATABASE,
                    Fate::Unknown => OUTCOME_UNKNOWN,
                }
            }
        };
        crate::services::audit::correct(state, correction(why)).await;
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
            cut_then_decide_apart(&state, run_once(&state)).await;
        }
    })
}

/// Hop-2 RAM is empty (the link to the proxy died). Terminate every live
/// MCP row. Do not resurrect `vbw_`. One pass: this process ends with its
/// link, and the next one reaps what is left.
pub async fn terminate_live_mcp_on_proxy_restart(state: &AppState) {
    if let Err(e) = reap_once(state, Utc::now()).await {
        tracing::warn!(error = %e, "mcp proxy restart reap: visits left");
    }
}

/// End the MCP visits opened before `since`: those of an earlier life of
/// the proxy, whose tickets it no longer knows (web boot, `McpProxyReady`).
/// A visit opened since goes on: the proxy that just started has it. Tried
/// again until the database answers: nothing else ends such a visit before
/// its time.
pub async fn reap_left_over_visits(state: &AppState, since: chrono::DateTime<Utc>) {
    use crate::services::mcp_persist::{RETRY_WAITS, until_it_is};
    until_it_is("visits of an earlier MCP proxy", &RETRY_WAITS, || {
        reap_once(state, since)
    })
    .await;
}

/// MCP was turned off after a run that did not end its visits (a crash, a
/// power cut): no proxy starts, so web ends them alone, and first finishes
/// the sanctions left halfway. No background check runs either: the cuts
/// the audit log did not confirm are decided here. Not without the audit log: a sanction it
/// cannot record would be given up. `None` when there is nothing to do.
pub fn settle_when_off(state: &AppState) -> Option<tokio::task::JoinHandle<()>> {
    if state.config.mcp.enabled || state.audit_client.is_none() {
        return None;
    }
    let (state, since) = (state.clone(), Utc::now());
    Some(tokio::spawn(async move {
        super::mcp_drift::finish_left_over_sanctions(&state).await;
        reap_left_over_visits(&state, since).await;
        decide_every_cut(&state).await;
    }))
}

/// `Err`: the list could not be read, or the database refused a cut.
async fn reap_once(state: &AppState, since: chrono::DateTime<Utc>) -> Result<(), String> {
    use crate::schema::proxy_sessions;

    let rows = {
        let mut conn = state.db_pool.get().await.map_err(|e| e.to_string())?;
        proxy_sessions::table
            .filter(proxy_sessions::session_type.eq(SessionType::Mcp.as_str()))
            .filter(proxy_sessions::status.eq_any(["connecting", "active", "suspended"]))
            .filter(
                proxy_sessions::connected_at
                    .le(since)
                    .or(proxy_sessions::connected_at.is_null()),
            )
            .select((proxy_sessions::id, proxy_sessions::uuid))
            .load::<(i32, Uuid)>(&mut conn)
            .await
            .map_err(|e| format!("list failed: {e}"))?
    };
    let mut refused = None;
    let ended = cut_then_decide(state, async {
        let mut n = 0usize;
        for (id, uuid) in rows {
            let actor = crate::services::access_decision::ACTOR_MCP_PROXY_RESTART;
            let cut = cut_visit(state, id, &uuid.to_string(), "mcp_proxy_restart", actor).await;
            match cut {
                Ok(true) => {
                    decide_or_defer(state, uuid).await;
                    n += 1;
                }
                Ok(false) => {}
                Err(e) => refused = Some(format!("cut refused: {e}")),
            }
        }
        n
    })
    .await;
    if ended > 0 {
        tracing::info!(
            terminated = ended,
            "mcp proxy restart: leftover live MCP sessions terminated"
        );
        crate::services::session_termination::broadcast_session_list_updates(state).await;
    }
    refused.map_or(Ok(()), Err)
}

#[cfg(test)]
mod tests {
    /// The second task is told no at once (it does not wait), and the
    /// visit can be decided again once the first is done or gone.
    #[test]
    fn a_visit_is_decided_by_one_task_at_a_time() {
        use super::Deciding;
        let (visit, other) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
        let first = Deciding::claim(visit);
        assert!(first.is_some());
        assert!(Deciding::claim(visit).is_none());
        // A refused claim gives nothing back: the first still holds it.
        assert!(Deciding::claim(visit).is_none());
        assert!(Deciding::claim(other).is_some());
        drop(first);
        assert!(Deciding::claim(visit).is_some());
        let gone = std::thread::spawn(move || {
            let _held = Deciding::claim(visit);
            std::panic::panic_any("the task died");
        });
        assert!(gone.join().is_err());
        assert!(Deciding::claim(visit).is_some());
    }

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
        assert_eq!(NOT_APPLIED_AUDIT, "audit_not_confirmed");
        assert_eq!(
            UNDECIDED_CUT_ACTORS,
            [
                "system:mcp_recheck",
                "system:mandate_drift",
                "system:mcp_proxy_restart",
                "system:terminate_live_session"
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
