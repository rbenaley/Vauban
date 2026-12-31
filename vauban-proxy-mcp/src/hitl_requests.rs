//! The calls waiting for a human, and what becomes of them.
//!
//! Web lists what this proxy holds, so every end of a request is told to
//! web, whoever ended it: a decision (applied, refused, or not applied and
//! still waiting), its time limit, the end of its visit. Web says to the
//! supervisor, in the audit and in the mail what is reported here, not what
//! the button asked for.

use super::*;
use shared::mcp_hitl_outcome as said;

/// `overridden` of a plan approval recorded as a denial because another
/// mission of the visit is active (JSONL, frozen).
pub(crate) const MISSION_ACTIVE: &str = said::MISSION_ACTIVE;
/// `overridden` of an approval whose plan could not be sealed (JSONL,
/// frozen).
pub(crate) const SEAL_FAILED: &str = said::SEAL_FAILED;

/// What became of a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Ended {
    outcome: &'static str,
    reason: &'static str,
    still_pending: bool,
}

impl Ended {
    fn applied(outcome: &'static str, reason: &'static str) -> Self {
        Self {
            outcome,
            reason,
            still_pending: false,
        }
    }

    fn not_applied(reason: &'static str) -> Self {
        Self::applied(said::NOT_APPLIED, reason)
    }

    /// Not applied, and open to the supervisors again.
    fn waits_again(reason: &'static str) -> Self {
        Self {
            still_pending: true,
            ..Self::not_applied(reason)
        }
    }

    fn tell(self, state: &GatewayState, request_id: u64, session_id: &str, pending_id: &str) {
        state.notify_web(Message::McpHitlOutcome {
            request_id,
            session_id: session_id.to_string(),
            pending_id: pending_id.to_string(),
            outcome: self.outcome.to_string(),
            reason: self.reason.to_string(),
            still_pending: self.still_pending,
        });
    }
}

/// The requests of `sess` nobody decided yet.
pub(crate) fn waiting(sess: &Session) -> Vec<String> {
    sess.hitl_pendings
        .values()
        .filter(|p| p.status == HitlStatus::Pending)
        .map(|p| p.pending_id.clone())
        .collect()
}

/// Their visit ended: they leave web's pages.
pub(crate) fn close_ended(state: &GatewayState, session_id: &str, waiting: Vec<String>) {
    for pending_id in waiting {
        Ended::applied(said::CLOSED, said::VISIT_ENDED).tell(state, 0, session_id, &pending_id);
    }
}

/// Close the requests whose time is over, even if their agent never calls
/// again.
pub(crate) fn close_expired(state: &GatewayState, now: f64) {
    let late: Vec<(String, Option<String>, Vec<HitlPending>)> = state
        .lock_inner()
        .sessions
        .values_mut()
        .filter(|s| !s.terminated)
        .map(|s| {
            let gone = purge_expired_hitl(&mut s.hitl_pendings, now);
            (s.session_id.clone(), s.user_id.clone(), gone)
        })
        .filter(|(_, _, gone)| !gone.is_empty())
        .collect();
    if late.is_empty() {
        return;
    }
    let state = state.clone();
    tokio::spawn(async move {
        for (session_id, user_id, gone) in late {
            record_expired(&state, &session_id, user_id.as_deref(), &gone).await;
        }
    });
}

/// `gone` left the visit without a decision, or with an approval no call
/// may use any more: tell web, then record it.
pub(crate) async fn record_expired(
    state: &GatewayState,
    session_id: &str,
    user_id: Option<&str>,
    gone: &[HitlPending],
) {
    for p in gone.iter().filter(|p| p.status == HitlStatus::Pending) {
        let reason = if p.expires_at < unix_now() {
            said::EXPIRED
        } else {
            said::NOT_WAITING
        };
        Ended::applied(said::CLOSED, reason).tell(state, 0, session_id, &p.pending_id);
    }
    for p in gone {
        if let Err(e) = state
            .audit
            .record_hitl_expired(session_id, user_id, &p.pending_id, &p.tool)
            .await
        {
            error!(session_id, pending_id = %p.pending_id, error = %e, "expiry of a waiting call not recorded");
        }
    }
}

/// A supervisor's decision, from web: apply it, and say what it did.
pub(crate) async fn handle_mcp_hitl_decision(state: &GatewayState, msg: Message) {
    let Message::McpHitlDecision {
        request_id,
        session_id,
        pending_id,
        decision,
        actor_user_id,
    } = msg
    else {
        return;
    };
    let ended = decide(state, &session_id, &pending_id, &decision, &actor_user_id).await;
    if ended.outcome == said::NOT_APPLIED {
        warn!(session_id = %session_id, pending_id = %pending_id, decision = %decision, reason = ended.reason, still_pending = ended.still_pending, "HITL decision not applied");
    } else {
        info!(session_id = %session_id, pending_id = %pending_id, decision = ended.outcome, "MCP HITL decision applied");
    }
    ended.tell(state, request_id, &session_id, &pending_id);
}

/// Why a decision on `pending_id` cannot be applied now; `None` = it can.
fn blocked(
    state: &GatewayState,
    session_id: &str,
    pending_id: &str,
    actor_user_id: &str,
) -> Option<Ended> {
    let g = state.lock_inner();
    let live = g.sessions.get(session_id);
    blocked_on(live, pending_id, actor_user_id)
}

fn blocked_on(live: Option<&Session>, pending_id: &str, actor_user_id: &str) -> Option<Ended> {
    let Some(sess) = live.filter(|s| !s.terminated && !s.memory.drifted()) else {
        return Some(Ended::not_applied(said::VISIT_ENDED));
    };
    let Some(pending) = sess.hitl_pendings.get(pending_id) else {
        return Some(Ended::not_applied(said::NOT_WAITING));
    };
    hitl_decision_blocked(
        unix_now(),
        pending.expires_at,
        &pending.status,
        sess.user_id.as_deref(),
        sess.api_key_id.as_deref(),
        actor_user_id,
    )
    .map(|why| match why {
        "not_pending" => Ended::not_applied(said::ALREADY_DECIDED),
        "expired" => Ended::not_applied(said::EXPIRED),
        _ => Ended::waits_again(said::NOT_ALLOWED),
    })
}

/// What a decision is about to do.
struct Plan {
    user_id: Option<String>,
    pending: HitlPending,
    asset_id: String,
    approve: bool,
    /// The approval that cannot stand is recorded as a denial, and why.
    overridden: Option<&'static str>,
    mandate: Option<mandate::MandateState>,
}

/// Work out what the decision installs, changing nothing yet, and claim
/// the request (a visit's messages run one after the other: no other
/// decision of this visit runs meanwhile).
fn plan(
    state: &GatewayState,
    session_id: &str,
    pending_id: &str,
    decision: &str,
    actor_user_id: &str,
) -> Result<Plan, Ended> {
    if decision != "approve" && decision != "deny" {
        return Err(Ended::waits_again(said::NOT_ALLOWED));
    }
    let mut guard = state.lock_inner();
    if guard.hitl_deciding.contains(pending_id) {
        return Err(Ended::waits_again(said::ALREADY_DECIDED));
    }
    let live = guard.sessions.get(session_id);
    if let Some(ended) = blocked_on(live, pending_id, actor_user_id) {
        return Err(ended);
    }
    let Some((sess, pending)) =
        live.and_then(|s| s.hitl_pendings.get(pending_id).map(|p| (s, p.clone())))
    else {
        return Err(Ended::not_applied(said::NOT_WAITING));
    };
    let asset_id = GatewayState::mandate_asset_id(sess);
    // One mission at a time: a plan is not approved over a mission of
    // the visit still in progress (its mission would be replaced
    // without a trace, its step in flight settled against the wrong
    // one).
    let now = unix_now();
    let mission_active = sess
        .mandate
        .as_ref()
        .is_some_and(|m| mandate::pep_mandate_active(m) && !mandate::is_expired(m, now));
    // Mission Seal: an approval installs its mandate or is a denial
    // (fail closed: never Approved without an active mandate).
    let sealed = (decision == "approve" && !pending.plan_contract_json.is_empty()).then(|| {
        serde_json::from_str::<serde_json::Value>(&pending.plan_contract_json)
            .map_err(|e| e.to_string())
            .and_then(|v| mandate::parse_contract(&v))
            .and_then(|c| {
                mandate::seal_mandate(&pending.mandate_id, session_id, &asset_id, &c, now)
            })
    });
    let (approve, overridden, mandate) = match sealed {
        Some(Ok(_)) if mission_active => {
            warn!(
                session_id,
                pending_id, "plan approval refused: another mission of the visit is active"
            );
            (false, Some(MISSION_ACTIVE), None)
        }
        Some(Err(e)) => {
            warn!(session_id, error = %e, "Mission Seal activate failed; denying pending (fail-closed)");
            (false, Some(SEAL_FAILED), None)
        }
        Some(Ok(m)) => (true, None, Some(m)),
        None => (decision == "approve", None, None),
    };
    let plan = Plan {
        user_id: sess.user_id.clone(),
        pending,
        asset_id,
        approve,
        overridden,
        mandate,
    };
    guard.hitl_deciding.insert(pending_id.to_string());
    Ok(plan)
}

async fn decide(
    state: &GatewayState,
    session_id: &str,
    pending_id: &str,
    decision: &str,
    actor_user_id: &str,
) -> Ended {
    // 1) Check.
    let plan = match plan(state, session_id, pending_id, decision, actor_user_id) {
        Ok(plan) => plan,
        Err(ended) => return ended,
    };
    // Whatever happens next, the claim on this call is given back.
    struct Release<'a>(&'a GatewayState, &'a str);
    impl Drop for Release<'_> {
        fn drop(&mut self) {
            self.0.lock_inner().hitl_deciding.remove(self.1);
        }
    }
    let _release = Release(state, pending_id);
    let effective = if plan.approve { "approve" } else { "deny" };
    let user_id = plan.user_id.as_deref();

    // 2) The audit first: a decision nobody can trace is not applied, and
    //    the call keeps waiting (until a decision is recorded, or expiry).
    if let Err(e) = state
        .audit
        .record_hitl_decided(
            session_id,
            user_id,
            pending_id,
            effective,
            actor_user_id,
            &plan.pending.mandate_id,
            &plan.pending.sealed_digest,
            plan.overridden,
        )
        .await
    {
        error!(session_id, pending_id, error = %e, "MCP HITL decision not applied: its audit was refused");
        // The line may still be written, late: it is corrected. In a task of
        // its own: the reviewer does not wait for an audit that is silent.
        let (gateway, sid, actor) = (
            state.clone(),
            session_id.to_string(),
            actor_user_id.to_string(),
        );
        tokio::spawn(async move { correct(&gateway, &sid, &plan, effective, &actor).await });
        // The end of the visit, or the request's, may have come meanwhile.
        return blocked(state, session_id, pending_id, actor_user_id)
            .unwrap_or(Ended::waits_again(said::AUDIT_REFUSED));
    }

    // 3) Access holds the mission before the visit does: until both do, the
    //    call still waits, and no call runs under half a mission.
    if plan.mandate.is_some()
        && !pdp_mirror_seal(
            state,
            session_id,
            &plan.pending.mandate_id,
            &plan.asset_id,
            &plan.pending.plan_contract_json,
            unix_now(),
        )
        .await
    {
        let ended = blocked(state, session_id, pending_id, actor_user_id)
            .unwrap_or(Ended::waits_again(said::MISSION_NOT_INSTALLED));
        correct(state, session_id, &plan, effective, actor_user_id).await;
        return ended;
    }

    // 4) Apply, if the call still waits for it: the end of the visit (the
    //    kill switch runs at once) or the call's expiry may have come while
    //    the decision was recorded; then the record is corrected.
    if let Some(ended) = apply(state, session_id, pending_id, actor_user_id, &plan) {
        if plan.mandate.is_some()
            && let Some(guard) = state.access_guard.as_ref()
        {
            guard.clear_mcp_mandate(session_id).await;
        }
        correct(state, session_id, &plan, effective, actor_user_id).await;
        return ended;
    }
    // A refusal clears nothing in access: the call it refuses never
    // installed a mission there, and the visit may have another one in
    // progress.
    if plan.approve {
        Ended::applied(said::APPROVED, "")
    } else {
        Ended::applied(said::DENIED, plan.overridden.unwrap_or_default())
    }
}

/// Apply `plan` to the visit. `Some` = it no longer can be.
fn apply(
    state: &GatewayState,
    session_id: &str,
    pending_id: &str,
    actor_user_id: &str,
    plan: &Plan,
) -> Option<Ended> {
    let mut guard = state.lock_inner();
    if let Some(ended) = blocked_on(guard.sessions.get(session_id), pending_id, actor_user_id) {
        // Purged while its decision was recorded.
        let late = ended.reason == said::NOT_WAITING && plan.pending.expires_at < unix_now();
        return Some(if late {
            Ended::not_applied(said::EXPIRED)
        } else {
            ended
        });
    }
    let sess = guard.sessions.get_mut(session_id)?;
    let status = if plan.approve {
        HitlStatus::Approved
    } else {
        HitlStatus::Denied
    };
    // The guard above saw the pending: this only sets it.
    if let Some(p) = sess.hitl_pendings.get_mut(pending_id) {
        p.status = status;
    }
    if !plan.approve && plan.overridden.is_none() {
        // Refused by a person: asked again in a mission, it is a drift.
        let key = (plan.pending.tool.clone(), plan.pending.args_blake3.clone());
        sess.memory.forget(&key);
    }
    if let Some(m) = plan.mandate.clone() {
        info!(
            session_id,
            mandate_id = %m.mandate_id,
            expires_at = m.expires_at,
            "Mission Seal mandate activated"
        );
        if let Some(old) = sess.mandate.take() {
            sess.memory.mission_left(&old);
        }
        // The approval of a mission before this one is judged by neither.
        sess.hitl_pendings.retain(|id, p| {
            id == pending_id || p.plan_contract_json.is_empty() || p.status != HitlStatus::Approved
        });
        sess.memory.mission_started(&m);
        sess.mandate = Some(m);
    }
    None
}

/// The recorded decision was not applied: say so in the record.
async fn correct(
    state: &GatewayState,
    session_id: &str,
    plan: &Plan,
    effective: &str,
    actor_user_id: &str,
) {
    if let Err(e) = state
        .audit
        .record_hitl_decided_not_applied(
            session_id,
            plan.user_id.as_deref(),
            &plan.pending.pending_id,
            effective,
            actor_user_id,
        )
        .await
    {
        error!(session_id, error = %e, "MCP HITL decision correction was refused by the audit pipe");
    }
}
