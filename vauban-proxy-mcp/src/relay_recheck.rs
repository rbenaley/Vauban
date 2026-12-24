//! A `tools/call` checked again once it holds the upstream connection.
//!
//! The gates run when the request arrives; the call may then wait its
//! turn on the connection behind another call, up to the method's
//! deadline. A quarantine, a narrowed grant, a stale approval, an
//! unverifiable server, or tighter HITL, plan, forbidden-key or schema
//! rules that land meanwhile stop it: the check runs again right before
//! the write. Such a call sends nothing, gets the refusal it would get
//! now, and is recorded like that refusal at the door; its intent line is
//! closed by a result line (`outcome: "refused"`,
//! [`REFUSED_WHILE_WAITING`]).

use super::*;

/// `reason_code` of the result line that closes the intent of a call
/// refused while it waited for the connection (JSONL, frozen).
pub(crate) const REFUSED_WHILE_WAITING: &str = "refused_while_waiting";

/// What `UpstreamError::Cut` carries for such a call.
pub(crate) const CUT_REFUSED: &str = "refused";

/// Why a waiting call is refused now.
#[derive(Debug)]
pub(crate) enum Recheck {
    /// Gone from the grant, quarantined, held, or the server unverifiable:
    /// the refusal and the reason recorded for it.
    Refused(RelayRefusal, String),
    /// A key the tightened schema now reads differently.
    UnknownKey(request_body::KeyRefusal),
    /// The arguments break the tightened schema or forbidden keys.
    Args(ArgsRefusal),
    /// HITL, a plan or a mission now applies to a call that passed none,
    /// or a mission now runs and the call passed only a classic approval:
    /// that approval (spent at the door), to give back when the call is
    /// not sent.
    Regate(Option<HitlPending>),
}

/// The call a request is about to write, and what the check found.
pub(crate) struct CallRecheck<'a> {
    pub tool: &'a str,
    /// The arguments as they are sent (`arguments.vauban` removed).
    pub args: Option<&'a Value>,
    /// The call passed HITL, a sealed step or an approved one-shot.
    pub gated: bool,
    /// The call is a step of the visit's mission.
    step: bool,
    /// The classic approval the call spent at the door, if that is what
    /// let it through.
    ticket: Option<HitlPending>,
    found: Mutex<Option<Recheck>>,
}

impl<'a> CallRecheck<'a> {
    pub fn new(tool: &'a str, args: Option<&'a Value>, gated: bool) -> Self {
        Self {
            tool,
            args,
            gated,
            step: false,
            ticket: None,
            found: Mutex::new(None),
        }
    }

    /// The call went through on this classic approval: a mission that
    /// starts while it waits sends it back to the gates.
    pub fn with_ticket(mut self, ticket: Option<HitlPending>) -> Self {
        self.ticket = ticket;
        self
    }

    /// The call goes as a step of the mission: not once the mission is over.
    pub fn with_step(mut self, step: bool) -> Self {
        self.step = step;
        self
    }

    /// Asked once the connection is held: `Err(Cut)` keeps the refusal
    /// for [`Self::take`].
    pub fn check(&self, state: &GatewayState, session_id: &str) -> Result<(), UpstreamError> {
        let Some(found) = recheck(state, session_id, self) else {
            return Ok(());
        };
        *self.found.lock().unwrap_or_else(|p| p.into_inner()) = Some(found);
        Err(UpstreamError::Cut(CUT_REFUSED))
    }

    pub fn take(&self) -> Option<Recheck> {
        self.found.lock().unwrap_or_else(|p| p.into_inner()).take()
    }
}

/// HITL and Require plan of `name` on `sess`, given its live mission:
/// the gate `handle_mcp` applies at the door.
pub(crate) fn hitl_gate(
    sess: &Session,
    live_mandate: Option<&mandate::MandateState>,
    name: &str,
) -> (bool, bool) {
    let seal_gate = sess.require_seal && !live_mandate.is_some_and(mandate::pep_mandate_active);
    let c = sess.tool_constraints.get(name);
    let needs_hitl = c.is_some_and(|c| c.hitl) || seal_gate;
    let require_plan = c.is_some_and(|c| c.require_plan) || seal_gate;
    (needs_hitl, require_plan)
}

/// The mission of `live` expired, or was already cleared for that.
fn mission_over(live: &Session, now: f64) -> bool {
    live.mandate
        .as_ref()
        .is_none_or(|m| mandate::is_expired(m, now))
}

/// The call against the visit as it is now. `None` = it may go.
pub(crate) fn recheck(
    state: &GatewayState,
    session_id: &str,
    call: &CallRecheck<'_>,
) -> Option<Recheck> {
    if let Some((refusal, reason)) = live_tool_refusal(state, session_id, call.tool) {
        return Some(Recheck::Refused(refusal, reason));
    }
    let (constraint, enter_hitl) = {
        let g = state.lock_inner();
        let live = g.sessions.get(session_id)?;
        let (needs_hitl, _) = hitl_gate(live, live.mandate.as_ref(), call.tool);
        // A classic approval does not pass a mission: one that started
        // while the call waited checks it as a step.
        let mission_now = live
            .mandate
            .as_ref()
            .is_some_and(mandate::pep_mandate_active);
        (
            live.tool_constraints.get(call.tool).cloned(),
            (!call.gated && mandate::pep_enter_hitl(needs_hitl, live.mandate.as_ref()))
                || (call.ticket.is_some() && mission_now)
                || (call.step && mission_over(live, unix_now())),
        )
    };
    let refused = constraint.as_ref().and_then(|c| {
        let spelling = call.args.map_or(Ok(()), |a| {
            request_body::check_declared_spelling(a, &c.input_schema)
        });
        match (spelling, validate_tool_args(c, call.args)) {
            (Err(k), _) => Some(Recheck::UnknownKey(k)),
            (Ok(()), Err(r)) => Some(Recheck::Args(r)),
            (Ok(()), Ok(())) => None,
        }
    });
    refused.or_else(|| enter_hitl.then(|| Recheck::Regate(call.ticket.clone())))
}

/// The answer to a call refused while it waited: the refusal it gets now,
/// recorded like the same refusal at the door. Its intent is already
/// closed and its step given back.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn answer(
    state: &GatewayState,
    headers: &HeaderMap,
    sess: &Session,
    req_id: Value,
    method: &str,
    params: &Value,
    found: Recheck,
    args: Option<&Value>,
) -> Response {
    let name = params.get("name").and_then(Value::as_str).unwrap_or("");
    match found {
        Recheck::Refused(refusal, reason) => {
            warn!(session_id = %sess.session_id, tool = %name, reason = %reason, "tools/call refused while it waited");
            refuse_relay(state, sess, req_id, name, args, refusal, &reason).await
        }
        Recheck::UnknownKey(k) => refuse_unknown_key(state, sess, method, params, req_id, k).await,
        Recheck::Args(r) => refuse_args(state, sess, req_id, name, args, &r).await,
        Recheck::Regate(ticket) => regate(state, headers, req_id, name, args, params, ticket).await,
    }
}

/// HITL, a plan or a mission applies now: the call meets them as a new
/// call would (a pending is opened, a plan is asked for, a step checked).
/// A classic approval the call spent and did not use is given back first,
/// and again if the new gates take one: the call was not sent, so the
/// agent's retry finds it instead of asking a human again.
async fn regate(
    state: &GatewayState,
    headers: &HeaderMap,
    req_id: Value,
    name: &str,
    args: Option<&Value>,
    params: &Value,
    door_ticket: Option<HitlPending>,
) -> Response {
    let fresh = match state.resolve_session(headers) {
        Ok(s) => s,
        Err(resp) => return resp.into_response(),
    };
    if let Some(t) = door_ticket {
        give_back_ticket(state, &fresh.session_id, t);
    }
    let live_mandate = state
        .lock_inner()
        .sessions
        .get(&fresh.session_id)
        .and_then(|s| s.mandate.clone());
    let (_, require_plan) = hitl_gate(&fresh, live_mandate.as_ref(), name);
    let gate = handle_hitl_tools_call(
        state,
        &fresh,
        &req_id,
        name,
        args,
        params,
        extract_pending_id(params).as_deref(),
        mandate::pep_treat_as_require_plan(require_plan, live_mandate.as_ref()),
    )
    .await;
    let allow = match gate {
        Err(resp) => return resp,
        Ok(allow) => allow,
    };
    // The call passes the new gates (an approved call, a step of the
    // mission): it was not sent. A step is given back, and only a step
    // (a classic approval names none); an approval is put back. The agent
    // sends it again.
    let step_call = matches!(allow, HitlAllow::Step);
    let step = sealed_step::SealedStep::arm(
        state,
        &fresh,
        step_call.then(|| mandate::digest_call_body(name, args)),
    );
    if let HitlAllow::Ticket(t) = allow {
        give_back_ticket(state, &fresh.session_id, t);
    }
    step.settle(mandate::StepOutcome::NotSent).await;
    let refusal = RelayRefusal {
        code: rpc_codes::UPSTREAM_OR_RECORDING,
        message: "upstream_or_recording_sync".into(),
        data: Some(json!({
            "tool": name,
            "reason": REFUSED_WHILE_WAITING,
            "message": RETRY_MESSAGE,
        })),
    };
    refuse_relay(
        state,
        &fresh,
        req_id,
        name,
        args,
        refusal,
        REFUSED_WHILE_WAITING,
    )
    .await
}

/// The call was not sent, whatever stopped it: a human who approved it is
/// not asked again.
pub(crate) fn not_sent(state: &GatewayState, session_id: &str, allow: Option<&HitlAllow>) {
    if let Some(HitlAllow::Ticket(ticket)) = allow {
        give_back_ticket(state, session_id, ticket.clone());
    }
}

/// Put back a classic approval spent by a call that was not sent. An
/// approval that expired meanwhile is purged by the next call as usual.
fn give_back_ticket(state: &GatewayState, session_id: &str, ticket: HitlPending) {
    if let Some(live) = state.lock_inner().sessions.get_mut(session_id) {
        live.hitl_pendings
            .entry(ticket.pending_id.clone())
            .or_insert(ticket);
    }
}

/// `data.message` of a call the new gates let through after it was held
/// back (wire, frozen).
pub(crate) const RETRY_MESSAGE: &str =
    "The visit's rules changed while this call waited; it was not sent. Send it again.";
