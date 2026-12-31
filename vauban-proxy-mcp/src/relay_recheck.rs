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
use std::sync::atomic::AtomicBool;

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
    /// HITL, a plan or a mission now applies to a call that passed none, or
    /// passed another one: a mission now runs and the call has only a
    /// classic approval, its mission is over, or the same call stopped a
    /// mission meanwhile.
    Regate,
}

/// The call a request is about to write, and what the check found.
pub(crate) struct CallRecheck<'a> {
    pub tool: &'a str,
    /// The arguments as they are sent (`arguments.vauban` removed).
    pub args: Option<&'a Value>,
    /// The call passed HITL, a sealed step or an approved one-shot.
    pub gated: bool,
    /// The mission the call is a step of.
    step: Option<String>,
    /// A classic approval, spent at the door, let the call through.
    ticket: bool,
    /// Set when the check lets the call go to the write.
    sent: Option<Arc<AtomicBool>>,
    found: Mutex<Option<Recheck>>,
}

impl<'a> CallRecheck<'a> {
    pub fn new(tool: &'a str, args: Option<&'a Value>, gated: bool) -> Self {
        Self {
            tool,
            args,
            gated,
            step: None,
            ticket: false,
            sent: None,
            found: Mutex::new(None),
        }
    }

    /// The call went through on a classic approval: a mission that starts
    /// while it waits sends it back to the gates.
    pub fn with_ticket(mut self, ticket: bool) -> Self {
        self.ticket = ticket;
        self
    }

    /// The call goes as a step of this mission: not once it is over, nor
    /// under the next one.
    pub fn with_step(mut self, mission: Option<String>) -> Self {
        self.step = mission;
        self
    }

    /// Set `mark` when the check lets the call go: nothing stops it any
    /// more, and it may reach the server.
    pub fn marking(mut self, mark: Arc<AtomicBool>) -> Self {
        self.sent = Some(mark);
        self
    }

    /// Asked once the connection is held: `Err(Cut)` keeps the refusal
    /// for [`Self::take`].
    pub fn check(&self, state: &GatewayState, session_id: &str) -> Result<(), UpstreamError> {
        let Some(found) = recheck(state, session_id, self) else {
            if let Some(mark) = &self.sent {
                mark.store(true, Ordering::SeqCst);
            }
            return Ok(());
        };
        *self.found.lock().unwrap_or_else(|p| p.into_inner()) = Some(found);
        Err(UpstreamError::Cut(CUT_REFUSED))
    }

    /// The connection was found unusable before a byte left on it: the call
    /// waits for another one, not sent.
    pub fn not_sent(&self) {
        if let Some(mark) = &self.sent {
            mark.store(false, Ordering::SeqCst);
        }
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

/// The mission `id` of `live` expired, was already cleared for that, or
/// another one took its place.
fn mission_over(live: &Session, id: &str, now: f64) -> bool {
    live.mandate
        .as_ref()
        .is_none_or(|m| m.mandate_id != id || mandate::is_expired(m, now))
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
        let (needs_hitl, needs_plan) = hitl_gate(live, live.mandate.as_ref(), call.tool);
        // A classic approval passes neither a mission nor a tool that asks
        // for a plan: when one of them came while the call waited, the call
        // meets it like a new one.
        let mission_now = live
            .mandate
            .as_ref()
            .is_some_and(mandate::pep_mandate_active);
        let barred = call.step.is_none()
            && live
                .memory
                .is_barred(&mission_memory::key(call.tool, call.args));
        (
            live.tool_constraints.get(call.tool).cloned(),
            (!call.gated && mandate::pep_enter_hitl(needs_hitl, live.mandate.as_ref()))
                || (call.ticket && (mission_now || needs_plan))
                || barred
                || call
                    .step
                    .as_deref()
                    .is_some_and(|id| mission_over(live, id, unix_now())),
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
    refused.or_else(|| enter_hitl.then_some(Recheck::Regate))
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
            warn!(session_id = %sess.session_id, tool = logged_tool(sess, name), reason = %reason, "tools/call refused while it waited");
            refuse_relay(state, sess, req_id, name, args, refusal, &reason).await
        }
        Recheck::UnknownKey(k) => refuse_unknown_key(state, sess, method, params, req_id, k).await,
        Recheck::Args(r) => refuse_args(state, sess, req_id, name, args, &r).await,
        Recheck::Regate => regate(state, headers, sess, req_id, name, args, params).await,
    }
}

/// HITL, a plan or a mission applies now: the call meets them as a new
/// call would (a pending is opened, a plan is asked for, a step checked).
/// The classic approval it did not use is already given back
/// ([`sealed_step::SealedStep::settle`]), and is again if the new gates take
/// one. It is judged as the call it is: one that arrived before the mission
/// now running (`door`, the visit as it was then).
async fn regate(
    state: &GatewayState,
    headers: &HeaderMap,
    door: &Session,
    req_id: Value,
    name: &str,
    args: Option<&Value>,
    params: &Value,
) -> Response {
    let mut fresh = match state.resolve_session(headers) {
        Ok(s) => s,
        Err(resp) => return resp.into_response(),
    };
    let live_mandate = fresh.mandate.take();
    fresh.mandate = door.mandate.clone();
    let barred =
        mission_memory::is_barred(state, &fresh.session_id, &mission_memory::key(name, args));
    let (_, require_plan) = hitl_gate(&fresh, live_mandate.as_ref(), name);
    let gate = handle_hitl_tools_call(
        state,
        &fresh,
        &req_id,
        name,
        args,
        params,
        extract_pending_id(params).as_deref(),
        mandate::pep_treat_as_require_plan(require_plan || barred, live_mandate.as_ref()),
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
    let (running, ticket) = match allow {
        HitlAllow::Step(running) => (Some(running), None),
        HitlAllow::Ticket(t) => (None, Some(t)),
    };
    let step = sealed_step::SealedStep::arm(state, &fresh, running).holding(ticket);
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

/// `data.message` of a call the new gates let through after it was held
/// back (wire, frozen).
pub(crate) const RETRY_MESSAGE: &str =
    "The visit's rules changed while this call waited; it was not sent. Send it again.";
