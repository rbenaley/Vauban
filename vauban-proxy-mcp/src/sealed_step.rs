//! A `tools/call` that may run a sealed step, from the moment the step is
//! in flight until it is settled.
//!
//! The request future can be dropped at any `.await`: the agent closes
//! its connection, or the tunnel's relay timeout fires. Without a guard,
//! the step stays in flight (`step_inflight` until the mission expires).
//! [`SealedStep`] settles it either
//! way: by [`SealedStep::settle`] on every normal path, or on drop, as
//! `NotSent` before the request could reach the server and `Unknown`
//! after (the mission is interrupted: a step never runs twice). "After"
//! starts when the call holds the connection and passed its last check, not
//! while it waits its turn. A classic approval the call spent is given back
//! on the same terms.
//!
//! Every step goes under the name of its mission and of its own run
//! ([`RunningStep`]): what comes late settles that run, or nothing.
//!
//! The same guard writes the result line of a dropped call, sealed step or
//! not: its intent is on record, and an auditor must read how it ended.

use tracing::{error, warn};

use crate::mission_memory::{self, CallKey};
use crate::visit_policy::HitlPending;
use crate::{GatewayState, Session, finalize_mandate_upstream, mandate};
use serde_json::Value;
use shared::access_guard::StepRun;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

/// Largest plan (Contract JSON) an agent may submit. A plan travels to web
/// for the approver and to access for the seal, over pipes that refuse a
/// message above [`shared::ipc::MAX_MESSAGE_SIZE`]: a larger one would
/// wait for an approval nobody could see.
pub const MAX_PLAN_BYTES: usize = 128 * 1024;

/// The plan, or why it cannot be submitted.
pub fn plan_fits(contract: mandate::Contract) -> Result<mandate::Contract, String> {
    let bytes = serde_json::to_string(&contract).map_or(usize::MAX, |s| s.len());
    if bytes > MAX_PLAN_BYTES {
        return Err(format!(
            "invalid_contract: plan over {MAX_PLAN_BYTES} bytes"
        ));
    }
    Ok(contract)
}

/// Largest answer kept for the repeat of a finished step. Access keeps it
/// too, over the same pipe: a larger one could not be settled, and the
/// mission would end as interrupted although its step was done.
pub const MAX_REPLAY_BYTES: usize = 128 * 1024;

/// The outcome to settle: an answer over [`MAX_REPLAY_BYTES`] is replaced
/// by a short one saying that the step is done, or that it failed. The
/// agent of the call itself still receives the whole answer.
pub fn replayable(outcome: mandate::StepOutcome) -> mandate::StepOutcome {
    use mandate::StepOutcome::{Committed, Failed};
    let short = |body: &serde_json::Value, what: &str| {
        let bytes = body.to_string().len();
        (bytes > MAX_REPLAY_BYTES).then(|| {
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": null,
                "result": { "content": [{ "type": "text", "text": format!(
                    "Vauban: this step {what}. Its answer ({bytes} bytes) was too large to keep, so it is not repeated."
                ) }] },
            })
        })
    };
    match outcome {
        Committed(body) => Committed(short(&body, "is already done").unwrap_or(body)),
        Failed(body) => Failed(match short(&body, "already ran and failed") {
            Some(mut told) => {
                told["result"]["isError"] = true.into();
                told
            }
            None => body,
        }),
        other => other,
    }
}

/// What the server's answer to a sealed step says of it: failed on an HTTP
/// error, a JSON-RPC error, or a tool result marked `isError`.
pub fn answered(status: u16, body: &serde_json::Value) -> mandate::StepOutcome {
    let failed = status >= 400
        || body.get("error").is_some_and(|e| !e.is_null())
        || body.pointer("/result/isError") == Some(&serde_json::Value::Bool(true));
    if failed {
        mandate::StepOutcome::Failed(body.clone())
    } else {
        mandate::StepOutcome::Committed(body.clone())
    }
}

/// One run of one step of one mission.
#[derive(Debug, Clone)]
pub struct RunningStep {
    pub mandate_id: String,
    /// Unique for the visit: a settle that comes twice, or late, never
    /// frees the next run.
    pub run_id: String,
    /// The digest access and the local copy keep the step in flight under.
    pub digest: String,
    pub key: CallKey,
}

impl RunningStep {
    pub fn new(mandate_id: &str, tool: &str, args: Option<&Value>) -> Self {
        Self {
            mandate_id: mandate_id.to_string(),
            run_id: uuid::Uuid::new_v4().to_string(),
            digest: mandate::digest_call_body(tool, args),
            key: mission_memory::key(tool, args),
        }
    }

    pub fn run(&self) -> StepRun<'_> {
        StepRun {
            mandate_id: &self.mandate_id,
            run_id: &self.run_id,
        }
    }
}

pub struct SealedStep {
    state: GatewayState,
    session_id: String,
    /// The run the call was allowed as; `None` once settled, or for a call
    /// that is no sealed step.
    running: Option<RunningStep>,
    /// The classic approval the call spent, until it is settled.
    ticket: Option<HitlPending>,
    may_have_sent: Arc<AtomicBool>,
    /// The tool of a call whose intent is recorded and whose result is not
    /// yet: a dropped request writes it, as `unknown` once it may have been
    /// sent, as `refused` before.
    owed: Option<(String, Option<String>, serde_json::Value)>,
    user_id: Option<String>,
}

/// `reason_code` of the result line of a call its agent left (JSONL and
/// WORM, frozen).
pub const REQUEST_DROPPED: &str = "request_dropped";

impl SealedStep {
    pub fn arm(state: &GatewayState, sess: &Session, running: Option<RunningStep>) -> Self {
        Self {
            state: state.clone(),
            session_id: sess.session_id.clone(),
            running,
            ticket: None,
            may_have_sent: Arc::default(),
            owed: None,
            user_id: sess.user_id.clone(),
        }
    }

    /// The call's intent goes on record now: its result is owed.
    pub fn owe_result(&mut self, tool: &str, rpc_id: &serde_json::Value) {
        self.owed = Some((tool.to_string(), self.user_id.clone(), rpc_id.clone()));
    }

    /// The caller writes the result now.
    pub fn result_given(&mut self) {
        self.owed = None;
    }

    /// The call spent this classic approval.
    pub fn holding(mut self, ticket: Option<HitlPending>) -> Self {
        self.ticket = ticket;
        self
    }

    /// To set right before the write: from then on the request may reach
    /// the server.
    pub fn sent_mark(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.may_have_sent)
    }

    fn give_back_ticket(&mut self, not_sent: bool) {
        if let Some(ticket) = self.ticket.take()
            && not_sent
        {
            put_back_ticket(&self.state, &self.session_id, ticket);
        }
    }

    /// Settle the step with `outcome`, and give the approval of a call that
    /// was not sent back at once. The settle itself runs to its end even if
    /// this request is dropped meanwhile. `true` when the mission was
    /// interrupted.
    pub async fn settle(mut self, outcome: mandate::StepOutcome) -> bool {
        self.give_back_ticket(outcome == mandate::StepOutcome::NotSent);
        let Some(running) = self.running.take() else {
            return false;
        };
        let state = self.state.clone();
        let sid = self.session_id.clone();
        tokio::spawn(
            async move { finalize_mandate_upstream(&state, &sid, &running, outcome).await },
        )
        .await
        .unwrap_or(false)
    }
}

impl Drop for SealedStep {
    fn drop(&mut self) {
        let sent = self.may_have_sent.load(Ordering::SeqCst);
        self.give_back_ticket(!sent);
        let (running, owed) = (self.running.take(), self.owed.take());
        if running.is_none() && owed.is_none() {
            return;
        }
        let Ok(rt) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let outcome = if sent {
            mandate::StepOutcome::Unknown
        } else {
            mandate::StepOutcome::NotSent
        };
        let result = if sent {
            crate::audit::ToolCallOutcome::Unknown
        } else {
            crate::audit::ToolCallOutcome::Refused
        };
        warn!(session_id = %self.session_id, may_have_sent = sent, "tools/call dropped before it was settled");
        let state = self.state.clone();
        let sid = self.session_id.clone();
        rt.spawn(async move {
            if let Some((tool, user, rpc_id)) = owed
                && let Err(e) = state
                    .audit
                    .record_tool_call_result(
                        &sid,
                        user.as_deref(),
                        &tool,
                        result,
                        REQUEST_DROPPED,
                        None,
                        &rpc_id,
                    )
                    .await
            {
                error!(session_id = %sid, tool, error = %e, "result of a dropped call not recorded");
            }
            if let Some(running) = running {
                finalize_mandate_upstream(&state, &sid, &running, outcome).await;
            }
        });
    }
}

/// Put back a classic approval spent by a call that was not sent: a human
/// who approved it is not asked again. One that expired meanwhile is purged
/// by the next call as usual, and an ended visit keeps none.
fn put_back_ticket(state: &GatewayState, session_id: &str, ticket: HitlPending) {
    if let Some(live) = state
        .lock_inner()
        .sessions
        .get_mut(session_id)
        .filter(|s| !s.terminated)
    {
        live.memory
            .remember((ticket.tool.clone(), ticket.args_blake3.clone()));
        live.hitl_pendings
            .entry(ticket.pending_id.clone())
            .or_insert(ticket);
    }
}

#[cfg(test)]
mod size_tests {
    #![allow(clippy::unwrap_used, clippy::panic)]
    use super::*;
    use serde_json::json;

    fn plan(pad: usize) -> mandate::Contract {
        mandate::parse_contract(&json!({"approval": "mission", "steps": [{
            "step_id": "1", "operation": "echo", "intent": "Echo one message",
            "mode": "literal", "arguments": {"m": "x".repeat(pad)}}]}))
        .unwrap()
    }

    #[test]
    fn a_failure_is_read_in_every_form_a_server_gives_it() {
        use mandate::StepOutcome::{Committed, Failed};
        let ok = json!({"result": {"content": [], "isError": false}});
        assert_eq!(answered(200, &ok), Committed(ok.clone()));
        for (status, body) in [
            (500, ok),
            (400, json!({"result": {}})),
            (200, json!({"result": {"isError": true}})),
            (200, json!({"error": {"code": -32000, "message": "no"}})),
        ] {
            assert_eq!(answered(status, &body), Failed(body));
        }
        // An error member that is null is no error.
        assert!(matches!(
            answered(200, &json!({"error": null})),
            Committed(_)
        ));
        // A failure too large to keep is still a failure.
        let big = json!({"result": {"isError": true, "content": "x".repeat(MAX_REPLAY_BYTES)}});
        let Failed(kept) = replayable(Failed(big)) else {
            panic!("a failure stays one");
        };
        assert_eq!(kept["result"]["isError"], true);
        assert!(
            kept.to_string()
                .contains("this step already ran and failed. Its answer (")
        );
        assert_eq!(
            replayable(mandate::StepOutcome::NotSent),
            mandate::StepOutcome::NotSent
        );
    }

    proptest::proptest! {
        /// Whatever a plan or an answer weighs, what is sent on fits the
        /// pipe with room to spare, and a small one is sent unchanged.
        #[test]
        fn plans_and_kept_answers_always_fit_the_pipe(pad in 0usize..300_000) {
            let c = plan(pad);
            let len = serde_json::to_string(&c).unwrap().len();
            proptest::prop_assert_eq!(plan_fits(c).is_ok(), len <= MAX_PLAN_BYTES);
            let body = json!({"result": "y".repeat(pad)});
            let mandate::StepOutcome::Committed(kept) =
                replayable(mandate::StepOutcome::Committed(body.clone()))
            else {
                panic!("still committed");
            };
            proptest::prop_assert!(kept.to_string().len() <= MAX_REPLAY_BYTES);
            proptest::prop_assert_eq!(kept == body, body.to_string().len() <= MAX_REPLAY_BYTES);
        }
    }

    #[test]
    fn only_an_answer_is_shortened() {
        for o in [mandate::StepOutcome::NotSent, mandate::StepOutcome::Unknown] {
            let wire = o.wire();
            assert_eq!(replayable(o).wire(), wire);
        }
    }
}

/// Invariant: a step in flight is always owned by a guard. The relay
/// settles through [`SealedStep`] only, and access is asked for a step
/// only through `check_step_owned`, which gives back an orphan Allow.
#[cfg(test)]
mod invariants {
    #![allow(clippy::unwrap_used)]

    #[test]
    fn every_step_in_flight_has_an_owner() {
        let src = include_str!("main.rs");
        let prod = src.split("mod gwt_tests {").next().unwrap_or(src);
        assert!(prod.contains("sealed_step::SealedStep::arm("));
        assert!(!prod.contains("let settle = |"));
        assert!(!prod.contains("finalize_mandate_upstream(&state, &sid, &d, outcome)"));
        assert_eq!(
            prod.matches(".check_step_authorized(").count(),
            1,
            "only check_step_owned asks access for a step"
        );
        let owned = &prod[prod.find("async fn check_step_owned(").unwrap()..];
        assert!(owned[..owned.find("\n}\n").unwrap()].contains(".check_step_authorized("));
        // The local HITL path puts a step in flight while it decides the
        // call's outcome: nothing awaits between that and the relay's guard.
        // From the step put in flight to the guard the relay arms, every
        // stretch of code is free of `.await`: a request dropped there
        // would leave the step in flight with no owner.
        let between = |src: &'static str, from: &str, to: &str| -> &'static str {
            let rest = &src[src.find(from).unwrap_or_else(|| panic!("{from}"))..];
            &rest[..rest.find(to).unwrap_or_else(|| panic!("{to}"))]
        };
        let hitl = between(prod, "async fn handle_hitl_tools_call(", "\n}\n");
        let decide = between(
            hitl,
            "let (outcome, created) = 'judged: {",
            "HitlCallOutcome::AllowStep(step) => return Ok(HitlAllow::Step(step)),",
        );
        assert!(decide.contains("mandate::check_run("));
        let pdp = between(prod, "async fn pdp_check_via_access(", "\n}\n");
        let pdp_allow = between(
            pdp,
            "mandate::CheckStepOutcome::Allow { step_id, .. } => {",
            "PdpGate::AllowUpstream",
        );
        let relay = between(prod, "async fn handle_mcp(", "\n}\n");
        let to_arm = between(
            relay,
            "Ok(allow) => hitl_allow = Some(allow),",
            "sealed_step::SealedStep::arm(",
        );
        let recheck = include_str!("relay_recheck.rs");
        let regate = between(recheck, "async fn regate(", "\n}\n");
        let regate_to_arm = between(
            regate,
            "Ok(allow) => allow,",
            "sealed_step::SealedStep::arm(",
        );
        for (name, stretch) in [
            ("local HITL decision", decide),
            ("access PDP allow", pdp_allow),
            ("relay up to its guard", to_arm),
            ("regate up to its guard", regate_to_arm),
        ] {
            assert!(
                !stretch.contains(".await"),
                "no await between a step put in flight and its guard: {name}"
            );
        }
        assert!(hitl.contains("PdpGate::AllowUpstream(step) => return Ok(HitlAllow::Step(step)),"));
    }
}
