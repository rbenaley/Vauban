//! A `tools/call` that may run a sealed step, from the moment the step is
//! in flight until it is settled.
//!
//! The request future can be dropped at any `.await`: the agent closes
//! its connection, or the tunnel's relay timeout fires. Without a guard,
//! the step stays in flight (`step_inflight` until the mission expires).
//! [`SealedStep`] settles it either
//! way: by [`SealedStep::settle`] on every normal path, or on drop, as
//! `NotSent` before the request could reach the server and `Unknown`
//! after (the mission is interrupted: a step never runs twice).

use tracing::warn;

use crate::{GatewayState, Session, finalize_mandate_upstream, mandate};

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
/// by a short one saying that the step is done. The agent of the call
/// itself still receives the whole answer.
pub fn replayable(outcome: mandate::StepOutcome) -> mandate::StepOutcome {
    let mandate::StepOutcome::Committed(body) = outcome else {
        return outcome;
    };
    let bytes = body.to_string().len();
    if bytes <= MAX_REPLAY_BYTES {
        return mandate::StepOutcome::Committed(body);
    }
    mandate::StepOutcome::Committed(serde_json::json!({
        "jsonrpc": "2.0",
        "id": null,
        "result": { "content": [{ "type": "text", "text": format!(
            "Vauban: this step is already done. Its answer ({bytes} bytes) was too large to keep, so it is not repeated."
        ) }] },
    }))
}

pub struct SealedStep {
    state: GatewayState,
    session_id: String,
    /// The digest the step was allowed under; `None` once settled, or for
    /// a call that is no sealed step.
    digest: Option<String>,
    may_have_sent: bool,
}

impl SealedStep {
    pub fn arm(state: &GatewayState, sess: &Session, digest: Option<String>) -> Self {
        Self {
            state: state.clone(),
            session_id: sess.session_id.clone(),
            digest,
            may_have_sent: false,
        }
    }

    /// From here on the request may reach the server.
    pub fn sending(&mut self) {
        self.may_have_sent = true;
    }

    /// Settle the step with `outcome`. The settle itself runs to its end
    /// even if this request is dropped meanwhile. `true` when the mission
    /// was interrupted.
    pub async fn settle(mut self, outcome: mandate::StepOutcome) -> bool {
        let Some(digest) = self.digest.take() else {
            return false;
        };
        let state = self.state.clone();
        let sid = self.session_id.clone();
        tokio::spawn(async move { finalize_mandate_upstream(&state, &sid, &digest, outcome).await })
            .await
            .unwrap_or(false)
    }
}

impl Drop for SealedStep {
    fn drop(&mut self) {
        let Some(digest) = self.digest.take() else {
            return;
        };
        let Ok(rt) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let outcome = if self.may_have_sent {
            mandate::StepOutcome::Unknown
        } else {
            mandate::StepOutcome::NotSent
        };
        warn!(session_id = %self.session_id, may_have_sent = self.may_have_sent, "tools/call dropped before it was settled");
        let state = self.state.clone();
        let sid = self.session_id.clone();
        rt.spawn(async move {
            finalize_mandate_upstream(&state, &sid, &digest, outcome).await;
        });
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
            "let (outcome, created) = {",
            "HitlCallOutcome::AllowStep => return Ok(HitlAllow::Step),",
        );
        assert!(decide.contains("mandate::check_step("));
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
        assert!(hitl.contains("PdpGate::AllowUpstream => return Ok(HitlAllow::Step),"));
    }
}
