//! What the missions of a visit leave behind them.
//!
//! A mission judges every call while it runs, and a call outside it is a
//! drift with a sanction. Three kinds of calls are none of its business,
//! and are remembered here so that they are held back, never punished: a
//! call asked for before the mission and still waiting for a human, a step
//! an earlier mission already ran, a call that was on its way when the
//! mission started. A call a person refused is forgotten: asked again, it
//! is a drift.
//!
//! The other half is stricter than the access rule. The call that stopped a
//! mission, or that was still running when its mission ended, may have run:
//! it is barred, whatever its tool's mode, until a human approves a new plan
//! that holds it.
//!
//! Lives in the visit, and ends with it.

use crate::{GatewayState, Session, mandate};
use serde_json::Value;
use std::collections::{HashSet, VecDeque};

/// `data.reason` of a call held back while a mission runs (wire, frozen).
pub(crate) const MISSION_IN_PROGRESS: &str = "mission_in_progress";
/// `data.message` of such a call (wire, frozen).
pub(crate) const MISSION_IN_PROGRESS_MESSAGE: &str = "A mission of this session is running and this call is not one of its steps. It was asked for before the mission started, so it is only held back: it was not sent. Finish the mission, then send it again.";
/// `data.message` of the call that stopped a mission, sent again without a
/// new plan (wire, frozen).
pub(crate) const INTERRUPTED_MESSAGE: &str = "This call stopped its mission and may already have run. Check its effect, then send it with a new story and contract: a human must approve it again.";
/// `data.plan` and `data.message` when the plan of a call that already waits
/// is not read (wire, frozen).
pub(crate) const PLAN_NOT_READ: &str = "not_read";
pub(crate) const PLAN_NOT_READ_MESSAGE: &str = "This call already waits for a decision on what was first sent. The plan sent now was not read and no human sees it.";

/// Calls remembered per visit; the oldest is forgotten first.
const MAX_KNOWN: usize = 512;

/// A call by its tool and the digest of its arguments.
pub(crate) type CallKey = (String, String);

pub(crate) fn key(tool: &str, args: Option<&Value>) -> CallKey {
    (tool.to_string(), mandate::digest_args_raw(args))
}

#[derive(Debug, Clone, Default)]
pub(crate) struct MissionMemory {
    known: VecDeque<CallKey>,
    barred: HashSet<CallKey>,
    drifted: bool,
}

impl MissionMemory {
    pub fn remember(&mut self, key: CallKey) {
        if self.known.contains(&key) {
            return;
        }
        if self.known.len() >= MAX_KNOWN {
            self.known.pop_front();
        }
        self.known.push_back(key);
    }

    pub fn forget(&mut self, key: &CallKey) {
        self.known.retain(|k| k != key);
    }

    pub fn knows(&self, key: &CallKey) -> bool {
        self.known.contains(key)
    }

    pub fn is_barred(&self, key: &CallKey) -> bool {
        self.barred.contains(key)
    }

    /// How the call of a step ended: one that may have run, or that stopped
    /// its mission, is barred.
    pub fn settled(&mut self, key: &CallKey, may_not_run_again: bool) {
        if may_not_run_again {
            self.barred.insert(key.clone());
        } else {
            self.barred.remove(key);
        }
    }

    /// `m` is no longer the visit's mission.
    pub fn mission_left(&mut self, m: &mandate::MandateState) {
        let running = m.inflight.as_ref().map(|(step, _)| step);
        for s in &m.steps {
            let key = (s.operation.clone(), s.args_digest.clone());
            if running == Some(&s.step_id) || m.interrupted.as_ref() == Some(&s.step_id) {
                self.barred.insert(key.clone());
            }
            if s.consumed {
                self.remember(key);
            }
        }
    }

    /// A human approved `m`: its steps are its own to judge.
    pub fn mission_started(&mut self, m: &mandate::MandateState) {
        for s in &m.steps {
            let key = (s.operation.clone(), s.args_digest.clone());
            self.barred.remove(&key);
            self.forget(&key);
        }
    }

    /// The visit's first drift: `true` once.
    pub fn claim_drift(&mut self) -> bool {
        !std::mem::replace(&mut self.drifted, true)
    }

    /// A drift was seen: the visit sends nothing more.
    pub fn drifted(&self) -> bool {
        self.drifted
    }

    /// The visit ended; that it drifted is still known.
    pub fn end(&mut self) {
        self.known.clear();
        self.barred.clear();
    }
}

/// The mission in progress when the request of `sess` (its copy of the
/// visit) arrived.
fn mission_at_the_door(sess: &Session) -> Option<&str> {
    sess.mandate
        .as_ref()
        .filter(|m| mandate::pep_mandate_active(m))
        .map(|m| m.mandate_id.as_str())
}

/// Is a call that mission `mission` refuses as outside it only held back?
/// Yes when the visit remembers it, or when it arrived before the mission
/// (it is then remembered: the agent is told to send it again).
pub(crate) fn held_back(
    state: &GatewayState,
    sess: &Session,
    key: &CallKey,
    mission: &str,
) -> bool {
    let mut g = state.lock_inner();
    let Some(live) = g.sessions.get_mut(&sess.session_id) else {
        return false;
    };
    if mission_at_the_door(sess) != Some(mission) {
        live.memory.remember(key.clone());
    }
    live.memory.knows(key)
}

/// `key` may have run in a mission that stopped: only a new plan runs it.
pub(crate) fn is_barred(state: &GatewayState, session_id: &str, key: &CallKey) -> bool {
    state
        .lock_inner()
        .sessions
        .get(session_id)
        .is_some_and(|s| s.memory.is_barred(key))
}

/// The plan `params` carry for a call that already waits under
/// `contract_json` and `story_json`: `true` when it is another one.
pub(crate) fn plan_is_unread(params: &Value, contract_json: &str, story_json: &str) -> bool {
    let contract = mandate::extract_contract(params).map(|raw| {
        mandate::parse_contract(&raw)
            .ok()
            .and_then(|c| serde_json::to_string(&c).ok())
    });
    let story = mandate::extract_story(params).map(|raw| {
        mandate::parse_story(&raw)
            .ok()
            .map(|s| mandate::story_to_json(&s))
    });
    contract.is_some_and(|c| c.as_deref() != Some(contract_json))
        || story.is_some_and(|s| s.as_deref() != Some(story_json))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]
    use super::*;
    use serde_json::json;

    fn mission(id: &str, tools: &[&str]) -> mandate::MandateState {
        let steps: Vec<Value> = tools
            .iter()
            .map(|t| {
                json!({"step_id": t, "operation": t, "arguments": {}, "mode": "literal",
                    "intent": "One step of the plan"})
            })
            .collect();
        let c = mandate::parse_contract(&json!({"approval": "mission", "steps": steps})).unwrap();
        mandate::seal_mandate(id, "s", "a", &c, 0.0).unwrap()
    }

    #[test]
    fn a_running_step_is_barred_when_its_mission_leaves_and_a_new_plan_frees_it() {
        let mut memory = MissionMemory::default();
        let mut m = mission("m1", &["a", "b"]);
        assert!(matches!(
            mandate::check_run(&mut m, "m1", "r", "a", None),
            mandate::CheckStepOutcome::Allow { .. }
        ));
        memory.mission_left(&m);
        assert!(memory.is_barred(&key("a", None)));
        assert!(!memory.is_barred(&key("b", None)), "never ran");
        assert!(memory.knows(&key("a", None)) && !memory.knows(&key("b", None)));
        memory.mission_started(&mission("m2", &["b"]));
        assert!(
            memory.is_barred(&key("a", None)),
            "the new plan does not hold it"
        );
        memory.mission_started(&mission("m3", &["a"]));
        assert!(!memory.is_barred(&key("a", None)) && !memory.knows(&key("a", None)));
    }

    #[test]
    fn a_known_answer_frees_the_call_and_an_unknown_one_bars_it() {
        let mut memory = MissionMemory::default();
        let k = key("a", None);
        memory.settled(&k, true);
        assert!(memory.is_barred(&k));
        memory.settled(&k, false);
        assert!(!memory.is_barred(&k));
    }

    #[test]
    fn limit_the_oldest_known_call_is_forgotten_first() {
        let mut memory = MissionMemory::default();
        for i in 0..=MAX_KNOWN {
            memory.remember(key("t", Some(&json!({ "i": i }))));
            memory.remember(key("t", Some(&json!({ "i": i }))));
        }
        assert_eq!(memory.known.len(), MAX_KNOWN);
        assert!(!memory.knows(&key("t", Some(&json!({"i": 0})))));
        assert!(memory.knows(&key("t", Some(&json!({"i": 1})))));
    }

    #[test]
    fn the_first_drift_is_claimed_once_and_survives_the_end() {
        let mut memory = MissionMemory::default();
        assert!(!memory.drifted());
        assert!(memory.claim_drift());
        memory.end();
        assert!(!memory.claim_drift() && memory.drifted());
    }

    /// Wire: what an agent reads.
    #[test]
    fn wire_the_words_of_a_call_held_back_are_frozen() {
        assert_eq!(MISSION_IN_PROGRESS, "mission_in_progress");
        assert!(
            MISSION_IN_PROGRESS_MESSAGE
                .ends_with("it was not sent. Finish the mission, then send it again.")
        );
        assert!(
            INTERRUPTED_MESSAGE
                .starts_with("This call stopped its mission and may already have run.")
        );
        assert_eq!(PLAN_NOT_READ, "not_read");
        assert!(PLAN_NOT_READ_MESSAGE.contains("was not read and no human sees it."));
    }
}
