//! A visit's share of the relay (M3).
//!
//! The relay slots are shared by every visit. One visit holds at most
//! [`MAX_INFLIGHT_PER_VISIT`] requests at once; one more is answered at
//! once, never queued: `-32029` with `data.reason` [`RELAY_BUSY`] and a
//! sentence the agent reads, under the id of that request (HTTP 200: the
//! client keeps its connection and its other calls). The data pipe answers
//! the same body, HTTP [`RELAY_BUSY_STATUS`], when every slot of the leaf is
//! taken: it has read no id, and its loop never waits for a slot.
//!
//! `relay_busy` is no policy refusal: the agent is right to retry it,
//! and it never counts towards the refusal flood.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};

/// Most requests of one visit handled at once (web lets twice as many of
/// one bearer in, so that this refusal, which names its request, comes
/// first).
pub(crate) const MAX_INFLIGHT_PER_VISIT: usize = 8;

/// `error.data.reason` of a request refused because too many are in
/// flight (wire, frozen).
pub(crate) const RELAY_BUSY: &str = "relay_busy";

/// HTTP status of that answer when it names no request (wire, frozen).
pub(crate) const RELAY_BUSY_STATUS: u16 = 503;

/// What the agent reads when its own visit has too many requests in
/// flight (wire, frozen).
pub(crate) const VISIT_BUSY_SENTENCE: &str =
    "Too many requests of this session are in flight; retry once one of them has been answered.";

/// What the agent reads when every relay slot is taken (wire, frozen).
pub(crate) const RELAY_BUSY_SENTENCE: &str =
    "Vauban is relaying too many requests; retry in a moment.";

/// The JSON-RPC answer of a busy refusal: `-32029`, to retry.
pub(crate) fn body(id: Value, sentence: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": crate::rpc_codes::RATE_LIMITED,
            "message": "rate_limited",
            "data": { "reason": RELAY_BUSY, "message": sentence },
        },
    })
}

/// Requests in flight per visit.
#[derive(Default)]
pub(crate) struct VisitSlots(Mutex<HashMap<String, usize>>);

/// One request of a visit in flight; its slot is given back on drop, so
/// a request cut by a timeout or a dropped connection gives it back too.
pub(crate) struct VisitSlot {
    slots: Arc<VisitSlots>,
    session_id: String,
}

impl VisitSlots {
    /// A slot for one more request of `session_id`; `None` past
    /// [`MAX_INFLIGHT_PER_VISIT`].
    pub(crate) fn take(self: &Arc<Self>, session_id: &str) -> Option<VisitSlot> {
        let mut map = self.0.lock().unwrap_or_else(|p| p.into_inner());
        let n = map.entry(session_id.to_string()).or_default();
        if *n >= MAX_INFLIGHT_PER_VISIT {
            return None;
        }
        *n += 1;
        Some(VisitSlot {
            slots: Arc::clone(self),
            session_id: session_id.to_string(),
        })
    }

    /// Requests of `session_id` in flight now.
    #[cfg(test)]
    pub(crate) fn held(&self, session_id: &str) -> usize {
        let map = self.0.lock().unwrap_or_else(|p| p.into_inner());
        map.get(session_id).copied().unwrap_or(0)
    }

    /// Visits with a request in flight now.
    #[cfg(test)]
    pub(crate) fn visits(&self) -> usize {
        self.0.lock().unwrap_or_else(|p| p.into_inner()).len()
    }
}

impl Drop for VisitSlot {
    fn drop(&mut self) {
        let mut map = self.slots.0.lock().unwrap_or_else(|p| p.into_inner());
        let n = map.entry(self.session_id.clone()).or_default();
        *n = n.saturating_sub(1);
        if *n == 0 {
            map.remove(&self.session_id);
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;
    use proptest::prelude::*;

    /// Unit: a visit holds eight slots, the ninth is refused, another
    /// visit still gets one, and every slot is given back.
    #[test]
    fn a_visits_slots_are_capped_and_given_back() {
        let slots = Arc::new(VisitSlots::default());
        let held: Vec<_> = (0..MAX_INFLIGHT_PER_VISIT)
            .map(|_| slots.take("s-a").unwrap())
            .collect();
        assert!(slots.take("s-a").is_none(), "the ninth is refused");
        let other = slots.take("s-b").expect("another visit has its own");
        assert_eq!(slots.held("s-a"), MAX_INFLIGHT_PER_VISIT);
        drop(held);
        drop(other);
        assert_eq!(slots.visits(), 0, "every slot given back");
        assert!(slots.take("s-a").is_some(), "free again");
    }

    /// Unit: the busy answer is a retryable `-32029` with its reason and
    /// its sentence, under the request's id.
    #[test]
    fn the_busy_answer_carries_its_reason_and_sentence() {
        let b = body(json!(4), VISIT_BUSY_SENTENCE);
        assert_eq!(b["id"], 4);
        assert_eq!(b["error"]["code"], crate::rpc_codes::RATE_LIMITED);
        assert_eq!(b["error"]["data"]["reason"], RELAY_BUSY);
        assert_eq!(b["error"]["data"]["message"], VISIT_BUSY_SENTENCE);
    }

    proptest! {
        /// Property: whatever the order of takes and releases across
        /// visits, a visit never holds more than the cap, a take succeeds
        /// exactly when the visit holds fewer, and the count is what is
        /// held.
        #[test]
        fn a_visit_never_holds_more_than_the_cap(
            ops in proptest::collection::vec((0usize..3, any::<bool>()), 1..200),
        ) {
            let slots = Arc::new(VisitSlots::default());
            let mut held: Vec<Vec<VisitSlot>> = (0..3).map(|_| Vec::new()).collect();
            for (visit, take) in ops {
                let sid = format!("s-{visit}");
                if take {
                    let before = held[visit].len();
                    match slots.take(&sid) {
                        Some(s) => {
                            prop_assert!(before < MAX_INFLIGHT_PER_VISIT);
                            held[visit].push(s);
                        }
                        None => prop_assert_eq!(before, MAX_INFLIGHT_PER_VISIT),
                    }
                } else {
                    held[visit].pop();
                }
                for (v, h) in held.iter().enumerate() {
                    prop_assert!(h.len() <= MAX_INFLIGHT_PER_VISIT);
                    prop_assert_eq!(slots.held(&format!("s-{v}")), h.len());
                }
            }
            held.clear();
            prop_assert_eq!(slots.visits(), 0);
        }
    }
}
