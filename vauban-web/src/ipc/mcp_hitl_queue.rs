//! Web's copy of the MCP calls waiting for a human.
//!
//! The proxy holds them; web lists them and forwards the decisions. A
//! request is in one place at a time: open (listed), claimed by a
//! supervisor whose decision is being audited, or sent to the proxy and
//! waiting for what it did. A request the proxy closed meanwhile never
//! comes back to the list, whatever its supervisor's decision becomes.

use super::proxy_mcp::McpHitlPendingEntry;
use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};
use tokio::sync::oneshot;

/// A decision on its way to the proxy.
#[derive(Debug, Clone)]
pub struct SentDecision {
    pub entry: McpHitlPendingEntry,
    /// `approve` | `deny`
    pub decision: String,
    pub actor_user_id: String,
    pub actor_username: String,
}

/// What the proxy says became of a request (`shared::mcp_hitl_outcome`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HitlOutcome {
    pub outcome: String,
    pub reason: String,
    pub still_pending: bool,
}

struct Sent {
    request_id: u64,
    decision: SentDecision,
    /// The request closed after the decision was sent.
    closed: bool,
    waiter: Option<oneshot::Sender<HitlOutcome>>,
}

#[derive(Default)]
struct Requests {
    open: HashMap<String, McpHitlPendingEntry>,
    /// Pending id to session id.
    claimed: HashMap<String, String>,
    sent: HashMap<String, Sent>,
}

#[derive(Default)]
pub struct HitlQueue(Mutex<Requests>);

/// Keep unparseable `expires_at` visible (do not hide a live pending).
fn unexpired(expires_at: &str) -> bool {
    match chrono::DateTime::parse_from_rfc3339(expires_at) {
        Ok(t) => t > chrono::Utc::now(),
        Err(_) => true,
    }
}

impl HitlQueue {
    fn lock(&self) -> MutexGuard<'_, Requests> {
        self.0.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn add(&self, entry: McpHitlPendingEntry) {
        self.lock().open.insert(entry.pending_id.clone(), entry);
    }

    pub fn list(&self) -> Vec<McpHitlPendingEntry> {
        let mut q = self.lock();
        q.open.retain(|_, e| unexpired(&e.expires_at));
        // A decision a dead proxy never answered goes with its request.
        q.sent.retain(|_, s| {
            unexpired(&s.decision.entry.expires_at)
                || s.waiter.as_ref().is_some_and(|w| !w.is_closed())
        });
        q.open.values().cloned().collect()
    }

    pub fn get(&self, pending_id: &str) -> Option<McpHitlPendingEntry> {
        let q = self.lock();
        q.open
            .get(pending_id)
            .filter(|e| unexpired(&e.expires_at))
            .cloned()
    }

    /// Take the request out of the list so only one supervisor can act on
    /// it. A caller that sends no decision must [`Self::restore`] it.
    pub fn claim(&self, pending_id: &str) -> Option<McpHitlPendingEntry> {
        let mut q = self.lock();
        let entry = q.open.remove(pending_id)?;
        if !unexpired(&entry.expires_at) {
            return None;
        }
        q.claimed
            .insert(entry.pending_id.clone(), entry.session_id.clone());
        Some(entry)
    }

    /// Give a claimed request back, unless it closed meanwhile.
    pub fn restore(&self, entry: McpHitlPendingEntry) {
        let mut q = self.lock();
        if q.claimed.remove(&entry.pending_id).is_some() {
            q.open.insert(entry.pending_id.clone(), entry);
        }
    }

    /// `decision` is about to be written to the proxy as `request_id`.
    pub fn sending(
        &self,
        request_id: u64,
        decision: SentDecision,
    ) -> oneshot::Receiver<HitlOutcome> {
        let (tx, rx) = oneshot::channel();
        let mut q = self.lock();
        let id = decision.entry.pending_id.clone();
        let closed = q.claimed.remove(&id).is_none();
        q.sent.insert(
            id,
            Sent {
                request_id,
                decision,
                closed,
                waiter: Some(tx),
            },
        );
        rx
    }

    /// The write failed: the request waits for a decision again.
    pub fn not_sent(&self, pending_id: &str) {
        let mut q = self.lock();
        if let Some(s) = q.sent.remove(pending_id)
            && !s.closed
        {
            q.open.insert(pending_id.to_string(), s.decision.entry);
        }
    }

    /// The proxy says what became of `pending_id`: `request_id` names the
    /// decision it answers, `0` a request that closed by itself. Returns
    /// that decision; the supervisor who waits for it is told.
    pub fn outcome(
        &self,
        request_id: u64,
        pending_id: &str,
        outcome: &HitlOutcome,
    ) -> Option<SentDecision> {
        let mut q = self.lock();
        let answered = q
            .sent
            .get(pending_id)
            .is_some_and(|s| request_id != 0 && s.request_id == request_id);
        if !answered {
            if !outcome.still_pending {
                q.open.remove(pending_id);
                q.claimed.remove(pending_id);
                if let Some(s) = q.sent.get_mut(pending_id) {
                    s.closed = true;
                }
            }
            return None;
        }
        let sent = q.sent.remove(pending_id)?;
        if outcome.still_pending && !sent.closed {
            q.open
                .insert(pending_id.to_string(), sent.decision.entry.clone());
        }
        drop(q);
        if let Some(waiter) = sent.waiter {
            let _ = waiter.send(outcome.clone());
        }
        Some(sent.decision)
    }

    /// The visit is over: its requests can no longer be decided.
    pub fn forget_visit(&self, session_id: &str) {
        let mut q = self.lock();
        q.open.retain(|_, e| e.session_id != session_id);
        q.claimed.retain(|_, sid| sid != session_id);
        for s in q.sent.values_mut() {
            s.closed |= s.decision.entry.session_id == session_id;
        }
    }

    /// A new proxy holds none of the requests of the one before.
    pub fn clear(&self) {
        *self.lock() = Requests::default();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use shared::mcp_hitl_outcome as said;

    fn entry(id: &str) -> McpHitlPendingEntry {
        McpHitlPendingEntry {
            session_id: "s".into(),
            pending_id: id.into(),
            tool: "t".into(),
            args_blake3: String::new(),
            expires_at: "2099-01-01T00:00:00Z".into(),
            requester_user_id: "u".into(),
            requester_api_key_id: String::new(),
            plan_contract_json: String::new(),
            plan_story_json: String::new(),
            mandate_id: String::new(),
            sealed_digest: String::new(),
            arguments_view: String::new(),
        }
    }

    fn decision(entry: McpHitlPendingEntry) -> SentDecision {
        SentDecision {
            entry,
            decision: "approve".into(),
            actor_user_id: "a".into(),
            actor_username: "admin".into(),
        }
    }

    fn outcome(outcome: &str, reason: &str, still_pending: bool) -> HitlOutcome {
        HitlOutcome {
            outcome: outcome.into(),
            reason: reason.into(),
            still_pending,
        }
    }

    #[test]
    fn unexpired_keeps_future_and_unparseable() {
        assert!(unexpired("2099-01-01T00:00:00Z"));
        assert!(unexpired("not-a-timestamp"));
        assert!(!unexpired("2020-01-01T00:00:00Z"));
    }

    #[test]
    fn a_request_comes_back_only_while_the_proxy_still_holds_it() {
        let q = HitlQueue::default();
        let again = outcome(said::NOT_APPLIED, said::AUDIT_REFUSED, true);
        for closed_meanwhile in [false, true] {
            q.add(entry("p"));
            let mut rx = q.sending(7, decision(q.claim("p").unwrap()));
            assert!(q.get("p").is_none());
            if closed_meanwhile {
                let end = outcome(said::CLOSED, said::VISIT_ENDED, false);
                assert!(q.outcome(0, "p", &end).is_none());
            }
            assert!(q.outcome(6, "p", &again).is_none(), "another decision's");
            assert!(q.outcome(7, "p", &again).is_some());
            assert_eq!(rx.try_recv().unwrap(), again);
            assert_eq!(q.get("p").is_some(), !closed_meanwhile);
            assert!(q.outcome(7, "p", &again).is_none(), "answered once");
        }
    }

    #[test]
    fn a_request_closed_while_its_decision_is_audited_stays_closed() {
        let q = HitlQueue::default();
        let end = outcome(said::CLOSED, said::EXPIRED, false);
        q.add(entry("p"));
        let claimed = q.claim("p").unwrap();
        assert!(q.claim("p").is_none(), "one supervisor at a time");
        q.outcome(0, "p", &end);
        q.restore(claimed);
        assert!(q.get("p").is_none());
        // The same with the end of the visit, claimed or sent.
        q.add(entry("p"));
        let claimed = q.claim("p").unwrap();
        q.forget_visit("s");
        q.restore(claimed);
        assert!(q.list().is_empty());
        q.add(entry("p"));
        let _rx = q.sending(8, decision(q.claim("p").unwrap()));
        q.forget_visit("s");
        q.not_sent("p");
        assert!(q.list().is_empty());
        // Nothing closed it: an unsent decision gives it back.
        q.add(entry("p"));
        let _rx = q.sending(9, decision(q.claim("p").unwrap()));
        q.not_sent("p");
        assert_eq!(q.list().len(), 1);
        q.clear();
        assert!(q.list().is_empty());
    }

    #[test]
    fn a_request_past_its_time_cannot_be_taken() {
        let q = HitlQueue::default();
        let mut old = entry("p");
        old.expires_at = "2020-01-01T00:00:00Z".into();
        q.add(old);
        assert!(q.claim("p").is_none());
        assert!(q.lock().open.is_empty() && q.lock().claimed.is_empty());
    }

    #[test]
    fn a_decision_never_answered_leaves_with_its_request() {
        let q = HitlQueue::default();
        let mut old = entry("p");
        old.expires_at = "2020-01-01T00:00:00Z".into();
        q.lock().claimed.insert("p".into(), "s".into());
        drop(q.sending(1, decision(old)));
        assert!(q.list().is_empty());
        assert!(q.lock().sent.is_empty());
    }
}
