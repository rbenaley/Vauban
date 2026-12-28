//! A drift verdict reaches web and the audit, or is retried.
//!
//! The tool is refused first (quarantine in the visits, stale approval in
//! [`crate::asset_holds`]); the report then puts the catalogue entry back
//! to pending and mails the approvers. Losing it would leave the catalogue
//! approved, so it is resent, with a growing wait, until web acknowledges
//! it (`McpToolDefinitionDriftAck`, sent once the catalogue is written)
//! and the audit accepted it. One report per (server, tool, live
//! fingerprint, approved fingerprint) runs at a time.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::sync::Notify;

/// Wait before the first resend.
pub const FIRST_RETRY: Duration = Duration::from_secs(1);
/// Longest wait between two resends.
pub const MAX_RETRY: Duration = Duration::from_secs(60);
/// Resends before giving up (about a day at [`MAX_RETRY`]); the tool stays
/// refused in the proxy either way.
pub const MAX_ATTEMPTS: u32 = 1500;

/// (asset, tool, live fingerprint, approved fingerprint): visits opened
/// before and after a new approval drift from different cards, and web
/// takes only the report about the approval it holds.
pub type Key = (String, String, String, String);

#[derive(Debug)]
pub struct DriftReports {
    waiting: Mutex<HashMap<Key, Arc<Notify>>>,
    first_retry: Duration,
    max_attempts: u32,
}

impl Default for DriftReports {
    fn default() -> Self {
        Self::with_first_retry(FIRST_RETRY)
    }
}

impl DriftReports {
    pub fn with_first_retry(first_retry: Duration) -> Self {
        Self::with_limits(first_retry, MAX_ATTEMPTS)
    }

    pub fn with_limits(first_retry: Duration, max_attempts: u32) -> Self {
        Self {
            waiting: Mutex::new(HashMap::new()),
            first_retry,
            max_attempts,
        }
    }

    /// Resends before giving up.
    pub fn max_attempts(&self) -> u32 {
        self.max_attempts
    }

    /// Start reporting `key`. `None` when it is already being reported.
    pub fn start(&self, key: &Key) -> Option<Arc<Notify>> {
        let mut g = self.waiting.lock().unwrap_or_else(PoisonError::into_inner);
        if g.contains_key(key) {
            return None;
        }
        let ack = Arc::new(Notify::new());
        g.insert(key.clone(), Arc::clone(&ack));
        Some(ack)
    }

    /// Web acknowledged `key`. `false` when no report waits for it.
    pub fn ack(&self, key: &Key) -> bool {
        let g = self.waiting.lock().unwrap_or_else(PoisonError::into_inner);
        g.get(key).map(|n| n.notify_one()).is_some()
    }

    /// The report of `key` ended (delivered or given up).
    pub fn finish(&self, key: &Key) {
        self.waiting
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(key);
    }

    /// Wait before resend number `attempt` (0-based): doubles, capped.
    pub fn retry_after(&self, attempt: u32) -> Duration {
        self.first_retry
            .saturating_mul(1u32 << attempt.min(16))
            .min(MAX_RETRY.max(self.first_retry))
    }

    #[cfg(test)]
    pub fn waiting(&self) -> usize {
        self.waiting
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn key(tool: &str) -> Key {
        ("a".into(), tool.into(), "fp".into(), "old".into())
    }

    #[test]
    fn one_report_per_key_until_it_ends() {
        let r = DriftReports::default();
        assert!(r.start(&key("echo")).is_some());
        assert!(r.start(&key("echo")).is_none());
        assert!(r.start(&key("list")).is_some());
        assert_eq!(r.waiting(), 2);
        r.finish(&key("echo"));
        assert!(r.start(&key("echo")).is_some());
    }

    #[tokio::test]
    async fn an_ack_wakes_the_report_even_when_it_came_first() {
        let r = DriftReports::default();
        let n = r.start(&key("echo")).unwrap();
        assert!(r.ack(&key("echo")));
        assert!(!r.ack(&key("other")));
        tokio::time::timeout(Duration::from_millis(100), n.notified())
            .await
            .unwrap();
    }

    #[test]
    fn the_wait_doubles_up_to_a_minute() {
        let r = DriftReports::default();
        assert_eq!(r.retry_after(0), Duration::from_secs(1));
        assert_eq!(r.retry_after(3), Duration::from_secs(8));
        assert_eq!(r.retry_after(40), MAX_RETRY);
        let fast = DriftReports::with_first_retry(Duration::from_millis(10));
        assert_eq!(fast.retry_after(1), Duration::from_millis(20));
    }

    /// Invariant: a drift is refused before it is reported, and the report
    /// is never dropped on an audit refusal.
    #[test]
    fn a_drift_is_held_first_and_never_dropped_on_an_audit_refusal() {
        let main = include_str!("main.rs");
        let main = main.split("mod gwt_tests {").next().unwrap_or(main);
        let prod = include_str!("server_compare.rs");
        let cmp = &prod[prod.find("async fn compare_server_cards(").unwrap()..];
        let cmp = &cmp[..cmp.find("\n}\n").unwrap()];
        let hold = cmp.find("state.asset_holds.hold(").unwrap();
        let report = cmp.find("report_definition_drift(state, v, d)").unwrap();
        assert!(hold < report, "held before reported");
        let rep = &prod[prod.find("fn report_definition_drift(").unwrap()..];
        let rep = &rep[..rep.find("\n}\n").unwrap()];
        assert!(rep.contains("resend_until_acked(state, key, msg,"));
        let send = &prod[prod.find("fn resend_until_acked<").unwrap()..];
        let send = &send[..send.find("\n}\n").unwrap()];
        assert!(send.contains("drift_reports.max_attempts()"));
        // The unverifiable alert is resent the same way.
        let unv = &prod[prod.find("async fn server_unverifiable(").unwrap()..];
        assert!(unv[..unv.find("\n}\n").unwrap()].contains("resend_until_acked(state, key, msg,"));
        assert!(
            !rep.contains("return;\n    }\n    state.notify_web"),
            "no early return"
        );
        // Every report call site, not one: the two in production are the
        // comparison (held and quarantined first) and the omitted
        // instructions (withheld from the agent first); main.rs has none.
        let calls: Vec<usize> = prod
            .match_indices("report_definition_drift(")
            .map(|(i, _)| i)
            .filter(|i| !prod[..*i].ends_with("fn "))
            .collect();
        let tests_at = prod.find("#[cfg(test)]").unwrap_or(prod.len());
        let in_prod: Vec<usize> = calls.into_iter().filter(|i| *i < tests_at).collect();
        assert_eq!(
            in_prod.len(),
            2,
            "a new drift report path must be held first"
        );
        // The function a call sits in: the last `fn ` before it.
        let owner = |i: usize| {
            let start = prod[..i].rfind("fn ").unwrap();
            prod[start..].split('(').next().unwrap().to_string()
        };
        let owners: Vec<String> = in_prod.iter().map(|i| owner(*i)).collect();
        assert!(owners[0].ends_with("compare_server_cards"), "{owners:?}");
        assert!(
            owners[1].ends_with("report_instructions_drift"),
            "{owners:?}"
        );
        let quarantine = cmp.find(".quarantined.insert(").unwrap();
        assert!(quarantine < report, "quarantined before reported");
        let instr = &prod[prod.find("async fn report_instructions_drift(").unwrap()..];
        let instr = &instr[..instr.find("\n}\n").unwrap()];
        assert!(
            instr.find("instructions_drift_notified = true").unwrap()
                < instr.find("report_definition_drift(").unwrap(),
            "the instructions are marked withheld before the report"
        );
        assert!(
            unv.find("mark_unverifiable(").unwrap() < unv.find("resend_until_acked(").unwrap(),
            "every tool refused before the alert is sent"
        );
        assert_eq!(main.matches("report_definition_drift(").count(), 0);
        assert_eq!(prod.matches("Message::McpToolDefinitionDrift {").count(), 1);
        assert_eq!(main.matches("Message::McpToolDefinitionDrift {").count(), 0);
    }
}
