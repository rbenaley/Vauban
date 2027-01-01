//! An administrator's action is in the audit log before it is done.
//!
//! What the log does not confirm is not done, removals included. What was
//! announced and not done gets a line that says so; what became of an action
//! whose handler stopped, or whose answer was lost, is said unknown.
//!
//! Rules, groups and assets have [`RuleChange`], which also reads again what
//! became of a change. This is for everything else: accounts, API keys,
//! vault secrets, pins.
//!
//! [`RuleChange`]: crate::services::mcp_rule_audit::RuleChange

use crate::AppState;
use crate::error::AppError;
use crate::ipc::AuditEvent;
use crate::services::audit::{announce, correct_apart};
use crate::services::mcp_lost_answer::answer_lost;
use crate::services::mcp_rule_audit::{
    NOT_APPLIED_AUDIT, NOT_APPLIED_REFUSED, OUTCOME_UNKNOWN, RULE_AUDIT_REFUSED,
};
use serde_json::Value;
use shared::messages::AuditEventType;

/// What the administrator reads when the log did not confirm the action.
pub const AUDIT_REFUSED: &str = RULE_AUDIT_REFUSED;

/// Lines confirmed by the audit, of an action about to be done. Dropped
/// without [`Self::done`] or [`Self::not_done`], they are followed by lines
/// that say nobody knows.
#[must_use]
pub struct Announced {
    state: AppState,
    lines: Vec<AuditEvent>,
}

fn line(kind: AuditEventType, details: &Value, actor: &str) -> AuditEvent {
    AuditEvent::new(kind, details.to_string()).user(actor.to_string())
}

/// The line that says what became of `said`.
fn corrected(said: &AuditEvent, applied: Option<bool>, reason: &str) -> AuditEvent {
    let mut details: Value = serde_json::from_str(&said.details).unwrap_or_default();
    if !details.is_object() {
        details = serde_json::json!({ "said": said.details });
    }
    details["applied"] = applied.into();
    details["reason"] = reason.into();
    let mut line = said.clone();
    line.details = details.to_string();
    line
}

impl Announced {
    /// Announce one action of `actor`. `Err`: it must not be done; the
    /// sentence is for the administrator. Hold no database connection: the
    /// audit takes its time.
    pub async fn one(
        state: &AppState,
        kind: AuditEventType,
        details: Value,
        actor: &str,
    ) -> Result<Self, &'static str> {
        Self::all(state, vec![(kind, details)], actor).await
    }

    /// Announce what one action does, in several lines: all or nothing.
    pub async fn all(
        state: &AppState,
        lines: Vec<(AuditEventType, Value)>,
        actor: &str,
    ) -> Result<Self, &'static str> {
        let events = lines
            .iter()
            .map(|(kind, details)| line(*kind, details, actor))
            .collect();
        Self::events(state, events).await
    }

    /// The same, of lines that also name a session or an address.
    pub async fn events(state: &AppState, events: Vec<AuditEvent>) -> Result<Self, &'static str> {
        let mut said = Self {
            state: state.clone(),
            lines: Vec::with_capacity(events.len()),
        };
        for event in events {
            let correction = || corrected(&event, Some(false), NOT_APPLIED_AUDIT);
            if let Err(e) = announce(state, event.clone(), correction).await {
                tracing::error!(error = %e, event_type = ?event.event_type, details = %event.details, "action refused: the audit did not confirm it");
                said.not_done();
                return Err(AUDIT_REFUSED);
            }
            said.lines.push(event);
        }
        Ok(said)
    }

    /// The action was done as announced.
    pub fn done(mut self) {
        self.lines.clear();
    }

    /// The action was refused, or changed nothing.
    pub fn not_done(mut self) {
        self.close(Some(false), NOT_APPLIED_REFUSED);
    }

    /// What vauban-access, or a handler, answered.
    pub fn settle<T>(self, answer: &Result<T, AppError>) {
        match answer {
            Ok(_) => self.done(),
            Err(e) => self.failed(e),
        }
    }

    /// What a write of vauban-web's own answered: no row is no change.
    pub fn settle_rows(self, written: &diesel::QueryResult<usize>) {
        match written {
            Ok(0) => self.not_done(),
            Ok(_) => self.done(),
            Err(e) => self.db_failed(e),
        }
    }

    /// The write ended with this error: refused, or its answer was lost.
    pub fn db_failed(self, error: &diesel::result::Error) {
        if !answer_lost(error) {
            self.not_done();
        }
    }

    /// The same, of an answer of vauban-access or of a handler.
    pub fn failed(self, error: &AppError) {
        match error {
            AppError::Database(e) => self.db_failed(e),
            AppError::Ipc(said) if !is_an_answer(said) => {}
            _ => self.not_done(),
        }
    }

    fn close(&mut self, applied: Option<bool>, reason: &str) {
        for said in std::mem::take(&mut self.lines) {
            correct_apart(&self.state, corrected(&said, applied, reason));
        }
    }
}

/// Whether vauban-access refused: its refusals name what they refuse. Any other
/// error may be of the pipe, or of its database in the middle of a commit: the
/// write may have been made.
fn is_an_answer(said: &str) -> bool {
    shared::rule_validity::refusal_in(said).is_some()
        || ["not found", "already exists", "duplicate", "unique"]
            .iter()
            .any(|word| said.to_lowercase().contains(word))
}

impl Drop for Announced {
    fn drop(&mut self) {
        if !self.lines.is_empty() && tokio::runtime::Handle::try_current().is_ok() {
            self.close(None, OUTCOME_UNKNOWN);
        }
    }
}

/// The refusal of an action over the API: try again later.
pub fn unavailable(sentence: &'static str) -> AppError {
    AppError::Unavailable {
        sentence,
        cause: "the audit did not confirm an administrator's action".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_correction_keeps_what_was_said() {
        let details = serde_json::json!({"target": "a", "name": "x\"y"});
        let said = line(AuditEventType::UserUpdated, &details, "admin").session("s");
        let left = corrected(&said, None, OUTCOME_UNKNOWN);
        assert_eq!(
            (&left.user_id, &left.session_id),
            (&said.user_id, &said.session_id)
        );
        let left: Value = serde_json::from_str(&left.details).unwrap_or_default();
        assert_eq!(left["name"], "x\"y");
        assert!(left["applied"].is_null());
        let odd = AuditEvent::new(AuditEventType::UserUpdated, "no json");
        assert!(
            corrected(&odd, Some(false), "r")
                .details
                .contains("no json")
        );
    }

    #[test]
    fn an_error_of_the_pipe_is_no_answer() {
        for said in ["Group x not found", "Failed to create group: duplicate key"] {
            assert!(is_an_answer(said), "{said}");
        }
        for said in [
            "timeout",
            "unexpected response",
            "Failed to update group: server closed the connection",
        ] {
            assert!(!is_an_answer(said), "{said}");
        }
    }
}
