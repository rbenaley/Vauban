//! What a supervisor reads about a decision on a waiting MCP call: what the
//! proxy did, never the button pressed. The page, the audit and the mail
//! all follow the proxy's answer (`Message::McpHitlOutcome`).

use crate::AppState;
use crate::ipc::{HitlOutcome, SentDecision};
use crate::services::broadcast::{WsChannel, WsMessage};
use shared::mcp_hitl_outcome as said;

/// How long the supervisor's page waits for the proxy. It asks the audit,
/// then vauban-access when the call has a plan; later, the answer still
/// reaches the list, the audit and the mail.
pub const ANSWER_WAIT: std::time::Duration = std::time::Duration::from_secs(12);

/// Shown when the proxy did not answer within [`ANSWER_WAIT`].
pub const NOT_CONFIRMED_MESSAGE: &str = "The decision was sent, but vauban-proxy-mcp has not confirmed it yet. Reload this page: the call is listed again if it still waits.";

/// Did the proxy do what the supervisor asked?
fn as_asked(decision: &str, outcome: &HitlOutcome) -> bool {
    matches!(
        (decision, outcome.outcome.as_str()),
        ("approve", said::APPROVED) | ("deny", said::DENIED)
    )
}

/// The sentence for the supervisor who decided. `Err` = not what they asked.
pub fn sentence(decision: &str, outcome: &HitlOutcome) -> Result<String, String> {
    if as_asked(decision, outcome) {
        return Ok(format!("HITL {decision} recorded"));
    }
    Err(match outcome.reason.as_str() {
        said::MISSION_ACTIVE => "The call was denied, not approved: another mission of this session is still running.",
        said::SEAL_FAILED => "The call was denied, not approved: its plan could not be sealed.",
        said::AUDIT_REFUSED => "The decision was not applied: the audit log did not confirm it. The call still waits.",
        said::MISSION_NOT_INSTALLED => "The decision was not applied: the mission could not be installed. The call still waits.",
        said::EXPIRED => "The decision was not applied: this request had expired. The agent can ask again.",
        said::VISIT_ENDED => "The decision was not applied: the session is over.",
        said::NOT_WAITING => "The decision was not applied: this call no longer waits for one. The agent can ask again.",
        said::ALREADY_DECIDED => "The decision was not applied: this call was already decided.",
        said::NOT_ALLOWED => "The decision was not applied: you may not decide this call.",
        _ => "The decision was not applied.",
    }
    .to_string())
}

/// Follow what the proxy did: the pages reload, a decision that did
/// something else than asked is corrected in the audit, and the requester is
/// mailed what really happened to the call. `sent` is the decision this
/// answers, if any.
pub async fn follow(state: &AppState, sent: Option<SentDecision>, outcome: &HitlOutcome) {
    let _ = state
        .broadcast
        .send(
            &WsChannel::AdminMcpSupervision,
            WsMessage::signal(
                "jit-notification",
                &serde_json::json!({"type": "mcp_hitl_decided"}),
            ),
        )
        .await;
    crate::handlers::web::broadcast_mcp_hitl_badge(state).await;
    let Some(sent) = sent else {
        return;
    };
    let entry = &sent.entry;
    if !as_asked(&sent.decision, outcome) {
        let correction = crate::services::mcp_control::hitl_decision_audit_details(
            &entry.session_id,
            &entry.pending_id,
            &entry.tool,
            &sent.decision,
            &sent.actor_user_id,
            Some(&outcome.reason),
        );
        if let Err(e) = crate::services::mcp_control::audit_hitl_decision(state, &correction).await
        {
            tracing::error!(session_id = %entry.session_id, error = %e, "MCP HITL decision correction not confirmed by the audit");
        }
    }
    let done = match outcome.outcome.as_str() {
        said::APPROVED => "approve",
        said::DENIED => "deny",
        _ => return,
    };
    if let Err(e) = crate::services::mcp_mail::queue_hitl_decided(
        state,
        &entry.session_id,
        &entry.pending_id,
        &entry.tool,
        &entry.requester_user_id,
        done,
        &sent.actor_username,
    )
    .await
    {
        tracing::warn!(
            session_id = %entry.session_id,
            pending_id = %entry.pending_id,
            error = %e,
            "Failed to queue mcp.hitl_decided email"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn told(decision: &str, outcome: &str, reason: &str) -> Result<String, String> {
        sentence(
            decision,
            &HitlOutcome {
                outcome: outcome.into(),
                reason: reason.into(),
                still_pending: false,
            },
        )
    }

    /// Only the end of the visit is told as such; every other reason has
    /// its own sentence.
    #[test]
    fn a_supervisor_reads_what_the_proxy_did() {
        assert_eq!(
            told("approve", said::APPROVED, "").unwrap(),
            "HITL approve recorded"
        );
        assert_eq!(
            told("deny", said::DENIED, "").unwrap(),
            "HITL deny recorded"
        );
        let mut seen = std::collections::HashSet::new();
        for (outcome, reason) in [
            (said::DENIED, said::MISSION_ACTIVE),
            (said::DENIED, said::SEAL_FAILED),
            (said::NOT_APPLIED, said::AUDIT_REFUSED),
            (said::NOT_APPLIED, said::MISSION_NOT_INSTALLED),
            (said::NOT_APPLIED, said::EXPIRED),
            (said::NOT_APPLIED, said::VISIT_ENDED),
            (said::NOT_APPLIED, said::NOT_WAITING),
            (said::NOT_APPLIED, said::ALREADY_DECIDED),
            (said::NOT_APPLIED, said::NOT_ALLOWED),
            (said::NOT_APPLIED, "a word of a later proxy"),
        ] {
            let text = told("approve", outcome, reason).unwrap_err();
            assert_eq!(
                text.contains("session is over"),
                reason == said::VISIT_ENDED,
                "{text}"
            );
            assert!(seen.insert(text), "{reason}");
        }
    }
}
