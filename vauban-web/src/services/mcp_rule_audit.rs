//! A change of an MCP access rule is in the audit log before it is made: a
//! rule gives an agent its tools, like the approval of a tool. What the
//! audit does not confirm is not written, and a write that then fails is
//! corrected. A deletion is announced too: the rules that cover a server
//! add up, so without the strictest one an agent may get more tools, or
//! the same ones without an approval.

use crate::AppState;
use crate::ipc::AuditEvent;
use crate::services::audit::{announce, correct};
use serde_json::Value;
use shared::messages::{AccessRuleData, AccessRuleInfo, AuditEventType};

/// What the administrator reads when the audit did not confirm the change.
pub const RULE_AUDIT_REFUSED: &str =
    "Nothing was saved: the audit log did not confirm this action. Try again.";

/// `reason` of the correction of a change the audit confirmed too late.
pub const NOT_APPLIED_AUDIT: &str = "audit_not_confirmed";
/// `reason` of the correction of a change vauban-access did not make.
pub const NOT_APPLIED_REFUSED: &str = "not_written";

/// A change of a rule, announced; [`Self::not_written`] when it fails.
pub struct RuleChange {
    event_type: AuditEventType,
    details: Value,
    actor: String,
}

fn parsed(details: &str) -> Value {
    serde_json::from_str(details).unwrap_or(Value::Null)
}

impl RuleChange {
    /// A rule about to be created. It has no identifier yet (`rule` null,
    /// `requested`): the line that follows its creation names it.
    #[must_use]
    pub fn creation(data: &AccessRuleData, actor: &str) -> Self {
        let whole = super::mcp_attribute_diff::mcp_rule_whole_details("", data);
        let mut details = parsed(&whole);
        details["rule"] = Value::Null;
        details["requested"] = true.into();
        Self {
            event_type: AuditEventType::AccessRuleCreated,
            details,
            actor: actor.to_string(),
        }
    }

    /// An edit of `before`: every setting it changes.
    #[must_use]
    pub fn edit(before: &AccessRuleInfo, data: &AccessRuleData, actor: &str) -> Self {
        use super::mcp_attribute_diff::{access_rule_updated_details, mcp_rule_changes, rule_data};
        let changes = mcp_rule_changes(&rule_data(before), data);
        let details = access_rule_updated_details(&before.uuid, &data.name, &changes);
        Self {
            event_type: AuditEventType::AccessRuleUpdated,
            details: parsed(&details),
            actor: actor.to_string(),
        }
    }

    /// The deletion of `rule`, with all it said.
    #[must_use]
    pub fn deletion(rule: &AccessRuleInfo, actor: &str) -> Self {
        use super::mcp_attribute_diff::{mcp_rule_whole_details, rule_data};
        Self {
            event_type: AuditEventType::AccessRuleDeleted,
            details: parsed(&mcp_rule_whole_details(&rule.uuid, &rule_data(rule))),
            actor: actor.to_string(),
        }
    }

    fn line(&self) -> AuditEvent {
        AuditEvent::new(self.event_type, self.details.to_string()).user(self.actor.clone())
    }

    fn correction(&self, reason: &str) -> AuditEvent {
        let mut details = self.details.clone();
        details["applied"] = false.into();
        details["reason"] = reason.into();
        AuditEvent::new(self.event_type, details.to_string()).user(self.actor.clone())
    }

    /// `Err`: the audit did not confirm the change, which must not be made.
    pub async fn announce(&self, state: &AppState) -> Result<(), &'static str> {
        announce(state, self.line(), || self.correction(NOT_APPLIED_AUDIT))
            .await
            .map_err(|e| {
                tracing::error!(error = %e, details = %self.details, "MCP rule not changed: the audit did not confirm it");
                RULE_AUDIT_REFUSED
            })
    }

    /// vauban-access did not make the announced change.
    pub async fn not_written(&self, state: &AppState) {
        correct(state, self.correction(NOT_APPLIED_REFUSED)).await;
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// Wire: the two lines of a creation that was not made.
    #[test]
    fn wire_a_requested_rule_and_its_correction_are_frozen() {
        let data = AccessRuleData {
            name: "ops".into(),
            description: None,
            user_group_id: 1,
            asset_group_id: 2,
            allowed_protocols: vec!["mcp".into()],
            valid_from: None,
            valid_until: None,
            require_mfa: false,
            require_approval: false,
            max_session_duration: None,
            is_active: true,
            priority: 0,
            mcp_allowed_tools: Some(vec!["echo".into()]),
            mcp_hitl_tools: None,
            mcp_require_plan_tools: None,
            mcp_drift_iam: "suspend_group".into(),
        };
        let change = RuleChange::creation(&data, "admin");
        let line = change.line();
        assert_eq!(line.event_type, AuditEventType::AccessRuleCreated);
        let said = parsed(&line.details);
        assert_eq!(said["rule"], Value::Null);
        assert_eq!(said["requested"], true);
        assert_eq!(said["mcp_allowed_tools"], serde_json::json!(["echo"]));
        assert_eq!(said.get("applied"), None);
        let back = parsed(&change.correction(NOT_APPLIED_REFUSED).details);
        assert_eq!(back["applied"], false);
        assert_eq!(back["reason"], "not_written");
        assert_eq!(back["name"], "ops");
        assert_eq!(NOT_APPLIED_AUDIT, "audit_not_confirmed");
    }
}
