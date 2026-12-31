//! What the MCP proxy says became of a tool call waiting for a human
//! (`Message::McpHitlOutcome`): the words, for the proxy that writes them
//! and web that reads them (wire, frozen).

/// The call may run (once, or the mission is sealed).
pub const APPROVED: &str = "approved";
/// The call is refused, by the supervisor or because the approval could not
/// stand ([`MISSION_ACTIVE`], [`SEAL_FAILED`]).
pub const DENIED: &str = "denied";
/// The decision changed nothing.
pub const NOT_APPLIED: &str = "not_applied";
/// The request ended without a decision.
pub const CLOSED: &str = "closed";

/// An approval refused: another mission of the visit runs.
pub const MISSION_ACTIVE: &str = "mission_active";
/// An approval refused: its plan could not be sealed.
pub const SEAL_FAILED: &str = "seal_failed";
/// Not applied: the audit did not confirm the decision.
pub const AUDIT_REFUSED: &str = "audit_refused";
/// Not applied: vauban-access did not install the mission.
pub const MISSION_NOT_INSTALLED: &str = "mission_not_installed";
/// The request reached its time limit.
pub const EXPIRED: &str = "expired";
/// The visit is over.
pub const VISIT_ENDED: &str = "visit_ended";
/// The visit goes on, but this request no longer waits.
pub const NOT_WAITING: &str = "not_waiting";
/// The request was already decided.
pub const ALREADY_DECIDED: &str = "already_decided";
/// Not applied: the supervisor may not decide this request.
pub const NOT_ALLOWED: &str = "not_allowed";

#[cfg(test)]
mod tests {
    /// Wire: read by web, and in the correction lines of the audit.
    #[test]
    fn the_words_of_an_outcome_are_frozen() {
        assert_eq!(
            [
                super::APPROVED,
                super::DENIED,
                super::NOT_APPLIED,
                super::CLOSED,
                super::MISSION_ACTIVE,
                super::SEAL_FAILED,
                super::AUDIT_REFUSED,
                super::MISSION_NOT_INSTALLED,
                super::EXPIRED,
                super::VISIT_ENDED,
                super::NOT_WAITING,
                super::ALREADY_DECIDED,
                super::NOT_ALLOWED,
            ],
            [
                "approved",
                "denied",
                "not_applied",
                "closed",
                "mission_active",
                "seal_failed",
                "audit_refused",
                "mission_not_installed",
                "expired",
                "visit_ended",
                "not_waiting",
                "already_decided",
                "not_allowed",
            ]
        );
    }
}
