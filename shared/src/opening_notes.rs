//! What a session notes of its opening, in `proxy_sessions.metadata`: what
//! the access rule asked for, the rule's own limit, and the access grant it
//! was opened under. The recheck compares the rule and the grant of now with
//! them. Every protocol writes the same keys; their names are those the
//! first one used.

use serde_json::{Value, json};

/// What the access rule asked for, and got: `{"mfa": .., "approval": ..}`.
pub const META_RULE_ASKS: &str = "mcp_rule_asks";
/// On a session whose approver granted a duration: the longest session its
/// access rule allowed then, in seconds (0: no limit).
pub const META_RULE_CAP: &str = "mcp_rule_cap_secs";
/// The access grant: `{"uuid": .., "secs": ..}`.
pub const META_GRANT: &str = "mcp_grant";

/// The notes of a session about to open. `rule_cap`: the rule's own limit,
/// when an approver granted a duration.
#[must_use]
pub fn opening_notes(
    (mfa, approval): (bool, bool),
    rule_cap: Option<Option<i32>>,
    grant: Option<(&str, Option<i32>)>,
) -> Value {
    let mut notes = json!({ META_RULE_ASKS: { "mfa": mfa, "approval": approval } });
    if let Some((uuid, secs)) = grant {
        notes[META_GRANT] = json!({ "uuid": uuid, "secs": secs });
    }
    if let Some(cap) = rule_cap {
        notes[META_RULE_CAP] = cap.filter(|cap| *cap > 0).unwrap_or(0).into();
    }
    notes
}

/// The shortest of the limits there are, in seconds.
#[must_use]
pub fn shortest(a: Option<i32>, b: Option<i32>) -> Option<i32> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_session_notes_what_it_was_opened_with() {
        let plain = opening_notes((true, false), None, None);
        assert_eq!(
            plain,
            json!({"mcp_rule_asks": {"mfa": true, "approval": false}})
        );
        let uuid = "00000000-0000-4000-8000-000000000001";
        let granted = opening_notes((false, true), Some(None), Some((uuid, Some(600))));
        assert_eq!(granted["mcp_rule_cap_secs"], 0);
        assert_eq!(granted["mcp_grant"], json!({"uuid": uuid, "secs": 600}));
        let capped = opening_notes((false, true), Some(Some(900)), None);
        assert_eq!(capped["mcp_rule_cap_secs"], 900);
    }

    #[test]
    fn the_shortest_limit_wins_and_none_is_no_limit() {
        for (a, b, want) in [
            (None, None, None),
            (Some(1), None, Some(1)),
            (None, Some(2), Some(2)),
            (Some(3), Some(2), Some(2)),
        ] {
            assert_eq!(shortest(a, b), want);
        }
    }
}
