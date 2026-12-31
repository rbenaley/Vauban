//! Why an MCP visit ends when an administrator takes a grant away: its
//! access rule is created, edited or deleted, or a tool it was granted is
//! disapproved on the asset.
//!
//! The proxy receives a wire form: the machine code, then the sentence.
//! The database and the agent read the sentence. A newline in a name is
//! folded to a space so it cannot split the wire form.

pub const REASON: &str = "access_rule_changed";

pub const SENTENCE_PREFIX: &str = "Session closed because the access rule ";

#[must_use]
pub fn sentence(rule_name: &str) -> String {
    let name = rule_name.replace(['\n', '\r'], " ");
    format!("{SENTENCE_PREFIX}\"{name}\" was changed. Open a new session to continue.")
}

/// `access_rule_changed`, then the sentence. The proxy splits on the newline.
#[must_use]
pub fn wire_reason(rule_name: &str) -> String {
    format!("{REASON}\n{}", sentence(rule_name))
}

/// An administrator disapproved a tool the visit was granted.
pub const TOOL_DISAPPROVED: &str = "tool_disapproved";

pub const TOOL_SENTENCE_PREFIX: &str = "Session closed because the tool ";

#[must_use]
pub fn tool_disapproved_sentence(tool: &str, asset_name: &str) -> String {
    let tool = tool.replace(['\n', '\r'], " ");
    let asset = asset_name.replace(['\n', '\r'], " ");
    format!(
        "{TOOL_SENTENCE_PREFIX}\"{tool}\" was disapproved on \"{asset}\". Open a new session to continue."
    )
}

/// `tool_disapproved`, then the sentence.
#[must_use]
pub fn tool_disapproved_wire_reason(tool: &str, asset_name: &str) -> String {
    format!(
        "{TOOL_DISAPPROVED}\n{}",
        tool_disapproved_sentence(tool, asset_name)
    )
}

/// The (code, sentence prefix) pairs a closing sentence can carry.
const KINDS: [(&str, &str); 2] = [
    (REASON, SENTENCE_PREFIX),
    (TOOL_DISAPPROVED, TOOL_SENTENCE_PREFIX),
];

/// The sentence, when `reason` is a wire form or the sentence itself.
#[must_use]
pub fn client_message(reason: &str) -> Option<&str> {
    for (code, prefix) in KINDS {
        if let Some(rest) = reason.strip_prefix(code)
            && let Some(rest) = rest.strip_prefix('\n')
            && !rest.is_empty()
        {
            return Some(rest);
        }
        if reason.starts_with(prefix) {
            return Some(reason);
        }
    }
    None
}

/// The machine code behind a wire form or a sentence: what `data.reason`
/// tells the agent. `None` for any other reason.
#[must_use]
pub fn reason_code(reason: &str) -> Option<&'static str> {
    KINDS
        .iter()
        .find(|(code, prefix)| {
            reason == *code
                || reason.starts_with(prefix)
                || reason
                    .strip_prefix(code)
                    .is_some_and(|rest| rest.starts_with('\n'))
        })
        .map(|(code, _)| *code)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sentence_names_the_rule_and_says_to_reopen() {
        let text = sentence("Lab rule");
        assert_eq!(
            text,
            "Session closed because the access rule \"Lab rule\" was changed. Open a new session to continue."
        );
        assert!(client_message(&text) == Some(text.as_str()));
        let wire = wire_reason("Lab rule");
        assert_eq!(client_message(&wire), Some(text.as_str()));
        assert!(client_message("asset_deleted").is_none());
        assert!(client_message("session_terminated").is_none());
    }

    #[test]
    fn tool_sentence_names_the_tool_and_the_asset() {
        let text = tool_disapproved_sentence("list_tasks", "mcp ops");
        assert_eq!(
            text,
            "Session closed because the tool \"list_tasks\" was disapproved on \"mcp ops\". Open a new session to continue."
        );
        let wire = tool_disapproved_wire_reason("list_tasks", "mcp ops");
        assert_eq!(client_message(&wire), Some(text.as_str()));
        assert_eq!(client_message(&text), Some(text.as_str()));
        assert_eq!(reason_code(&wire), Some(TOOL_DISAPPROVED));
        assert_eq!(reason_code(&text), Some(TOOL_DISAPPROVED));
        assert_eq!(reason_code(TOOL_DISAPPROVED), Some(TOOL_DISAPPROVED));
        assert_eq!(reason_code(&wire_reason("r")), Some(REASON));
        assert_eq!(reason_code(&sentence("r")), Some(REASON));
        assert_eq!(reason_code("asset_deleted"), None);
        assert_eq!(reason_code("tool_disapproved_x"), None);
        let folded = tool_disapproved_wire_reason("a\nb", "c\rd");
        let message = client_message(&folded).expect("sentence");
        assert!(!message.contains('\n') && !message.contains('\r'));
    }

    #[test]
    fn a_newline_in_the_rule_name_cannot_split_the_wire_reason() {
        let wire = wire_reason("one\ntwo");
        let message = client_message(&wire).expect("sentence");
        assert!(message.contains("one two"));
        assert!(!message.contains('\n'));
    }
}
