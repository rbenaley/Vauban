//! A tool call's arguments as the person who approves it reads them.

use crate::json_redact::redact_sensitive_json;
use serde_json::Value;

/// More than this is cut, and the text says so first.
pub const MAX_ARGS_VIEW_BYTES: usize = 64 * 1024;

/// A character that would not show, or would change how its neighbours
/// show: controls, zero-width and bidirectional marks, tags.
fn hidden(c: char) -> bool {
    c.is_control()
        || matches!(c,
            '\u{ad}' | '\u{34f}' | '\u{61c}' | '\u{115f}' | '\u{1160}' | '\u{180e}'
            | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}'
            | '\u{3164}' | '\u{feff}' | '\u{ffa0}' | '\u{fff9}'..='\u{fffb}'
            | '\u{e0000}'..='\u{e0fff}')
}

/// `text` with every hidden character written as its code (`\u{202e}`).
/// Line breaks are kept.
pub fn visible(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c != '\n' && hidden(c) {
            out.push_str(&format!("\\u{{{:x}}}", c as u32));
        } else {
            out.push(c);
        }
    }
    out
}

/// The arguments, indented, secrets masked, nothing hidden, at most
/// [`MAX_ARGS_VIEW_BYTES`] of them: past it the first line says how much
/// is missing.
pub fn args_view(args: Option<&Value>) -> String {
    let Some(args) = args else {
        return "{}".to_string();
    };
    let text = visible(&format!("{:#}", redact_sensitive_json(args)));
    if text.len() <= MAX_ARGS_VIEW_BYTES {
        return text;
    }
    let end = text.floor_char_boundary(MAX_ARGS_VIEW_BYTES);
    format!(
        "INCOMPLETE: only the first {end} of {} bytes are shown. Deny the call if you need to read the rest.\n{}",
        text.len(),
        &text[..end]
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use serde_json::json;

    #[test]
    fn secrets_are_masked_and_hidden_characters_are_written_out() {
        assert_eq!(args_view(None), "{}");
        let view = args_view(Some(&json!({
            "user": "bob\u{202e}nimda", "password": "Pw-1", "note": "a\nb\u{9b}2J\u{200b}"
        })));
        assert!(view.contains(r"bob\u{202e}nimda"), "{view}");
        assert!(view.contains(r"a\nb\u{9b}2J\u{200b}"), "{view}");
        assert!(!view.contains("Pw-1"), "{view}");
        assert!(view.contains("\n  \"user\""), "one argument a line: {view}");
    }

    #[test]
    fn long_arguments_are_cut_and_the_first_line_says_so() {
        let view = args_view(Some(&json!({"text": "é".repeat(MAX_ARGS_VIEW_BYTES)})));
        assert!(
            view.starts_with("INCOMPLETE: only the first "),
            "{}",
            &view[..80]
        );
        assert!(view.len() < MAX_ARGS_VIEW_BYTES + 200);
    }

    proptest! {
        /// Whatever an agent sends, the approver reads no hidden character
        /// and the text stays bounded.
        #[test]
        fn nothing_is_hidden_from_the_approver(key in any::<String>(), value in any::<String>()) {
            let mut args = serde_json::Map::new();
            args.insert(key, json!(value));
            let view = args_view(Some(&Value::Object(args)));
            prop_assert!(!view.chars().any(|c| c != '\n' && hidden(c)));
            prop_assert!(view.len() < MAX_ARGS_VIEW_BYTES + 200);
        }
    }
}
