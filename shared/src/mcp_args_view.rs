//! A tool call's arguments as the person who approves it reads them.

use crate::json_redact::redact_sensitive_json;
use serde_json::Value;

/// More than this is cut, and the text says so first.
pub const MAX_ARGS_VIEW_BYTES: usize = 64 * 1024;

/// A character that would not show, or would change how its neighbours
/// show: controls, zero-width and bidirectional marks, tags, variation
/// selectors, blank letters (Unicode `Default_Ignorable_Code_Point`, the
/// blank braille cell and the interlinear marks).
fn hidden(c: char) -> bool {
    c.is_control()
        || matches!(c,
            '\u{ad}' | '\u{34f}' | '\u{61c}' | '\u{115f}' | '\u{1160}'
            | '\u{17b4}' | '\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{2800}'
            | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}'
            | '\u{3164}' | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff9}'..='\u{fffb}'
            | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}'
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

/// Whether [`visible`] changes `text`: it holds a character that does not show.
pub fn holds_hidden(text: &str) -> bool {
    text.chars().any(|c| c != '\n' && hidden(c))
}

/// Characters that separate or start commands in a shell or a script.
const COMMAND_CHARS: &[char] = &[
    ' ', '\t', '\n', '\r', ';', '|', '&', '$', '`', '(', '<', '>',
];

/// Every text of `v`: strings, object keys, and numbers and the like as
/// they are written.
fn each_text(v: &Value, f: &mut impl FnMut(&str)) {
    match v {
        Value::String(s) => f(s),
        Value::Array(items) => items.iter().for_each(|i| each_text(i, f)),
        Value::Object(members) => members.iter().for_each(|(k, i)| {
            f(k);
            each_text(i, f);
        }),
        other => f(&other.to_string()),
    }
}

/// `(characters outside the masks, command characters)` of `v`'s texts.
fn weigh(v: &Value) -> (usize, usize) {
    let (mut shown, mut command) = (0, 0);
    each_text(v, &mut |s| {
        shown += s.chars().count() - 3 * s.matches("***").count();
        command += s.chars().filter(|c| COMMAND_CHARS.contains(c)).count();
    });
    (shown, command)
}

/// What the masks of `args` hide: how many characters, and whether they
/// hold spaces, line breaks or command characters. `None` when nothing is
/// masked. The agent writes the text the masks are found in, so a mask is
/// never trusted to hold only a secret.
pub fn masked_part(args: &Value) -> Option<(usize, bool)> {
    let masked = redact_sensitive_json(args);
    if masked == *args {
        return None;
    }
    let ((all, commands), (shown, commands_shown)) = (weigh(args), weigh(&masked));
    Some((all.saturating_sub(shown), commands_shown < commands))
}

/// Whether a mask of `masked` stands after an option (`--flag ***`), in a
/// list, a text or a list written in a text. The agent picks the option: one
/// that takes no value would hide the word of the command after it.
fn after_an_option(masked: &Value, found: &mut bool) {
    match masked {
        Value::Array(items) => {
            *found |= items.windows(2).any(|pair| {
                pair[1].as_str() == Some("***")
                    && pair[0].as_str().is_some_and(|flag| flag.starts_with('-'))
            });
            items.iter().for_each(|i| after_an_option(i, found));
        }
        Value::Object(members) => members.values().for_each(|i| after_an_option(i, found)),
        Value::String(text) => {
            *found |= text.match_indices("***").any(|(at, _)| {
                // The longest option that hides something is far shorter.
                let from = text.floor_char_boundary(at.saturating_sub(256));
                let before = &text[from..at];
                let word = before.trim_end_matches([' ', '\t', '"', '\'', ',', '\\']);
                before[word.len()..].contains([' ', '\t', ','])
                    && word
                        .rsplit([' ', '\t', '\n', '"', '\'', ',', '[', '('])
                        .next()
                        .is_some_and(|w| w.starts_with('-'))
            });
        }
        _ => {}
    }
}

/// [`masked_part`] in words, for whoever decides on the call.
pub fn mask_notice(args: &Value) -> Option<String> {
    let (hidden, commands) = masked_part(args)?;
    let after_option = {
        let mut found = false;
        after_an_option(&redact_sensitive_json(args), &mut found);
        found
    };
    let more = if commands {
        " They hold spaces, line breaks or command characters and may be more than a secret: deny the call if you did not expect it."
    } else if after_option {
        " One follows an option: if that option takes no value, a word of the command is hidden. Deny the call if you did not expect it."
    } else {
        ""
    };
    Some(format!(
        "MASKED: {hidden} characters are hidden as secrets (***).{more}"
    ))
}

/// The arguments, indented, secrets masked, nothing hidden, at most
/// [`MAX_ARGS_VIEW_BYTES`] of them: past it the first line says how much
/// is missing. When something is masked, a line says how much.
pub fn args_view(args: Option<&Value>) -> String {
    let Some(args) = args else {
        return "{}".to_string();
    };
    let text = visible(&format!("{:#}", redact_sensitive_json(args)));
    let notice = mask_notice(args).map_or(String::new(), |n| n + "\n");
    if text.len() <= MAX_ARGS_VIEW_BYTES {
        return notice + &text;
    }
    let end = text.floor_char_boundary(MAX_ARGS_VIEW_BYTES);
    format!(
        "INCOMPLETE: only the first {end} of {} bytes are shown. Deny the call if you need to read the rest.\n{notice}{}",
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

    /// Every kind of character a page draws nothing for, or a blank for.
    #[test]
    fn every_character_that_draws_nothing_is_written_out() {
        for c in [
            '\u{ad}',
            '\u{34f}',
            '\u{17b4}',
            '\u{17b5}',
            '\u{180b}',
            '\u{180d}',
            '\u{180f}',
            '\u{200b}',
            '\u{202e}',
            '\u{2060}',
            '\u{2800}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{1bca0}',
            '\u{1d173}',
            '\u{1d17a}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let shown = visible(&format!("rm{c}"));
            assert_eq!(shown, format!("rm\\u{{{:x}}}", c as u32));
        }
        assert_eq!(visible("é 漢 ✓ ក"), "é 漢 ✓ ក");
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

    /// Attack: the agent writes an option that takes no value and whose name
    /// reads like a secret's: the word after it is hidden, and whoever
    /// decides is told to look, in a list, a text and a list in a text.
    #[test]
    fn attack_a_word_hidden_after_an_option_is_announced() {
        let told = "MASKED: 8 characters are hidden as secrets (***). One follows an option: if that option takes no value, a word of the command is hidden. Deny the call if you did not expect it.";
        for args in [
            json!({"argv": ["ctl", "--show-password", "poweroff"]}),
            json!({"cmd": "ctl --show-password poweroff"}),
            json!({"cmd": "run ['ctl', '--show-password', 'poweroff']"}),
        ] {
            assert_eq!(mask_notice(&args).as_deref(), Some(told), "{args}");
        }
        for args in [
            json!({"cmd": "PASSWORD=poweroff"}),
            json!({"argv": ["ctl", "PASSWORD=poweroff"], "password": "x"}),
            json!({"cmd": "a -b PASSWORD=poweroff"}),
        ] {
            let said = mask_notice(&args).unwrap();
            assert!(!said.contains("option"), "{args}: {said}");
        }
    }

    /// Audit: a mask can only be trusted if the approver knows how much it
    /// hides, and that it hides no command.
    #[test]
    fn the_approver_reads_how_much_is_masked() {
        assert_eq!(mask_notice(&json!({"path": "/etc", "n": 1})), None);
        assert_eq!(
            mask_notice(&json!({"password": "Pw-1"})).as_deref(),
            Some("MASKED: 4 characters are hidden as secrets (***).")
        );
        // A secret sent as a number, a boolean or a list counts too.
        for (args, size) in [
            (json!({"pin": 1234, "n": 5}), 4),
            (json!({"password": [12, "ab", true]}), 8),
        ] {
            let told = format!("MASKED: {size} characters are hidden as secrets (***).");
            assert_eq!(mask_notice(&args), Some(told), "{args}");
        }
        for hides in [
            "a b", "a;b", "a|b", "a&b", "a$b", "a`b", "a(b", "a<b", "a>b", "a\nb",
        ] {
            let notice = mask_notice(&json!({"password": hides})).unwrap();
            assert_eq!(
                notice,
                "MASKED: 3 characters are hidden as secrets (***). They hold spaces, line breaks or command characters and may be more than a secret: deny the call if you did not expect it.",
                "{hides:?}"
            );
        }
        let view = args_view(Some(&json!({"password": "a;b", "t": "x"})));
        assert!(view.starts_with("MASKED: 3 characters "), "{view}");
        assert!(view.contains("\n{\n"), "the arguments follow: {view}");
        let long = args_view(Some(
            &json!({"password": "a;b", "text": "é".repeat(MAX_ARGS_VIEW_BYTES)}),
        ));
        let mut lines = long.lines();
        assert!(lines.next().unwrap().starts_with("INCOMPLETE: "));
        assert!(lines.next().unwrap().starts_with("MASKED: 3 "));
    }

    proptest! {
        /// No text, however built, hides a command character unannounced.
        #[test]
        fn a_mask_never_hides_a_command_unannounced(
            head in prop::sample::select(vec![
                "", "API_TOKEN=", "password: \"", "{\"token\": \"", "<password>",
                "https://u:", "https://h/?token=", "-----BEGIN PRIVATE KEY-----",
            ]),
            tail in "[ -~\n]{0,40}",
        ) {
            let args = json!({ "cmd": format!("{head}{tail}") });
            let masked = redact_sensitive_json(&args);
            let count = |v: &Value| {
                v["cmd"].as_str().unwrap().chars().filter(|c| COMMAND_CHARS.contains(c)).count()
            };
            let hidden = count(&masked) < count(&args);
            let told = mask_notice(&args).is_some_and(|n| n.contains("command characters"));
            prop_assert_eq!(hidden, told, "{}", masked);
        }

        /// Whatever an agent sends, the approver reads no hidden character
        /// and the text stays bounded.
        #[test]
        fn nothing_is_hidden_from_the_approver(key in any::<String>(), value in any::<String>()) {
            let mut args = serde_json::Map::new();
            args.insert(key, json!(value));
            let view = args_view(Some(&Value::Object(args)));
            prop_assert!(!view.chars().any(|c| c != '\n' && hidden(c)));
            prop_assert!(view.len() < MAX_ARGS_VIEW_BYTES + 400);
        }
    }
}
