//! Secrets a text names on one place and holds on another: the `name` and
//! `value` of a YAML entry (`- name: DB_PASSWORD` then `  value: …`, the shape
//! of a Kubernetes or Compose environment), the same pair in braces inside a
//! text, and the `-p…` of a database client given as a list, the program beside
//! it or in it (`command: [mysql]` and `args: [-p…]`, in any order). A JSON
//! document has its own rule ([`crate::json_redact`]).

use crate::json_redact::{is_client, names_pair, names_secret, spend, value_len, yaml_block};

/// Longest key or quoted name read.
const MAX_NAME: usize = 128;

type Span = (usize, usize);

/// What is known of one entry: its name is that of a secret, where its value is.
#[derive(Default)]
struct Entry {
    column: usize,
    secret: bool,
    value: Option<Span>,
    /// It runs a database client: its `-p…` items are passwords.
    client: bool,
}

impl Entry {
    /// Its value, once both halves are known, whichever came first.
    fn found(&mut self) -> Option<Span> {
        self.value.take_if(|_| self.secret)
    }
}

/// The entries still open, and the `-p…` items met before the client that would
/// make them passwords, each with the number of entries open around it.
#[derive(Default)]
struct Open {
    entries: Vec<Entry>,
    held: Vec<(usize, Span)>,
}

impl Open {
    fn close(&mut self) {
        self.entries.pop();
        while self.held.last().is_some_and(|h| h.0 > self.entries.len()) {
            self.held.pop();
        }
    }

    /// What a key of the innermost entry says: that its name is that of a
    /// secret, or where its value is.
    fn note(&mut self, secret: bool, value: Option<Span>, spans: &mut Vec<Span>) {
        spans.extend(self.entries.last_mut().and_then(|entry| {
            entry.secret |= secret;
            entry.value = value.or(entry.value);
            entry.found()
        }));
    }

    /// The innermost entry runs a database client.
    fn runs_client(&mut self, spans: &mut Vec<Span>) {
        let depth = self.entries.len();
        if let Some(entry) = self.entries.last_mut() {
            entry.client = true;
            while let Some((_, span)) = self.held.pop_if(|h| h.0 == depth) {
                spans.push(span);
            }
        }
    }

    /// An item `-p…` of the innermost entry.
    fn password(&mut self, span: Span, spans: &mut Vec<Span>) {
        match self.entries.last() {
            Some(entry) if entry.client => spans.push(span),
            Some(_) => self.held.push((self.entries.len(), span)),
            None => {}
        }
    }

    /// The items of a list written on one line, `[mysql, -p…]`.
    fn list(&mut self, s: &str, (from, to): Span, spans: &mut Vec<Span>) {
        let b = s.as_bytes();
        let mut at = from;
        while at < to {
            let starts = matches!(b[at], b'[' | b',');
            at += 1;
            if starts && at < to {
                at += blanks(&b[at..to]);
                self.item(s, at, spans);
            }
        }
    }

    /// The item of a list at `at`.
    fn item(&mut self, s: &str, at: usize, spans: &mut Vec<Span>) {
        if let Some(span) = password_item(s, at, s.len(), true) {
            self.password(span, spans);
        } else if word(s, at).is_some_and(|(w, _)| is_client(w)) {
            self.runs_client(spans);
        }
    }
}

/// What follows the `-p` of the item at `at`, quoted or not, read up to `end`.
/// Outside quotes, a bracket or a comma ends an item written in brackets
/// (`flow`): read past them, each item of `{-p{-p…` would read all the others.
fn password_item(s: &str, at: usize, end: usize, flow: bool) -> Option<Span> {
    let b = s.as_bytes();
    let quoted = matches!(b.get(at), Some(b'"' | b'\''));
    let from = at + usize::from(quoted) + 2;
    if !b.get(from - 2..)?.starts_with(b"-p") || matches!(b.get(from), Some(b'"' | b'\'')) {
        return None;
    }
    let mut end = end;
    if flow && !quoted {
        let ends = |c: &u8| c.is_ascii_whitespace() || b",{}[]".contains(c);
        end = b[from..end].iter().position(ends).map_or(end, |n| from + n);
        spend(end - from);
    }
    let len = value_len(&s[from..end]);
    (len > 0).then_some((from, from + len))
}

/// The values to mask in `s`, in no order.
pub(crate) fn pair_spans(s: &str) -> Vec<Span> {
    let mut spans = Vec::new();
    lines(s, &mut spans);
    braces(s, &mut spans);
    spans
}

fn blanks(b: &[u8]) -> usize {
    b.iter().take_while(|c| matches!(c, b' ' | b'\t')).count()
}

/// The word at `at`, quoted or not: its text and where it ends.
fn word(s: &str, at: usize) -> Option<(&str, usize)> {
    let b = s.as_bytes();
    let quote = b.get(at).copied().filter(|c| matches!(c, b'"' | b'\''));
    let from = at + usize::from(quote.is_some());
    let part = b.get(from..)?;
    let ends = |c: u8| match quote {
        Some(q) => c == q || c == b'\n',
        None => c.is_ascii_whitespace() || b":,{}[]\"'".contains(&c),
    };
    let len = part.iter().take(MAX_NAME + 1).position(|&c| ends(c));
    let len = len.unwrap_or(part.len());
    spend(len.min(MAX_NAME));
    if len == 0 || len > MAX_NAME || quote.is_some() && part.get(len) != quote.as_ref() {
        return None;
    }
    let past = from + len + usize::from(quote.is_some());
    Some((s.get(from..from + len)?, past))
}

/// Entries written on lines: the keys of one entry start at one column, and a
/// `- ` starts another entry.
fn lines(s: &str, spans: &mut Vec<Span>) {
    let b = s.as_bytes();
    let mut open = Open::default();
    // The column of the list whose earlier item is a database client.
    let mut client: Option<usize> = None;
    let mut next = 0;
    for line in s.split_inclusive('\n') {
        let start = next;
        next += line.len();
        spend(line.len());
        let mut at = start + blanks(line.as_bytes());
        if matches!(b.get(at), None | Some(b'\r' | b'\n' | b'#')) {
            continue;
        }
        let mut dash = None;
        while b[at] == b'-' && matches!(b.get(at + 1), Some(b' ' | b'\t')) {
            dash = Some(at - start);
            at += 1 + blanks(&b[at + 1..next]);
            if at >= next {
                break;
            }
        }
        // A new item ends the entry of the one before it.
        let first = dash.unwrap_or(at - start);
        while open
            .entries
            .last()
            .is_some_and(|e| e.column > first || dash.is_none() && e.column > at - start)
        {
            open.close();
        }
        if client.is_some_and(|column| first < column || first == column && dash.is_none()) {
            client = None;
        }
        if at >= next {
            continue;
        }
        if let Some(column) = dash {
            if let Some(span) = password_item(s, at, next, false) {
                if client == Some(column) {
                    spans.push(span);
                } else {
                    open.password(span, spans);
                }
                continue;
            }
            if word(s, at).is_some_and(|(w, past)| is_client(w) && ends(&b[past..next])) {
                client = Some(column);
                open.runs_client(spans);
                continue;
            }
        }
        let Some((key, past)) = word(s, at) else {
            continue;
        };
        if b.get(past) != Some(&b':') || !b.get(past + 1).is_none_or(u8::is_ascii_whitespace) {
            continue;
        }
        let column = at - start;
        if open.entries.last().is_none_or(|e| e.column != column) {
            open.entries.push(Entry {
                column,
                ..Entry::default()
            });
        }
        let mut from = past + 1;
        from += blanks(&b[from..next]);
        if names_pair(key) {
            let secret = word(s, from).is_some_and(|(name, _)| names_secret(name));
            open.note(secret, None, spans);
        } else if key.eq_ignore_ascii_case("value") {
            // `value: |`: the first word of the line after it.
            let block = yaml_block(&b[past + 1..]);
            let mut end = next;
            if block > 0 {
                from = past + 1 + block;
                from += blanks(&b[from..]);
                end = s[from..].find('\n').map_or(s.len(), |n| from + n);
                spend(end - from);
            }
            open.note(false, scalar(&s[from..end], from), spans);
        }
        // The block of a `value: |` was read past this line.
        if from >= next {
            continue;
        }
        if b[from] == b'[' {
            open.list(s, (from, next), spans);
        } else if word(s, from).is_some_and(|(w, past)| is_client(w) && ends(&b[past..next])) {
            open.runs_client(spans);
        }
    }
}

/// Nothing but blanks up to the end of the line.
fn ends(rest: &[u8]) -> bool {
    rest.iter().all(u8::is_ascii_whitespace)
}

/// The value `rest` starts with, found at `from`: a block, an alias or a
/// template (`{{ .Values.x }}`) is no secret.
fn scalar(rest: &str, from: usize) -> Option<Span> {
    if rest.starts_with(['{', '[', '*', '&']) {
        return None;
    }
    let len = value_len(rest);
    (len > 0).then_some((from, from + len))
}

/// Entries written in braces: `{name: DB_PASSWORD, value: …}`, or a JSON
/// object quoted in a text.
fn braces(s: &str, spans: &mut Vec<Span>) {
    let b = s.as_bytes();
    spend(b.len());
    let space = |at: usize| {
        let n = b[at..].iter().take_while(|c| c.is_ascii_whitespace());
        let n = n.count();
        spend(n);
        at + n
    };
    let mut open = Open::default();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'{' => open.entries.push(Entry::default()),
            b'}' => {
                open.close();
                i += 1;
                continue;
            }
            b',' | b'[' => {}
            _ => {
                i += 1;
                continue;
            }
        }
        i += 1;
        if open.entries.is_empty() {
            continue;
        }
        i = space(i);
        let Some((key, past)) = word(s, i) else {
            open.item(s, i, spans);
            continue;
        };
        let colon = space(past);
        if b.get(colon) != Some(&b':') {
            open.item(s, i, spans);
            continue;
        }
        i = space(colon + 1);
        if names_pair(key) {
            if let Some((name, past)) = word(s, i) {
                open.note(names_secret(name), None, spans);
                i = past;
            }
        } else if key.eq_ignore_ascii_case("value") {
            let value = if matches!(b.get(i), Some(b'"' | b'\'')) {
                // Its quotes stay, as those of a JSON value.
                scalar(&s[i..], i).and_then(|(from, end)| {
                    let closed = end > from + 1 && b[end - 1] == b[from];
                    let end = end - usize::from(closed);
                    (end > from + 1).then_some((from + 1, end))
                })
            } else {
                // Outside quotes, a brace or a comma ends it.
                let ends = |c: &u8| c.is_ascii_whitespace() || b",{}[]".contains(c);
                let len = b[i..].iter().position(ends).unwrap_or(b.len() - i);
                spend(len);
                scalar(&s[i..i + len], i)
            };
            i = value.map_or(i, |(_, end)| end);
            open.note(false, value, spans);
        }
        if word(s, colon + 1 + blanks(&b[colon + 1..])).is_some_and(|(w, _)| is_client(w)) {
            open.runs_client(spans);
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::json_redact::{redact_and_look, redact_sensitive_json};
    use proptest::prelude::*;
    use serde_json::{Value, json};

    const SECRET: &str = "Hunter2xQ9";

    fn masked(text: &str) -> String {
        match redact_sensitive_json(&Value::String(text.to_string())) {
            Value::String(s) => s,
            other => other.to_string(),
        }
    }

    /// Audit: a manifest holds its passwords as `name` then `value`. They were
    /// shown to the approver and kept in the recording.
    #[test]
    fn attack_a_password_of_a_yaml_manifest_is_masked() {
        for text in [
            "env:\n- name: DB_PASSWORD\n  value: \"Hunter2xQ9\"\n- name: MODE\n  value: fast\n",
            "env:\n  - name: API_TOKEN\n    value: Hunter2xQ9\n  - name: MODE\n    value: fast\n",
            "env:\n  - value: Hunter2xQ9\n    name: API_TOKEN\n  - name: MODE\n    value: fast\n",
            "env:\r\n- name: 'DB_PASSWORD'\r\n  value: 'Hunter2xQ9'\r\n- name: MODE\r\n  value: fast\r\n",
            "- name: DB_PASSWORD\n\n  # the password\n  value: Hunter2xQ9\n- name: MODE\n  value: fast\n",
            "- name: DB_PASSWORD\n  extra:\n    deep: 1\n  value: Hunter2xQ9\n- value: fast\n",
            "- name: DB_PASSWORD\n  value: |\n    Hunter2xQ9\n- name: MODE\n  value: fast\n",
            "-\n  name: DB_PASSWORD\n  value: Hunter2xQ9\n-\n  name: MODE\n  value: fast\n",
            "env: [{name: DB_PASSWORD, value: Hunter2xQ9}, {name: MODE, value: fast}]",
            "env: [{\"name\":\"DB_PASSWORD\",\"value\":\"Hunter2xQ9\"},{\"name\":\"MODE\",\"value\":\"fast\"}]",
            "Got {\n \"value\": \"Hunter2xQ9\",\n \"name\": \"DB_PASSWORD\"\n} and {'name': 'MODE', 'value': 'fast'}",
            "log \"env:\\n- name: DB_PASSWORD\\n  value: Hunter2xQ9\\n- name: MODE\\n  value: fast\"",
        ] {
            let said = masked(text);
            assert!(!said.contains(SECRET), "{text}\n→ {said}");
            assert!(said.contains("***"), "{said}");
            assert!(said.contains("fast"), "the next entry is kept: {said}");
            let args = json!({ "manifest": text });
            assert!(redact_and_look(&args).1.word, "announced: {text}");
        }
    }

    /// Only the value goes, and only that of the entry that names a secret.
    #[test]
    fn a_value_that_no_secret_name_owns_is_kept() {
        for text in [
            "- name: MODE\n  value: fast\n",
            "- name: DB_PASSWORD\n- value: fast\n",
            "- name: DB_PASSWORD\n  valueFrom:\n    secretKeyRef:\n      key: password\n      name: db\n",
            "- name: DB_PASSWORD\n  sub:\n    value: fast\n",
            "- name: DB_PASSWORD\n  value: {{ .Values.db }}\n",
            "name:\ntoken\nvalue: fast\n",
            "a: 1\nvalue: |\n  mysql\nargs: [-pfast]\n",
            "name: token\nother:\n  value: fast\n",
            "a {name: token} {value: fast}",
            "a } {name: MODE, value: fast}",
            "name:token value:fast",
            "- git\n- -pfast\n",
            "- mysql\n-pfast\n",
            "- mysql\nother:\n- -pfast\n",
            "- mysql is up\n- -pfast\n",
        ] {
            assert_eq!(masked(text), text);
        }
        assert_eq!(
            masked("- name: DB_PASSWORD\n  value: Hunter2xQ9; rm -rf /\n"),
            "- name: DB_PASSWORD\n  value: ***; rm -rf /\n",
        );
    }

    /// Audit: `-p<password>` was masked on a command line, not in the same
    /// command given as a list.
    #[test]
    fn attack_a_client_password_in_a_list_is_masked() {
        let argv = json!(["/usr/bin/mysql", "-u", "root", "-pHunter2xQ9", "db"]);
        let told = json!(["/usr/bin/mysql", "-u", "root", "-p***", "db"]);
        let (said, hidden) = redact_and_look(&json!({ "argv": argv }));
        assert_eq!(said, json!({ "argv": told }));
        assert!(hidden.word && !hidden.command);
        // A list that is a text, one inside a text, and one on lines.
        assert_eq!(
            masked(&argv.to_string()),
            told.to_string(),
            "a JSON document in a text"
        );
        for text in [
            "run ['mysql', '-u', 'root', '-pHunter2xQ9', 'db']",
            "run [\n  \"mysql\",\n  \"-pHunter2xQ9\",\n  \"db\"\n]",
            "command: [\"/bin/mysqldump\", \"-pHunter2xQ9\", \"db\"]",
            "command:\n- mysql\n- -pHunter2xQ9\n- db\n",
            "command:\n  - \"mysql\"\n  - \"-pHunter2xQ9\"\n  - db\n",
            "mysql \"-pHunter2xQ9\" db",
        ] {
            let said = masked(text);
            assert_eq!(said, text.replace(SECRET, "***"));
        }
        let kept = [
            json!(["ssh", "-p2222", "h"]),
            json!(["mysql", "-p", "db"]),
            json!(["-pfirst", "mysql"]),
        ];
        for argv in kept {
            assert_eq!(redact_sensitive_json(&argv), argv);
        }
        let (_, hidden) = redact_and_look(&json!(["mysql", "-pa;reboot"]));
        assert!(hidden.command, "a command in it is announced");
    }

    /// Audit: the program and its options are often two fields, in any order
    /// (`kubectl` writes `args` first): the password was shown.
    #[test]
    fn attack_a_client_password_beside_its_program_is_masked() {
        let documents = [
            json!({"command": "mysql", "args": ["-u", "root", "-pHunter2xQ9", "db"]}),
            json!({"args": ["-uroot", "-pHunter2xQ9"], "command": ["/usr/bin/mysql"]}),
            json!({"command": "mysqldump", "args": "-u root -pHunter2xQ9 db"}),
        ];
        for args in documents {
            let told = args.to_string().replace(SECRET, "***");
            let (said, hidden) = redact_and_look(&args);
            assert_eq!(said.to_string(), told);
            assert!(hidden.word, "{args}");
            assert_eq!(masked(&args.to_string()), told, "the same as a text");
            assert_eq!(
                masked(&format!("ran {args} ok")).matches(SECRET).count(),
                usize::from(args["args"].is_string()),
                "{args}"
            );
        }
        for text in [
            "command: [\"mysql\"]\nargs: [\"-u\",\"root\",\"-pHunter2xQ9\"]\n",
            "command: mysql\nargs:\n- -uroot\n- -pHunter2xQ9\n",
            "command:\n- mysql\nargs:\n- -pHunter2xQ9\n",
            "- args:\n  - -uroot\n  - -pHunter2xQ9\n  command:\n  - mysql\n",
            "  args: [-uroot, -pHunter2xQ9]\n  command: [mysql]",
            "x: {command: mysql, args: [-uroot, -pHunter2xQ9 ]}",
            "x: {args: [-uroot, -pHunter2xQ9], command: [mysql]}",
        ] {
            assert_eq!(masked(text), text.replace(SECRET, "***"));
        }
        for text in [
            "- command: mysql\n- args:\n  - -pfast\n",
            "a:\n  args: [-pfast]\nb:\n  command: [mysql]\n",
            "x: [{command: mysql}, {args: [-pfast]}]",
            "command: [ssh]\nargs: [-p2222]\n",
            "- mysql\n- -p\n- db\n",
            "command: mysql\nargs: [\"-p\", \"db\"]\n",
        ] {
            assert_eq!(masked(text), text);
            assert!(!redact_and_look(&json!({ "t": text })).1.word, "{text}");
        }
        for args in [
            json!({"command": "ssh", "args": ["-p2222"]}),
            json!([{"command": "mysql"}, {"args": ["-pfast"]}]),
            json!({"command": "mysql", "note": "a -pfast word"}),
        ] {
            assert_eq!(redact_sensitive_json(&args), args);
        }
    }

    #[test]
    fn limit_a_name_of_128_characters_is_read_and_one_more_is_not() {
        for (extra, hidden) in [(0, true), (1, false)] {
            let name = format!("{}_password", "a".repeat(119 + extra));
            let said = masked(&format!("- name: {name}\n  value: Hunter2xQ9\n"));
            assert_eq!(!said.contains(SECRET), hidden, "{}", name.len());
        }
    }

    proptest! {
        /// Whatever the margin, the order, the quotes and the entries around.
        #[test]
        fn prop_a_named_value_is_masked_wherever_its_entry_stands(
            margin in 0usize..12,
            first in any::<bool>(),
            quote in prop::sample::select(vec!["", "\"", "'"]),
            others in 0usize..4,
        ) {
            let pad = " ".repeat(margin);
            let other = format!("{pad}- name: MODE\n{pad}  value: fast\n").repeat(others);
            let name = "name: DB_PASSWORD".to_string();
            let value = format!("value: {quote}{SECRET}{quote}");
            let (a, b) = if first { (name, value) } else { (value, name) };
            let text = format!("env:\n{other}{pad}- {a}\n{pad}  {b}\n{other}");
            let said = masked(&text);
            prop_assert!(!said.contains(SECRET), "{}", said);
            prop_assert_eq!(said.matches("fast").count(), 2 * others);
        }

        #[test]
        fn prop_no_text_of_pairs_stops_the_reading(
            parts in prop::collection::vec(prop::sample::select(vec![
                "- ", "-", "\n", "\r\n", "  ", "\t", "name: ", "value: ", "value:", "token", "é",
                "{", "}", ",", "\"", "'", "|", "#", "mysql", "-p", "-px", "command: ", "\\n", "\\\"", "***", ":", "[", "]",
            ]), 0..40),
        ) {
            let _ = masked(&parts.concat());
        }
    }
}
