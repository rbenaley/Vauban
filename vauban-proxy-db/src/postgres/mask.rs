//! What of a PostgreSQL statement may be written in a journal.
//!
//! The journal keeps the shape of a statement, not its data. Before a
//! statement is written this module replaces what carries data:
//!
//! - string constants, in every form of the dialect: `'...'`,
//!   `E'...'`, `U&'...'`, bit and hexadecimal strings, and
//!   dollar-quoted strings `$tag$...$tag$`;
//! - numeric constants;
//! - comments, `-- ...` and `/* ... */` with their nesting: a comment
//!   may hold anything.
//!
//! Keywords, identifiers (quoted or not), operators and parameter
//! references (`$1`) are kept: they are the shape.
//!
//! The guard is closed. When the text cannot be classified with
//! certainty the statement is not written at all, and the journal
//! says why: a constant or a comment that does not end, a plain
//! string that holds a backslash (its meaning depends on a setting of
//! the session this proxy does not follow), a text that is too long
//! or holds a NUL. There is no raw copy as a fallback, and no partial
//! one.

/// Largest statement that is masked. A longer one is omitted.
pub const MAX_SQL_BYTES: usize = 64 * 1024;

/// What replaces a constant.
pub const PLACEHOLDER: char = '?';

/// Why a statement is not written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Omitted {
    /// Longer than [`MAX_SQL_BYTES`].
    TooLong,
    /// Not UTF-8, or holds a NUL.
    Encoding,
    /// A string, a quoted identifier or a comment that does not end.
    Unterminated,
    /// A plain string with a backslash: whether it escapes the quote
    /// depends on `standard_conforming_strings`.
    Ambiguous,
}

impl Omitted {
    /// The reason written in the journal, `sql_omitted`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Omitted::TooLong => "too_long",
            Omitted::Encoding => "encoding",
            Omitted::Unterminated => "unterminated",
            Omitted::Ambiguous => "ambiguous",
        }
    }
}

fn is_ident(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// Mask the bytes of a statement as a client sent them.
pub fn mask_bytes(sql: &[u8]) -> Result<String, Omitted> {
    if sql.len() > MAX_SQL_BYTES {
        return Err(Omitted::TooLong);
    }
    mask(std::str::from_utf8(sql).map_err(|_| Omitted::Encoding)?)
}

/// Mask a statement. The result holds no constant and no comment of
/// the input.
pub fn mask(sql: &str) -> Result<String, Omitted> {
    if sql.len() > MAX_SQL_BYTES {
        return Err(Omitted::TooLong);
    }
    if sql.contains('\0') {
        return Err(Omitted::Encoding);
    }
    let chars: Vec<char> = sql.chars().collect();
    let mut out = String::with_capacity(sql.len());
    let mut i = 0;
    // True while the last thing copied is an identifier or a keyword:
    // a letter or an underscore, then letters, digits, underscores and
    // `$`. As in the engine's own lexer, a digit or a `$` continues an
    // identifier and nothing else: after a parameter, a number, an
    // operator or a string, a digit starts a number and a `$` starts
    // a parameter or a dollar-quoted string.
    let mut in_ident = false;

    while i < chars.len() {
        let c = chars[i];
        let next = chars.get(i + 1).copied();
        let continues_ident = in_ident;
        in_ident = false;
        match c {
            // Line comment.
            '-' if next == Some('-') => {
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
                out.push(' ');
            }
            // Block comment, nested.
            '/' if next == Some('*') => {
                let mut depth = 1usize;
                i += 2;
                while depth > 0 {
                    match (chars.get(i), chars.get(i + 1)) {
                        (Some('/'), Some('*')) => {
                            depth += 1;
                            i += 2;
                        }
                        (Some('*'), Some('/')) => {
                            depth -= 1;
                            i += 2;
                        }
                        (Some(_), _) => i += 1,
                        (None, _) => return Err(Omitted::Unterminated),
                    }
                }
                out.push(' ');
            }
            // A string constant. Its form is told by what precedes
            // the quote: `E` for escapes, `U&` for Unicode.
            '\'' => {
                let before: Vec<char> = out.chars().rev().take(3).collect();
                let starts_token =
                    |n: usize| before.get(n).is_none_or(|c| !is_ident(*c) && *c != '$');
                let escapes = matches!(before.first(), Some('e' | 'E')) && starts_token(1);
                let unicode = before.first() == Some(&'&')
                    && matches!(before.get(1), Some('u' | 'U'))
                    && starts_token(2);
                i += 1;
                loop {
                    match chars.get(i) {
                        None => return Err(Omitted::Unterminated),
                        Some('\'') if chars.get(i + 1) == Some(&'\'') => i += 2,
                        Some('\'') => {
                            i += 1;
                            break;
                        }
                        Some('\\') if escapes => {
                            // The escaped character, whatever it is.
                            if chars.get(i + 1).is_none() {
                                return Err(Omitted::Unterminated);
                            }
                            i += 2;
                        }
                        // In a Unicode string a backslash never
                        // escapes the quote.
                        Some('\\') if unicode => i += 1,
                        Some('\\') => return Err(Omitted::Ambiguous),
                        Some(_) => i += 1,
                    }
                }
                out.push('\'');
                out.push(PLACEHOLDER);
                out.push('\'');
            }
            // A quoted identifier: kept, it is the shape.
            '"' => {
                let start = i;
                i += 1;
                loop {
                    match chars.get(i) {
                        None => return Err(Omitted::Unterminated),
                        Some('"') if chars.get(i + 1) == Some(&'"') => i += 2,
                        Some('"') => {
                            i += 1;
                            break;
                        }
                        Some(_) => i += 1,
                    }
                }
                out.extend(&chars[start..i]);
            }
            // `$1` is a parameter; `$tag$` opens a dollar-quoted
            // string; a `$` inside an identifier is a letter of it.
            '$' if !continues_ident => {
                if next.is_some_and(|n| n.is_ascii_digit()) {
                    out.push('$');
                    i += 1;
                    while i < chars.len() && chars[i].is_ascii_digit() {
                        out.push(chars[i]);
                        i += 1;
                    }
                    continue;
                }
                // The tag: identifier characters up to the next `$`.
                let mut end = i + 1;
                while end < chars.len() && is_ident(chars[end]) {
                    end += 1;
                }
                if chars.get(end) != Some(&'$') {
                    // Not a dollar quote: a lone `$`.
                    out.push('$');
                    i += 1;
                    continue;
                }
                let tag: Vec<char> = chars[i..=end].to_vec();
                let mut at = end + 1;
                let closed = loop {
                    if at + tag.len() > chars.len() {
                        break false;
                    }
                    if chars[at..at + tag.len()] == tag[..] {
                        break true;
                    }
                    at += 1;
                };
                if !closed {
                    return Err(Omitted::Unterminated);
                }
                i = at + tag.len();
                // Written as any other string: a `$` in the output
                // would read as the start of another one.
                out.push('\'');
                out.push(PLACEHOLDER);
                out.push('\'');
            }
            // A numeric constant: a digit that does not continue an
            // identifier. Everything up to its end goes with it.
            _ if c.is_ascii_digit() && !continues_ident => {
                while i < chars.len() && (is_ident(chars[i]) || chars[i] == '.') {
                    // The sign of an exponent.
                    if matches!(chars[i], 'e' | 'E')
                        && matches!(chars.get(i + 1), Some('+' | '-'))
                        && chars.get(i + 2).is_some_and(char::is_ascii_digit)
                    {
                        i += 2;
                    }
                    i += 1;
                }
                out.push(PLACEHOLDER);
            }
            // `.5`: a number that starts with its point.
            '.' if next.is_some_and(|n| n.is_ascii_digit()) && !continues_ident => {
                i += 1;
                while i < chars.len() && (is_ident(chars[i]) || chars[i] == '.') {
                    i += 1;
                }
                out.push(PLACEHOLDER);
            }
            _ => {
                in_ident = if continues_ident {
                    is_ident(c) || c == '$'
                } else {
                    c.is_alphabetic() || c == '_'
                };
                out.push(c);
                i += 1;
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn constants_are_replaced_and_the_shape_is_kept() {
        let cases = [
            (
                "SELECT * FROM users WHERE email = 'ada@contoso.com' AND age > 41",
                "SELECT * FROM users WHERE email = '?' AND age > ?",
            ),
            (
                "INSERT INTO t (a, b) VALUES (1, 'it''s'), (2.5e-3, 'x')",
                "INSERT INTO t (a, b) VALUES (?, '?'), (?, '?')",
            ),
            (
                "ALTER ROLE app PASSWORD 'hunter2'",
                "ALTER ROLE app PASSWORD '?'",
            ),
            (
                "SELECT $1::int + $2 FROM t1 WHERE col2 = $10",
                "SELECT $1::int + $2 FROM t1 WHERE col2 = $10",
            ),
            (
                "SELECT \"Weird \"\" col\", x1 FROM \"T 2\"",
                "SELECT \"Weird \"\" col\", x1 FROM \"T 2\"",
            ),
            ("SELECT E'a\\'b', e'\\\\', 3", "SELECT E'?', e'?', ?"),
            (
                "SELECT U&'d\\0061t\\+000061', B'1010', X'1F'",
                "SELECT U&'?', B'?', X'?'",
            ),
            ("SELECT 0x1F, 1_000, .5, 7., 1e10", "SELECT ?, ?, ?, ?, ?"),
            ("SELECT a.b, t.c1 FROM s.t", "SELECT a.b, t.c1 FROM s.t"),
            ("SELECT foo$bar, a$1 FROM t", "SELECT foo$bar, a$1 FROM t"),
            (
                "SELECT 1 -- the password is hunter2\n, 2",
                "SELECT ?  \n, ?",
            ),
            ("SELECT /* a /* nested */ secret */ 1", "SELECT   ?"),
            ("DO $$ BEGIN RAISE NOTICE 'secret'; END $$", "DO '?'"),
            (
                "SELECT $fn$ it's $$ here $fn$, $_x1$y$_x1$",
                "SELECT '?', '?'",
            ),
            ("SELECT 'a' 'b'\n'c'", "SELECT '?' '?'\n'?'"),
            ("", ""),
        ];
        for (sql, expected) in cases {
            assert_eq!(mask(sql).as_deref(), Ok(expected), "{sql}");
        }
    }

    #[test]
    fn what_cannot_be_classified_is_omitted_whole() {
        let cases = [
            ("SELECT 'never ends", Omitted::Unterminated),
            ("SELECT \"never ends", Omitted::Unterminated),
            ("SELECT 1 /* never ends", Omitted::Unterminated),
            ("SELECT 1 /* a /* b */ still open", Omitted::Unterminated),
            ("SELECT $tag$ never ends $tug$", Omitted::Unterminated),
            ("SELECT $$ never ends", Omitted::Unterminated),
            ("SELECT E'ends on a backslash\\", Omitted::Unterminated),
            // With standard_conforming_strings off this quote would be
            // escaped and the rest of the text would be the string.
            ("SELECT 'a\\' OR secret = 'b'", Omitted::Ambiguous),
            ("SELECT 'C:\\dir'", Omitted::Ambiguous),
            ("SELECT 'a\0b'", Omitted::Encoding),
        ];
        for (sql, expected) in cases {
            assert_eq!(mask(sql), Err(expected), "{sql}");
        }
        let long = format!("SELECT '{}'", "x".repeat(MAX_SQL_BYTES));
        assert_eq!(mask(&long), Err(Omitted::TooLong));
        assert_eq!(mask_bytes(long.as_bytes()), Err(Omitted::TooLong));
        assert_eq!(mask_bytes(b"SELECT '\xff'"), Err(Omitted::Encoding));
        assert_eq!(mask_bytes(b"SELECT 1").as_deref(), Ok("SELECT ?"));
        for reason in [
            Omitted::TooLong,
            Omitted::Encoding,
            Omitted::Unterminated,
            Omitted::Ambiguous,
        ] {
            assert!(!reason.as_str().is_empty());
        }
    }

    /// The prefix of a string is told from an identifier that merely
    /// ends with the same letter.
    #[test]
    fn attack_escape_prefix_is_not_confused_with_an_identifier() {
        // `name'...'` is not an escape string: the backslash is
        // ambiguous, not an escape.
        assert_eq!(mask("SELECT name'a\\'b'"), Err(Omitted::Ambiguous));
        assert_eq!(
            mask("SELECT e'a\\'b' , 1").as_deref(),
            Ok("SELECT e'?' , ?")
        );
        assert_eq!(mask("SELECT(E'a\\'b')").as_deref(), Ok("SELECT(E'?')"));
        // `xu&'..'` is an operator after an identifier, then a plain
        // string.
        assert_eq!(mask("SELECT xu&'a\\b'"), Err(Omitted::Ambiguous));
    }

    /// A `$` continues an identifier and nothing else. After a
    /// parameter or a number it opens a dollar-quoted string, whose
    /// body must not be written.
    #[test]
    fn attack_dollar_string_after_a_parameter_or_a_number_is_masked() {
        assert_eq!(mask("$1$$hunter2$$").as_deref(), Ok("$1'?'"));
        assert_eq!(
            mask("SELECT $2$q$hunter2$q$").as_deref(),
            Ok("SELECT $2'?'")
        );
        assert_eq!(mask("SELECT 1$$hunter2$$").as_deref(), Ok("SELECT ?'?'"));
        assert_eq!(
            mask("SELECT 'a'$$hunter2$$").as_deref(),
            Ok("SELECT '?''?'")
        );
        assert_eq!(
            mask("SELECT \"c\"$$hunter2$$").as_deref(),
            Ok("SELECT \"c\"'?'")
        );
        assert_eq!(mask("SELECT ($$hunter2$$)").as_deref(), Ok("SELECT ('?')"));
        // Inside an identifier a `$` is a letter of it, as the engine
        // reads it.
        assert_eq!(
            mask("SELECT foo$$bar FROM t$1").as_deref(),
            Ok("SELECT foo$$bar FROM t$1")
        );
        assert_eq!(
            mask("SELECT _a1$x$, b2").as_deref(),
            Ok("SELECT _a1$x$, b2")
        );
    }

    /// A marker that never appears outside constants and comments.
    const SECRET: &str = "S3CR3T";

    /// A piece of a statement: either shape, or something that holds
    /// the secret where data may be.
    fn piece() -> impl Strategy<Value = String> {
        prop_oneof![
            Just("SELECT ".to_string()),
            Just(" FROM t1 ".to_string()),
            Just(" WHERE a = ".to_string()),
            Just(", ".to_string()),
            Just("$1".to_string()),
            Just("\"Col x\"".to_string()),
            Just("(".to_string()),
            Just(")".to_string()),
            Just(format!("'{SECRET}'")),
            Just(format!("'it''s {SECRET}'")),
            Just(format!("E'\\'{SECRET}\\\\'")),
            Just(format!("U&'{SECRET}\\0041'")),
            Just(format!("$${SECRET}$$")),
            Just(format!("$q${SECRET} $$ ' $q$")),
            Just(format!(" -- {SECRET}\n")),
            Just(format!("/* {SECRET} /* ' */ */")),
            Just(" 4242 ".to_string()),
        ]
    }

    proptest! {
        /// Whatever the arrangement: the secret is not in the output.
        #[test]
        fn prop_nothing_of_a_constant_or_a_comment_is_written(
            pieces in proptest::collection::vec(piece(), 0..24),
        ) {
            let sql: String = pieces.concat();
            if let Ok(masked) = mask(&sql) {
                prop_assert!(!masked.contains(SECRET), "{sql} -> {masked}");
                prop_assert!(!masked.contains("4242"), "{sql} -> {masked}");
                // What is written can be masked again: it holds no
                // construction that would be refused.
                prop_assert!(mask(&masked).is_ok(), "{masked}");
            }
        }

        /// Any text: no panic, and an output never longer than the
        /// input plus what the placeholders add.
        #[test]
        fn prop_any_text_is_masked_or_omitted_without_panic(sql in ".{0,300}") {
            if let Ok(masked) = mask(&sql) {
                prop_assert!(masked.len() <= sql.len() * 3 + 3);
            }
        }

        /// A text cut anywhere inside a constant is omitted, never
        /// written with a part of the constant.
        #[test]
        fn prop_truncated_statement_never_leaks_the_constant(cut in 0usize..60) {
            let sql = format!("SELECT * FROM t WHERE a = '{SECRET}{SECRET}' AND b = $x${SECRET}$x$");
            let cut = cut.min(sql.len());
            if let Ok(masked) = mask(&sql[..cut]) {
                prop_assert!(!masked.contains("S3C"), "{} -> {}", &sql[..cut], masked);
            }
        }
    }
}
