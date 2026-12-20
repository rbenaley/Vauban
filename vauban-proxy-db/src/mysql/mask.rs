//! What of a MySQL or MariaDB statement may be written in a journal.
//!
//! Same rule as for PostgreSQL ([`crate::postgres::mask`]): the
//! journal keeps the shape of a statement, not its data. This module
//! replaces what carries data in the dialect of MySQL and MariaDB:
//!
//! - string constants, in single and in double quotes, with their
//!   introducers (`N'...'`, `_utf8mb4'...'`, `X'...'`, `B'...'`);
//! - numeric constants, hexadecimal and bit values included;
//! - comments: `-- ` to the end of the line, `#` to the end of the
//!   line, `/* ... */`. A versioned comment (`/*!50000 ... */`) is
//!   code the server runs: it is removed with the others, which loses
//!   shape and never writes data.
//!
//! Identifiers in backticks, keywords, operators, placeholders (`?`)
//! and variables (`@name`, `@@name`) are kept.
//!
//! Two settings of a session change how a statement reads, and the
//! proxy does not follow them. The guard is closed on both:
//!
//! - `ANSI_QUOTES` makes `"..."` an identifier. It is masked as a
//!   string in either case: an identifier is lost, no data is kept;
//! - `NO_BACKSLASH_ESCAPES` makes a backslash an ordinary character.
//!   That changes where a string ends only when an odd number of
//!   backslashes stands right before its closing quote. A statement
//!   with such a string is omitted whole; every other backslash is
//!   harmless and the statement is masked.
//!
//! A constant or a comment that does not end, a text too long or with
//! a NUL: the statement is not written, and the journal says why.

use crate::postgres::mask::{MAX_SQL_BYTES, Omitted, PLACEHOLDER};

fn is_ident(c: char) -> bool {
    c.is_alphanumeric() || c == '_' || c == '$'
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
    // True while the last thing copied is an identifier, a keyword or
    // a variable name: a digit then continues it.
    let mut in_ident = false;

    while i < chars.len() {
        let c = chars[i];
        let next = chars.get(i + 1).copied();
        let continues_ident = in_ident;
        in_ident = false;
        match c {
            // `-- ` comment: the two dashes must be followed by a
            // blank, a control character or the end. Otherwise they
            // are two minus signs.
            '-' if next == Some('-')
                && chars
                    .get(i + 2)
                    .is_none_or(|c| c.is_whitespace() || c.is_control()) =>
            {
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
                out.push(' ');
            }
            '#' => {
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
                out.push(' ');
            }
            // Block comment. Not nested in this dialect.
            '/' if next == Some('*') => {
                i += 2;
                loop {
                    match (chars.get(i), chars.get(i + 1)) {
                        (Some('*'), Some('/')) => {
                            i += 2;
                            break;
                        }
                        (Some(_), _) => i += 1,
                        (None, _) => return Err(Omitted::Unterminated),
                    }
                }
                out.push(' ');
            }
            // A string constant, in either quote.
            '\'' | '"' => {
                let quote = c;
                i += 1;
                // Backslashes right before the position, in a row.
                let mut backslashes = 0usize;
                loop {
                    match chars.get(i) {
                        None => return Err(Omitted::Unterminated),
                        Some(&q) if q == quote => {
                            if backslashes % 2 == 1 {
                                // Escaped by default, the end of the
                                // string under NO_BACKSLASH_ESCAPES.
                                return Err(Omitted::Ambiguous);
                            }
                            if chars.get(i + 1) == Some(&quote) {
                                // A doubled quote, in either mode.
                                i += 2;
                                backslashes = 0;
                                continue;
                            }
                            i += 1;
                            break;
                        }
                        Some('\\') => {
                            backslashes += 1;
                            i += 1;
                        }
                        Some(_) => {
                            backslashes = 0;
                            i += 1;
                        }
                    }
                }
                out.push(quote);
                out.push(PLACEHOLDER);
                out.push(quote);
            }
            // An identifier in backticks: kept, it is the shape.
            '`' => {
                let start = i;
                i += 1;
                loop {
                    match chars.get(i) {
                        None => return Err(Omitted::Unterminated),
                        Some('`') if chars.get(i + 1) == Some(&'`') => i += 2,
                        Some('`') => {
                            i += 1;
                            break;
                        }
                        Some(_) => i += 1,
                    }
                }
                out.extend(&chars[start..i]);
            }
            // A numeric constant: a digit that does not continue an
            // identifier. Everything up to its end goes with it.
            _ if c.is_ascii_digit() && !continues_ident => {
                while i < chars.len() && (is_ident(chars[i]) || chars[i] == '.') {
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
            '.' if next.is_some_and(|n| n.is_ascii_digit()) && !continues_ident => {
                i += 1;
                while i < chars.len() && (is_ident(chars[i]) || chars[i] == '.') {
                    i += 1;
                }
                out.push(PLACEHOLDER);
            }
            _ => {
                in_ident = if continues_ident {
                    is_ident(c)
                } else {
                    c.is_alphabetic() || matches!(c, '_' | '$' | '@')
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
                "SELECT * FROM `users` WHERE email = 'ada@contoso.com' AND age > 41",
                "SELECT * FROM `users` WHERE email = '?' AND age > ?",
            ),
            (
                "INSERT INTO t (a, b) VALUES (1, \"it's\"), (2.5e-3, 'say \"hi\"')",
                "INSERT INTO t (a, b) VALUES (?, \"?\"), (?, '?')",
            ),
            (
                "ALTER USER app IDENTIFIED BY 'hunter2'",
                "ALTER USER app IDENTIFIED BY '?'",
            ),
            (
                "SELECT ?, @v, @@version, t1.c2 FROM t1",
                "SELECT ?, @v, @@version, t1.c2 FROM t1",
            ),
            (
                "SELECT `weird `` name`, x1 FROM `T 2`",
                "SELECT `weird `` name`, x1 FROM `T 2`",
            ),
            (
                "SELECT 'it''s', 'a\\\\', 'tab\\there'",
                "SELECT '?', '?', '?'",
            ),
            (
                "SELECT N'x', _utf8mb4'y', X'4D', b'101', 0x4D, 0b11",
                "SELECT N'?', _utf8mb4'?', X'?', b'?', ?, ?",
            ),
            (
                "SELECT 1 -- the password is hunter2\n, 2",
                "SELECT ?  \n, ?",
            ),
            ("SELECT 1 # the password is hunter2\n, 2", "SELECT ?  \n, ?"),
            (
                "SELECT /* secret */ 1 /*!50000 , 'versioned' */",
                "SELECT   ?  ",
            ),
            (
                "SELECT /*+ MAX_EXECUTION_TIME(1000) */ a FROM t",
                "SELECT   a FROM t",
            ),
            // Two minus signs that are not a comment.
            ("SELECT 5--3", "SELECT ?--?"),
            ("SELECT a--b FROM t", "SELECT a--b FROM t"),
            ("SET @a := 3, @b$1 = 'x'", "SET @a := ?, @b$1 = '?'"),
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
            ("SELECT `never ends", Omitted::Unterminated),
            ("SELECT 1 /* never ends", Omitted::Unterminated),
            // An odd run of backslashes before the closing quote: the
            // end of the string depends on NO_BACKSLASH_ESCAPES.
            ("SELECT 'a\\' OR secret = 'b'", Omitted::Ambiguous),
            ("SELECT \"a\\\" OR secret = \"b\"", Omitted::Ambiguous),
            ("SELECT 'a\\\\\\'", Omitted::Ambiguous),
            ("SELECT 'a\0b'", Omitted::Encoding),
        ];
        for (sql, expected) in cases {
            assert_eq!(mask(sql), Err(expected), "{sql}");
        }
        let long = format!("SELECT '{}'", "x".repeat(MAX_SQL_BYTES));
        assert_eq!(mask(&long), Err(Omitted::TooLong));
        assert_eq!(mask_bytes(b"SELECT '\xff'"), Err(Omitted::Encoding));
        assert_eq!(mask_bytes(b"SELECT 1").as_deref(), Ok("SELECT ?"));
    }

    /// The two readings of a backslash end the string at the same
    /// place unless an odd run stands before the closing quote: only
    /// then is the statement omitted.
    #[test]
    fn attack_backslash_is_refused_only_where_it_decides_the_end() {
        // Harmless: masked.
        for sql in [
            "SELECT 'C:\\\\dir'",
            "SELECT 'a\\nb'",
            "SELECT 'a\\\\'",
            "SELECT 'a\\\"b'",
            "SELECT \"a\\'b\"",
            "SELECT '\\\\\\\\'",
        ] {
            let masked = mask(sql).unwrap_or_else(|e| panic!("{sql}: {e:?}"));
            assert!(
                !masked.contains("dir") && !masked.contains('a'),
                "{sql} -> {masked}"
            );
        }
        // Decisive: under NO_BACKSLASH_ESCAPES the string would end
        // at the first quote and `hunter2` would be code.
        assert_eq!(mask("SELECT 'x\\', 'hunter2'"), Err(Omitted::Ambiguous));
    }

    const SECRET: &str = "S3CR3T";

    fn piece() -> impl Strategy<Value = String> {
        prop_oneof![
            Just("SELECT ".to_string()),
            Just(" FROM `t 1` ".to_string()),
            Just(" WHERE a = ".to_string()),
            Just(", ".to_string()),
            Just("?".to_string()),
            Just("@v".to_string()),
            Just("(".to_string()),
            Just(")".to_string()),
            Just(" - ".to_string()),
            Just(format!("'{SECRET}'")),
            Just(format!("\"{SECRET}\"")),
            Just(format!("'it''s {SECRET}'")),
            Just(format!("'{SECRET}\\\\'")),
            Just(format!("\"say \"\"{SECRET}\"\"\"")),
            Just(format!("_utf8mb4'{SECRET}'")),
            Just(format!(" -- {SECRET}\n")),
            Just(format!(" # {SECRET}\n")),
            Just(format!("/* {SECRET} ' \" */")),
            Just(format!("/*!50000 '{SECRET}' */")),
            Just(" 4242 ".to_string()),
        ]
    }

    proptest! {
        #[test]
        fn prop_nothing_of_a_constant_or_a_comment_is_written(
            pieces in proptest::collection::vec(piece(), 0..24),
        ) {
            let sql: String = pieces.concat();
            if let Ok(masked) = mask(&sql) {
                prop_assert!(!masked.contains(SECRET), "{sql} -> {masked}");
                prop_assert!(!masked.contains("4242"), "{sql} -> {masked}");
                prop_assert!(mask(&masked).is_ok(), "{masked}");
            }
        }

        #[test]
        fn prop_any_text_is_masked_or_omitted_without_panic(sql in ".{0,300}") {
            if let Ok(masked) = mask(&sql) {
                prop_assert!(masked.len() <= sql.len() * 3 + 3);
            }
        }

        #[test]
        fn prop_truncated_statement_never_leaks_the_constant(cut in 0usize..70) {
            let sql = format!("SELECT * FROM t WHERE a = '{SECRET}{SECRET}' AND b = \"{SECRET}\" # {SECRET}");
            let cut = cut.min(sql.len());
            if let Ok(masked) = mask(&sql[..cut]) {
                prop_assert!(!masked.contains("S3C"), "{} -> {}", &sql[..cut], masked);
            }
        }
    }
}
