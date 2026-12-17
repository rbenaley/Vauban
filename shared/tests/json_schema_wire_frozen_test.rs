//! `shared::json_schema` texts an agent and an administrator read, frozen.
//!
//! An unverifiable schema's reason is shown on the asset page and reaches
//! the agent in `data.message` of a `-32602 unsupported_schema` refusal as
//! `Vauban cannot check this tool's input schema: <reason>`; a refused
//! argument's text is its `data.reason`. Each is asserted as the literal.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use serde_json::{Map, Value, json};
use shared::json_schema::{MAX_SCHEMA_BYTES, compile};

fn reason(schema: Value) -> String {
    compile(&schema).unwrap_err().0
}

fn pattern(p: &str) -> String {
    reason(json!({"pattern": p}))
}

#[test]
fn pattern_refusals_are_frozen() {
    for (p, want) in [
        ("\\b{start}a", "its pattern uses \\b{…}, Rust-only syntax"),
        ("\\B{end}a", "its pattern uses \\B{…}, Rust-only syntax"),
        ("\\Aab", "its pattern uses \\A, Rust-only syntax"),
        ("ab\\z", "its pattern uses \\z, Rust-only syntax"),
        ("ab\\Z", "its pattern uses \\Z, Rust-only syntax"),
        ("\\<a", "its pattern uses \\<, Rust-only syntax"),
        ("a\\>", "its pattern uses \\>, Rust-only syntax"),
        ("\\x{41}", "its pattern uses \\x{…}, Rust-only syntax"),
        ("a\\a", "its pattern uses \\a, Rust-only syntax"),
        ("\\U00000041", "its pattern uses \\U, Rust-only syntax"),
        ("\\U{41}", "its pattern uses \\U, Rust-only syntax"),
        (
            "[\\a]",
            "its pattern uses \\a inside a class, Rust-only syntax",
        ),
        (
            "[x\\U00000041]",
            "its pattern uses \\U inside a class, Rust-only syntax",
        ),
        ("(?P<n>a)", "its pattern uses (?P…), Rust-only syntax"),
        (
            "(?i)abc",
            "its pattern uses inline flags (?…), Rust-only syntax",
        ),
        (
            "[a&&b]",
            "its pattern uses && inside a character class, Rust-only syntax",
        ),
        (
            "[a--b]",
            "its pattern uses -- inside a character class, Rust-only syntax",
        ),
        (
            "[a~~b]",
            "its pattern uses ~~ inside a character class, Rust-only syntax",
        ),
        (
            "[\\A]",
            "its pattern uses \\A inside a class, Rust-only syntax",
        ),
        (
            "[\\B]",
            "its pattern uses \\B inside a class, Rust-only syntax",
        ),
        ("[\\x{41}]", "its pattern uses \\x{…}, Rust-only syntax"),
        (
            "[\\D]",
            "its pattern uses \\D inside a character class, which Vauban does not check",
        ),
        (
            "[\\W]",
            "its pattern uses \\W inside a character class, which Vauban does not check",
        ),
        (
            "[\\S]",
            "its pattern uses \\S inside a character class, which Vauban does not check",
        ),
        (
            "^[\\w-~]+$",
            "its pattern uses - next to \\w inside a character class, which Vauban does not check",
        ),
        (
            "^[.-\\d]+$",
            "its pattern uses - next to \\d inside a character class, which Vauban does not check",
        ),
        (
            "^[\\s-~]+$",
            "its pattern uses - next to \\s inside a character class, which Vauban does not check",
        ),
        (
            "^[a-\\p{L}]+$",
            "its pattern uses - next to \\p inside a character class, which Vauban does not check",
        ),
        ("a{257}", "its pattern repeats more than 256 times"),
        ("a{1,257}", "its pattern repeats more than 256 times"),
        (
            "\\p{L}{40}",
            "its pattern is too complex to check (weight 2564, at most 2048)",
        ),
        (
            "(a)\\1",
            "its pattern uses a pattern Vauban's safe matcher does not accept",
        ),
    ] {
        assert_eq!(pattern(p), want, "{p}");
    }
    assert_eq!(
        reason(json!({"patternProperties": {"\\Ax": true}})),
        "its patternProperties uses \\A, Rust-only syntax"
    );
    assert_eq!(
        pattern(&"a".repeat(1025)),
        "its pattern is longer than 1024 bytes"
    );
}

#[test]
fn pattern_budget_refusals_are_frozen() {
    let heavy: Map<String, Value> = (0..16)
        .map(|i| {
            (
                format!("p{i}"),
                json!({"pattern": format!("{i}[ab]{{256}}(?:x{{2}}){{3}}[ab]{{256}}c")}),
            )
        })
        .collect();
    assert_eq!(
        reason(json!({"properties": heavy})),
        "its patterns are too complex together (weight over 8192)"
    );
    let many: Map<String, Value> = (0..33)
        .map(|i| (format!("p{i}"), json!({"pattern": format!("^{i}$")})))
        .collect();
    assert_eq!(
        reason(json!({"properties": many})),
        "it has more than 32 patterns"
    );
    let long: Map<String, Value> = (0..17)
        .map(|i| {
            let p = format!("{i:04}{}", "\\b".repeat(510));
            (format!("p{i}"), json!({"pattern": p}))
        })
        .collect();
    assert_eq!(
        reason(json!({"properties": long})),
        "its patterns add up to more than 16 KiB"
    );
}

#[test]
fn schema_refusals_are_frozen() {
    let mut deep = json!({});
    for _ in 0..66 {
        deep = json!({"not": deep});
    }
    for (schema, want) in [
        (
            json!({"description": "x".repeat(MAX_SCHEMA_BYTES)}),
            "it is larger than 64 KiB",
        ),
        (deep, "it nests deeper than 64 levels"),
        (
            json!({"unevaluatedProperties": false}),
            "it uses unevaluatedProperties, which Vauban does not check",
        ),
        (
            json!({"nullable": true}),
            "it uses the unknown keyword nullable",
        ),
        (
            json!({"properties": {"a": {"$id": "x"}}}),
            "it uses $id inside the schema, which Vauban does not check",
        ),
        (
            json!({"$ref": "https://example.com/s.json"}),
            "a $ref points outside the schema or to an anchor (https://example.com/s.json)",
        ),
        (
            json!({"$ref": "#/$defs/missing"}),
            "a $ref points to #/$defs/missing, which does not exist",
        ),
        (
            json!({"$schema": "http://json-schema.org/draft-04/schema#"}),
            "its $schema http://json-schema.org/draft-04/schema# is not a dialect Vauban checks (2020-12, draft-07)",
        ),
        (
            json!({"properties": {"a": 3}}),
            "a schema is neither an object nor a boolean",
        ),
        (json!({"minimum": "1"}), "its minimum is not a number"),
    ] {
        assert_eq!(reason(schema.clone()), want, "{schema}");
    }
}

/// What a refused argument says (`data.reason`), and the budget refusal.
#[test]
fn argument_refusals_are_frozen() {
    let why = |s: Value, v: Value| compile(&s).unwrap().validate(&v).unwrap_err().0;
    assert_eq!(
        why(
            json!({"properties": {"n": {"maximum": 3}}}),
            json!({"n": 4})
        ),
        "number is above maximum (at /n)"
    );
    assert_eq!(
        why(json!({"required": ["path"]}), json!({})),
        "missing required argument: path"
    );
    assert_eq!(
        why(json!({"additionalProperties": false}), json!({"x": 1})),
        "unexpected argument: x"
    );
    assert_eq!(
        why(json!({"type": ["string", "null"]}), json!(1)),
        "expected string or null"
    );
    assert_eq!(
        why(json!({"dependentRequired": {"a": ["b"]}}), json!({"a": 1})),
        "a needs argument b"
    );
    assert_eq!(
        why(json!({"propertyNames": {"maxLength": 1}}), json!({"ab": 1})),
        "argument name is not allowed (at /ab)"
    );
    assert_eq!(
        why(
            json!({"$defs": {"a": {"$ref": "#/$defs/a"}}, "$ref": "#/$defs/a"}),
            json!(1)
        ),
        "the arguments take more work to check than Vauban allows"
    );
}
