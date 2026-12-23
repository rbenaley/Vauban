//! `shared::json_schema` laws: verify or refuse, never ignore, never hang.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use proptest::prelude::*;
use serde_json::{Map, Value, json};
use shared::json_schema::{ANNOTATIONS, CHECKED_2020_12, UNVERIFIABLE, compile};

fn leaf() -> impl Strategy<Value = Value> {
    prop_oneof![
        any::<i64>().prop_map(Value::from),
        (-1e6f64..1e6).prop_map(Value::from),
        any::<bool>().prop_map(Value::from),
        "[a-z]{0,8}".prop_map(Value::from),
        Just(Value::Null),
    ]
}

fn any_json() -> impl Strategy<Value = Value> {
    leaf().prop_recursive(4, 40, 4, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..4).prop_map(Value::Array),
            prop::collection::btree_map("[a-z]{1,4}", inner, 0..4)
                .prop_map(|m| Value::Object(m.into_iter().collect::<Map<_, _>>())),
        ]
    })
}

/// Any key a schema might carry: checked, annotation, refused, unknown.
fn any_keyword() -> impl Strategy<Value = String> {
    prop_oneof![
        prop::sample::select(CHECKED_2020_12).prop_map(str::to_string),
        prop::sample::select(ANNOTATIONS).prop_map(str::to_string),
        prop::sample::select(UNVERIFIABLE).prop_map(str::to_string),
        "[a-z]{1,8}",
    ]
}

/// Random schema-shaped objects: keywords with random values.
fn random_schema() -> impl Strategy<Value = Value> {
    let flat = prop::collection::btree_map(any_keyword(), any_json(), 0..5)
        .prop_map(|m| Value::Object(m.into_iter().collect()));
    flat.prop_recursive(3, 24, 3, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 1..3).prop_map(|l| json!({"anyOf": l})),
            prop::collection::btree_map("[a-z]{1,3}", inner.clone(), 0..3)
                .prop_map(|m| json!({"properties": Value::Object(m.into_iter().collect())})),
            inner.clone().prop_map(|s| json!({"items": s})),
            inner.prop_map(|s| json!({"not": s})),
        ]
    })
}

/// A typed value and a schema it satisfies.
fn typed_pair() -> impl Strategy<Value = (Value, Value)> {
    prop_oneof![
        (0i64..100).prop_map(|n| (
            json!({"type": "integer", "minimum": 0, "maximum": 100}),
            json!(n)
        )),
        "[a-z]{1,10}".prop_map(|s| (
            json!({"type": "string", "minLength": 1, "maxLength": 10, "pattern": "^[a-z]+$"}),
            json!(s)
        )),
        any::<bool>().prop_map(|b| (json!({"type": "boolean"}), json!(b))),
        Just((json!({"type": "null"}), Value::Null)),
    ]
}

proptest! {
    /// Any schema either compiles or is refused with a reason; a compiled
    /// one answers any value without panicking.
    #[test]
    fn any_schema_is_checked_or_refused(schema in random_schema(), value in any_json()) {
        match compile(&schema) {
            Ok(c) => { let _ = c.validate(&value); }
            Err(why) => prop_assert!(!why.0.is_empty()),
        }
    }

    /// A schema using a refused or unknown keyword never compiles: nothing
    /// is ignored.
    #[test]
    fn a_keyword_not_checked_is_never_ignored(
        k in prop_oneof![prop::sample::select(UNVERIFIABLE).prop_map(str::to_string), "[a-z]{3,8}_zz"],
        v in any_json(),
        depth in 0usize..4,
    ) {
        let mut s = json!({ k.clone(): v });
        for _ in 0..depth {
            s = json!({"properties": {"a": s}});
        }
        let why = compile(&s).unwrap_err().0;
        prop_assert!(why.contains(&k), "{why}");
    }

    /// Arguments built to fit their schema pass; one wrong type fails.
    #[test]
    fn fitting_arguments_pass_and_a_wrong_type_fails(
        pairs in prop::collection::btree_map("[a-z]{1,6}", typed_pair(), 1..6),
    ) {
        let props: Map<String, Value> = pairs.iter().map(|(k, (s, _))| (k.clone(), s.clone())).collect();
        let args: Map<String, Value> = pairs.iter().map(|(k, (_, v))| (k.clone(), v.clone())).collect();
        let required: Vec<&String> = pairs.keys().collect();
        let schema = json!({"type": "object", "properties": props, "required": required,
                            "additionalProperties": false});
        let c = compile(&schema).unwrap();
        prop_assert!(c.validate(&Value::Object(args.clone())).is_ok());
        let (k, _) = pairs.iter().next().unwrap();
        let mut bad = args;
        bad.insert(k.clone(), json!([1, 2]));
        prop_assert!(c.validate(&Value::Object(bad)).is_err());
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 48, failure_persistence: None, ..ProptestConfig::default() })]

    /// A schema with any number of patterns of any length compiles only
    /// within the pattern budget, quickly; past it, it is refused.
    #[test]
    fn patterns_compile_only_within_their_budget(
        patterns in prop::collection::vec("[a-z]{1,4}(\\{[0-9]{1,3}\\})?[a-z]{0,600}", 0..64),
    ) {
        use shared::json_schema::{MAX_PATTERN_BYTES, MAX_PATTERNS, MAX_TOTAL_PATTERN_BYTES};
        let props: Map<String, Value> = patterns
            .iter()
            .enumerate()
            .map(|(i, p)| (format!("p{i}"), json!({"type": "string", "pattern": p})))
            .collect();
        let schema = json!({"type": "object", "properties": props});
        let started = std::time::Instant::now();
        let got = compile(&schema);
        prop_assert!(started.elapsed() < std::time::Duration::from_secs(5));
        let mut distinct: Vec<&String> = patterns.iter().collect();
        distinct.sort();
        distinct.dedup();
        let bytes: usize = distinct.iter().map(|p| p.len()).sum();
        let within = distinct.len() <= MAX_PATTERNS
            && bytes <= MAX_TOTAL_PATTERN_BYTES
            && distinct.iter().all(|p| p.len() <= MAX_PATTERN_BYTES);
        if within {
            // Within the byte budget a pattern may still be refused for its
            // counts or its weight (CPU bounds), or by the matcher.
            prop_assert!(got.is_ok() || got.as_ref().err().is_some_and(|e| {
                ["safe matcher", "repeats more than", "too complex"]
                    .iter()
                    .any(|why| e.0.contains(why))
            }), "{got:?}");
        } else {
            prop_assert!(got.is_err());
        }
    }
}

/// Any i64 or u64, as JSON.
fn big_int() -> impl Strategy<Value = (i128, Value)> {
    prop_oneof![
        any::<i64>().prop_map(|i| (i128::from(i), json!(i))),
        any::<u64>().prop_map(|u| (i128::from(u), json!(u))),
        (-(1i64 << 54)..(1i64 << 54)).prop_map(|i| (i128::from(i), json!(i))),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, failure_persistence: None, ..ProptestConfig::default() })]

    /// Bounds on integers agree with exact integer arithmetic, past 2^53.
    #[test]
    fn integer_bounds_agree_with_exact_arithmetic(
        (x, xv) in big_int(),
        (b, bv) in big_int(),
        near in -2i128..=2,
    ) {
        // Bounds right next to the value too, where floats would blur.
        let as_json = |n: i128| {
            i64::try_from(n)
                .map(|i| json!(i))
                .or_else(|_| u64::try_from(n).map(|u| json!(u)))
                .ok()
        };
        let next = as_json(x + near).map(|v| (x + near, v));
        for (b, bv) in std::iter::once((b, bv)).chain(next) {
            let check = |kw: &str| compile(&json!({ kw: bv.clone() })).unwrap().validate(&xv).is_ok();
            prop_assert_eq!(check("maximum"), x <= b);
            prop_assert_eq!(check("exclusiveMaximum"), x < b);
            prop_assert_eq!(check("minimum"), x >= b);
            prop_assert_eq!(check("exclusiveMinimum"), x > b);
        }
    }

    /// `multipleOf` on integers agrees with exact integer arithmetic, and
    /// an integer plus a half is never a multiple of an integer.
    #[test]
    fn integer_multiples_agree_with_exact_arithmetic(
        (x, xv) in big_int(),
        m in 1u64..1_000_000,
    ) {
        let s = compile(&json!({"multipleOf": m})).unwrap();
        prop_assert_eq!(s.validate(&xv).is_ok(), x % i128::from(m) == 0);
        let half = json!((x as f64) + 0.5);
        if (x as f64).abs() < 1e15 {
            prop_assert!(s.validate(&half).is_err());
        }
    }
}

/// One token of a pattern matching exactly one character, with its
/// ECMA-262 meaning as a reference predicate.
fn class_token() -> impl Strategy<Value = (String, fn(char) -> bool)> {
    prop_oneof![
        Just(("a".to_string(), (|c| c == 'a') as fn(char) -> bool)),
        Just(("[]".to_string(), (|_| false) as fn(char) -> bool)),
        Just(("[^]".to_string(), (|_| true) as fn(char) -> bool)),
        Just((
            "[ab]".to_string(),
            (|c| c == 'a' || c == 'b') as fn(char) -> bool
        )),
        Just((
            "[^ab]".to_string(),
            (|c| c != 'a' && c != 'b') as fn(char) -> bool
        )),
        Just(("[]a]".to_string(), (|_| false) as fn(char) -> bool)),
        Just((
            "[[a]".to_string(),
            (|c| c == '[' || c == 'a') as fn(char) -> bool
        )),
        Just(("\\]".to_string(), (|c| c == ']') as fn(char) -> bool)),
        Just((
            ".".to_string(),
            (|c| !matches!(c, '\n' | '\r' | '\u{2028}' | '\u{2029}')) as fn(char) -> bool
        )),
        Just((
            "\\s".to_string(),
            (|c| matches!(
                c,
                '\t' | '\n' | '\u{B}' | '\u{C}' | '\r' | ' ' | '\u{A0}' | '\u{1680}' | '\u{2000}'
                    ..='\u{200A}'
                        | '\u{2028}'
                        | '\u{2029}'
                        | '\u{202F}'
                        | '\u{205F}'
                        | '\u{3000}'
                        | '\u{FEFF}'
            )) as fn(char) -> bool
        )),
        Just((
            "\\S".to_string(),
            (|c| !matches!(
                c,
                '\t' | '\n' | '\u{B}' | '\u{C}' | '\r' | ' ' | '\u{A0}' | '\u{1680}' | '\u{2000}'
                    ..='\u{200A}'
                        | '\u{2028}'
                        | '\u{2029}'
                        | '\u{202F}'
                        | '\u{205F}'
                        | '\u{3000}'
                        | '\u{FEFF}'
            )) as fn(char) -> bool
        )),
    ]
}

fn text_char() -> impl Strategy<Value = char> {
    prop::sample::select(vec![
        'a', 'b', 'z', '[', ']', '\n', '\r', ' ', '\u{85}', '\u{A0}', '\u{2028}', '\u{FEFF}', 'é',
    ])
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, failure_persistence: None, ..ProptestConfig::default() })]

    /// Classes keep their ECMA-262 meaning (`[]` nothing, `[^]` anything,
    /// `[` a literal inside a class, `\s` ECMA white space), checked
    /// against a reference matcher one character per token.
    #[test]
    fn classes_agree_with_an_ecma_reference(
        tokens in prop::collection::vec(class_token(), 1..5),
        text in prop::collection::vec(text_char(), 0..6),
    ) {
        let pattern: String = std::iter::once("^".to_string())
            .chain(tokens.iter().map(|(t, _)| t.clone()))
            .chain(std::iter::once("$".to_string()))
            .collect();
        let want = text.len() == tokens.len()
            && tokens.iter().zip(&text).all(|((_, f), c)| f(*c));
        let s: String = text.iter().collect();
        let got = compile(&json!({"pattern": pattern})).unwrap().validate(&json!(s)).is_ok();
        prop_assert_eq!(got, want, "{} on {:?}", pattern, s);
    }

    /// A fractional `multipleOf` agrees with exact decimal arithmetic.
    #[test]
    fn fractional_multiples_agree_with_exact_decimals(
        k in 1u32..1000,
        p in 1u32..4,
        n in -1_000_000_000i64..1_000_000_000,
        q in 0u32..4,
    ) {
        // m = k / 10^p, x = n / 10^q.
        let m: Value = serde_json::from_str(&decimal_text(i64::from(k), p)).unwrap();
        let x: Value = serde_json::from_str(&decimal_text(n, q)).unwrap();
        // x / m = n·10^p / (k·10^q): an integer?
        let num = i128::from(n) * 10i128.pow(p);
        let den = i128::from(k) * 10i128.pow(q);
        let want = num % den == 0;
        let got = compile(&json!({"multipleOf": m})).unwrap().validate(&x).is_ok();
        prop_assert_eq!(got, want, "{} multipleOf {}", x, m);
    }

    /// `enum` / `const` equality of integers and floats is exact.
    #[test]
    fn number_equality_is_exact(u in any::<u64>(), shift in 0u32..12) {
        let x = u >> shift;
        let f = x as f64;
        let same = f.fract() == 0.0 && f < 18_446_744_073_709_551_616.0 && (f as u64) == x;
        let s = compile(&json!({"enum": [f]})).unwrap();
        prop_assert_eq!(s.validate(&json!(x)).is_ok(), same, "{} vs {}", x, f);
    }
}

/// `n / 10^d` as a JSON decimal text.
fn decimal_text(n: i64, d: u32) -> String {
    if d == 0 {
        return n.to_string();
    }
    let sign = if n < 0 { "-" } else { "" };
    let a = n.unsigned_abs().to_string();
    let d = d as usize;
    let padded = format!("{a:0>width$}", width = d + 1);
    let (int, frac) = padded.split_at(padded.len() - d);
    format!("{sign}{int}.{frac}")
}

/// One item of a random class body, as written in the pattern.
fn class_item() -> impl Strategy<Value = &'static str> {
    prop::sample::select(vec![
        "a", "z", "A", "0", "9", "_", ".", "|", "`", "~", "!", "/", " ", "[", "^", "&", "-", "\\d",
        "\\w", "\\s", "\\b", "\\.", "\\-", "\\]", "\\\\", "\\^", "\\p{L}", "\\P{L}", "\\p{Nd}",
        "\\a", "\\U",
    ])
}

/// What one class atom stands for in ECMA-262.
#[derive(Clone, Copy)]
enum Atom {
    Char(char),
    Set(fn(char) -> bool),
}

fn ecma_digit(c: char) -> bool {
    c.is_ascii_digit()
}
fn ecma_word(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}
fn ecma_space(c: char) -> bool {
    matches!(
        c,
        '\t' | '\n' | '\u{B}' | '\u{C}' | '\r' | ' ' | '\u{A0}' | '\u{1680}' | '\u{2000}'
            ..='\u{200A}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202F}'
                | '\u{205F}'
                | '\u{3000}'
                | '\u{FEFF}'
    )
}

/// A reference reading of a class body by ECMA-262 in unicode mode, for
/// the items of [`class_item`]: `None` where ECMA-262 refuses it (a set
/// escape at a range end, a range out of order).
fn ecma_class(body: &str) -> Option<Box<dyn Fn(char) -> bool>> {
    let chars: Vec<char> = body.chars().collect();
    let (negated, mut i) = match chars.first() {
        Some('^') => (true, 1),
        _ => (false, 0),
    };
    if chars.len() == i {
        // `[]` matches nothing, `[^]` anything.
        return Some(Box::new(move |_| negated));
    }
    let atom = |i: &mut usize| -> Option<Atom> {
        let c = chars[*i];
        *i += 1;
        if c != '\\' {
            return Some(Atom::Char(c));
        }
        let e = chars[*i];
        *i += 1;
        Some(match e {
            'd' => Atom::Set(ecma_digit),
            'w' => Atom::Set(ecma_word),
            's' => Atom::Set(ecma_space),
            'b' => Atom::Char('\u{8}'),
            // Over ASCII, a letter and a decimal digit.
            'p' | 'P' => {
                let end = chars[*i..].iter().position(|&c| c == '}')?;
                let name: String = chars[*i + 1..*i + end].iter().collect();
                *i += end + 1;
                let set: fn(char) -> bool = match (e, name.as_str()) {
                    ('p', "L") => |c| c.is_ascii_alphabetic(),
                    ('P', "L") => |c| !c.is_ascii_alphabetic(),
                    ('p', "Nd") => |c| c.is_ascii_digit(),
                    _ => return None,
                };
                Atom::Set(set)
            }
            '.' | '-' | ']' | '\\' | '^' => Atom::Char(e),
            _ => return None,
        })
    };
    let mut parts: Vec<Box<dyn Fn(char) -> bool>> = Vec::new();
    while i < chars.len() {
        let a = atom(&mut i)?;
        if chars.get(i) == Some(&'-') && i + 1 < chars.len() {
            i += 1;
            let b = atom(&mut i)?;
            match (a, b) {
                (Atom::Char(lo), Atom::Char(hi)) if lo <= hi => {
                    parts.push(Box::new(move |c| (lo..=hi).contains(&c)));
                }
                _ => return None,
            }
        } else {
            parts.push(match a {
                Atom::Char(x) => Box::new(move |c| c == x),
                Atom::Set(f) => Box::new(f),
            });
        }
    }
    Some(Box::new(move |c| parts.iter().any(|p| p(c)) != negated))
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 2048, failure_persistence: None, ..ProptestConfig::default() })]

    /// A class Vauban accepts matches exactly the ASCII characters its
    /// ECMA-262 reading matches (so never one it refuses); a class
    /// ECMA-262 refuses is refused.
    #[test]
    fn classes_never_widen_their_ecma_meaning(
        negate in any::<bool>(),
        items in prop::collection::vec(class_item(), 0..7),
    ) {
        let body = format!("{}{}", if negate { "^" } else { "" }, items.concat());
        let pattern = format!("^[{body}]$");
        let compiled = compile(&json!({"pattern": pattern}));
        match ecma_class(&body) {
            None => prop_assert!(compiled.is_err(), "{} is refused by ECMA-262", pattern),
            Some(want) => {
                match compiled {
                    Ok(c) => {
                        for b in 0u8..128 {
                            let ch = char::from(b);
                            let got = c.validate(&json!(ch.to_string())).is_ok();
                            prop_assert_eq!(got, want(ch), "{} on {:?}", pattern, ch);
                        }
                    }
                    // ECMA-262 reads it: only the documented refusals may
                    // refuse, Rust-only class syntax (`&&`, `--`, `~~`) or
                    // a `-` next to a set escape (refused whole rather
                    // than read as a range ECMA-262 never meant).
                    Err(e) => {
                        let doubled = ["&&", "--", "~~"]
                            .iter()
                            .find(|d| e.0 == format!("its pattern uses {d} inside a character class, Rust-only syntax"));
                        let dash_by_set = ["d", "w", "s", "p", "P"].iter().find(|s| {
                            e.0 == format!("its pattern uses - next to \\{s} inside a character class, which Vauban does not check")
                        });
                        prop_assert!(
                            doubled.is_some_and(|d| body.contains(d))
                                || dash_by_set.is_some_and(|s| {
                                    body.contains(&format!("-\\{s}")) || body.contains(&format!("\\{s}-"))
                                }),
                            "{} is read by ECMA-262 but refused: {}", pattern, e.0
                        );
                    }
                }
            }
        }
    }
}
