//! JSON Schema check of MCP tool arguments: verify or refuse, never ignore.
//!
//! Every keyword of a schema is either checked here, or the whole schema is
//! classed *unverifiable* at [`compile`] time. An unverifiable schema cannot
//! be approved on the asset page, and a call to a tool approved before this
//! rule existed is refused (`unsupported_schema`): Vauban never lets an
//! argument through on a rule it did not read.
//!
//! Dialects: 2020-12 (the default, as MCP says) and draft-07 (draft-06
//! reads as draft-07). Checked keywords are [`CHECKED_2020_12`] and
//! [`CHECKED_DRAFT_7`]; [`ANNOTATIONS`] and `x-…` carry no rule;
//! [`UNVERIFIABLE`] are refused. Anything else is unknown, so refused too.
//!
//! Work is bounded: schema size and depth at compile, steps and nesting at
//! check. A schema built to hang the proxy ends in a refusal.
//!
//! Proof: the official JSON Schema test suite (`shared/tests/data/
//! json_schema_suite`) runs against this module in
//! `shared/tests/json_schema_suite_test.rs`.

use regex::{Regex, RegexBuilder};
use serde_json::{Map, Value};
use std::collections::{HashMap, HashSet};

/// Version of what [`compile`] accepts or refuses. A verdict kept with a
/// schema (web's catalogue) is trusted only for this version: raise it
/// whenever a keyword list, a limit or a refusal changes, and every kept
/// verdict is judged again.
pub const CHECKER_VERSION: u32 = 5;

/// Largest schema accepted, serialised.
pub const MAX_SCHEMA_BYTES: usize = 64 * 1024;
/// Longest paths of its subschemas, together: a long name is written again in
/// the path of every schema below it.
pub const MAX_PATH_BYTES: usize = 4 * 1024 * 1024;
/// Where [`unenforced_annotations`] stops: the path of a subschema once for
/// each of them, and as much again for their names, so a schema that compiles
/// is always listed whole.
const MAX_LISTED_PATH_BYTES: usize = (UNENFORCED_ANNOTATIONS.len() + 1) * MAX_PATH_BYTES;
/// Deepest schema nesting accepted at compile.
pub const MAX_SCHEMA_DEPTH: usize = 64;
/// Most schema/value pairs one check may visit.
pub const MAX_STEPS: usize = 100_000;
/// Deepest nesting of one check (values and `$ref` hops together).
pub const MAX_CHECK_DEPTH: usize = 128;
/// Most pattern work one check may do, all passes together: a pass over
/// `n` bytes with a pattern of weight `w` costs `n × w`. The `regex` crate
/// never backtracks, but a pattern whose lazy DFA cannot settle
/// (`[ab]*a[ab]{100}c`) costs time in proportion to its automaton for
/// every byte: the weight prices that worst case.
pub const MAX_MATCH_WORK: usize = 3_000_000;
/// Longest text one pattern pass may read; a longer string or key under a
/// pattern refuses the call (too much work).
pub const MAX_PATTERN_TEXT_BYTES: usize = 64 * 1024;
/// A pattern pass costs one step per this many bytes of text.
const MATCH_BYTES_PER_STEP: usize = 256;
/// Longest `pattern` / `patternProperties` key accepted.
pub const MAX_PATTERN_BYTES: usize = 1024;
/// Largest count of a counted repetition (`{n}`, `{n,m}`, `{n,}`).
pub const MAX_REPEAT: usize = 256;
/// Heaviest pattern accepted: about the size of its automaton (see
/// `ecma_to_rust`).
pub const MAX_PATTERN_WEIGHT: usize = 2048;
/// Heaviest set of distinct patterns in one schema, added together: bounds
/// the time to compile them.
pub const MAX_TOTAL_PATTERN_WEIGHT: usize = 8192;
/// Compiled size limit of one pattern, and of its lazy DFA cache.
const REGEX_SIZE_LIMIT: usize = 512 * 1024;
/// Most distinct patterns in one schema: with [`REGEX_SIZE_LIMIT`], a
/// schema's compiled patterns never take more than 32 × 1 MiB.
pub const MAX_PATTERNS: usize = 32;
/// Most bytes of distinct patterns in one schema, added together.
pub const MAX_TOTAL_PATTERN_BYTES: usize = 16 * 1024;

/// Keywords checked under 2020-12.
pub const CHECKED_2020_12: &[&str] = &[
    "$ref",
    "$defs",
    "definitions",
    "type",
    "enum",
    "const",
    "multipleOf",
    "maximum",
    "exclusiveMaximum",
    "minimum",
    "exclusiveMinimum",
    "maxLength",
    "minLength",
    "pattern",
    "maxItems",
    "minItems",
    "uniqueItems",
    "maxContains",
    "minContains",
    "maxProperties",
    "minProperties",
    "required",
    "dependentRequired",
    "properties",
    "patternProperties",
    "additionalProperties",
    "propertyNames",
    "dependentSchemas",
    "prefixItems",
    "items",
    "contains",
    "allOf",
    "anyOf",
    "oneOf",
    "not",
    "if",
    "then",
    "else",
];

/// Keywords checked under draft-07.
pub const CHECKED_DRAFT_7: &[&str] = &[
    "$ref",
    "definitions",
    "type",
    "enum",
    "const",
    "multipleOf",
    "maximum",
    "exclusiveMaximum",
    "minimum",
    "exclusiveMinimum",
    "maxLength",
    "minLength",
    "pattern",
    "maxItems",
    "minItems",
    "uniqueItems",
    "maxProperties",
    "minProperties",
    "required",
    "properties",
    "patternProperties",
    "additionalProperties",
    "propertyNames",
    "dependencies",
    "items",
    "additionalItems",
    "contains",
    "allOf",
    "anyOf",
    "oneOf",
    "not",
    "if",
    "then",
    "else",
];

/// Keywords that describe and never constrain. `$schema` and `$id` are
/// read at the root only (see [`compile`]). Those of
/// [`UNENFORCED_ANNOTATIONS`] read like rules but are not checked: see
/// [`unenforced_annotations`].
pub const ANNOTATIONS: &[&str] = &[
    "$schema",
    "$id",
    "$comment",
    "title",
    "description",
    "default",
    "examples",
    "format",
    "deprecated",
    "readOnly",
    "writeOnly",
    "contentEncoding",
    "contentMediaType",
    "contentSchema",
];

/// Annotations a reader may take for rules (`"format": "email"`): Vauban
/// does not check them, as the specification allows. [`unenforced_annotations`]
/// lists where a schema uses one, so a page can say "not enforced".
pub const UNENFORCED_ANNOTATIONS: &[&str] = &[
    "format",
    "contentEncoding",
    "contentMediaType",
    "contentSchema",
];

/// Standard keywords Vauban does not check: a schema using one is refused.
pub const UNVERIFIABLE: &[&str] = &[
    "$dynamicRef",
    "$dynamicAnchor",
    "$recursiveRef",
    "$recursiveAnchor",
    "$anchor",
    "$vocabulary",
    "unevaluatedProperties",
    "unevaluatedItems",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dialect {
    Draft7,
    Draft2020,
}

impl Dialect {
    fn checked(self) -> &'static [&'static str] {
        match self {
            Dialect::Draft7 => CHECKED_DRAFT_7,
            Dialect::Draft2020 => CHECKED_2020_12,
        }
    }
}

/// Why a schema cannot be checked. The text is shown to the administrator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unverifiable(pub String);

/// Why arguments fail their schema. The text goes to the agent: it names
/// where and which rule, never the value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invalid(pub String);

/// Work one check did ([`Compiled::validate_metered`]).
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Work {
    /// Steps charged, of [`MAX_STEPS`].
    pub steps: usize,
    /// Pattern work, of [`MAX_MATCH_WORK`].
    pub match_work: usize,
    /// Places recorded (each one visited, kept for the refusal's path).
    pub places: usize,
}

/// A schema every keyword of which Vauban checks.
#[derive(Debug, Clone)]
pub struct Compiled {
    root: Value,
    dialect: Dialect,
    /// Each pattern, compiled, with its weight.
    patterns: HashMap<String, (Regex, usize)>,
    /// Each local `$ref`, as the unescaped tokens of its JSON pointer.
    refs: HashMap<String, Vec<String>>,
}

/// The dialect a root `$schema` names; `None` when absent.
fn dialect_of(root: &Value) -> Result<Option<Dialect>, Unverifiable> {
    let Some(uri) = root.get("$schema") else {
        return Ok(None);
    };
    let Some(uri) = uri.as_str() else {
        return Err(Unverifiable("$schema is not a string".into()));
    };
    let bare = uri.trim_end_matches('#').trim_end_matches('/');
    let bare = bare
        .strip_prefix("https://")
        .or_else(|| bare.strip_prefix("http://"))
        .unwrap_or(bare);
    match bare {
        "json-schema.org/draft/2020-12/schema" => Ok(Some(Dialect::Draft2020)),
        "json-schema.org/draft-07/schema" | "json-schema.org/draft-06/schema" => {
            Ok(Some(Dialect::Draft7))
        }
        _ => Err(Unverifiable(format!(
            "its $schema {uri} is not a dialect Vauban checks (2020-12, draft-07)"
        ))),
    }
}

/// Compile `schema` under its own `$schema`, 2020-12 when absent.
pub fn compile(schema: &Value) -> Result<Compiled, Unverifiable> {
    compile_as(schema, Dialect::Draft2020)
}

/// Compile `schema`; `default` applies when it names no `$schema`.
pub fn compile_as(schema: &Value, default: Dialect) -> Result<Compiled, Unverifiable> {
    let size = serde_json::to_vec(schema)
        .map(|v| v.len())
        .unwrap_or(usize::MAX);
    if size > MAX_SCHEMA_BYTES {
        return Err(Unverifiable(format!(
            "it is larger than {} KiB",
            MAX_SCHEMA_BYTES / 1024
        )));
    }
    let dialect = dialect_of(schema)?.unwrap_or(default);
    let mut scan = Scan {
        root: schema,
        dialect,
        patterns: HashMap::new(),
        pattern_bytes: 0,
        pattern_weight: 0,
        refs: HashMap::new(),
        seen: HashSet::new(),
        path_bytes: 0,
        pending: Vec::new(),
    };
    scan.schema(schema, "", 0, true)?;
    // A $ref may point at a place the walk did not read as a schema (each
    // pointer was checked to exist when its $ref was read).
    while let Some(ptr) = scan.pending.pop() {
        if !scan.seen.contains(&ptr)
            && let Some(target) = schema.pointer(&ptr)
        {
            scan.schema(target, &ptr, 0, false)?;
        }
    }
    let refs = scan
        .refs
        .into_iter()
        .map(|(r, ptr)| (r, pointer_tokens(&ptr)))
        .collect();
    Ok(Compiled {
        root: schema.clone(),
        dialect,
        patterns: scan.patterns,
        refs,
    })
}

/// Where `schema` uses an annotation of [`UNENFORCED_ANNOTATIONS`]
/// (`format`…), as JSON pointers to the keyword (`/properties/to/format`),
/// sorted. Values (`enum`, `const`, `default`, `examples`) are never read
/// as schemas, and nothing deeper than [`MAX_SCHEMA_DEPTH`] is walked. A
/// page shows these as "not enforced": the schema is checked without them.
/// Whole for every schema [`compile`] accepts, cut past
/// [`MAX_LISTED_PATH_BYTES`] for another, which is never approved.
#[must_use]
pub fn unenforced_annotations(schema: &Value) -> Vec<String> {
    fn walk(s: &Value, at: &str, depth: usize, (out, bytes): (&mut Vec<String>, &mut usize)) {
        let Some(obj) = s.as_object().filter(|_| depth <= MAX_SCHEMA_DEPTH) else {
            return;
        };
        for (kw, v) in obj {
            let here = format!("{at}/{}", escape_token(kw));
            if UNENFORCED_ANNOTATIONS.contains(&kw.as_str()) {
                *bytes = bytes.saturating_add(here.len());
                if *bytes > MAX_LISTED_PATH_BYTES {
                    return;
                }
                out.push(here);
                continue;
            }
            match kw.as_str() {
                "$defs" | "definitions" | "properties" | "patternProperties"
                | "dependentSchemas" | "dependencies" => {
                    for (k, sub) in v.as_object().into_iter().flatten() {
                        walk(
                            sub,
                            &format!("{here}/{}", escape_token(k)),
                            depth + 1,
                            (out, bytes),
                        );
                    }
                }
                "prefixItems" | "allOf" | "anyOf" | "oneOf" | "items" if v.is_array() => {
                    for (i, sub) in v.as_array().into_iter().flatten().enumerate() {
                        walk(sub, &format!("{here}/{i}"), depth + 1, (out, bytes));
                    }
                }
                "items"
                | "additionalItems"
                | "additionalProperties"
                | "propertyNames"
                | "contains"
                | "not"
                | "if"
                | "then"
                | "else" => {
                    walk(v, &here, depth + 1, (out, bytes));
                }
                _ => {}
            }
        }
    }
    let mut out = Vec::new();
    walk(schema, "", 0, (&mut out, &mut 0));
    out.sort();
    out
}

struct Scan<'a> {
    root: &'a Value,
    dialect: Dialect,
    patterns: HashMap<String, (Regex, usize)>,
    pattern_bytes: usize,
    pattern_weight: usize,
    refs: HashMap<String, String>,
    seen: HashSet<String>,
    path_bytes: usize,
    pending: Vec<String>,
}

fn escape_token(key: &str) -> String {
    key.replace('~', "~0").replace('/', "~1")
}

fn malformed(kw: &str, what: &str) -> Unverifiable {
    Unverifiable(format!("its {kw} is not {what}"))
}

fn is_non_negative_int(v: &Value) -> bool {
    v.as_u64().is_some() || v.as_f64().is_some_and(|f| f >= 0.0 && f.fract() == 0.0)
}

/// The JSON pointer a local `$ref` names; `None` for anything else
/// (a remote document, an anchor).
fn ref_pointer(reference: &str) -> Option<String> {
    let frag = reference.strip_prefix('#')?;
    if !frag.is_empty() && !frag.starts_with('/') {
        return None;
    }
    percent_decode(frag)
}

/// The schema a local `$ref` of `root` names, read as the check reads it.
pub fn local_ref<'s>(root: &'s Value, reference: &str) -> Option<&'s Value> {
    resolve(root, &pointer_tokens(&ref_pointer(reference)?))
}

/// The unescaped tokens of a JSON pointer (`/a~1b/0` is `a/b`, `0`).
fn pointer_tokens(ptr: &str) -> Vec<String> {
    ptr.split('/')
        .skip(1)
        .map(|t| t.replace("~1", "/").replace("~0", "~"))
        .collect()
}

/// Follow pointer tokens from `root`, as `Value::pointer` does (a list
/// index is digits only, without a leading zero), without allocating.
fn resolve<'s>(root: &'s Value, tokens: &[String]) -> Option<&'s Value> {
    tokens.iter().try_fold(root, |at, t| match at {
        Value::Object(m) => m.get(t),
        Value::Array(l) if !t.starts_with('+') && (t == "0" || !t.starts_with('0')) => {
            l.get(t.parse::<usize>().ok()?)
        }
        _ => None,
    })
}

fn percent_decode(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = s.get(i + 1..i + 3)?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// ECMA-262 `\s`: WhiteSpace and LineTerminator, as class members.
const ECMA_SPACE: &str = "\\t\\n\\x0B\\x0C\\r \\u{A0}\\u{1680}\\u{2000}-\\u{200A}\\u{2028}\\u{2029}\\u{202F}\\u{205F}\\u{3000}\\u{FEFF}";
/// ECMA-262 `.`: anything but a line terminator.
const ECMA_DOT: &str = "[^\\n\\r\\u{2028}\\u{2029}]";
/// ECMA-262 `[]`: matches nothing.
const ECMA_NOTHING: &str = "[^\\x00-\\x{10FFFF}]";
/// ECMA-262 `[^]`: matches any character, line terminators too.
const ECMA_ANY: &str = "[\\x00-\\x{10FFFF}]";

/// Weight of a pattern before its atoms: the search loop around it.
const BASE_WEIGHT: usize = 4;
/// Weight of a class or `.` that reaches past ASCII (several UTF-8 states).
const WIDE_CLASS_WEIGHT: usize = 4;
/// Weight of a Unicode property class (`\p{L}`): hundreds of ranges.
const PROPERTY_WEIGHT: usize = 64;

/// One group being read: its weight so far and that of its last atom
/// (which a quantifier repeats).
#[derive(Default)]
struct Frame {
    total: usize,
    last: usize,
}

/// Translate an ECMA-262 pattern (what JSON Schema says patterns are) into
/// the `regex` crate's syntax with the same meaning, and weigh it: about
/// the number of automaton states, which bounds the cost of each byte a
/// pass reads. `Err`: why the pattern is refused.
///
/// Exact rewrites: `\d`, `\w`, `\b` are ASCII; `\s` is ECMA white space;
/// `.` stops at any line terminator; `[]` matches nothing and `[^]`
/// anything; `[` inside a class, and `]` or `}` outside one, are literals.
/// Refused: Rust-only syntax whose meaning differs (inline flags,
/// `(?P<…>`, `&&`/`--`/`~~` in a class, `\A`, `\z`, `\x{…}`, `\b{…}`,
/// `\<`, `\>`, `\a`, `\U`, in a class too), `\D`, `\W`, `\S` inside a class, a `-` next to `\d`, `\w`,
/// `\s` or `\p` inside a class (ECMA-262 refuses such a range; Rust would
/// read one), and counts above
/// [`MAX_REPEAT`]. Anything else the `regex` crate does not accept
/// (backreferences, lookaround) is refused when it is built.
fn ecma_to_rust(pattern: &str) -> Result<(String, usize), String> {
    let chars: Vec<char> = pattern.chars().collect();
    let mut out = String::with_capacity(pattern.len() + 16);
    let mut frames = vec![Frame::default()];
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        i += 1;
        let atom = match ch {
            '\\' => {
                let Some(&next) = chars.get(i) else {
                    out.push('\\');
                    break;
                };
                i += 1;
                match next {
                    'd' => {
                        out.push_str("[0-9]");
                        1
                    }
                    'D' => {
                        out.push_str("[^0-9]");
                        WIDE_CLASS_WEIGHT
                    }
                    'w' => {
                        out.push_str("[0-9A-Za-z_]");
                        1
                    }
                    'W' => {
                        out.push_str("[^0-9A-Za-z_]");
                        WIDE_CLASS_WEIGHT
                    }
                    's' => {
                        out.push_str(&format!("[{ECMA_SPACE}]"));
                        WIDE_CLASS_WEIGHT
                    }
                    'S' => {
                        out.push_str(&format!("[^{ECMA_SPACE}]"));
                        WIDE_CLASS_WEIGHT
                    }
                    'b' | 'B' if chars.get(i) == Some(&'{') => {
                        return Err(format!("uses \\{next}{{…}}, Rust-only syntax"));
                    }
                    'b' => {
                        out.push_str("(?-u:\\b)");
                        0
                    }
                    'B' => {
                        out.push_str("(?-u:\\B)");
                        0
                    }
                    // `\a` is a bell and `\U` a hex escape in Rust; both
                    // are syntax errors in ECMA-262 (unicode mode).
                    'A' | 'z' | 'Z' | '<' | '>' | 'a' | 'U' => {
                        return Err(format!("uses \\{next}, Rust-only syntax"));
                    }
                    'x' if chars.get(i) == Some(&'{') => {
                        return Err("uses \\x{…}, Rust-only syntax".into());
                    }
                    'p' | 'P' => {
                        out.push('\\');
                        out.push(next);
                        copy_braces(&chars, &mut i, &mut out);
                        PROPERTY_WEIGHT
                    }
                    other => {
                        out.push('\\');
                        out.push(other);
                        1
                    }
                }
            }
            '[' => class(&chars, &mut i, &mut out)?,
            '(' => {
                if chars.get(i) == Some(&'?') {
                    match (chars.get(i + 1), chars.get(i + 2)) {
                        // Groups, named groups; lookaround is refused at build.
                        (Some(':' | '=' | '!' | '<'), _) => {}
                        (Some('P'), _) => return Err("uses (?P…), Rust-only syntax".into()),
                        _ => return Err("uses inline flags (?…), Rust-only syntax".into()),
                    }
                }
                out.push('(');
                // The group's opener (`?:`, `?<name>`, `?=`…) is copied whole.
                if chars.get(i) == Some(&'?') {
                    let close = match chars.get(i + 1) {
                        Some('<') if !matches!(chars.get(i + 2), Some('=' | '!')) => chars[i..]
                            .iter()
                            .position(|&c| c == '>')
                            .map_or(chars.len() - i, |p| p + 1),
                        Some('<') => 3,
                        _ => 2,
                    };
                    let end = (i + close).min(chars.len());
                    out.extend(&chars[i..end]);
                    i = end;
                }
                frames.push(Frame::default());
                continue;
            }
            ')' => {
                out.push(')');
                if frames.len() > 1 {
                    let group = frames.pop().map_or(0, |f| f.total);
                    group.saturating_add(1)
                } else {
                    // Unbalanced: the regex build refuses it.
                    continue;
                }
            }
            '|' => {
                out.push('|');
                if let Some(f) = frames.last_mut() {
                    f.total = f.total.saturating_add(1);
                    f.last = 0;
                }
                continue;
            }
            '*' | '+' | '?' => {
                out.push(ch);
                if let Some(f) = frames.last_mut() {
                    f.total = f.total.saturating_add(1);
                }
                continue;
            }
            '{' => {
                match counted(&chars, i) {
                    Some((n, m, len)) => {
                        let top = n.max(m.unwrap_or(n.saturating_add(1)));
                        if n > MAX_REPEAT || m.is_some_and(|m| m > MAX_REPEAT) {
                            return Err(format!("repeats more than {MAX_REPEAT} times"));
                        }
                        out.extend(&chars[i - 1..i + len]);
                        i += len;
                        if let Some(f) = frames.last_mut() {
                            let extra = f.last.saturating_mul(top.saturating_sub(1));
                            f.total = f.total.saturating_add(extra);
                            f.last = f.last.saturating_mul(top);
                        }
                        continue;
                    }
                    // Not a count: a literal brace (ECMA-262 Annex B).
                    None => {
                        out.push_str("\\{");
                        1
                    }
                }
            }
            ']' => {
                out.push_str("\\]");
                1
            }
            '}' => {
                out.push_str("\\}");
                1
            }
            '.' => {
                out.push_str(ECMA_DOT);
                WIDE_CLASS_WEIGHT
            }
            '^' | '$' => {
                out.push(ch);
                0
            }
            other => {
                out.push(other);
                other.len_utf8()
            }
        };
        if let Some(f) = frames.last_mut() {
            f.total = f.total.saturating_add(atom);
            f.last = atom;
        }
    }
    let weight = frames
        .iter()
        .fold(BASE_WEIGHT, |w, f| w.saturating_add(f.total));
    Ok((out, weight))
}

/// Copy a `{…}` that follows `\p` / `\P` (or the single letter form).
fn copy_braces(chars: &[char], i: &mut usize, out: &mut String) {
    if chars.get(*i) == Some(&'{') {
        while let Some(&c) = chars.get(*i) {
            out.push(c);
            *i += 1;
            if c == '}' {
                break;
            }
        }
    } else if let Some(&c) = chars.get(*i) {
        out.push(c);
        *i += 1;
    }
}

/// A counted repetition whose `{` was just read: `(n, Some(m) or None for
/// `{n,}`, n itself for `{n}`, chars after the brace)`.
fn counted(chars: &[char], at: usize) -> Option<(usize, Option<usize>, usize)> {
    let mut j = at;
    let num = |j: &mut usize| -> Option<usize> {
        let start = *j;
        while chars.get(*j).is_some_and(char::is_ascii_digit) {
            *j += 1;
        }
        if *j == start {
            return None;
        }
        let digits: String = chars[start..*j].iter().collect();
        Some(digits.parse::<usize>().unwrap_or(usize::MAX))
    };
    let n = num(&mut j)?;
    let m = match chars.get(j) {
        Some('}') => Some(n),
        Some(',') => {
            j += 1;
            if chars.get(j) == Some(&'}') {
                None
            } else {
                let m = num(&mut j)?;
                (chars.get(j) == Some(&'}')).then_some(())?;
                Some(m)
            }
        }
        _ => return None,
    };
    Some((n, m, j + 1 - at))
}

/// The item of a class read last, for the ranges around set escapes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Last {
    /// Nothing yet (a `-` here is a literal).
    Start,
    /// A single character.
    Atom,
    /// A set escape: `\d`, `\w`, `\s`, `\p…`, `\P…`.
    Set(char),
    /// A `-` that may join a range.
    Dash,
}

/// ECMA-262 (unicode mode, as validators read schema patterns) refuses a
/// set escape at either end of a range, while its Rust spelling would join
/// one: `[\w-~]` read as `0-9A-Za-z_-~` takes `_-~`, a backquote and a
/// pipe among them. Such a `-` is refused.
fn dash_next_to(escape: char) -> String {
    format!("uses - next to \\{escape} inside a character class, which Vauban does not check")
}

/// A character class whose `[` was just read: written to `out` with its
/// ECMA-262 meaning; returns its weight.
fn class(chars: &[char], i: &mut usize, out: &mut String) -> Result<usize, String> {
    match (chars.get(*i), chars.get(*i + 1)) {
        (Some(']'), _) => {
            *i += 1;
            out.push_str(ECMA_NOTHING);
            return Ok(1);
        }
        (Some('^'), Some(']')) => {
            *i += 2;
            out.push_str(ECMA_ANY);
            return Ok(WIDE_CLASS_WEIGHT);
        }
        _ => {}
    }
    out.push('[');
    let mut weight = 1;
    if chars.get(*i) == Some(&'^') {
        out.push('^');
        *i += 1;
        weight = WIDE_CLASS_WEIGHT;
    }
    let mut last = Last::Start;
    while let Some(&c) = chars.get(*i) {
        *i += 1;
        let mut read = Last::Atom;
        match c {
            ']' => {
                out.push(']');
                return Ok(weight);
            }
            '[' => out.push_str("\\["),
            '&' | '-' | '~' if chars.get(*i) == Some(&c) => {
                return Err(format!(
                    "uses {c}{c} inside a character class, Rust-only syntax"
                ));
            }
            '-' => {
                // After a set escape, a `-` other than the last one would
                // make the escape a range end.
                if let Last::Set(e) = last
                    && chars.get(*i) != Some(&']')
                {
                    return Err(dash_next_to(e));
                }
                if last != Last::Start {
                    read = Last::Dash;
                }
                out.push('-');
            }
            '\\' => {
                let Some(&next) = chars.get(*i) else {
                    out.push('\\');
                    break;
                };
                *i += 1;
                if matches!(next, 'd' | 'w' | 's' | 'p' | 'P') {
                    if last == Last::Dash {
                        return Err(dash_next_to(next));
                    }
                    read = Last::Set(next);
                }
                match next {
                    'd' => out.push_str("0-9"),
                    'w' => out.push_str("0-9A-Za-z_"),
                    's' => {
                        out.push_str(ECMA_SPACE);
                        weight = weight.max(WIDE_CLASS_WEIGHT);
                    }
                    'D' | 'W' | 'S' => {
                        return Err(format!(
                            "uses \\{next} inside a character class, which Vauban does not check"
                        ));
                    }
                    // Inside a class, ECMA-262 `\b` is a backspace.
                    'b' => out.push_str("\\x08"),
                    'A' | 'z' | 'Z' | '<' | '>' | 'B' | 'a' | 'U' => {
                        return Err(format!("uses \\{next} inside a class, Rust-only syntax"));
                    }
                    'x' if chars.get(*i) == Some(&'{') => {
                        return Err("uses \\x{…}, Rust-only syntax".into());
                    }
                    'p' | 'P' => {
                        out.push('\\');
                        out.push(next);
                        copy_braces(chars, i, out);
                        weight = weight.max(PROPERTY_WEIGHT);
                    }
                    other => {
                        out.push('\\');
                        out.push(other);
                    }
                }
            }
            other => {
                if !other.is_ascii() {
                    weight = weight.max(WIDE_CLASS_WEIGHT);
                }
                out.push(other);
            }
        }
        last = read;
    }
    // Unclosed: the regex build refuses it.
    Ok(weight)
}

impl Scan<'_> {
    fn regex(&mut self, kw: &str, pattern: &str) -> Result<(), Unverifiable> {
        if self.patterns.contains_key(pattern) {
            return Ok(());
        }
        if pattern.len() > MAX_PATTERN_BYTES {
            return Err(Unverifiable(format!(
                "its {kw} is longer than {MAX_PATTERN_BYTES} bytes"
            )));
        }
        if self.patterns.len() >= MAX_PATTERNS {
            return Err(Unverifiable(format!(
                "it has more than {MAX_PATTERNS} patterns"
            )));
        }
        self.pattern_bytes += pattern.len();
        if self.pattern_bytes > MAX_TOTAL_PATTERN_BYTES {
            return Err(Unverifiable(format!(
                "its patterns add up to more than {} KiB",
                MAX_TOTAL_PATTERN_BYTES / 1024
            )));
        }
        let (ecma, weight) =
            ecma_to_rust(pattern).map_err(|why| Unverifiable(format!("its {kw} {why}")))?;
        if weight > MAX_PATTERN_WEIGHT {
            return Err(Unverifiable(format!(
                "its {kw} is too complex to check (weight {weight}, at most {MAX_PATTERN_WEIGHT})"
            )));
        }
        self.pattern_weight = self.pattern_weight.saturating_add(weight);
        if self.pattern_weight > MAX_TOTAL_PATTERN_WEIGHT {
            return Err(Unverifiable(format!(
                "its patterns are too complex together (weight over {MAX_TOTAL_PATTERN_WEIGHT})"
            )));
        }
        let re = RegexBuilder::new(&ecma)
            .size_limit(REGEX_SIZE_LIMIT)
            .dfa_size_limit(REGEX_SIZE_LIMIT)
            .build()
            .map_err(|_| {
                Unverifiable(format!(
                    "its {kw} uses a pattern Vauban's safe matcher does not accept"
                ))
            })?;
        self.patterns.insert(pattern.to_string(), (re, weight));
        Ok(())
    }

    fn sub(&mut self, v: &Value, at: &str, depth: usize) -> Result<(), Unverifiable> {
        self.schema(v, at, depth + 1, false)
    }

    fn sub_map(&mut self, kw: &str, v: &Value, at: &str, depth: usize) -> Result<(), Unverifiable> {
        let Some(map) = v.as_object() else {
            return Err(malformed(kw, "an object of schemas"));
        };
        for (k, s) in map {
            self.sub(s, &format!("{at}/{kw}/{}", escape_token(k)), depth)?;
        }
        Ok(())
    }

    fn sub_list(
        &mut self,
        kw: &str,
        v: &Value,
        at: &str,
        depth: usize,
    ) -> Result<(), Unverifiable> {
        let Some(list) = v.as_array().filter(|l| !l.is_empty()) else {
            return Err(malformed(kw, "a non-empty list of schemas"));
        };
        for (i, s) in list.iter().enumerate() {
            self.sub(s, &format!("{at}/{kw}/{i}"), depth)?;
        }
        Ok(())
    }

    fn schema(
        &mut self,
        s: &Value,
        at: &str,
        depth: usize,
        is_root: bool,
    ) -> Result<(), Unverifiable> {
        if depth > MAX_SCHEMA_DEPTH {
            return Err(Unverifiable(format!(
                "it nests deeper than {MAX_SCHEMA_DEPTH} levels"
            )));
        }
        self.path_bytes = self.path_bytes.saturating_add(at.len());
        if self.path_bytes > MAX_PATH_BYTES {
            return Err(Unverifiable(format!(
                "the names of its nested schemas are too long together (paths over {} MiB)",
                MAX_PATH_BYTES >> 20
            )));
        }
        self.seen.insert(at.to_string());
        let obj = match s {
            Value::Bool(_) => return Ok(()),
            Value::Object(o) => o,
            _ => {
                return Err(Unverifiable(
                    "a schema is neither an object nor a boolean".into(),
                ));
            }
        };
        let checked = self.dialect.checked();
        for (kw, v) in obj {
            let kw = kw.as_str();
            if kw.starts_with("x-") {
                continue;
            }
            if UNVERIFIABLE.contains(&kw) {
                return Err(Unverifiable(format!(
                    "it uses {kw}, which Vauban does not check"
                )));
            }
            if matches!(kw, "$schema" | "$id") {
                if !is_root {
                    return Err(Unverifiable(format!(
                        "it uses {kw} inside the schema, which Vauban does not check"
                    )));
                }
                if !v.is_string() {
                    return Err(malformed(kw, "a string"));
                }
                continue;
            }
            if ANNOTATIONS.contains(&kw) {
                continue;
            }
            if !checked.contains(&kw) {
                return Err(Unverifiable(format!("it uses the unknown keyword {kw}")));
            }
            self.keyword(kw, v, at, depth)?;
        }
        Ok(())
    }

    fn keyword(&mut self, kw: &str, v: &Value, at: &str, depth: usize) -> Result<(), Unverifiable> {
        match kw {
            "$ref" => {
                let r = v.as_str().ok_or_else(|| malformed(kw, "a string"))?;
                let ptr = ref_pointer(r).ok_or_else(|| {
                    Unverifiable(format!(
                        "a $ref points outside the schema or to an anchor ({r})"
                    ))
                })?;
                if self.root.pointer(&ptr).is_none() {
                    return Err(Unverifiable(format!(
                        "a $ref points to {r}, which does not exist"
                    )));
                }
                self.refs.insert(r.to_string(), ptr.clone());
                self.pending.push(ptr);
            }
            "$defs" | "definitions" | "properties" | "dependentSchemas" => {
                self.sub_map(kw, v, at, depth)?
            }
            "patternProperties" => {
                let Some(map) = v.as_object() else {
                    return Err(malformed(kw, "an object of schemas"));
                };
                for k in map.keys() {
                    self.regex(kw, k)?;
                }
                self.sub_map(kw, v, at, depth)?;
            }
            "type" => {
                let ok = |t: &Value| {
                    matches!(
                        t.as_str(),
                        Some(
                            "null"
                                | "boolean"
                                | "object"
                                | "array"
                                | "number"
                                | "string"
                                | "integer"
                        )
                    )
                };
                let fine = match v {
                    Value::String(_) => ok(v),
                    Value::Array(l) => !l.is_empty() && l.iter().all(ok),
                    _ => false,
                };
                if !fine {
                    return Err(malformed(kw, "a JSON type or a list of them"));
                }
            }
            "enum" => {
                if !v.is_array() {
                    return Err(malformed(kw, "a list"));
                }
            }
            "const" => {}
            "multipleOf" => {
                if !v.as_f64().is_some_and(|m| m > 0.0) {
                    return Err(malformed(kw, "a number above zero"));
                }
            }
            "maximum" | "exclusiveMaximum" | "minimum" | "exclusiveMinimum" => {
                if !v.is_number() {
                    return Err(malformed(kw, "a number"));
                }
            }
            "maxLength" | "minLength" | "maxItems" | "minItems" | "maxContains" | "minContains"
            | "maxProperties" | "minProperties" => {
                if !is_non_negative_int(v) {
                    return Err(malformed(kw, "a whole number"));
                }
            }
            "uniqueItems" => {
                if !v.is_boolean() {
                    return Err(malformed(kw, "true or false"));
                }
            }
            "pattern" => {
                let p = v.as_str().ok_or_else(|| malformed(kw, "a string"))?;
                self.regex(kw, p)?;
            }
            "required" => {
                if !v.as_array().is_some_and(|l| l.iter().all(Value::is_string)) {
                    return Err(malformed(kw, "a list of names"));
                }
            }
            "dependentRequired" => {
                let fine = v.as_object().is_some_and(|m| {
                    m.values()
                        .all(|l| l.as_array().is_some_and(|l| l.iter().all(Value::is_string)))
                });
                if !fine {
                    return Err(malformed(kw, "an object of name lists"));
                }
            }
            "dependencies" => {
                let Some(map) = v.as_object() else {
                    return Err(malformed(kw, "an object"));
                };
                for (k, d) in map {
                    match d {
                        Value::Array(l) if l.iter().all(Value::is_string) => {}
                        Value::Array(_) => {
                            return Err(malformed(kw, "made of name lists or schemas"));
                        }
                        _ => self.sub(d, &format!("{at}/{kw}/{}", escape_token(k)), depth)?,
                    }
                }
            }
            "items" if self.dialect == Dialect::Draft7 && v.is_array() => {
                for (i, s) in v.as_array().into_iter().flatten().enumerate() {
                    self.sub(s, &format!("{at}/{kw}/{i}"), depth)?;
                }
            }
            "prefixItems" | "allOf" | "anyOf" | "oneOf" => self.sub_list(kw, v, at, depth)?,
            // The rest of the checked list holds one schema each:
            // additionalProperties, propertyNames, items, additionalItems,
            // contains, not, if, then, else.
            _ => self.sub(v, &format!("{at}/{kw}"), depth)?,
        }
        Ok(())
    }
}

/// Work of comparing `v` with another value: one per node plus its text
/// at [`MATCH_BYTES_PER_STEP`] bytes per step, counted up to `cap` only
/// (so measuring costs no more than the comparison it prices).
fn eq_work(v: &Value, cap: usize) -> usize {
    let mut work = 0usize;
    let mut stack = vec![v];
    while let Some(n) = stack.pop() {
        if work >= cap {
            return cap;
        }
        work = work.saturating_add(1);
        // A child is one more: past the cap there is no need to look.
        let room = cap - work;
        match n {
            Value::String(t) => work = work.saturating_add(t.len() / MATCH_BYTES_PER_STEP),
            Value::Array(xs) => stack.extend(xs.iter().take(room)),
            Value::Object(m) => {
                for (k, x) in m.iter().take(room) {
                    work = work.saturating_add(k.len() / MATCH_BYTES_PER_STEP);
                    stack.push(x);
                }
            }
            _ => {}
        }
    }
    work.min(cap)
}

/// JSON equality: numbers compare by exact value (`1` equals `1.0`).
pub fn json_eq(a: &Value, b: &Value) -> bool {
    match (a, b) {
        // Exact, as bounds are: `9007199254740992.0` is not `2^53 + 1`.
        (Value::Number(_), Value::Number(_)) => num_cmp(a, b) == Some(std::cmp::Ordering::Equal),
        (Value::Array(x), Value::Array(y)) => {
            x.len() == y.len() && x.iter().zip(y).all(|(a, b)| json_eq(a, b))
        }
        (Value::Object(x), Value::Object(y)) => {
            x.len() == y.len()
                && x.iter()
                    .all(|(k, v)| y.get(k).is_some_and(|w| json_eq(v, w)))
        }
        _ => a == b,
    }
}

fn is_integer(v: &Value) -> bool {
    match v {
        Value::Number(n) => {
            n.is_i64()
                || n.is_u64()
                || n.as_f64()
                    .is_some_and(|f| f.is_finite() && f.fract() == 0.0)
        }
        _ => false,
    }
}

fn type_matches(t: &str, v: &Value) -> bool {
    match t {
        "null" => v.is_null(),
        "boolean" => v.is_boolean(),
        "object" => v.is_object(),
        "array" => v.is_array(),
        "number" => v.is_number(),
        "string" => v.is_string(),
        // The last name compile accepts.
        _ => is_integer(v),
    }
}

/// A JSON number read exactly: an integer (any i64 or u64), or a float.
#[derive(Clone, Copy)]
enum Num {
    Int(i128),
    Float(f64),
}

fn num(v: &Value) -> Option<Num> {
    let n = v.as_number()?;
    if let Some(i) = n.as_i64() {
        return Some(Num::Int(i128::from(i)));
    }
    if let Some(u) = n.as_u64() {
        return Some(Num::Int(i128::from(u)));
    }
    n.as_f64().filter(|f| f.is_finite()).map(Num::Float)
}

/// An integral float as an exact integer, when it fits.
fn float_int(f: f64) -> Option<i128> {
    // 2^126: every integral f64 below it converts exactly.
    const LIMIT: f64 = 85_070_591_730_234_615_865_843_651_857_942_052_864.0;
    (f.fract() == 0.0 && f.abs() < LIMIT).then_some(f as i128)
}

/// Exact order of an integer and a float.
fn int_float_cmp(i: i128, f: f64) -> std::cmp::Ordering {
    use std::cmp::Ordering::{Greater, Less};
    match float_int(f.floor()) {
        // The integer part of `f` fits: compare it, then its fraction.
        Some(fl) => i.cmp(&fl).then(if f > f.floor() {
            Less
        } else {
            std::cmp::Ordering::Equal
        }),
        // `f` is beyond any i64/u64: its sign decides.
        None if f > 0.0 => Less,
        None => Greater,
    }
}

/// Exact order of two JSON numbers (integers beyond 2^53 included).
/// `None` when either is not a finite number.
fn num_cmp(a: &Value, b: &Value) -> Option<std::cmp::Ordering> {
    Some(match (num(a)?, num(b)?) {
        (Num::Int(x), Num::Int(y)) => x.cmp(&y),
        (Num::Int(x), Num::Float(y)) => int_float_cmp(x, y),
        (Num::Float(x), Num::Int(y)) => int_float_cmp(y, x).reverse(),
        (Num::Float(x), Num::Float(y)) => x.partial_cmp(&y)?,
    })
}

/// Largest quotient `x / m` a fractional `multipleOf` is judged at when
/// `x` is a float: past it the call is refused (fail closed).
const MAX_FRACTIONAL_QUOTIENT: f64 = 9_007_199_254_740_992.0; // 2^53

/// A number as an exact decimal `digits × 10^exp`: an integer as it is, a
/// float as its shortest round-trip form (what its JSON text said, up to
/// 15 significant digits).
fn decimal(n: Num) -> Option<(i128, i32)> {
    match n {
        Num::Int(i) => Some((i, 0)),
        Num::Float(f) => {
            let text = format!("{f:e}");
            let (mantissa, exp) = text.split_once('e')?;
            let exp: i32 = exp.parse().ok()?;
            let (int, frac) = mantissa.split_once('.').unwrap_or((mantissa, ""));
            let digits: i128 = format!("{int}{frac}").parse().ok()?;
            let frac_len = i32::try_from(frac.len()).ok()?;
            Some((digits, exp - frac_len))
        }
    }
}

/// `10^e mod m`, `m > 0` and below 10^18 (so a square stays under
/// 2^128): by squaring, in time in proportion to the bits of `e`.
fn pow10_mod(mut e: u32, m: u128) -> u128 {
    let mut r = 1 % m;
    let mut base = 10 % m;
    while e > 0 {
        if e & 1 == 1 {
            r = r * base % m;
        }
        base = base * base % m;
        e >>= 1;
    }
    r
}

/// `x` is a multiple of `m` (`m > 0`, checked at compile). Exact: integers
/// and integral floats as integers, a fractional `m` in decimal (`0.1`
/// divides `0.3`; `0.5` does not divide `1000000000000000.2`). `None`:
/// it cannot be told (a float `x` more than 2^53 times a fractional `m`, or
/// a whole one from 2^126 on), which is neither yes nor no.
fn is_multiple_of(x: &Value, m: &Value) -> Option<bool> {
    let as_int = |n: Num| match n {
        Num::Int(i) => Some(i),
        Num::Float(f) => float_int(f),
    };
    let (xn, mn) = (num(x)?, num(m)?);
    match (as_int(xn), as_int(mn)) {
        (Some(a), Some(b)) if b != 0 => return Some(a % b == 0),
        // A fraction is never a multiple of an integer.
        (None, Some(_)) => return x.as_f64().filter(|f| f.fract() != 0.0).map(|_| false),
        _ => {}
    }
    let f = |n: Num| match n {
        Num::Int(i) => i as f64,
        Num::Float(f) => f,
    };
    // A float past 2^53 multiples of `m` may stand for several decimal
    // texts: not told. An integer is exact at any size.
    let q = f(xn) / f(mn);
    if matches!(xn, Num::Float(_)) && !(q.is_finite() && q.abs() <= MAX_FRACTIONAL_QUOTIENT) {
        return None;
    }
    let ((xd, xe), (md, me)) = (decimal(xn)?, decimal(mn)?);
    let (xd, md) = (xd.unsigned_abs(), md.unsigned_abs());
    if md == 0 {
        return None;
    }
    // x / m = (xd / md) × 10^(xe − me).
    let shift = xe - me;
    Some(if shift >= 0 {
        // md < 10^18, so every product below stays under 2^128.
        ((xd % md) * pow10_mod(shift.unsigned_abs(), md)).is_multiple_of(md)
    } else {
        let divisor = 10u128
            .checked_pow(shift.unsigned_abs())
            .and_then(|p| p.checked_mul(md));
        divisor.map_or(xd == 0, |d| xd.is_multiple_of(d))
    })
}

fn usize_of(v: Option<&Value>) -> Option<usize> {
    let v = v?;
    v.as_u64()
        .or_else(|| v.as_f64().map(|f| f as u64))
        .map(|n| usize::try_from(n).unwrap_or(usize::MAX))
}

/// Refusal of a check that ran out of budget.
const TOO_MUCH_WORK: &str = "the arguments take more work to check than Vauban allows";

/// A place in the arguments: an index into [`Check::nodes`], 0 the root.
/// A place is pushed in constant time and spelled out (`/a/0`) only when
/// a failure is reported: a visit never copies its path.
type At = usize;
const ROOT: At = 0;

#[derive(Clone, Copy)]
enum Seg<'v> {
    Key(&'v str),
    Index(usize),
}

struct Node<'v> {
    parent: At,
    seg: Seg<'v>,
}

/// Why a check failed, kept by reference: the text is written only for
/// the failure reported, never for a branch that is discarded.
enum Why<'v> {
    Work,
    Rule(&'static str),
    /// The `type` keyword's value: a name or a list of names.
    Expected(&'v Value),
    Missing(&'v str),
    Needs(&'v str, &'v str),
    Unexpected(&'v str),
}

struct Fail<'v> {
    why: Why<'v>,
    at: At,
}

fn fail(at: At, why: &'static str) -> Fail<'static> {
    Fail {
        why: Why::Rule(why),
        at,
    }
}

const WORK: Fail<'static> = Fail {
    why: Why::Work,
    at: ROOT,
};

struct Check<'v> {
    steps: usize,
    /// Pattern work done: bytes read times the pattern's weight.
    match_work: usize,
    /// Set once the step or depth budget is spent, or a `multipleOf` cannot
    /// be told: every branch that
    /// follows refuses the call instead of reading the failure as a
    /// branch not taken.
    exhausted: bool,
    /// Every place visited, each pointing at its parent.
    nodes: Vec<Node<'v>>,
    /// Length in characters of each string counted, by address: a string
    /// read by many schemas is counted once.
    lengths: HashMap<usize, usize>,
}

impl<'v> Check<'v> {
    fn new(steps: usize, match_work: usize, exhausted: bool) -> Self {
        Check {
            steps,
            match_work,
            exhausted,
            // The root: its own segment is never read.
            nodes: vec![Node {
                parent: ROOT,
                seg: Seg::Index(0),
            }],
            lengths: HashMap::new(),
        }
    }

    fn child(&mut self, parent: At, seg: Seg<'v>) -> At {
        self.nodes.push(Node { parent, seg });
        self.nodes.len() - 1
    }

    /// The JSON pointer of `at` (`""` at the root).
    fn path(&self, mut at: At) -> String {
        let mut segs = Vec::new();
        while at != ROOT {
            let n = &self.nodes[at];
            segs.push(n.seg);
            at = n.parent;
        }
        let mut out = String::new();
        for seg in segs.iter().rev() {
            match seg {
                Seg::Key(k) => out.push_str(&format!("/{}", escape_token(k))),
                Seg::Index(i) => out.push_str(&format!("/{i}")),
            }
        }
        out
    }

    /// The text of `f`, which names the place and the rule, never a value.
    fn report(&self, f: &Fail<'_>) -> Invalid {
        let what = match f.why {
            Why::Work => return Invalid(TOO_MUCH_WORK.into()),
            Why::Rule(what) => what.to_string(),
            Why::Expected(t) => {
                let names: Vec<&str> = match t {
                    Value::Array(ts) => ts.iter().filter_map(Value::as_str).collect(),
                    one => one.as_str().into_iter().collect(),
                };
                format!("expected {}", names.join(" or "))
            }
            Why::Missing(k) => format!("missing required argument: {k}"),
            Why::Needs(key, k) => format!("{key} needs argument {k}"),
            Why::Unexpected(k) => format!("unexpected argument: {k}"),
        };
        let path = self.path(f.at);
        if path.is_empty() {
            Invalid(what)
        } else {
            Invalid(format!("{what} (at {path})"))
        }
    }

    /// Length of `s` in characters, counted once and charged then.
    fn char_len(&mut self, s: &str) -> Result<usize, Fail<'static>> {
        let key = s.as_ptr() as usize;
        if let Some(&n) = self.lengths.get(&key) {
            return Ok(n);
        }
        charge(self, s.len() / MATCH_BYTES_PER_STEP)?;
        let n = s.chars().count();
        self.lengths.insert(key, n);
        Ok(n)
    }
}

/// Charge `n` steps to the check; past [`MAX_STEPS`] it is refused.
fn charge(c: &mut Check<'_>, n: usize) -> Result<(), Fail<'static>> {
    c.steps = c.steps.saturating_add(n);
    if c.steps > MAX_STEPS {
        c.exhausted = true;
        return Err(WORK);
    }
    Ok(())
}

/// Steps a key or a name costs to read: one, plus its bytes.
fn text_steps(t: &str) -> usize {
    1 + t.len() / MATCH_BYTES_PER_STEP
}

/// A sub-check that failed may have failed on the budget: that is a
/// refusal of the whole call, never a branch quietly not taken.
fn budget(c: &Check<'_>) -> Result<(), Fail<'static>> {
    if c.exhausted || c.steps > MAX_STEPS {
        return Err(WORK);
    }
    Ok(())
}

impl Compiled {
    pub fn dialect(&self) -> Dialect {
        self.dialect
    }

    /// Check `instance` against the schema.
    ///
    /// Bounded work: every visit costs at least one of [`MAX_STEPS`] steps,
    /// and anything in proportion to a length (a key read, a string
    /// counted, a `$ref` followed, a name looked up) costs its bytes in
    /// steps too, so the whole check does work in proportion to the
    /// budget, never to the depth or the size of the arguments.
    pub fn validate(&self, instance: &Value) -> Result<(), Invalid> {
        self.validate_metered(instance).0
    }

    /// [`Self::validate`], with the work it did: what the CPU-bound tests
    /// assert instead of a wall-clock time a debug build cannot keep.
    #[doc(hidden)]
    pub fn validate_metered(&self, instance: &Value) -> (Result<(), Invalid>, Work) {
        let mut c = Check::new(0, 0, false);
        let got = self
            .check(&self.root, instance, ROOT, 0, &mut c)
            .map_err(|f| c.report(&f));
        let work = Work {
            steps: c.steps,
            match_work: c.match_work,
            places: c.nodes.len(),
        };
        (got, work)
    }

    fn check<'v>(
        &'v self,
        schema: &'v Value,
        v: &'v Value,
        at: At,
        depth: usize,
        c: &mut Check<'v>,
    ) -> Result<(), Fail<'v>> {
        c.steps += 1;
        if c.exhausted || c.steps > MAX_STEPS || depth > MAX_CHECK_DEPTH {
            c.exhausted = true;
            return Err(WORK);
        }
        // Compile lets only objects and booleans through.
        let obj = match schema {
            Value::Object(o) => o,
            Value::Bool(true) => return Ok(()),
            _ => return Err(fail(at, "no value is allowed here")),
        };
        if let Some(r) = obj.get("$ref").and_then(Value::as_str) {
            // Following a pointer reads it: priced by its length.
            charge(c, r.len() / 32)?;
            let target = self
                .refs
                .get(r)
                .and_then(|t| resolve(&self.root, t))
                .ok_or_else(|| fail(at, "a $ref could not be followed"))?;
            self.check(target, v, at, depth + 1, c)?;
            if self.dialect == Dialect::Draft7 {
                // Draft-07: keywords next to $ref are ignored.
                return Ok(());
            }
        }
        self.generic(obj, v, at, c)?;
        match v {
            Value::String(s) => self.string(obj, s, at, c)?,
            Value::Number(_) => self.number(obj, v, at, c)?,
            Value::Array(items) => self.array(obj, items, at, depth, c)?,
            Value::Object(map) => self.object(obj, v, map, at, depth, c)?,
            _ => {}
        }
        self.logic(obj, v, at, depth, c)
    }

    fn generic<'v>(
        &'v self,
        obj: &'v Map<String, Value>,
        v: &'v Value,
        at: At,
        c: &mut Check<'v>,
    ) -> Result<(), Fail<'v>> {
        match obj.get("type") {
            Some(t @ Value::String(name)) if !type_matches(name, v) => {
                return Err(Fail {
                    why: Why::Expected(t),
                    at,
                });
            }
            Some(t @ Value::Array(ts)) => {
                charge(c, ts.len())?;
                if !ts
                    .iter()
                    .filter_map(Value::as_str)
                    .any(|t| type_matches(t, v))
                {
                    return Err(Fail {
                        why: Why::Expected(t),
                        at,
                    });
                }
            }
            _ => {}
        }
        // Each comparison costs steps in proportion to the smaller side: a
        // long enum of large values against a large instance runs out of
        // budget instead of running for minutes.
        // Measuring the instance is work too: counted no further than the
        // budget left, and charged.
        let work = if obj.contains_key("enum") || obj.contains_key("const") {
            let w = eq_work(v, MAX_STEPS.saturating_sub(c.steps).saturating_add(1));
            charge(c, w)?;
            w
        } else {
            0
        };
        if let Some(Value::Array(options)) = obj.get("enum") {
            let mut found = false;
            for o in options {
                charge(c, 1 + eq_work(o, work))?;
                if json_eq(o, v) {
                    found = true;
                    break;
                }
            }
            if !found {
                return Err(fail(at, "value is not one of the allowed values"));
            }
        }
        if let Some(k) = obj.get("const") {
            charge(c, 1 + eq_work(k, work))?;
            if !json_eq(k, v) {
                return Err(fail(at, "value is not the required constant"));
            }
        }
        Ok(())
    }

    /// Run the compiled `pattern` over `text`, charged to the budget before
    /// it runs: a step, and steps in proportion to the text, the text times
    /// the pattern's weight against [`MAX_MATCH_WORK`], and no text longer
    /// than [`MAX_PATTERN_TEXT_BYTES`].
    fn matches(&self, pattern: &str, text: &str, c: &mut Check<'_>) -> Result<bool, Fail<'static>> {
        // Compile builds every pattern a checked keyword names, so this
        // finds one; were it ever missing, `false` refuses a `pattern` and
        // lets `additionalProperties` judge the key (unreachable).
        let Some((re, weight)) = self.patterns.get(pattern) else {
            return Ok(false);
        };
        c.match_work = c
            .match_work
            .saturating_add(text.len().saturating_mul(*weight));
        charge(c, text_steps(text))?;
        if text.len() > MAX_PATTERN_TEXT_BYTES || c.match_work > MAX_MATCH_WORK {
            c.exhausted = true;
            return Err(WORK);
        }
        Ok(re.is_match(text))
    }

    fn string<'v>(
        &self,
        obj: &Map<String, Value>,
        s: &str,
        at: At,
        c: &mut Check<'v>,
    ) -> Result<(), Fail<'v>> {
        let max = usize_of(obj.get("maxLength"));
        let min = usize_of(obj.get("minLength"));
        if max.is_some() || min.is_some() {
            let len = c.char_len(s)?;
            if max.is_some_and(|m| len > m) {
                return Err(fail(at, "string is longer than maxLength"));
            }
            if min.is_some_and(|m| len < m) {
                return Err(fail(at, "string is shorter than minLength"));
            }
        }
        if let Some(p) = obj.get("pattern").and_then(Value::as_str)
            && !self.matches(p, s, c)?
        {
            return Err(fail(at, "string does not match its pattern"));
        }
        Ok(())
    }

    fn number(
        &self,
        obj: &Map<String, Value>,
        v: &Value,
        at: At,
        c: &mut Check<'_>,
    ) -> Result<(), Fail<'static>> {
        use std::cmp::Ordering::{Greater, Less};
        // `None` (not comparable) refuses: fail closed.
        let vs = |k: &str| obj.get(k).map(|b| num_cmp(v, b));
        if vs("maximum").is_some_and(|o| o.is_none_or(|o| o == Greater)) {
            return Err(fail(at, "number is above maximum"));
        }
        if vs("exclusiveMaximum").is_some_and(|o| o.is_none_or(|o| o != Less)) {
            return Err(fail(at, "number is not below exclusiveMaximum"));
        }
        if vs("minimum").is_some_and(|o| o.is_none_or(|o| o == Less)) {
            return Err(fail(at, "number is below minimum"));
        }
        if vs("exclusiveMinimum").is_some_and(|o| o.is_none_or(|o| o != Greater)) {
            return Err(fail(at, "number is not above exclusiveMinimum"));
        }
        match obj.get("multipleOf").map(|m| is_multiple_of(v, m)) {
            None | Some(Some(true)) => Ok(()),
            Some(Some(false)) => Err(fail(at, "number is not a multiple of multipleOf")),
            // Not told: the call is refused, under a `not` or an `if` too.
            Some(None) => {
                c.exhausted = true;
                Err(WORK)
            }
        }
    }

    fn array<'v>(
        &'v self,
        obj: &'v Map<String, Value>,
        items: &'v [Value],
        at: At,
        depth: usize,
        c: &mut Check<'v>,
    ) -> Result<(), Fail<'v>> {
        if usize_of(obj.get("maxItems")).is_some_and(|m| items.len() > m) {
            return Err(fail(at, "list has more items than maxItems"));
        }
        if usize_of(obj.get("minItems")).is_some_and(|m| items.len() < m) {
            return Err(fail(at, "list has fewer items than minItems"));
        }
        if obj.get("uniqueItems") == Some(&Value::Bool(true)) {
            // A pair costs steps in proportion to its smaller item.
            let mut works = Vec::with_capacity(items.len());
            for i in items {
                let w = eq_work(i, MAX_STEPS.saturating_sub(c.steps).saturating_add(1));
                charge(c, w)?;
                works.push(w);
            }
            for (i, a) in items.iter().enumerate() {
                for (j, b) in items.iter().enumerate().skip(i + 1) {
                    charge(c, 1 + works[i].min(works[j]))?;
                    if json_eq(a, b) {
                        return Err(fail(at, "list items are not unique"));
                    }
                }
            }
        }
        let (positional, rest): (Option<&Vec<Value>>, Option<&Value>) = match self.dialect {
            Dialect::Draft2020 => (
                obj.get("prefixItems").and_then(Value::as_array),
                obj.get("items"),
            ),
            Dialect::Draft7 => match obj.get("items") {
                Some(Value::Array(l)) => (Some(l), obj.get("additionalItems")),
                other => (None, other),
            },
        };
        let skip = positional.map_or(0, Vec::len);
        if let Some(pos) = positional {
            for (i, (s, it)) in pos.iter().zip(items).enumerate() {
                let here = c.child(at, Seg::Index(i));
                self.check(s, it, here, depth + 1, c)?;
            }
        }
        if let Some(s) = rest {
            for (i, it) in items.iter().enumerate().skip(skip) {
                let here = c.child(at, Seg::Index(i));
                self.check(s, it, here, depth + 1, c)?;
            }
        }
        if let Some(s) = obj.get("contains") {
            let mut found = 0usize;
            for it in items {
                if self.check(s, it, at, depth + 1, c).is_ok() {
                    found += 1;
                }
                budget(c)?;
            }
            let (min, max) = match self.dialect {
                Dialect::Draft2020 => (
                    usize_of(obj.get("minContains")).unwrap_or(1),
                    usize_of(obj.get("maxContains")),
                ),
                Dialect::Draft7 => (1, None),
            };
            if found < min {
                return Err(fail(
                    at,
                    "list does not hold enough items matching contains",
                ));
            }
            if max.is_some_and(|m| found > m) {
                return Err(fail(at, "list holds too many items matching contains"));
            }
        }
        Ok(())
    }

    /// `name` checked against `propertyNames`: on its own list of places
    /// (a name has none), sharing the budget.
    fn name_allowed(
        &self,
        s: &Value,
        name: &str,
        depth: usize,
        c: &mut Check<'_>,
    ) -> Result<bool, Fail<'static>> {
        // The copy is work in proportion to the name.
        charge(c, text_steps(name))?;
        let name = Value::String(name.to_string());
        let mut sub = Check::new(c.steps, c.match_work, c.exhausted);
        let held = self.check(s, &name, ROOT, depth, &mut sub).is_ok();
        (c.steps, c.match_work, c.exhausted) = (sub.steps, sub.match_work, sub.exhausted);
        budget(c)?;
        Ok(held)
    }

    fn object<'v>(
        &'v self,
        obj: &'v Map<String, Value>,
        v: &'v Value,
        map: &'v Map<String, Value>,
        at: At,
        depth: usize,
        c: &mut Check<'v>,
    ) -> Result<(), Fail<'v>> {
        if usize_of(obj.get("maxProperties")).is_some_and(|m| map.len() > m) {
            return Err(fail(at, "object has more properties than maxProperties"));
        }
        if usize_of(obj.get("minProperties")).is_some_and(|m| map.len() < m) {
            return Err(fail(at, "object has fewer properties than minProperties"));
        }
        // Each name looked up costs its bytes (a long name against a long
        // key compares both).
        if let Some(Value::Array(req)) = obj.get("required") {
            for k in req.iter().filter_map(Value::as_str) {
                charge(c, text_steps(k))?;
                if !map.contains_key(k) {
                    return Err(Fail {
                        why: Why::Missing(k),
                        at,
                    });
                }
            }
        }
        let needs = |list: &'v Value, key: &'v str, c: &mut Check<'v>| -> Result<(), Fail<'v>> {
            for k in list
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
            {
                charge(c, text_steps(k))?;
                if !map.contains_key(k) {
                    return Err(Fail {
                        why: Why::Needs(key, k),
                        at,
                    });
                }
            }
            Ok(())
        };
        if let Some(Value::Object(dr)) = obj.get("dependentRequired") {
            for (key, list) in dr {
                charge(c, text_steps(key))?;
                if map.contains_key(key) {
                    needs(list, key, c)?;
                }
            }
        }
        if let Some(Value::Object(ds)) = obj.get("dependentSchemas") {
            for (key, s) in ds {
                charge(c, text_steps(key))?;
                if map.contains_key(key) {
                    self.check(s, v, at, depth + 1, c)?;
                }
            }
        }
        if let Some(Value::Object(deps)) = obj.get("dependencies") {
            for (key, d) in deps {
                charge(c, text_steps(key))?;
                if !map.contains_key(key) {
                    continue;
                }
                if d.is_array() {
                    needs(d, key, c)?;
                } else {
                    self.check(d, v, at, depth + 1, c)?;
                }
            }
        }
        let props = obj.get("properties").and_then(Value::as_object);
        let pattern_props = obj.get("patternProperties").and_then(Value::as_object);
        let additional = obj.get("additionalProperties");
        let names = obj.get("propertyNames");
        if props.is_none() && pattern_props.is_none() && additional.is_none() && names.is_none() {
            return Ok(());
        }
        for (k, val) in map {
            // Reading a key is work in proportion to it.
            charge(c, text_steps(k))?;
            let here = c.child(at, Seg::Key(k));
            if let Some(s) = names
                && !self.name_allowed(s, k, depth + 1, c)?
            {
                return Err(fail(here, "argument name is not allowed"));
            }
            let mut matched = false;
            if let Some(s) = props.and_then(|p| p.get(k)) {
                matched = true;
                self.check(s, val, here, depth + 1, c)?;
            }
            for (p, s) in pattern_props.into_iter().flatten() {
                if self.matches(p, k, c)? {
                    matched = true;
                    self.check(s, val, here, depth + 1, c)?;
                }
            }
            if !matched && let Some(s) = additional {
                if s == &Value::Bool(false) {
                    return Err(Fail {
                        why: Why::Unexpected(k),
                        at,
                    });
                }
                self.check(s, val, here, depth + 1, c)?;
            }
        }
        Ok(())
    }

    fn logic<'v>(
        &'v self,
        obj: &'v Map<String, Value>,
        v: &'v Value,
        at: At,
        depth: usize,
        c: &mut Check<'v>,
    ) -> Result<(), Fail<'v>> {
        let list = |k: &str| obj.get(k).and_then(Value::as_array);
        for s in list("allOf").into_iter().flatten() {
            self.check(s, v, at, depth + 1, c)?;
        }
        if let Some(any) = list("anyOf") {
            let mut ok = false;
            for s in any {
                if self.check(s, v, at, depth + 1, c).is_ok() {
                    ok = true;
                    break;
                }
                budget(c)?;
            }
            if !ok {
                return Err(fail(at, "value matches none of anyOf"));
            }
        }
        if let Some(one) = list("oneOf") {
            let mut hits = 0;
            for s in one {
                if self.check(s, v, at, depth + 1, c).is_ok() {
                    hits += 1;
                }
                budget(c)?;
            }
            if hits != 1 {
                return Err(fail(at, "value does not match exactly one of oneOf"));
            }
        }
        if let Some(s) = obj.get("not") {
            let held = self.check(s, v, at, depth + 1, c).is_ok();
            budget(c)?;
            if held {
                return Err(fail(at, "value matches what not forbids"));
            }
        }
        if let Some(s) = obj.get("if") {
            let held = self.check(s, v, at, depth + 1, c).is_ok();
            budget(c)?;
            let branch = if held {
                obj.get("then")
            } else {
                obj.get("else")
            };
            if let Some(b) = branch {
                self.check(b, v, at, depth + 1, c)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use serde_json::json;

    fn ok(schema: Value, v: Value) -> bool {
        compile(&schema).unwrap().validate(&v).is_ok()
    }

    fn why_unverifiable(schema: Value) -> String {
        compile(&schema).unwrap_err().0
    }

    /// A schema made of `n` properties, each with its own pattern of
    /// `len` bytes (`len` even), light: its filler is `\b`, of weight 0.
    fn with_patterns(n: usize, len: usize) -> Value {
        let props: Map<String, Value> = (0..n)
            .map(|i| {
                let p = format!("{i:04}{}", "\\b".repeat(len.saturating_sub(4) / 2));
                (format!("p{i}"), json!({"pattern": p}))
            })
            .collect();
        json!({"type": "object", "properties": props})
    }

    /// `multipleOf` is exact for integers and integral floats, and a
    /// fraction is never a multiple of an integer (the audit's case).
    #[test]
    fn multiple_of_is_exact() {
        assert!(!ok(json!({"multipleOf": 1}), json!(10000000000.5)));
        assert!(!ok(
            json!({"type": "integer", "multipleOf": 1}),
            json!(1e10 + 0.5)
        ));
        assert!(ok(json!({"multipleOf": 1}), json!(10000000000_u64)));
        assert!(ok(json!({"multipleOf": 3}), json!(u64::MAX)));
        assert!(!ok(json!({"multipleOf": 2}), json!(u64::MAX)));
        assert!(ok(
            json!({"multipleOf": 7}),
            json!(9007199254740993_i64 * 7 / 7 * 7)
        ));
        assert!(!ok(json!({"multipleOf": 2}), json!(9007199254740993_i64)));
        assert!(ok(json!({"multipleOf": 2.0}), json!(1e20)));
        assert!(ok(json!({"multipleOf": 0.1}), json!(3)));
        assert!(ok(json!({"multipleOf": 0.01}), json!(19.99)));
        assert!(!ok(json!({"multipleOf": 0.01}), json!(19.995)));
        assert!(
            !ok(json!({"multipleOf": 1e-300}), json!(1e300)),
            "overflow refuses"
        );
        assert_eq!(is_multiple_of(&json!("x"), &json!(1)), None);
        assert_eq!(is_multiple_of(&json!(1), &json!(0)), None);
    }

    /// A number written another way, too large to be told a multiple, never
    /// takes the branch its integer form is refused in.
    #[test]
    fn attack_a_multiple_that_cannot_be_told_takes_no_branch() {
        let when = json!({"if": {"multipleOf": 0.5}, "then": {"maximum": 5}});
        for n in [json!(10_000_000_000_000_000_u64), json!(1e16), json!(1e300)] {
            assert!(!ok(when.clone(), n.clone()), "{n}");
        }
        assert!(ok(when, json!(1.2)), "told: no multiple");
        for divisor in [json!(2), json!(0.5), json!(2.0)] {
            for schema in [
                json!({"multipleOf": divisor}),
                json!({"not": {"multipleOf": divisor}}),
                json!({"oneOf": [{"multipleOf": divisor}, {}]}),
            ] {
                assert!(!ok(schema.clone(), json!(1e300)), "{schema}");
            }
        }
        assert!(ok(json!({"not": {"multipleOf": 2}}), json!(3)));
        assert!(ok(json!({"not": {"multipleOf": 2}}), json!(2.5)));
    }

    /// Bounds compare exactly beyond 2^53, integers against floats too.
    #[test]
    fn bounds_compare_exactly_past_two_to_the_53() {
        let big = 9007199254740993_u64; // 2^53 + 1, not a float
        assert!(!ok(json!({"maximum": 9007199254740992_u64}), json!(big)));
        assert!(!ok(json!({"maximum": 9007199254740992.0}), json!(big)));
        assert!(ok(json!({"maximum": big}), json!(big)));
        assert!(!ok(json!({"exclusiveMaximum": big}), json!(big)));
        assert!(!ok(json!({"minimum": big}), json!(9007199254740992_u64)));
        assert!(!ok(json!({"exclusiveMinimum": big}), json!(big)));
        assert!(ok(json!({"minimum": -1.5}), json!(-1)));
        assert!(!ok(json!({"maximum": -1.5}), json!(-1)));
        assert!(!ok(json!({"maximum": 2.5}), json!(3)));
        assert!(ok(json!({"maximum": 2.5}), json!(2)));
        assert!(ok(json!({"maximum": 1e30}), json!(u64::MAX)));
        assert!(!ok(json!({"minimum": 1e30}), json!(u64::MAX)));
        assert!(ok(json!({"minimum": -1e30}), json!(i64::MIN)));
        // Floats beyond any integer: their sign decides.
        assert!(ok(json!({"maximum": 1e300}), json!(u64::MAX)));
        assert!(!ok(json!({"maximum": -1e300}), json!(i64::MIN)));
        assert!(ok(json!({"minimum": -1e300}), json!(i64::MIN)));
        assert!(!ok(json!({"minimum": 1e300}), json!(u64::MAX)));
        assert!(ok(json!({"maximum": 1.5}), json!(1.25)));
        assert_eq!(num_cmp(&json!("x"), &json!(1)), None);
    }

    /// `.` keeps its ECMA meaning: no line terminator of any kind; inside
    /// a class it is a dot.
    #[test]
    fn a_dot_never_matches_a_line_terminator() {
        for text in ["a\nb", "a\rb", "a\u{2028}b", "a\u{2029}b"] {
            assert!(!ok(json!({"pattern": "^a.b$"}), json!(text)), "{text:?}");
        }
        assert!(ok(json!({"pattern": "^a.b$"}), json!("a-b")));
        assert!(ok(json!({"pattern": "^a[.]b$"}), json!("a.b")));
        assert!(!ok(json!({"pattern": "^a[.]b$"}), json!("a-b")));
        assert!(ok(json!({"pattern": "^a\\.b$"}), json!("a.b")));
    }

    /// Pattern passes are charged to the budget: a long text read by many
    /// patterns is refused as too much work, even inside a branch.
    #[test]
    fn pattern_work_is_charged_to_the_budget() {
        let long = "a".repeat(1 << 20);
        let branches: Vec<Value> = (0..9)
            .map(|i| json!({"pattern": format!("^b{i}")}))
            .collect();
        let s = json!({"anyOf": branches});
        let started = std::time::Instant::now();
        let got = compile(&s).unwrap().validate(&json!(long)).unwrap_err().0;
        assert_eq!(
            got,
            "the arguments take more work to check than Vauban allows"
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
        // Under the budget a text of up to 64 KiB is read; one byte more
        // under a pattern is refused.
        let one = compile(&json!({"pattern": "^a+$"})).unwrap();
        assert!(
            one.validate(&json!(&long[..MAX_PATTERN_TEXT_BYTES]))
                .is_ok()
        );
        let over = &long[..=MAX_PATTERN_TEXT_BYTES];
        assert!(
            one.validate(&json!(over))
                .unwrap_err()
                .0
                .contains("more work")
        );
        // Keys read by patternProperties are charged too.
        let keys: Map<String, Value> = (0..300)
            .map(|i| (format!("{i}{}", "k".repeat(30_000)), json!(1)))
            .collect();
        let pp = json!({"patternProperties": {"^z": true}});
        assert!(
            compile(&pp)
                .unwrap()
                .validate(&Value::Object(keys))
                .is_err()
        );
    }

    /// Dependent schemas read the instance itself, not a copy.
    #[test]
    fn dependent_schemas_read_the_instance() {
        let s = json!({
            "dependentSchemas": {"a": {"required": ["b"]}},
        });
        assert!(ok(s.clone(), json!({"a": 1, "b": 2})));
        assert!(!ok(s, json!({"a": 1})));
        let d7 = json!({"$schema": "http://json-schema.org/draft-07/schema#",
                        "dependencies": {"a": {"required": ["b"]}}});
        assert!(!ok(d7, json!({"a": 1})));
    }

    /// The keyword lists are frozen: a keyword added or dropped is a
    /// decision, made here.
    #[test]
    fn keyword_lists_are_frozen() {
        let frozen = [
            (
                CHECKED_2020_12,
                "$ref,$defs,definitions,type,enum,const,multipleOf,maximum,exclusiveMaximum,minimum,exclusiveMinimum,maxLength,minLength,pattern,maxItems,minItems,uniqueItems,maxContains,minContains,maxProperties,minProperties,required,dependentRequired,properties,patternProperties,additionalProperties,propertyNames,dependentSchemas,prefixItems,items,contains,allOf,anyOf,oneOf,not,if,then,else",
            ),
            (
                CHECKED_DRAFT_7,
                "$ref,definitions,type,enum,const,multipleOf,maximum,exclusiveMaximum,minimum,exclusiveMinimum,maxLength,minLength,pattern,maxItems,minItems,uniqueItems,maxProperties,minProperties,required,properties,patternProperties,additionalProperties,propertyNames,dependencies,items,additionalItems,contains,allOf,anyOf,oneOf,not,if,then,else",
            ),
            (
                UNVERIFIABLE,
                "$dynamicRef,$dynamicAnchor,$recursiveRef,$recursiveAnchor,$anchor,$vocabulary,unevaluatedProperties,unevaluatedItems",
            ),
        ];
        for (list, want) in frozen {
            assert_eq!(list.join(","), want);
        }
        // What compile refuses, frozen with the version web's kept
        // verdicts are tied to: change one, raise CHECKER_VERSION.
        assert_eq!(
            (
                CHECKER_VERSION,
                MAX_SCHEMA_BYTES,
                MAX_SCHEMA_DEPTH,
                MAX_PATTERN_BYTES,
                MAX_PATTERNS,
                MAX_TOTAL_PATTERN_BYTES,
                REGEX_SIZE_LIMIT,
                MAX_PATH_BYTES,
            ),
            (5, 65_536, 64, 1024, 32, 16_384, 512 << 10, 4 << 20)
        );
        // Version 5: the paths of the subschemas are bounded together.
        // Version 4: `\a` and `\U` (a bell and a hex escape in Rust, a
        // syntax error in ECMA-262) are refused.
        // Version 3: a `-` next to a set escape inside a class is refused.
        // Version 2: pattern weight, counts, text length and match work.
        assert_eq!(
            (
                MAX_REPEAT,
                MAX_PATTERN_WEIGHT,
                MAX_TOTAL_PATTERN_WEIGHT,
                MAX_PATTERN_TEXT_BYTES,
                MAX_MATCH_WORK,
                UNENFORCED_ANNOTATIONS.join(","),
            ),
            (
                256,
                2048,
                8192,
                65_536,
                3_000_000,
                "format,contentEncoding,contentMediaType,contentSchema".to_string()
            )
        );
    }

    /// The schema with the longest paths [`compile`] accepts, each of its
    /// subschemas using every annotation that is not enforced: all are listed.
    #[test]
    fn limit_an_accepted_schema_is_always_listed_whole() {
        const SUBSCHEMAS: usize = 650;
        let named = |length: usize| {
            let all = json!({"format": "a", "contentEncoding": "a",
                             "contentMediaType": "a", "contentSchema": {}});
            let list = vec![all; SUBSCHEMAS];
            json!({"properties": {"n".repeat(length): {"allOf": list}}})
        };
        let (mut accepted, mut refused) = (1, MAX_SCHEMA_BYTES);
        while refused - accepted > 1 {
            let length = (accepted + refused) / 2;
            match compile(&named(length)) {
                Ok(_) => accepted = length,
                Err(_) => refused = length,
            }
        }
        let paths = SUBSCHEMAS * accepted;
        assert!(paths > MAX_PATH_BYTES - MAX_PATH_BYTES / 50, "{paths}");
        let listed = unenforced_annotations(&named(accepted));
        assert_eq!(listed.len(), SUBSCHEMAS * UNENFORCED_ANNOTATIONS.len());
    }

    #[test]
    fn a_schema_has_at_most_32_patterns_and_16_kib_of_them() {
        assert!(compile(&with_patterns(MAX_PATTERNS, 8)).is_ok());
        assert_eq!(
            why_unverifiable(with_patterns(MAX_PATTERNS + 1, 8)),
            "it has more than 32 patterns"
        );
        // The same pattern twice counts once.
        let twice = json!({"properties": {
            "a": {"pattern": "^x$"}, "b": {"pattern": "^x$"}}});
        assert!(compile(&twice).is_ok());
        assert!(compile(&with_patterns(16, 1024)).is_ok(), "16 KiB exactly");
        assert_eq!(
            why_unverifiable(with_patterns(17, 1024)),
            "its patterns add up to more than 16 KiB"
        );
    }

    /// A pattern's weight (about its automaton size) is bounded alone and
    /// over the schema: heavy patterns are refused before they compile.
    #[test]
    fn pattern_weight_is_bounded_alone_and_together() {
        assert!(
            why_unverifiable(json!({"pattern": "\\p{L}{40}"})).contains("too complex to check")
        );
        assert!(compile(&json!({"pattern": "\\p{L}{4}"})).is_ok());
        let heavy: Map<String, Value> = (0..16)
            .map(|i| {
                (
                    format!("p{i}"),
                    json!({"pattern": format!("{i}[ab]{{256}}(?:x{{2}}){{3}}[ab]{{256}}c")}),
                )
            })
            .collect();
        assert!(why_unverifiable(json!({"properties": heavy})).contains("too complex together"));
        assert_eq!(ecma_to_rust("abc").unwrap().1, BASE_WEIGHT + 3);
        assert_eq!(ecma_to_rust("(?:ab){3}").unwrap().1, BASE_WEIGHT + 9);
        assert_eq!(ecma_to_rust("a|b*").unwrap().1, BASE_WEIGHT + 4);
        assert_eq!(
            ecma_to_rust(".{2,5}").unwrap().1,
            BASE_WEIGHT + 5 * WIDE_CLASS_WEIGHT
        );
        assert_eq!(ecma_to_rust("a{2,}").unwrap().1, BASE_WEIGHT + 3);
        assert_eq!(ecma_to_rust("a{,2}").unwrap().0, "a\\{,2\\}");
        assert!(ecma_to_rust("a{257}").is_err());
        assert!(ecma_to_rust("a{1,257}").is_err());
    }

    /// The audit's case: 1 840 patterns in one schema are refused at
    /// once, never compiled one by one.
    #[test]
    fn eighteen_hundred_patterns_are_refused_fast() {
        let started = std::time::Instant::now();
        assert!(why_unverifiable(with_patterns(1840, 8)).contains("patterns"));
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
    }

    #[test]
    fn checks_each_family_of_keywords() {
        let s = json!({
            "type": "object",
            "required": ["path"],
            "properties": {
                "path": {"type": "string", "pattern": "^/srv/", "maxLength": 20},
                "n": {"type": "integer", "minimum": 1, "exclusiveMaximum": 10, "multipleOf": 2},
                "tags": {"type": "array", "items": {"enum": ["a", "b"]}, "uniqueItems": true}
            },
            "additionalProperties": false
        });
        assert!(ok(
            s.clone(),
            json!({"path": "/srv/x", "n": 4, "tags": ["a", "b"]})
        ));
        assert!(!ok(s.clone(), json!({})), "required");
        assert!(!ok(s.clone(), json!({"path": "/etc/x"})), "pattern");
        assert!(
            !ok(s.clone(), json!({"path": "/srv/x", "n": 3})),
            "multipleOf"
        );
        assert!(
            !ok(s.clone(), json!({"path": "/srv/x", "n": 10})),
            "exclusiveMaximum"
        );
        assert!(
            !ok(s.clone(), json!({"path": "/srv/x", "tags": ["a", "a"]})),
            "unique"
        );
        assert!(
            !ok(s.clone(), json!({"path": "/srv/x", "tags": ["c"]})),
            "enum"
        );
        assert!(
            !ok(s, json!({"path": "/srv/x", "force": true})),
            "additional"
        );
    }

    #[test]
    fn refusals_name_the_place_and_the_rule_never_the_value() {
        let c = compile(&json!({"properties": {"a": {"type": "string", "maxLength": 2}}})).unwrap();
        let e = c.validate(&json!({"a": "secret-value"})).unwrap_err().0;
        assert_eq!(e, "string is longer than maxLength (at /a)");
        assert!(!e.contains("secret"));
        let e = compile(&json!({"required": ["path"]}))
            .unwrap()
            .validate(&json!({}))
            .unwrap_err()
            .0;
        assert_eq!(e, "missing required argument: path");
    }

    #[test]
    fn integers_and_floats_compare_by_value() {
        assert!(ok(json!({"type": "integer"}), json!(1.0)));
        assert!(!ok(json!({"type": "integer"}), json!(1.5)));
        assert!(ok(json!({"enum": [1]}), json!(1.0)));
        assert!(ok(json!({"const": {"a": [1.0]}}), json!({"a": [1]})));
        assert!(ok(json!({"multipleOf": 0.0001}), json!(0.0075)));
        assert!(!ok(json!({"multipleOf": 0.0001}), json!(0.00751)));
        assert!(!ok(json!({"multipleOf": 0.5}), json!(1e308)));
    }

    #[test]
    fn big_unsigned_numbers_and_aliased_refs() {
        let big = json!(u64::MAX);
        assert!(json_eq(&big, &json!(u64::MAX)));
        assert!(!json_eq(&big, &json!(u64::MAX - 1)));
        assert!(ok(json!({"enum": [u64::MAX]}), json!(u64::MAX)));
        // Two $ref naming one place, one of them percent-encoded: read once.
        let s = json!({"$defs": {"a b": {"type": "string"}},
                       "properties": {"x": {"$ref": "#/$defs/a%20b"}, "y": {"$ref": "#/$defs/a b"}}});
        assert!(ok(s.clone(), json!({"x": "s", "y": "t"})));
        assert!(!ok(s, json!({"x": 1})));
        assert!(ok(json!({"minLength": 1.0, "maxItems": 2.0}), json!("a")));
        assert!(!ok(json!({"type": ["string", "null"]}), json!(1)));
        assert!(ok(json!({"type": ["string", "null"]}), Value::Null));
        assert!(!ok(json!({"multipleOf": 2}), json!(3)));
        assert!(!ok(json!(false), json!(1)));
    }

    /// A `$ref` the compile did not read allows nothing: the value is
    /// refused, not left unchecked.
    #[test]
    fn a_ref_that_was_not_read_refuses_the_value() {
        let schema = json!({"$defs": {"s": {"type": "string"}}, "$ref": "#/$defs/s"});
        let mut compiled = compile(&schema).unwrap();
        assert!(compiled.validate(&json!("x")).is_ok());
        compiled.refs.clear();
        assert!(compiled.validate(&json!("x")).is_err());
    }

    #[test]
    fn refs_composition_and_conditions() {
        let s = json!({
            "$defs": {"pos": {"type": "integer", "minimum": 0}},
            "properties": {
                "a": {"$ref": "#/$defs/pos"},
                "b": {"oneOf": [{"type": "string"}, {"type": "integer"}]},
                "c": {"not": {"const": "root"}},
                "d": {"if": {"type": "string"}, "then": {"minLength": 2}, "else": {"type": "null"}}
            },
            "anyOf": [{"required": ["a"]}, {"required": ["b"]}],
            "allOf": [{"maxProperties": 3}]
        });
        assert!(ok(s.clone(), json!({"a": 1, "c": "me", "d": "xy"})));
        assert!(!ok(s.clone(), json!({"a": -1})), "$ref");
        assert!(!ok(s.clone(), json!({"c": "x"})), "anyOf");
        assert!(!ok(s.clone(), json!({"a": 1, "c": "root"})), "not");
        assert!(!ok(s.clone(), json!({"a": 1, "d": "x"})), "then");
        assert!(!ok(s.clone(), json!({"a": 1, "d": 3})), "else");
        assert!(
            !ok(s, json!({"a": 1, "b": 2, "c": "x", "d": null})),
            "allOf"
        );
    }

    #[test]
    fn objects_arrays_and_dependencies() {
        let s = json!({
            "patternProperties": {"^x_": {"type": "integer"}},
            "propertyNames": {"maxLength": 5},
            "dependentRequired": {"user": ["host"]},
            "dependentSchemas": {"port": {"required": ["host"]}},
            "minProperties": 1,
            "properties": {
                "list": {"prefixItems": [{"type": "string"}], "items": {"type": "integer"},
                         "contains": {"const": 7}, "maxContains": 1, "minItems": 2, "maxItems": 3}
            }
        });
        assert!(ok(s.clone(), json!({"x_a": 1, "list": ["s", 7]})));
        assert!(!ok(s.clone(), json!({})), "minProperties");
        assert!(!ok(s.clone(), json!({"x_a": "1"})), "patternProperties");
        assert!(!ok(s.clone(), json!({"toolong": 1})), "propertyNames");
        assert!(!ok(s.clone(), json!({"user": "u"})), "dependentRequired");
        assert!(!ok(s.clone(), json!({"port": 1})), "dependentSchemas");
        assert!(!ok(s.clone(), json!({"list": [1, 7]})), "prefixItems");
        assert!(!ok(s.clone(), json!({"list": ["s", 7, 7]})), "maxContains");
        assert!(!ok(s.clone(), json!({"list": ["s", 8]})), "contains");
        assert!(!ok(s, json!({"list": ["s"]})), "minItems");
    }

    #[test]
    fn draft_07_reads_its_own_keywords() {
        let s = json!({
            "$schema": "http://json-schema.org/draft-07/schema#",
            "definitions": {"s": {"type": "string"}},
            "properties": {
                "t": {"items": [{"type": "string"}], "additionalItems": false},
                "r": {"$ref": "#/definitions/s", "maxLength": 1}
            },
            "dependencies": {"a": ["b"], "c": {"required": ["d"]}}
        });
        let c = compile(&s).unwrap();
        assert_eq!(c.dialect(), Dialect::Draft7);
        assert!(
            c.validate(&json!({"t": ["x"], "r": "long is fine next to $ref"}))
                .is_ok()
        );
        assert!(
            c.validate(&json!({"t": ["x", 1]})).is_err(),
            "additionalItems"
        );
        assert!(c.validate(&json!({"a": 1})).is_err(), "dependencies list");
        assert!(c.validate(&json!({"c": 1})).is_err(), "dependencies schema");
        assert!(
            why_unverifiable(
                json!({"$schema": "http://json-schema.org/draft-07/schema#", "prefixItems": []})
            )
            .contains("unknown keyword prefixItems")
        );
    }

    #[test]
    fn what_is_not_checked_is_refused_with_its_reason() {
        for (schema, why) in [
            (
                json!({"unevaluatedProperties": false}),
                "unevaluatedProperties",
            ),
            (json!({"$dynamicRef": "#x"}), "$dynamicRef"),
            (json!({"nullable": true}), "unknown keyword nullable"),
            (
                json!({"$ref": "https://example.com/s.json"}),
                "outside the schema",
            ),
            (json!({"$ref": "#anchor"}), "outside the schema"),
            (json!({"$ref": "#/$defs/missing"}), "does not exist"),
            (json!({"properties": {"a": {"$id": "x"}}}), "$id inside"),
            (json!({"pattern": "(a)\\1"}), "safe matcher"),
            (json!({"pattern": "(?=a)"}), "safe matcher"),
            (
                json!({"$schema": "http://json-schema.org/draft-04/schema#"}),
                "not a dialect",
            ),
            (json!({"minimum": "1"}), "minimum is not a number"),
            (json!({"type": "date"}), "type is not"),
            (json!({"properties": []}), "properties is not"),
            (json!({"anyOf": []}), "anyOf is not"),
            (json!({"properties": {"a": 3}}), "neither an object"),
            (
                json!({"pattern": "a".repeat(MAX_PATTERN_BYTES + 1)}),
                "longer than",
            ),
            (json!({"$id": 3}), "$id is not a string"),
            (json!({"$schema": 7}), "$schema is not a string"),
            (json!({"patternProperties": []}), "patternProperties is not"),
            (json!({"patternProperties": {"(?=x)": {}}}), "safe matcher"),
            (json!({"type": 3}), "type is not"),
            (json!({"type": []}), "type is not"),
            (json!({"enum": 1}), "enum is not"),
            (json!({"multipleOf": 0}), "multipleOf is not"),
            (json!({"maxLength": -1}), "maxLength is not"),
            (json!({"uniqueItems": 1}), "uniqueItems is not"),
            (json!({"pattern": 1}), "pattern is not"),
            (json!({"required": [1]}), "required is not"),
            (
                json!({"dependentRequired": {"a": [1]}}),
                "dependentRequired is not",
            ),
            (json!({"$ref": 1}), "$ref is not"),
            (
                json!({"properties": {"a": true}, "$ref": "#/properties"}),
                "unknown keyword a",
            ),
            (
                json!({"$schema": "http://json-schema.org/draft-07/schema#", "dependencies": []}),
                "dependencies is not an object",
            ),
            (
                json!({"$schema": "http://json-schema.org/draft-07/schema#", "dependencies": {"a": [1]}}),
                "made of name lists",
            ),
        ] {
            let got = why_unverifiable(schema.clone());
            assert!(got.contains(why), "{schema}: {got}");
        }
    }

    #[test]
    fn annotations_and_extensions_carry_no_rule() {
        let s = json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$id": "urn:tool", "$comment": "c", "title": "t", "description": "d",
            "default": 1, "examples": [1], "format": "email", "deprecated": false,
            "readOnly": false, "writeOnly": false, "x-vendor": {"anything": true},
            "contentMediaType": "text/plain", "contentEncoding": "base64"
        });
        assert!(ok(s, json!("not an email at all")));
    }

    /// Nesting the arguments past the depth budget inside a `not`, `if`,
    /// `anyOf`, `oneOf`, `contains` or `propertyNames` branch refuses the
    /// call: a branch that ran out of budget is never read as "not taken".
    #[test]
    fn a_branch_out_of_depth_refuses_the_call() {
        let mut deep = json!({"secret": 1});
        for _ in 0..(MAX_CHECK_DEPTH + 4) {
            deep = json!({ "a": deep });
        }
        let bad = json!({"anyOf": [{"required": ["secret"]},
                                   {"additionalProperties": {"$ref": "#/$defs/bad"}}]});
        let schemas = [
            json!({"$defs": {"bad": bad}, "not": {"$ref": "#/$defs/bad"}}),
            json!({"$defs": {"bad": bad}, "if": {"$ref": "#/$defs/bad"}, "else": true, "then": false}),
            json!({"$defs": {"bad": bad},
                   "anyOf": [{"not": {"$ref": "#/$defs/bad"}}, {"type": "string"}]}),
            json!({"$defs": {"bad": bad},
                   "oneOf": [{"not": {"$ref": "#/$defs/bad"}}, {"type": "string"}]}),
        ];
        for schema in schemas {
            let e = compile(&schema).unwrap().validate(&deep).unwrap_err();
            assert!(e.0.contains("more work"), "{schema}: {}", e.0);
        }
        let shallow = json!({"a": {"secret": 1}});
        let not = compile(&json!({"$defs": {"bad": bad}, "not": {"$ref": "#/$defs/bad"}})).unwrap();
        assert!(
            not.validate(&shallow).is_err(),
            "the rule itself still holds"
        );
    }

    /// Patterns keep their ECMA-262 meaning: `\d` and `\w` are ASCII, so
    /// look-alike digits from other scripts are refused.
    #[test]
    fn patterns_read_digits_and_words_as_ascii() {
        let digits = json!({"type": "string", "pattern": "^\\d{1,6}$"});
        assert!(ok(digits.clone(), json!("123")));
        assert!(
            !ok(digits, json!("\u{661}\u{662}\u{663}")),
            "Arabic-Indic digits"
        );
        let word = json!({"type": "string", "pattern": "^[\\w.-]+$"});
        assert!(ok(word.clone(), json!("a_b.c-1")));
        assert!(!ok(word, json!("caf\u{e9}")));
        let edge = json!({"type": "string", "pattern": "\\bid\\b"});
        assert!(ok(edge.clone(), json!("the id here")));
        assert!(
            ok(edge, json!("\u{e9}id\u{e9}")),
            "ECMA: an accented letter is not a word character, so the boundary holds"
        );
        let escaped = json!({"type": "string", "pattern": "^\\\\d$"});
        assert!(
            ok(escaped, json!("\\d")),
            "an escaped backslash stays literal"
        );
        assert!(
            why_unverifiable(json!({"type": "string", "pattern": "[\\D]"}))
                .contains("inside a character class")
        );
        let others = json!({"type": "string", "pattern": "^\\w\\W\\D[\\d]$"});
        assert!(ok(others.clone(), json!("a b7")));
        assert!(!ok(others, json!("\u{e9} b7")), "\\w is ASCII only");
        let inner = json!({"type": "string", "pattern": "^a\\B"});
        assert!(ok(inner.clone(), json!("ab")));
        assert!(
            !ok(inner, json!("a\u{e9}")),
            "ECMA: an accented letter ends the word, so there is a boundary"
        );
        assert_eq!(
            ecma_to_rust("a\\").map(|r| r.0),
            Ok("a\\".to_string()),
            "a trailing backslash is kept"
        );
    }

    /// Limit: one long name above thousands of small schemas costs 64 KiB to
    /// send and would cost 128 MiB of paths. It is refused, and listing what
    /// is not enforced stops too; the largest plain schema is not concerned.
    #[test]
    fn limit_the_paths_of_a_schema_are_bounded_together() {
        let nested = |name: usize, count: usize| {
            let small: serde_json::Map<String, Value> = (0..count)
                .map(|i| (i.to_string(), json!({"format": "x"})))
                .collect();
            json!({"properties": {"n".repeat(name): {"properties": small}}})
        };
        let hostile = nested(30_000, 1_400);
        assert!(serde_json::to_vec(&hostile).unwrap().len() <= MAX_SCHEMA_BYTES);
        let Err(Unverifiable(why)) = compile(&hostile) else {
            panic!("compiled");
        };
        assert!(why.contains("too long together"), "{why}");
        let listed: usize = unenforced_annotations(&hostile)
            .iter()
            .map(String::len)
            .sum();
        assert!(listed <= MAX_LISTED_PATH_BYTES, "{listed}");
        assert!(listed > MAX_LISTED_PATH_BYTES / 2, "{listed}");
        let plain = nested(100, 2_500);
        assert!(compile(&plain).is_ok());
        assert_eq!(unenforced_annotations(&plain).len(), 2_500);
    }

    #[test]
    fn hostile_schemas_end_in_a_refusal() {
        // Too big.
        let big = json!({"description": "x".repeat(MAX_SCHEMA_BYTES)});
        assert!(why_unverifiable(big).contains("larger"));
        // Too deep.
        let mut deep = json!({});
        for _ in 0..=MAX_SCHEMA_DEPTH + 1 {
            deep = json!({"not": deep});
        }
        assert!(why_unverifiable(deep).contains("deeper"));
        // A loop of $ref never hangs.
        let looping =
            compile(&json!({"$defs": {"a": {"$ref": "#/$defs/a"}}, "$ref": "#/$defs/a"})).unwrap();
        assert!(
            looping
                .validate(&json!(1))
                .unwrap_err()
                .0
                .contains("more work")
        );
        // A small schema whose anyOf branches double at each of 40 levels
        // through $ref runs out of steps, then refuses.
        let mut defs = Map::new();
        defs.insert("d0".into(), json!({"type": "string"}));
        for i in 1..=40 {
            let r = format!("#/$defs/d{}", i - 1);
            defs.insert(
                format!("d{i}"),
                json!({"anyOf": [{"$ref": r}, {"$ref": r}]}),
            );
        }
        let tree = compile(&json!({"$defs": defs, "$ref": "#/$defs/d40"})).unwrap();
        assert!(
            tree.validate(&json!(1))
                .unwrap_err()
                .0
                .contains("more work")
        );
        // Comparisons cost in proportion to the values compared: a long
        // enum of big values against a big instance runs out of steps,
        // and so does a short unique list of big items.
        // 25 options of 1001 numbers fit in a 64 KiB schema; 50 valid items
        // each compared with every option was 1 250 comparisons priced 1 step
        // each, for over a million nodes of real work.
        let big: Vec<Value> = vec![json!(0); 1000];
        let mut options: Vec<Value> = (0..25)
            .map(|k| {
                let mut b = big.clone();
                b.push(json!(k));
                Value::Array(b)
            })
            .collect();
        options.push(json!("x"));
        let e = compile(&json!({ "items": { "enum": options } })).unwrap();
        let mut probe = big.clone();
        probe.push(json!(24)); // matches only the last big option
        let probes = vec![Value::Array(probe); 50];
        assert!(
            e.validate(&Value::Array(probes))
                .unwrap_err()
                .0
                .contains("more work")
        );
        assert!(
            e.validate(&json!(["x", "x"])).is_ok(),
            "small instances stay cheap"
        );
        let k = compile(&json!({ "const": Value::Array(big.clone()) })).unwrap();
        assert!(k.validate(&Value::Array(big.clone())).is_ok());
        let u = compile(&json!({"uniqueItems": true})).unwrap();
        let fat: Vec<Value> = (0..60)
            .map(|k| {
                let mut b = big.clone();
                b.push(json!(k));
                Value::Array(b)
            })
            .collect();
        assert!(
            u.validate(&Value::Array(fat))
                .unwrap_err()
                .0
                .contains("more work")
        );
        assert_eq!(
            eq_work(&json!({"k": "s"}), 1),
            1,
            "measuring stops at the cap"
        );
        assert_eq!(eq_work(&json!([[], "s".repeat(4096)]), 4), 4);
        // A large option costs a small instance nothing, however often it is
        // compared: 12 000 empty lists against one of 30 000 elements.
        let options = json!([vec![0; 30_000], []]);
        let lists = compile(&json!({"items": {"enum": options}})).unwrap();
        let started = std::time::Instant::now();
        assert!(lists.validate(&json!(vec![json!([]); 12_000])).is_ok());
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
        // Measuring is charged: 200 `const` branches over a 2 000-node
        // instance run out of steps instead of walking it 200 times free.
        let branches: Vec<Value> = (0..200).map(|k| json!({ "const": k })).collect();
        let many = compile(&json!({ "anyOf": branches })).unwrap();
        let wide = Value::Array(vec![json!(0); 2000]);
        assert!(many.validate(&wide).unwrap_err().0.contains("more work"));
        assert!(
            many.validate(&json!(199)).is_ok(),
            "a small instance stays cheap"
        );
        // Long unique lists cost steps too.
        let c = compile(&json!({"uniqueItems": true})).unwrap();
        let many: Vec<Value> = (0..1000).map(|i| json!(i)).collect();
        assert!(
            c.validate(&Value::Array(many))
                .unwrap_err()
                .0
                .contains("more work")
        );
    }

    #[test]
    fn pointers_and_percent_encoding() {
        assert_eq!(ref_pointer("#").as_deref(), Some(""));
        assert_eq!(ref_pointer("#/a%25b").as_deref(), Some("/a%b"));
        assert_eq!(ref_pointer("#/a%2"), None);
        assert_eq!(ref_pointer("#/%FF"), None);
        assert_eq!(ref_pointer("x.json#/a"), None);
        let s = json!({"$defs": {"a/b": {"type": "string"}, "t~": {"type": "integer"}},
                       "properties": {"x": {"$ref": "#/$defs/a~1b"}, "y": {"$ref": "#/$defs/t~0"}}});
        assert!(ok(s.clone(), json!({"x": "s", "y": 1})));
        assert!(!ok(s, json!({"y": "s"})));
    }

    /// Audit: Rust reads `]` right after `[` as a literal, so `^[]a.]+$`
    /// accepted `"zzz"`. In ECMA-262 `[]` matches nothing, `[^]` anything.
    #[test]
    fn empty_and_full_classes_keep_their_ecma_meaning() {
        assert!(!ok(json!({"pattern": "^[]a.]+$"}), json!("zzz")));
        assert!(!ok(json!({"pattern": "^[]a.]+$"}), json!("a.]")));
        assert!(!ok(json!({"pattern": "[]"}), json!("anything")));
        assert!(ok(json!({"pattern": "^a[^]b$"}), json!("a\nb")));
        assert!(ok(json!({"pattern": "^a[^]b$"}), json!("a\u{2028}b")));
        assert!(!ok(json!({"pattern": "^a[^]b$"}), json!("ab")));
        assert!(ok(json!({"pattern": "^[^]]$"}), json!("x]")));
        assert!(!ok(json!({"pattern": "^[^]]$"}), json!("x")));
    }

    /// `[` inside a class is a literal in ECMA-262 (Rust nests a class).
    #[test]
    fn a_bracket_inside_a_class_is_a_literal() {
        assert!(ok(json!({"pattern": "^[[a]+$"}), json!("[a[")));
        assert!(ok(json!({"pattern": "^[[:alpha:]]$"}), json!(":]")));
        assert!(!ok(json!({"pattern": "^[[:alpha:]]$"}), json!("b")));
    }

    /// Syntax whose Rust meaning differs from ECMA-262 is refused.
    #[test]
    fn rust_only_regex_syntax_is_refused() {
        for p in [
            "(?i)abc",
            "(?s:.)",
            "a(?m)b",
            "(?P<n>a)",
            "[a&&b]",
            "[a--b]",
            "[a~~b]",
            "\\Aab",
            "ab\\z",
            "\\x{41}",
            "\\b{start}a",
            "[\\S]",
        ] {
            assert!(compile(&json!({"pattern": p})).is_err(), "{p}");
        }
        for p in [
            "(?:ab)+", "(?<n>a)b", "[a&b]", "[a-b-]", "[~]", "a\\/b", "\\u{41}",
        ] {
            assert!(compile(&json!({"pattern": p})).is_ok(), "{p}");
        }
    }

    /// `\s` and `\S` are ECMA-262 white space and line terminators.
    #[test]
    fn white_space_classes_are_ecma() {
        let non_space = json!({"pattern": "^\\S+$"});
        assert!(!ok(non_space.clone(), json!("a\u{FEFF}b")));
        assert!(
            ok(non_space.clone(), json!("a\u{85}b")),
            "NEL is no ECMA space"
        );
        assert!(ok(non_space, json!("ab")));
        let space = json!({"pattern": "^\\s+$"});
        for ws in [
            "\t\n\u{B}\u{C}\r ",
            "\u{A0}\u{1680}\u{2000}\u{200A}",
            "\u{2028}\u{2029}\u{202F}\u{205F}\u{3000}\u{FEFF}",
        ] {
            assert!(ok(space.clone(), json!(ws)), "{ws:?}");
        }
        assert!(!ok(space.clone(), json!("\u{85}")));
        assert!(ok(json!({"pattern": "^[\\sa]+$"}), json!("a\u{FEFF}a")));
    }

    /// Audit: the remainder tolerance accepted 1e15 + 0.25 as a multiple of
    /// 0.5. Fractional divisors are now exact (decimal), or refused when
    /// the quotient is too large.
    #[test]
    fn fractional_multiples_are_exact_or_refused() {
        let text = |t: &str| serde_json::from_str::<Value>(t).unwrap();
        assert!(!ok(json!({"multipleOf": 0.5}), text("1000000000000000.25")));
        assert!(!ok(
            json!({"multipleOf": 0.75}),
            json!(100000000000000001_u64)
        ));
        assert!(!ok(json!({"multipleOf": 0.5}), json!(281474976710656.25)));
        assert!(ok(json!({"multipleOf": 0.5}), json!(281474976710656.5)));
        assert!(ok(json!({"multipleOf": 0.75}), json!(3000)));
        assert!(ok(json!({"multipleOf": 0.1}), json!(0.3)));
        assert!(ok(json!({"multipleOf": 0.01}), json!(1234567.89)));
        assert!(!ok(json!({"multipleOf": 0.01}), json!(1234567.891)));
    }

    /// Audit: `json_eq` fell back to f64, so `enum: [2^53 as float]`
    /// accepted 2^53 + 1. Equality is exact, as bounds are.
    #[test]
    fn enum_and_const_compare_numbers_exactly() {
        let two53 = json!(9007199254740992.0);
        assert!(!ok(
            json!({"enum": [two53.clone()]}),
            json!(9007199254740993_u64)
        ));
        assert!(ok(
            json!({"enum": [two53.clone()]}),
            json!(9007199254740992_u64)
        ));
        assert!(!ok(json!({"const": two53}), json!(9007199254740993_u64)));
        assert!(!ok(
            json!({"uniqueItems": true}),
            json!([9007199254740992.0, 9007199254740992_u64])
        ));
        assert!(ok(
            json!({"uniqueItems": true}),
            json!([9007199254740992.0, 9007199254740993_u64])
        ));
        assert!(ok(json!({"enum": [1.5]}), json!(1.5)));
    }

    /// Audit: `a.{200}c` over 1 MiB took 2.6 s, `[ab]*a[ab]{600}c` 8 s and
    /// eight such patterns 17.7 s, all accepted. Large counts are refused
    /// at compile; long texts and heavy passes are refused at check.
    #[test]
    fn regex_cpu_is_bounded() {
        for p in [
            "a.{300}c",
            "[ab]*a[ab]{600}c",
            "x{1000}",
            "(?:ab){3,1001}",
            "(?:[ab]{100}){30}",
        ] {
            assert!(compile(&json!({"pattern": p})).is_err(), "{p}");
        }
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        let text: String = (0..(1 << 20))
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                if x & 1 == 0 { 'a' } else { 'b' }
            })
            .collect();
        let branches: Vec<Value> = (0..8)
            .map(|i| json!({"pattern": format!("[ab]*a[ab]{{100}}c{i}")}))
            .collect();
        let started = std::time::Instant::now();
        for schema in [
            json!({"pattern": "a.{200}c"}),
            json!({"pattern": "a.{100}c"}),
            json!({"anyOf": branches}),
        ] {
            let e = compile(&schema)
                .unwrap()
                .validate(&json!(text))
                .unwrap_err();
            assert!(e.0.contains("more work"), "{schema}: {}", e.0);
            let short = &text[..4096];
            let _ = compile(&schema).unwrap().validate(&json!(short));
        }
        // Unbounded, these passes took 17.7 s; bounded, about 0.5 s alone.
        // 8 s keeps that gap visible under coverage and a loaded machine,
        // where 2 s failed although nothing was unbounded.
        assert!(started.elapsed() < std::time::Duration::from_secs(8));
    }

    /// `format` is an annotation Vauban does not enforce: listed by path so
    /// the asset page can say so; data that looks like a schema is not.
    #[test]
    fn unenforced_annotations_are_listed_by_path() {
        let s = json!({
            "format": "uri",
            "properties": {
                "to": {"type": "string", "format": "email"},
                "a/b": {"items": [{"format": "date"}], "contentMediaType": "text/plain"},
                "data": {"const": {"format": "not a schema"}, "default": {"format": "x"}}
            },
            "anyOf": [{"not": {"format": "ipv4"}}],
            "$defs": {"d": {"additionalProperties": {"contentEncoding": "base64"}}},
            "enum": [{"format": "value"}]
        });
        assert_eq!(
            unenforced_annotations(&s),
            vec![
                "/$defs/d/additionalProperties/contentEncoding",
                "/anyOf/0/not/format",
                "/format",
                "/properties/a~1b/contentMediaType",
                "/properties/a~1b/items/0/format",
                "/properties/to/format",
            ]
        );
        assert!(unenforced_annotations(&json!({"type": "string"})).is_empty());
        assert!(unenforced_annotations(&json!(true)).is_empty());
    }

    #[test]
    fn checked_annotation_and_refused_lists_never_overlap() {
        for kw in UNVERIFIABLE {
            assert!(!CHECKED_2020_12.contains(kw) && !CHECKED_DRAFT_7.contains(kw));
            assert!(!ANNOTATIONS.contains(kw));
        }
        for kw in ANNOTATIONS {
            assert!(!CHECKED_2020_12.contains(kw) && !CHECKED_DRAFT_7.contains(kw));
        }
    }

    /// Escapes inside a class keep their ECMA-262 meaning: `\b` is a
    /// backspace, `\p{…}` a property (weighed as one), any other escape
    /// is copied; Rust-only escapes are refused.
    #[test]
    fn class_escapes_keep_their_ecma_meaning() {
        let class = |p: &str| ecma_to_rust(p).map(|r| r.0);
        assert_eq!(class("[\\b]"), Ok("[\\x08]".into()));
        assert!(ok(json!({"pattern": "^[\\b]$"}), json!("\u{8}")));
        assert!(!ok(json!({"pattern": "^[\\b]$"}), json!("b")));
        for refused in ["[\\A]", "[\\z]", "[\\Z]", "[\\<]", "[\\>]", "[\\B]"] {
            assert_eq!(
                ecma_to_rust(refused).map(|r| r.0),
                Err(format!(
                    "uses \\{} inside a class, Rust-only syntax",
                    &refused[2..3]
                )),
                "{refused}"
            );
        }
        assert_eq!(
            class("[\\x{41}]"),
            Err("uses \\x{…}, Rust-only syntax".into())
        );
        assert_eq!(class("[\\x41]"), Ok("[\\x41]".into()));
        let (out, weight) = ecma_to_rust("[\\p{L}]").unwrap();
        assert_eq!(out, "[\\p{L}]");
        assert_eq!(weight, BASE_WEIGHT + PROPERTY_WEIGHT);
        assert!(ok(json!({"pattern": "^[\\p{L}]$"}), json!("\u{e9}")));
        assert!(!ok(json!({"pattern": "^[\\p{L}]$"}), json!("1")));
        assert_eq!(class("[\\PL]"), Ok("[\\PL]".into()));
        assert_eq!(class("[\\.]"), Ok("[\\.]".into()));
        assert!(ok(json!({"pattern": "^[\\.]$"}), json!(".")));
        assert!(!ok(json!({"pattern": "^[\\.]$"}), json!("x")));
    }

    /// A class holding a non-ASCII character weighs as a wide class; an
    /// unclosed class or one ending in a lone backslash is passed on as
    /// it is, and the regex build refuses it.
    #[test]
    fn wide_and_unclosed_classes() {
        assert_eq!(
            ecma_to_rust("[\u{e9}]").unwrap(),
            ("[\u{e9}]".to_string(), BASE_WEIGHT + WIDE_CLASS_WEIGHT)
        );
        assert_eq!(ecma_to_rust("[a]").unwrap().1, BASE_WEIGHT + 1);
        assert_eq!(ecma_to_rust("[ab").map(|r| r.0), Ok("[ab".into()));
        assert_eq!(ecma_to_rust("[a\\").map(|r| r.0), Ok("[a\\".into()));
        for p in ["[ab", "[a\\"] {
            assert!(compile(&json!({"pattern": p})).is_err(), "{p}");
        }
    }

    /// The single-letter `\pL` form, and a bare `\p` at the end, are copied
    /// as written (the regex build refuses the latter).
    #[test]
    fn short_property_escapes_are_copied() {
        assert_eq!(
            ecma_to_rust("\\pL").unwrap(),
            ("\\pL".to_string(), BASE_WEIGHT + PROPERTY_WEIGHT)
        );
        assert!(ok(json!({"pattern": "^\\pL$"}), json!("\u{e9}")));
        assert_eq!(ecma_to_rust("\\p").map(|r| r.0), Ok("\\p".into()));
        assert!(compile(&json!({"pattern": "\\p"})).is_err());
    }

    /// A lookbehind opener is copied whole (`?<=`, `?<!`); lookaround is
    /// then refused by the regex build. An unbalanced `)` is passed on and
    /// refused there too.
    #[test]
    fn lookbehind_openers_and_unbalanced_groups_are_refused_at_build() {
        assert_eq!(ecma_to_rust("(?<=a)b").map(|r| r.0), Ok("(?<=a)b".into()));
        assert_eq!(ecma_to_rust("(?<!a)b").map(|r| r.0), Ok("(?<!a)b".into()));
        assert_eq!(ecma_to_rust("a)b").map(|r| r.0), Ok("a)b".into()));
        for p in ["(?<=a)b", "(?<!a)b", "a)b"] {
            assert!(compile(&json!({"pattern": p})).is_err(), "{p}");
        }
    }

    /// A `-` next to `\d`, `\w`, `\s` or `\p` inside a class would make
    /// the escape's Rust spelling a range end (`[\w-~]` took `_-~`, so a
    /// backquote and a pipe; `[.-\w]` took `.-0`, so `/`): refused, as
    /// ECMA-262 refuses it. A `-` first or last stays a literal.
    #[test]
    fn a_dash_next_to_a_set_escape_is_refused() {
        for (p, e) in [
            ("^[\\w-~]+$", 'w'),
            ("^[.-\\w]+$", 'w'),
            ("^[\\w.-\\w]+$", 'w'),
            ("^[\\w-z]+$", 'w'),
            ("^[\\d-x]+$", 'd'),
            ("^[!-\\d]+$", 'd'),
            ("^[\\s-~]+$", 's'),
            ("^[\\p{L}-z]+$", 'p'),
            ("^[a-\\PL]+$", 'P'),
            ("^[a-b-\\w]+$", 'w'),
        ] {
            assert_eq!(
                why_unverifiable(json!({"pattern": p})),
                format!(
                    "its pattern uses - next to \\{e} inside a character class, which Vauban does not check"
                ),
                "{p}"
            );
        }
        assert_eq!(
            why_unverifiable(json!({"patternProperties": {"^[\\w-~]+$": true}})),
            "its patternProperties uses - next to \\w inside a character class, which Vauban does not check"
        );
        let word = json!({"pattern": "^[\\w-]+$"});
        assert!(ok(word.clone(), json!("a-b_c")));
        assert!(!ok(word, json!("a|b")));
        for (p, yes, no) in [
            ("^[-\\w]+$", "-a", "~"),
            ("^[\\w.-]+$", "a.b-c", "a/b"),
            ("^[^-\\w]+$", "/", "-"),
            ("^[\\d-]+$", "1-2", "a"),
            ("^[a-z\\d]+$", "a1", "-"),
            ("^[\\w\\-~]+$", "~-", "|"),
            ("^[\\b-a]+$", "\u{8}", "b"),
        ] {
            assert!(ok(json!({"pattern": p}), json!(yes)), "{p} on {yes:?}");
            assert!(!ok(json!({"pattern": p}), json!(no)), "{p} on {no:?}");
        }
    }

    /// Failures are written out only when reported, and still name the
    /// place (keys escaped, list indices) and the rule, never the value.
    #[test]
    fn failures_name_their_place_when_reported() {
        let why = |s: Value, v: Value| compile(&s).unwrap().validate(&v).unwrap_err().0;
        assert_eq!(
            why(
                json!({"properties": {"a/b~": {"items": {"type": ["string", "null"]}}}}),
                json!({"a/b~": ["x", 1]})
            ),
            "expected string or null (at /a~1b~0/1)"
        );
        assert_eq!(
            why(
                json!({"prefixItems": [true, {"type": "integer"}]}),
                json!([1, "x"])
            ),
            "expected integer (at /1)"
        );
        assert_eq!(
            why(
                json!({"dependentRequired": {"user": ["host"]}}),
                json!({"user": 1})
            ),
            "user needs argument host"
        );
        assert_eq!(
            why(
                json!({"properties": {"o": {"additionalProperties": false}}}),
                json!({"o": {"z": 1}})
            ),
            "unexpected argument: z (at /o)"
        );
        assert_eq!(
            why(
                json!({"propertyNames": {"maxLength": 3}}),
                json!({"ok": 1, "toolong": 2})
            ),
            "argument name is not allowed (at /toolong)"
        );
        // A name check that runs out of budget refuses the whole call.
        let mut defs = Map::new();
        defs.insert("d0".into(), json!({"type": "integer"}));
        for i in 1..=40 {
            let r = format!("#/$defs/d{}", i - 1);
            defs.insert(
                format!("d{i}"),
                json!({"anyOf": [{"$ref": r}, {"$ref": r}]}),
            );
        }
        assert_eq!(
            why(
                json!({"$defs": defs, "propertyNames": {"$ref": "#/$defs/d40"}}),
                json!({"k": 1})
            ),
            "the arguments take more work to check than Vauban allows"
        );
    }

    /// A string read by many schemas is counted once, and charged then.
    #[test]
    fn a_string_length_is_counted_once() {
        let mut c = Check::new(0, 0, false);
        let s = "\u{e9}".repeat(4 * MATCH_BYTES_PER_STEP);
        assert_eq!(c.char_len(&s).ok(), Some(4 * MATCH_BYTES_PER_STEP));
        let after_first = c.steps;
        assert_eq!(after_first, 8);
        assert_eq!(c.char_len(&s).ok(), Some(4 * MATCH_BYTES_PER_STEP));
        assert_eq!(c.steps, after_first, "the second read is free");
        let mut spent = Check::new(MAX_STEPS, 0, false);
        assert!(spent.char_len(&s).is_err());
        assert!(spent.exhausted);
    }

    /// `$ref` pointers are followed as `Value::pointer` follows them: a
    /// list index is digits only, without a sign or a leading zero.
    #[test]
    fn refs_follow_pointers_like_value_pointer() {
        let doc = json!({"l": [{"type": "string"}], "01": {"type": "integer"}});
        let t = |p: &str| pointer_tokens(p);
        assert!(resolve(&doc, &t("/l/0")).is_some());
        assert!(resolve(&doc, &t("/01")).is_some(), "an object key is a key");
        for bad in ["/l/00", "/l/+0", "/l/-1", "/l/1", "/l/0/x", "/nope"] {
            assert_eq!(resolve(&doc, &t(bad)), doc.pointer(bad), "{bad}");
        }
        assert_eq!(t("/a~1b/c~0d"), vec!["a/b".to_string(), "c~d".to_string()]);
        let s = json!({"allOf": [{"type": "string"}], "$ref": "#/allOf/0"});
        assert!(ok(s.clone(), json!("x")));
        assert!(!ok(s, json!(1)));
        assert!(
            why_unverifiable(json!({"allOf": [true], "$ref": "#/allOf/00"}))
                .contains("does not exist")
        );
    }

    /// `10^e mod m` by squaring agrees with the plain product.
    #[test]
    fn pow10_mod_agrees_with_repeated_products() {
        for m in [1u128, 2, 3, 7, 1000, 999_999_999_999_999_989] {
            let mut want = 1 % m;
            for e in 0..400u32 {
                assert_eq!(pow10_mod(e, m), want, "10^{e} mod {m}");
                want = want * 10 % m;
            }
        }
    }

    /// A brace whose count is not closed right after its digits is a
    /// literal (ECMA-262 Annex B).
    #[test]
    fn a_brace_not_closed_after_its_count_is_a_literal() {
        assert_eq!(ecma_to_rust("a{2x}").map(|r| r.0), Ok("a\\{2x\\}".into()));
        assert!(ok(json!({"pattern": "^a{2x}$"}), json!("a{2x}")));
        assert!(!ok(json!({"pattern": "^a{2x}$"}), json!("aa")));
    }
}
