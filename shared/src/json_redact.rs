//! Recursive JSON redaction for MCP audit / recording (spec 07).
//!
//! Keys whose name *is* or *ends with* (case-insensitive) one of the
//! sensitive suffixes are replaced with `"***"` at any object depth,
//! including array elements.
//!
//! String values are also scanned for a fixed list of credential
//! shapes, whatever key holds them (invariant 13: not configurable):
//! `sk-…`, `sk_live_…`, `sk_test_…`, `rk_live_…`, `ghp_…`, `gho_…`,
//! `ghu_…`, `ghs_…`, `ghr_…`, `github_pat_…`, `xoxa-`/`xoxb-`/`xoxp-…`,
//! `glpat-…`, `AIza…`, `npm_…`, the path of a Slack webhook
//! (`hooks.slack.com/services/…`), `AKIA` or `ASIA` + 16, a JWT
//! (`eyJ….….…`) anywhere in a text, PEM and PGP private-key blocks (any
//! `-----BEGIN …PRIVATE KEY…-----`), PuTTY key files, `Bearer …`,
//! `Basic …` (padded or not), Vauban tickets and keys (`vbw_…`, `vbn_…`),
//! every cookie of a `Cookie:` or `Set-Cookie:` header,
//! `NAME=value`, `NAME = value`, `name: value`, `name:value` and
//! `--name value` when the name is sensitive (`PGPASSWORD=…`,
//! `GITHUB_TOKEN=…`, YAML `password: …`, Azure `AccountKey=…;`), the
//! credential after any auth scheme (`Authorization: Token …`,
//! `Negotiate …`, `SSWS …`, `Digest …` with its parameters), a
//! `"key": value` pair of JSON quoted inside a text (`Response:
//! {"access_token":"…"}`, escaped quotes too) or of a Python literal
//! (`{'password': '…'}`), `<password>…</password>`, the password of
//! `-u user:password` / `--user` (curl, wget) and of `-p<password>` on a
//! MySQL or MariaDB client's command line, the password (or
//! token-as-user) of a URL, even when it holds `#`, `/` or `?`, and
//! sensitive URL query parameters. Only the matched span is replaced
//! with `***` (an assignment keeps its name); the rest of the text is
//! kept. Object keys are scanned like values: a key that is itself a
//! secret is replaced (made unique with `~2`, `~3`… when two collide).
//!
//! Key names are compared lowercased with `-`, `.` and spaces read as
//! `_`, and also split at their camelCase humps (`dataKey` reads as
//! `data_key`), so `api-key`, `X-Api-Key`, `api.key` and `api_key` are one key;
//! plurals (`passwords`, `secrets`, `tokens`…) count too; `pwd`, `pin`,
//! `otp`, `totp` and `seed` count only as whole words (`user_pin`, not
//! `spin`). Any `…_key` names key material (`signing_key`,
//! `encryption_key`, `master_key`, `hmac_key`, `session_key`) unless it
//! names a lookup, whole or after a `_` (`primary_key`, `sort_key`,
//! `ssh_public_key`, but not `escrow_key`); so do
//! `mnemonic`, `seed_phrase`, `signature` and `client_assertion`. A
//! `{"name": "Authorization", "value": …}` pair hides its value, whatever
//! the case of its field names (`Name`/`Value`, `Key`, `Header`, `Field`).
//! A number under a `…tokens` name is a token count (LLM usage) and stays.
//! In a list, the item after a lone option of a sensitive name goes
//! (`["--password", "hunter2"]`, `["-u", "user:password"]`), and so does a
//! PEM text in base64 (`LS0tLS1CRUdJTi…`), a certificate included.
//!
//! A string that is itself a JSON text is read member by member, a key
//! given twice included, and only the masked spans of it are rewritten:
//! numbers, key order, spacing and escapes elsewhere keep their bytes.
//!
//! A text that starts like JSON (after blanks or a BOM) but that the
//! parser refuses (`NaN`, `1e400`, a trailing comma, a raw control
//! character, a lone surrogate) is read loosely: every quoted key, of any
//! characters and with its escapes decoded, hides its value when it is
//! sensitive, up to the end of the text when the value never closes.
//!
//! The agent writes the text the masks are found in, so a mask ends where
//! the secret ends: a separator, a line break or a `$(…)` ends a value of
//! free text, and a private key ends with its last base64 line. What an
//! approver reads also says how much is masked (`mcp_args_view`). A word
//! after an escape written out (`\\n`, `\\r`, `\\t`) starts like any other.
//!
//! Fail closed: a value nested deeper than [`MAX_DEPTH`], or a text that
//! is JSON nested deeper than the parser reads, is replaced whole.
//!
//! Work is linear in the input for every rule: a candidate that fails
//! marks the run it read as dead, so no later start inside that run reads
//! it again (`"eyJ-".repeat(n)` once took quadratic time).

use serde_json::{Map, Value};
use std::collections::HashMap;

const SENSITIVE_SUFFIXES: &[&str] = &[
    "password",
    "passwd",
    "passphrase",
    "secret",
    "token",
    "api_key",
    "apikey",
    "authorization",
    "bearer",
    "cookie",
    "private_key",
    "client_secret",
    "credential",
    "access_token",
    "refresh_token",
    "credentials",
    "privatekey",
    "secret_key",
    "secretkey",
    "secret_access_key",
    "secretaccesskey",
    // Plurals: a list of secrets is secret too.
    "passwords",
    "passwds",
    "passphrases",
    "secrets",
    "tokens",
    "api_keys",
    "apikeys",
    "cookies",
    "private_keys",
    "privatekeys",
    "secret_keys",
    "secretkeys",
    // Names that hold a secret under another word.
    "secretstring",
    "secret_string",
    "secretvalue",
    "secret_value",
    "passcode",
    "passcodes",
    "ssh_key",
    "sshkey",
    "ssh_keys",
    "private_key_pem",
    "privatekeypem",
    "password_confirmation",
    "passwordconfirmation",
    "auth_key",
    "authkey",
    // A web session cookie (`sessionid`, `JSESSIONID`). `session_id` is
    // not one: it keys Vauban's own audit and recording events.
    "sessionid",
    // Azure storage and service bus connection strings.
    "accountkey",
    "account_key",
    "sharedaccesskey",
    "shared_access_key",
    // Key material by its use (the `_key` rule below catches the
    // spelled-out forms; these are the joined camelCase ones).
    "signingkey",
    "encryptionkey",
    "masterkey",
    "hmackey",
    "sessionkey",
    "privkey",
    "priv_key",
    "licensekey",
    // A kubeconfig (`client-key-data`), the pull secret of a cluster, and
    // the hash of a password (tried offline).
    "key_data",
    "keydata",
    "dockerconfigjson",
    "dockercfg",
    "password_hash",
    "passwordhash",
    // Wallet seeds and recovery phrases.
    "seed_phrase",
    "seedphrase",
    "mnemonic",
    "mnemonics",
    // A signature proves the key; an assertion is a signed credential.
    "signature",
    "signatures",
    "client_assertion",
    "clientassertion",
    "saml_assertion",
    "samlassertion",
];

/// Names ending in `_key` (or `_keys`) that name a lookup, not key
/// material: every other `…_key` is masked (`signing_key`, `data_key`,
/// `license_key`, `escrow_key`). A name is kept when it is one of these
/// whole or ends in `_` and one of these (`ssh_public_key`, not
/// `escrow_key`). `message_key` and `group_key` are left out: both name a
/// key in end-to-end messaging.
const NON_SECRET_KEYS: &[&str] = &[
    "primary_key",
    "foreign_key",
    "sort_key",
    "partition_key",
    "hash_key",
    "range_key",
    "row_key",
    "shard_key",
    "cache_key",
    "idempotency_key",
    "dedup_key",
    "deduplication_key",
    "routing_key",
    "lookup_key",
    "index_key",
    "unique_key",
    "composite_key",
    "natural_key",
    "surrogate_key",
    "map_key",
    "object_key",
    "issue_key",
    "project_key",
    "translation_key",
    "i18n_key",
    "public_key",
];

/// Short names that only count whole (`pwd`, not `cwd`; `pin`, not
/// `spin`; `otp`, not `otp_enabled`).
const SENSITIVE_WHOLE: &[&str] = &["pwd", "pass", "pin", "otp", "totp", "seed"];

/// Extra names that hide a URL query value (`?key=…`, `&sig=…`).
const SENSITIVE_QUERY: &[&str] = &["key", "sig", "code"];

/// Fields that name the secret in a `{"name": …, "value": …}` pair.
const PAIR_NAME_FIELDS: &[&str] = &["name", "key", "header", "field"];

/// Short keys that must match exactly (or `_auth` / `-auth`) so
/// `author` is not treated as sensitive.
const SENSITIVE_EXACT: &[&str] = &["auth"];

const REDACTED: &str = "***";

/// Deepest nesting walked, values and JSON texts inside strings together.
/// Anything deeper is replaced whole.
pub const MAX_DEPTH: usize = 128;

/// Longest window searched past a URL's authority for the `@` that ends
/// a password holding `/`, `?` or `#`.
const MAX_WIDE_USERINFO: usize = 512;

/// Longest label of a `-----BEGIN …-----` line.
const MAX_PEM_LABEL: usize = 64;

/// Longest key of a `"key": value` pair read inside a text.
const MAX_TEXT_KEY: usize = 128;

#[cfg(test)]
thread_local! {
    /// Bytes read by the scanners, for the linear-work tests.
    static WORK: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Count `n` bytes read (tests only).
#[inline]
fn charge(n: usize) {
    #[cfg(test)]
    WORK.with(|w| w.set(w.get().saturating_add(n as u64 + 1)));
    #[cfg(not(test))]
    let _ = n;
}

/// Return a deep-cloned Value with sensitive fields redacted.
#[must_use]
pub fn redact_sensitive_json(value: &Value) -> Value {
    redact_value(value, 0)
}

fn redact_value(value: &Value, depth: usize) -> Value {
    if depth > MAX_DEPTH {
        return Value::String(REDACTED.to_string());
    }
    match value {
        Value::Object(map) => Value::Object(redact_object(map, depth)),
        Value::Array(arr) => {
            let mut before: Option<&Value> = None;
            let mut out = Vec::with_capacity(arr.len());
            for v in arr {
                let flag = before.replace(v).and_then(Value::as_str);
                let hidden = flag.is_some_and(|f| flag_hides(f, v.as_str(), v.is_number()));
                out.push(if hidden {
                    Value::String(REDACTED.to_string())
                } else {
                    redact_value(v, depth + 1)
                });
            }
            Value::Array(out)
        }
        Value::String(s) => Value::String(redact_text(s, depth)),
        other => other.clone(),
    }
}

fn redact_object(map: &Map<String, Value>, depth: usize) -> Map<String, Value> {
    // `{"name": "Authorization", "value": "Bearer …"}`: the value is the
    // secret the name names.
    let pair_secret = map.iter().any(|(k, v)| {
        PAIR_NAME_FIELDS.contains(&normalize_key(k).as_str())
            && v.as_str().is_some_and(key_is_sensitive)
    });
    let mut out = Map::new();
    let mut next_suffix: HashMap<String, usize> = HashMap::new();
    for (k, v) in map {
        let value = if masks(k, v) || (pair_secret && k.eq_ignore_ascii_case("value")) {
            Value::String(REDACTED.to_string())
        } else {
            redact_value(v, depth + 1)
        };
        // A key can be a secret too (`{"ghp_…": 1}`).
        let key = redact_text(k, depth + 1);
        let key = if key == *k {
            key
        } else {
            unique_key(
                key,
                |c| map.contains_key(c) || out.contains_key(c),
                &mut next_suffix,
            )
        };
        out.insert(key, value);
    }
    out
}

/// `base`, or `base~2`, `base~3`…: a name neither the input nor the
/// output holds, so a masked key never overwrites another.
fn unique_key(
    base: String,
    taken: impl Fn(&str) -> bool,
    next: &mut HashMap<String, usize>,
) -> String {
    if !taken(&base) {
        return base;
    }
    let n = next.entry(base.clone()).or_insert(2);
    loop {
        let candidate = format!("{base}~{n}");
        *n += 1;
        if !taken(&candidate) {
            return candidate;
        }
    }
}

/// In a list of arguments (`["login", "--password", "hunter2"]`), the item
/// `flag` hides the one after it, a text or a number: a lone option whose
/// name is sensitive, or `-u` before a `user:password`.
fn flag_hides(flag: &str, next: Option<&str>, next_is_number: bool) -> bool {
    if next.is_none() && !next_is_number {
        return false;
    }
    if USER_PASSWORD_FLAGS.contains(&flag) {
        return next.is_some_and(|n| n.contains(':'));
    }
    let Some(name) = flag.strip_prefix('-') else {
        return false;
    };
    let name = name.strip_prefix('-').unwrap_or(name);
    if takes_no_value(name) {
        return false;
    }
    let digits = |n: &str| !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit());
    name.len() <= MAX_TEXT_KEY
        && name.bytes().all(is_name_byte)
        && masks_by(name, next_is_number || next.is_some_and(digits))
}

/// `no-password`, `no-ask-password`: an option that switches something off
/// takes no value. What follows it is a command, and the approver reads it.
fn takes_no_value(option: &str) -> bool {
    option
        .get(..3)
        .is_some_and(|p| p.eq_ignore_ascii_case("no-") || p.eq_ignore_ascii_case("no_"))
}

/// `key` hides `value`. A number under a `…tokens` name is a count
/// (`max_tokens`, `input_tokens`), not a secret.
fn masks(key: &str, value: &Value) -> bool {
    masks_by(key, value.is_number())
}

fn masks_by(key: &str, is_number: bool) -> bool {
    key_is_sensitive(key) && !(is_count_name(key) && is_number)
}

fn is_count_name(name: &str) -> bool {
    normalize_key(name).ends_with("tokens")
}

/// Lowercase, `-`, `.` and spaces read as `_`.
fn normalize_key(key: &str) -> String {
    charge(key.len());
    key.trim()
        .chars()
        .map(|c| match c {
            '-' | ' ' | '.' => '_',
            c => c.to_ascii_lowercase(),
        })
        .collect()
}

/// `dataKey` → `data_Key`: a `_` between a lowercase letter or digit
/// and the uppercase letter that follows it.
fn split_camel(key: &str) -> String {
    let mut out = String::with_capacity(key.len() + 4);
    let mut prev_lower = false;
    for c in key.chars() {
        if c.is_ascii_uppercase() && prev_lower {
            out.push('_');
        }
        prev_lower = c.is_ascii_lowercase() || c.is_ascii_digit();
        out.push(c);
    }
    out
}

/// The name as written (`apikey`), and split at its camelCase humps
/// (`dataKey` → `data_key`): either one being sensitive is enough.
/// So is the name before a number (`password1`, `API_TOKEN_2`).
fn key_is_sensitive(key: &str) -> bool {
    let unnumbered = key.trim_end_matches(|c: char| c.is_ascii_digit());
    let key = if unnumbered.len() < key.len() {
        unnumbered.trim_end_matches(['_', '-', '.'])
    } else {
        key
    };
    name_is_sensitive(&normalize_key(key)) || {
        let split = split_camel(key);
        split.len() != key.len() && name_is_sensitive(&normalize_key(&split))
    }
}

fn name_is_sensitive(k: &str) -> bool {
    if SENSITIVE_EXACT.contains(&k) || k.ends_with("_auth") {
        return true;
    }
    if SENSITIVE_WHOLE
        .iter()
        .any(|w| k == *w || k.strip_suffix(w).is_some_and(|h| h.ends_with('_')))
    {
        return true;
    }
    SENSITIVE_SUFFIXES.iter().any(|suf| k.ends_with(suf)) || is_key_material(k)
}

/// `…_key` / `…_keys` that is not a lookup name ([`NON_SECRET_KEYS`]).
fn is_key_material(k: &str) -> bool {
    let name = k.strip_suffix('s').unwrap_or(k);
    name.ends_with("_key")
        && name.len() > "_key".len()
        && !NON_SECRET_KEYS
            .iter()
            .any(|n| name == *n || name.strip_suffix(n).is_some_and(|h| h.ends_with('_')))
}

fn query_name_is_sensitive(name: &str) -> bool {
    key_is_sensitive(name) || SENSITIVE_QUERY.contains(&normalize_key(name).as_str())
}

/// serde_json's refusal of a text nested past its recursion limit.
fn is_too_deep(e: &serde_json::Error) -> bool {
    e.to_string().starts_with("recursion limit exceeded")
}

fn redact_text(s: &str, depth: usize) -> String {
    // A text that is itself a JSON document (a tool that answers with
    // its data serialised in `content[].text`) is masked by key too.
    // Untouched documents keep their exact bytes.
    let t = s.trim_start_matches(|c: char| c.is_whitespace() || c == '\u{feff}');
    let mut loose = None;
    if t.starts_with(['{', '[']) {
        charge(s.len());
        match serde_json::from_str::<Value>(s) {
            // Each value of the text is read where it stands, a key given
            // twice included, and only the masked spans are rewritten:
            // numbers, order, spacing and escapes elsewhere stay as sent.
            Ok(_) => return redact_json_text(s, depth + 1).unwrap_or_else(|| REDACTED.to_string()),
            // Too deep to read: never kept unread.
            Err(e) if is_too_deep(&e) => return REDACTED.to_string(),
            // Refused (`NaN`, `1e400`, a trailing comma, a raw control
            // character, a BOM, a lone surrogate): read loosely, so a key
            // of any characters still hides its value.
            Err(_) => loose = Some(redact_loose_json(s, depth + 1)),
        }
    }
    let s = loose.as_deref().unwrap_or(s);
    redact_query_values(&redact_url_userinfo(&redact_shapes(s)))
}

/// A text that starts like JSON but that the parser refused, read
/// loosely: every quoted key followed by `:` is decoded (escapes and
/// surrogate pairs included) and, when sensitive, its value is masked: a
/// string keeps its quotes, any other value (a number, `NaN`, an object
/// or array up to its matching close) becomes `***`. A value never closed
/// is masked to the end. A key may be single-quoted (`{'db/password':
/// …}`), and comments (`/* … */`, `// …`) may stand before the value. A
/// `{"name": "X-Api-Key", "value": …}` pair hides its value, the name
/// before or after it. A string value that holds quotes is a text of its
/// own and is redacted as one. JSON quoted with `\"` inside the text is
/// read the same way, its own quoted texts included.
fn redact_loose_json(s: &str, depth: usize) -> String {
    let once = loose_pass(s, depth, false);
    if once.contains("\\\"") {
        loose_pass(&once, depth, true)
    } else {
        once
    }
}

/// JSON texts inside strings of a broken text that the loose reader
/// follows, one inside the other; the next one is masked whole. Each
/// level is read again, so the bound keeps the work linear.
const MAX_LOOSE_NESTING: usize = 3;

/// The depth one nested text costs, so that [`MAX_LOOSE_NESTING`] of
/// them stay within [`MAX_DEPTH`] and the next goes past it.
const LOOSE_STEP: usize = MAX_DEPTH / (MAX_LOOSE_NESTING + 1) + 1;

/// Keys read before one value when comments stand between them; past it the
/// text is a trap (`"a":/*"a":/*… */1` makes each key read the same comment
/// and value again) and the value is masked with what precedes it.
const MAX_KEYS_PER_VALUE: usize = 4;

/// An open `{` or `[` of a loose reading.
const FRAME_OBJECT: u8 = 1;
/// The object holds a name field naming a secret (`"name": "X-Api-Key"`).
const FRAME_NAMED_SECRET: u8 = 2;
/// The block is the value of a `value` key: it ends that value's span.
const FRAME_VALUE_BLOCK: u8 = 4;

/// A rewrite of `s[start..end]`: a mask wins over a nested text's
/// rewrite of the same bytes.
type LooseEdit = (usize, usize, u8, String);
const EDIT_MASK: u8 = 0;
const EDIT_TEXT: u8 = 1;

/// The `value` of an object waiting for the object's end: whether a
/// name field names a secret is known then. `(object depth, start, end,
/// quote)`; `end` is `usize::MAX` while the block it opens is read.
type PendingValue = (usize, usize, usize, Option<u8>);

/// One loose reading of `s`. With `escaped`, `\"` reads as a quote and
/// `\\` as a backslash (JSON quoted inside a JSON string).
fn loose_pass(s: &str, depth: usize, escaped: bool) -> String {
    charge(s.len());
    // The text read and, with `escaped`, the indices of the view where
    // two bytes of `s` read as one: a view index maps back by the count
    // of those before it. Only the escapes are stored.
    let (view, folds): (std::borrow::Cow<'_, str>, Vec<usize>) = if escaped {
        let (mut v, mut folds) = (String::with_capacity(s.len()), Vec::new());
        let mut chars = s.chars().peekable();
        while let Some(c) = chars.next() {
            let c = match (c, chars.peek()) {
                ('\\', Some(&n @ ('"' | '\\'))) => {
                    chars.next();
                    folds.push(v.len());
                    n
                }
                _ => c,
            };
            v.push(c);
        }
        (v.into(), folds)
    } else {
        (s.into(), Vec::new())
    };
    let raw = |i: usize| i + folds.partition_point(|&f| f < i);
    let quote_mark = if escaped { "\\\"" } else { "\"" };
    let mask_of = |quote: Option<u8>| match quote {
        Some(b'"') => format!("{quote_mark}{REDACTED}{quote_mark}"),
        Some(_) => format!("'{REDACTED}'"),
        None => REDACTED.to_string(),
    };
    let v = view.as_bytes();
    let mut edits: Vec<LooseEdit> = Vec::new();
    let mut frames: Vec<u8> = Vec::new();
    let mut pending: Vec<PendingValue> = Vec::new();
    // A `'` never closed: no later one opens a key.
    let mut single_open = true;
    let mut comments = Comments::default();
    // Keys whose comments ended at one place, by that place.
    let mut commented: HashMap<usize, usize> = HashMap::new();
    let mut i = 0;
    while i < v.len() {
        match v[i] {
            b'{' | b'[' => {
                let mut frame = if v[i] == b'{' { FRAME_OBJECT } else { 0 };
                if pending
                    .last()
                    .is_some_and(|p| p.1 == i && p.2 == usize::MAX)
                {
                    frame |= FRAME_VALUE_BLOCK;
                }
                frames.push(frame);
                i += 1;
                continue;
            }
            b'}' | b']' => {
                close_frame(&mut frames, &mut pending, i + 1, |s, e, q| {
                    edits.push((raw(s), raw(e), EDIT_MASK, mask_of(q)));
                });
                i += 1;
                continue;
            }
            b'"' => {}
            b'\'' if single_open && at_key_position(v, i) => {}
            _ => {
                i += 1;
                continue;
            }
        }
        let quote = v[i];
        let Some(close) = loose_string_close(v, i + 1, quote) else {
            if quote == b'"' {
                break;
            }
            single_open = false;
            i += 1;
            continue;
        };
        let body = &view[i + 1..close];
        let mut j = close + 1;
        j += run_len(&v[j..], |c| c.is_ascii_whitespace());
        // A comment may stand between a key and its colon too.
        if v.get(j) == Some(&b'/')
            && let Some(at) = comments.skip(v, j)
            && v.get(at) == Some(&b':')
        {
            // Nothing reads it below: what it quotes may be a secret.
            if v[j..at].iter().any(|c| matches!(c, b'"' | b'\'')) {
                edits.push((raw(j), raw(at), EDIT_MASK, REDACTED.to_string()));
            }
            j = at;
        }
        if v.get(j) != Some(&b':') {
            if quote == b'"' {
                // A value that holds quotes may be a JSON text of its own.
                if body.contains("\\\"") {
                    let text = decode_loose(body);
                    let nested = depth + LOOSE_STEP;
                    let masked = if nested > MAX_DEPTH {
                        REDACTED.to_string()
                    } else {
                        redact_text(&text, nested)
                    };
                    if masked != text {
                        let quoted =
                            serde_json::to_string(&masked).unwrap_or_else(|_| masked_json());
                        let quoted = if escaped {
                            quoted.replace('\\', "\\\\").replace('"', "\\\"")
                        } else {
                            quoted
                        };
                        edits.push((raw(i), raw(close + 1), EDIT_TEXT, quoted));
                    }
                }
                i = close + 1;
                // `"--password", "hunter2"` in a list, not in an object.
                if frames.last().is_some_and(|f| f & FRAME_OBJECT == 0)
                    && body.starts_with('-')
                    && v.get(j) == Some(&b',')
                {
                    let next = j + 1 + run_len(&v[j + 1..], |c| c.is_ascii_whitespace());
                    let flag = decode_loose(body);
                    if v.get(next) == Some(&b'"') {
                        let end = loose_string_close(v, next + 1, b'"').unwrap_or(v.len());
                        if flag_hides(&flag, view.get(next + 1..end), false) {
                            edits.push((raw(next + 1), raw(end), EDIT_MASK, REDACTED.to_string()));
                            i = (end + 1).min(v.len());
                        }
                    } else if v.get(next).is_some_and(u8::is_ascii_digit)
                        && flag_hides(&flag, None, true)
                    {
                        let end = next + loose_scalar_len(v, next);
                        edits.push((raw(next), raw(end), EDIT_MASK, REDACTED.to_string()));
                        i = end;
                    }
                }
            } else {
                // An apostrophe of prose: the text after it is read on.
                i += 1;
            }
            continue;
        }
        j += 1;
        j += run_len(&v[j..], |c| c.is_ascii_whitespace());
        let key = decode_loose(body);
        let sensitive = key_is_sensitive(&key);
        let is_value = key.eq_ignore_ascii_case("value");
        let is_name = PAIR_NAME_FIELDS.contains(&normalize_key(&key).as_str());
        if sensitive || is_value || is_name {
            // Comments before the value hide nothing; one never closed
            // runs to the end: nothing after it is read.
            let Some(at) = comments.skip(v, j) else {
                if sensitive || is_value {
                    edits.push((raw(j), raw(v.len()), EDIT_MASK, REDACTED.to_string()));
                    break;
                }
                // The name of a pair hides nothing itself: the text after it
                // is read on, `//` being perhaps no comment at all.
                i = j;
                continue;
            };
            if at > j {
                let keys = commented.entry(at).or_default();
                *keys += 1;
                if *keys > MAX_KEYS_PER_VALUE {
                    let next = loose_value_span(v, at, "password").map_or(at, |span| span.2);
                    edits.push((raw(j), raw(next), EDIT_MASK, REDACTED.to_string()));
                    i = next;
                    continue;
                }
            }
            if sensitive {
                if let Some((start, end, next)) = loose_value_span(v, at, &key) {
                    // Nothing reads the comment below: what it quotes may be
                    // a secret.
                    if v[j..at].iter().any(|c| matches!(c, b'"' | b'\'')) {
                        edits.push((raw(j), raw(at), EDIT_MASK, REDACTED.to_string()));
                    }
                    edits.push((raw(start), raw(end), EDIT_MASK, REDACTED.to_string()));
                    i = next;
                    continue;
                }
            } else if is_value {
                if let Some(p) = loose_any_span(v, at) {
                    pending.push((frames.len(), p.0, p.1, p.2));
                }
            } else if let Some(&q @ (b'"' | b'\'')) = v.get(at)
                && let Some(end) = loose_string_close(v, at + 1, q)
                && key_is_sensitive(&decode_loose(&view[at + 1..end]))
                && let Some(frame) = frames.last_mut()
            {
                *frame |= FRAME_NAMED_SECRET;
            }
        }
        // A single-quoted value is passed whole: quotes inside it are
        // its own.
        i = match v.get(j) {
            Some(&b'\'') => loose_string_close(v, j + 1, b'\'').map_or(j + 1, |c| c + 1),
            _ => j,
        };
    }
    // A text cut short: its open objects end with it.
    while !frames.is_empty() {
        close_frame(&mut frames, &mut pending, v.len(), |s, e, q| {
            edits.push((raw(s), raw(e), EDIT_MASK, mask_of(q)));
        });
    }
    if edits.is_empty() {
        return s.to_string();
    }
    // Spans nest: the widest one at a start is written, a mask before a
    // rewrite of the same bytes, and what lies inside it is dropped.
    edits.sort_by(|a, b| a.0.cmp(&b.0).then(b.1.cmp(&a.1)).then(a.2.cmp(&b.2)));
    let mut out = String::with_capacity(s.len());
    let mut copied = 0;
    for (start, end, _, text) in edits {
        if end <= copied {
            continue;
        }
        if start < copied {
            // A span that overlaps the last one written without nesting
            // in it: masked to its end.
            out.push_str(REDACTED);
        } else {
            out.push_str(&s[copied..start]);
            out.push_str(&text);
        }
        copied = end;
    }
    out.push_str(&s[copied..]);
    out
}

/// Close the innermost open block at `end` (exclusive). The `value`s of
/// an object whose name field names a secret are masked through `mask`;
/// a block that is a `value` itself ends that value's span.
fn close_frame(
    frames: &mut Vec<u8>,
    pending: &mut Vec<PendingValue>,
    end: usize,
    mut mask: impl FnMut(usize, usize, Option<u8>),
) {
    let Some(frame) = frames.pop() else {
        return;
    };
    let owner = frames.len() + 1;
    while let Some(&(d, start, value_end, quote)) = pending.last()
        && d == owner
    {
        pending.pop();
        if frame & FRAME_NAMED_SECRET != 0 {
            mask(start, value_end.min(end), quote);
        }
    }
    if frame & FRAME_VALUE_BLOCK != 0
        && let Some(p) = pending.last_mut()
    {
        p.2 = end;
    }
}

/// The `'` at `i` stands where a key does: after `{` or `,` and blanks.
/// An apostrophe of prose does not.
fn at_key_position(v: &[u8], i: usize) -> bool {
    let blanks = v[..i]
        .iter()
        .rev()
        .take_while(|c| c.is_ascii_whitespace())
        .count();
    charge(blanks);
    i > blanks && matches!(v[i - blanks - 1], b'{' | b',')
}

/// Where the comments of one text end. Every key inside a comment asks for
/// the end of the same one, so what was read once is kept: a text of nothing
/// but keys in a comment costs one reading of it.
#[derive(Default)]
struct Comments {
    /// The last search of `*/`, then of a line's end: from where, and what
    /// was found. It holds for any search started between the two.
    ends: [Option<(usize, Option<usize>)>; 2],
    /// By the end of a comment: past those that follow it.
    past: HashMap<usize, Option<usize>>,
}

impl Comments {
    /// Past the comments (`/* … */`, `// …` up to the line's end) and blanks
    /// at `j`; `None` when a comment never ends.
    fn skip(&mut self, v: &[u8], mut j: usize) -> Option<usize> {
        let mut walked = Vec::new();
        let at = loop {
            let rest = &v[j..];
            let end = if rest.starts_with(b"/*") {
                self.find(v, j + 2, b"*/").map(|at| at + 2)
            } else if rest.starts_with(b"//") {
                self.find(v, j, b"\n")
            } else {
                break Some(j);
            };
            let Some(end) = end else {
                break None;
            };
            if let Some(known) = self.past.get(&end) {
                break *known;
            }
            walked.push(end);
            let blanks = run_len(&v[end..], |c| c.is_ascii_whitespace());
            charge(blanks);
            j = end + blanks;
        };
        self.past.extend(walked.into_iter().map(|end| (end, at)));
        at
    }

    fn find(&mut self, v: &[u8], from: usize, what: &[u8]) -> Option<usize> {
        let last = &mut self.ends[what.len() % 2];
        if let Some((start, found)) = *last
            && start <= from
            && found.is_none_or(|at| from <= at)
        {
            return found;
        }
        let found = v[from..].windows(what.len()).position(|w| w == what);
        charge(found.unwrap_or(v.len() - from));
        let found = found.map(|at| from + at);
        *last = Some((from, found));
        found
    }
}

/// Index of the `quote` that closes a string whose body starts at
/// `from`, a backslash escaping the byte after it; `None` when never
/// closed.
fn loose_string_close(v: &[u8], from: usize, quote: u8) -> Option<usize> {
    let mut j = from;
    while j < v.len() {
        match v[j] {
            c if c == quote => {
                charge(j - from);
                return Some(j);
            }
            b'\\' => j += 2,
            _ => j += 1,
        }
    }
    charge(v.len() - from);
    None
}

/// The span to mask for the value at `j` of the sensitive `key`, and
/// where reading resumes: `None` when there is nothing to mask.
fn loose_value_span(v: &[u8], j: usize, key: &str) -> Option<(usize, usize, usize)> {
    match *v.get(j)? {
        q @ (b'"' | b'\'') => {
            let close = loose_string_close(v, j + 1, q);
            let end = close.unwrap_or(v.len());
            (end > j + 1).then_some((j + 1, end, close.map_or(v.len(), |c| c + 1)))
        }
        b'{' | b'[' => {
            // Single-quoted strings are read too when its strings are.
            let first = v[j + 1..]
                .iter()
                .find(|c| !(c.is_ascii_whitespace() || b"{[".contains(c)));
            let quote = if first == Some(&b'\'') {
                Quote::Single
            } else {
                Quote::Double
            };
            let end = j + json_block_end(&v[j..], quote);
            Some((j, end, end))
        }
        _ => {
            let len = loose_scalar_len(v, j);
            let value = &v[j..j + len];
            let is_number = value
                .first()
                .is_some_and(|c| c.is_ascii_digit() || *c == b'-')
                && value
                    .iter()
                    .all(|c| c.is_ascii_digit() || b"-+.eE".contains(c));
            (len > 0 && masks_by(key, is_number)).then_some((j, j + len, j + len))
        }
    }
}

/// The span of any value at `j` of a `value` key, with its quote: a
/// string with its quotes, a block up to the end of the frame it opens
/// (`usize::MAX` until then), a bare value up to its end.
fn loose_any_span(v: &[u8], j: usize) -> Option<(usize, usize, Option<u8>)> {
    match *v.get(j)? {
        q @ (b'"' | b'\'') => {
            let end = loose_string_close(v, j + 1, q).map_or(v.len(), |c| c + 1);
            Some((j, end, Some(q)))
        }
        b'{' | b'[' => Some((j, usize::MAX, None)),
        _ => {
            let len = loose_scalar_len(v, j);
            (len > 0).then_some((j, j + len, None))
        }
    }
}

/// Length of the bare value (a number, `NaN`, a word) at `j`, blanks
/// after it left out.
fn loose_scalar_len(v: &[u8], j: usize) -> usize {
    let run = run_len(&v[j..], |c| !b",}]\n\r\"".contains(&c));
    v[j..j + run]
        .iter()
        .rposition(|c| !c.is_ascii_whitespace())
        .map_or(0, |p| p + 1)
}

/// A JSON string body decoded leniently: `\uXXXX` and surrogate pairs
/// read, a lone surrogate as U+FFFD, an unknown escape as its character.
fn decode_loose(body: &str) -> String {
    charge(body.len());
    let mut out = String::with_capacity(body.len());
    let mut chars = body.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('b') => out.push('\u{8}'),
            Some('f') => out.push('\u{c}'),
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some('u') => match hex4(chars.as_str()) {
                Some(unit) => {
                    chars.nth(3);
                    out.push(decode_unit(unit, &mut chars));
                }
                None => out.push('u'),
            },
            Some(other) => out.push(other),
            None => {}
        }
    }
    out
}

/// The UTF-16 code unit of the four hex digits that start `t`.
fn hex4(t: &str) -> Option<u32> {
    let digits = t.get(..4)?;
    if !digits.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    u32::from_str_radix(digits, 16).ok()
}

/// The character of `unit`, joined with a low surrogate escape that
/// follows a high one; U+FFFD for a surrogate left alone.
fn decode_unit(unit: u32, rest: &mut std::str::Chars<'_>) -> char {
    if (0xD800..0xDC00).contains(&unit) {
        let low = rest
            .as_str()
            .strip_prefix("\\u")
            .and_then(hex4)
            .filter(|l| (0xDC00..0xE000).contains(l));
        if let Some(low) = low {
            rest.nth(5);
            let code = 0x10000 + ((unit - 0xD800) << 10) + (low - 0xDC00);
            return char::from_u32(code).unwrap_or('\u{FFFD}');
        }
    }
    char::from_u32(unit).unwrap_or('\u{FFFD}')
}

/// A value of a JSON text, with the byte span it fills.
struct Spanned {
    start: usize,
    end: usize,
    node: Node,
}

enum Node {
    /// Every member as written, a key given twice included: the key
    /// decoded, the span of its quoted form, the value.
    Object(Vec<(String, (usize, usize), Spanned)>),
    Array(Vec<Spanned>),
    String(String),
    Number,
    Literal,
}

/// Reads the JSON text `s` (one the parser accepted) with the span of
/// each value, and rewrites only the spans that mask something. `None`
/// when the text does not read as expected (the caller fails closed).
fn redact_json_text(s: &str, depth: usize) -> Option<String> {
    let b = s.as_bytes();
    let mut i = 0;
    let root = read_value(s, b, &mut i, 0)?;
    skip_blanks(b, &mut i);
    if i != b.len() {
        return None;
    }
    let mut edits: Vec<(usize, usize, String)> = Vec::new();
    redact_spanned(&root, depth, &mut edits);
    if edits.is_empty() {
        return Some(s.to_string());
    }
    let mut out = String::with_capacity(s.len());
    let mut copied = 0;
    for (start, end, text) in edits {
        out.push_str(&s[copied..start]);
        out.push_str(&text);
        copied = end;
    }
    out.push_str(&s[copied..]);
    Some(out)
}

fn skip_blanks(b: &[u8], i: &mut usize) {
    while b
        .get(*i)
        .is_some_and(|c| matches!(c, b' ' | b'\t' | b'\n' | b'\r'))
    {
        charge(0);
        *i += 1;
    }
}

/// One value at `*i`, nested `level` deep (bounded like the parser).
fn read_value(s: &str, b: &[u8], i: &mut usize, level: usize) -> Option<Spanned> {
    if level > MAX_DEPTH {
        return None;
    }
    skip_blanks(b, i);
    let start = *i;
    let node = match *b.get(start)? {
        b'{' => {
            *i += 1;
            let mut members = Vec::new();
            skip_blanks(b, i);
            if b.get(*i) == Some(&b'}') {
                *i += 1;
            } else {
                loop {
                    skip_blanks(b, i);
                    let key_start = *i;
                    let key = read_string(s, b, i)?;
                    let key_span = (key_start, *i);
                    skip_blanks(b, i);
                    if b.get(*i) != Some(&b':') {
                        return None;
                    }
                    *i += 1;
                    let value = read_value(s, b, i, level + 1)?;
                    members.push((key, key_span, value));
                    skip_blanks(b, i);
                    match b.get(*i) {
                        Some(b',') => *i += 1,
                        Some(b'}') => {
                            *i += 1;
                            break;
                        }
                        _ => return None,
                    }
                }
            }
            Node::Object(members)
        }
        b'[' => {
            *i += 1;
            let mut items = Vec::new();
            skip_blanks(b, i);
            if b.get(*i) == Some(&b']') {
                *i += 1;
            } else {
                loop {
                    items.push(read_value(s, b, i, level + 1)?);
                    skip_blanks(b, i);
                    match b.get(*i) {
                        Some(b',') => *i += 1,
                        Some(b']') => {
                            *i += 1;
                            break;
                        }
                        _ => return None,
                    }
                }
            }
            Node::Array(items)
        }
        b'"' => Node::String(read_string(s, b, i)?),
        b't' | b'f' | b'n' => {
            while b.get(*i).is_some_and(u8::is_ascii_lowercase) {
                charge(0);
                *i += 1;
            }
            Node::Literal
        }
        c if c == b'-' || c.is_ascii_digit() => {
            while b.get(*i).is_some_and(|c| {
                c.is_ascii_digit() || matches!(c, b'-' | b'+' | b'.' | b'e' | b'E')
            }) {
                charge(0);
                *i += 1;
            }
            Node::Number
        }
        _ => return None,
    };
    Some(Spanned {
        start,
        end: *i,
        node,
    })
}

/// The quoted string at `*i`, decoded by the JSON parser itself.
fn read_string(s: &str, b: &[u8], i: &mut usize) -> Option<String> {
    let start = *i;
    if b.get(start) != Some(&b'"') {
        return None;
    }
    let mut j = start + 1;
    loop {
        charge(0);
        match *b.get(j)? {
            b'"' => break,
            b'\\' => j += 2,
            _ => j += 1,
        }
    }
    *i = j + 1;
    serde_json::from_str::<String>(&s[start..*i]).ok()
}

/// The quoted `***` that replaces a masked value.
fn masked_json() -> String {
    format!("\"{REDACTED}\"")
}

/// [`redact_value`] over a span tree: the same rules, written as edits
/// of the original text, in order.
fn redact_spanned(v: &Spanned, depth: usize, edits: &mut Vec<(usize, usize, String)>) {
    if depth > MAX_DEPTH {
        edits.push((v.start, v.end, masked_json()));
        return;
    }
    match &v.node {
        Node::Object(members) => {
            let pair_secret = members.iter().any(|(k, _, v)| {
                PAIR_NAME_FIELDS.contains(&normalize_key(k).as_str())
                    && matches!(&v.node, Node::String(s) if key_is_sensitive(s))
            });
            let input: std::collections::HashSet<&str> =
                members.iter().map(|(k, _, _)| k.as_str()).collect();
            let mut out: std::collections::HashSet<String> = std::collections::HashSet::new();
            let mut next_suffix: HashMap<String, usize> = HashMap::new();
            for (k, (key_start, key_end), value) in members {
                let key = redact_text(k, depth + 1);
                if key == *k {
                    out.insert(key);
                } else {
                    let key = unique_key(
                        key,
                        |c| input.contains(c) || out.contains(c),
                        &mut next_suffix,
                    );
                    let quoted = serde_json::to_string(&key).unwrap_or_else(|_| masked_json());
                    edits.push((*key_start, *key_end, quoted));
                    out.insert(key);
                }
                let is_number = matches!(value.node, Node::Number);
                if masks_by(k, is_number) || (pair_secret && k.eq_ignore_ascii_case("value")) {
                    edits.push((value.start, value.end, masked_json()));
                } else {
                    redact_spanned(value, depth + 1, edits);
                }
            }
        }
        Node::Array(items) => {
            let mut before = None;
            for item in items {
                let text = match &item.node {
                    Node::String(s) => Some(s.as_str()),
                    _ => None,
                };
                let is_number = matches!(item.node, Node::Number);
                if before.is_some_and(|flag| flag_hides(flag, text, is_number)) {
                    edits.push((item.start, item.end, masked_json()));
                } else {
                    redact_spanned(item, depth + 1, edits);
                }
                before = text;
            }
        }
        Node::String(text) => {
            let masked = redact_text(text, depth);
            if masked != *text {
                let quoted = serde_json::to_string(&masked).unwrap_or_else(|_| masked_json());
                edits.push((v.start, v.end, quoted));
            }
        }
        Node::Number | Node::Literal => {}
    }
}

/// Starts before which a rule is known to fail: a failed candidate marks
/// the run it read, and every start inside that run fails the same way.
#[derive(Default)]
struct Dead {
    jwt: usize,
    assignment: usize,
    user_password: usize,
    /// Not a failure: the end of the database client's command line
    /// being read, on which `-p<password>` is a password.
    mysql_until: usize,
}

/// One pass over `s`: each credential shape becomes `***`.
fn redact_shapes(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = String::new();
    let (mut i, mut copied) = (0, 0);
    let mut dead = Dead::default();
    while i < b.len() {
        charge(0);
        // ASCII bytes are always char boundaries, so `&s[i..]` is safe.
        let found = match b[i] {
            b'"' | b'\'' => json_pair_at(&s[i..]),
            b'\\' if b.get(i + 1) == Some(&b'"') => json_pair_at(&s[i..]),
            b'<' => xml_element_at(&s[i..]),
            // The letter of a written escape (`\\nPASSWORD=…`) is not the
            // first letter of the word after it, unless it is one
            // (`C:\\token=…`): both are read.
            b'n' | b'r' | b't' if i > 0 && b[i - 1] == b'\\' => {
                let mut own = Dead {
                    mysql_until: dead.mysql_until,
                    ..Dead::default()
                };
                secret_at(s, i, false, &mut own)
                    .filter(|_| secret_at(s, i + 1, false, &mut Dead::default()).is_none())
            }
            c if c.is_ascii() && (i == 0 || !is_word_byte(b[i - 1]) || after_escape(b, i)) => {
                // A URL query parameter (`?token=…`) is the query rule's:
                // its value ends at `#`, an assignment's does not.
                let in_query = i > 0 && matches!(b[i - 1], b'?' | b'&');
                secret_at(s, i, in_query, &mut dead)
            }
            _ => None,
        };
        if let Some((len, keep)) = found {
            out.push_str(&s[copied..i + keep]);
            out.push_str(REDACTED);
            i += len;
            copied = i;
        } else {
            i += 1;
        }
    }
    if copied == 0 {
        return s.to_string();
    }
    out.push_str(&s[copied..]);
    out
}

/// `b[i]` follows an escape written out: `\\n`, `\\r` or `\\t`.
fn after_escape(b: &[u8], i: usize) -> bool {
    i >= 2 && b[i - 2] == b'\\' && matches!(b[i - 1], b'n' | b'r' | b't')
}

/// Ends a URL part: path, query, fragment, space or quote.
fn ends_url_part(c: char) -> bool {
    matches!(c, '/' | '?' | '#' | '"' | '\'' | '<' | '>') || c.is_whitespace()
}

/// Ends a URL whatever its part: space, quote or angle bracket.
fn ends_url(c: u8) -> bool {
    matches!(c, b'"' | b'\'' | b'<' | b'>') || c.is_ascii_whitespace()
}

/// First index in `h` where `f` holds, counting the bytes read.
fn find_char(h: &str, f: impl Fn(char) -> bool) -> Option<usize> {
    let at = h.find(f);
    charge(at.unwrap_or(h.len()));
    at
}

/// First index of `needle` in `h`, counting the bytes read.
fn find_str(h: &str, needle: &str) -> Option<usize> {
    let at = h.find(needle);
    charge(at.map_or(h.len(), |a| a + needle.len()));
    at
}

/// `scheme://user:pass@host` → `scheme://user:***@host`; a long user with
/// no password (a token used as user) → `scheme://***@host`. A password
/// holding `/`, `?` or `#` ends at the first `@` followed by a host.
fn redact_url_userinfo(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = find_str(rest, "://") {
        let (head, tail) = rest.split_at(i + 3);
        out.push_str(head);
        let authority_end = find_char(tail, ends_url_part).unwrap_or(tail.len());
        let authority = &tail[..authority_end];
        let at = authority
            .rfind('@')
            .or_else(|| wide_userinfo_end(tail, authority_end));
        match at {
            Some(at) => {
                let userinfo = &tail[..at];
                match userinfo.find(':') {
                    Some(colon) if colon + 1 < userinfo.len() => {
                        out.push_str(&userinfo[..=colon]);
                        out.push_str(REDACTED);
                    }
                    None if userinfo.len() >= 16 => out.push_str(REDACTED),
                    _ => out.push_str(userinfo),
                }
                rest = &tail[at..];
            }
            None => {
                out.push_str(authority);
                rest = &tail[authority_end..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// The `@` ending a `user:password` whose password holds `/`, `?` or `#`:
/// the authority (up to that byte) has `user:` and no port, and an `@`
/// followed by a host comes before any space, quote or next `://`,
/// within [`MAX_WIDE_USERINFO`] bytes.
fn wide_userinfo_end(tail: &str, authority_end: usize) -> Option<usize> {
    let authority = &tail[..authority_end];
    let colon = authority.find(':')?;
    let after = &authority[colon + 1..];
    // `host:8080/path/@me` is a port and a path, not a password (so a
    // password of up to 5 digits then `/` is read as a port: kept).
    let port = (1..=5).contains(&after.len()) && after.bytes().all(|c| c.is_ascii_digit());
    if port && tail.as_bytes().get(authority_end) == Some(&b'/') {
        return None;
    }
    let b = tail.as_bytes();
    let stop = b.len().min(authority_end + MAX_WIDE_USERINFO);
    for j in authority_end..stop {
        // The next URL starts a window of its own: windows never overlap.
        if ends_url(b[j]) || b[j..].starts_with(b"://") {
            charge(j - authority_end);
            return None;
        }
        if b[j] == b'@'
            && b.get(j + 1)
                .is_some_and(|&h| h.is_ascii_alphanumeric() || h == b'[')
        {
            charge(j - authority_end);
            return Some(j);
        }
    }
    charge(stop - authority_end);
    None
}

/// `?token=…`, `&password=…`, `&sig=…`: the value becomes `***`.
fn redact_query_values(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = find_char(rest, |c| c == '?' || c == '&') {
        let (head, tail) = rest.split_at(i + 1);
        out.push_str(head);
        let name_end = find_char(tail, |c: char| c == '=' || c == '&' || ends_url_part(c))
            .unwrap_or(tail.len());
        if tail[name_end..].starts_with('=') && query_name_is_sensitive(&tail[..name_end]) {
            let value = &tail[name_end + 1..];
            let value_end = find_char(value, |c: char| {
                c == '&' || c == '#' || ends_url_part(c) && c != '/'
            })
            .unwrap_or(value.len());
            out.push_str(&tail[..=name_end]);
            if value_end > 0 {
                out.push_str(REDACTED);
            }
            rest = &value[value_end..];
        } else {
            rest = tail;
        }
    }
    out.push_str(rest);
    out
}

/// Standard base64, padded or not (clients send both).
const BASE64_ANY_PADDING: base64::engine::GeneralPurpose = base64::engine::GeneralPurpose::new(
    &base64::alphabet::STANDARD,
    base64::engine::GeneralPurposeConfig::new()
        .with_decode_padding_mode(base64::engine::DecodePaddingMode::Indifferent),
);

fn is_basic_credential(token: &str) -> bool {
    use base64::Engine as _;
    charge(token.len());
    BASE64_ANY_PADDING
        .decode(token)
        .is_ok_and(|raw| raw.contains(&b':'))
}

fn is_word_byte(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

/// Bytes of a name: a word, or words joined by `.` or `-` (`api.key`,
/// `client-secret`).
fn is_name_byte(c: u8) -> bool {
    is_word_byte(c) || c == b'.' || c == b'-'
}

fn run_len(t: &[u8], ok: ByteClass) -> usize {
    let n = t.iter().take_while(|&&c| ok(c)).count();
    charge(n);
    n
}

type ByteClass = fn(u8) -> bool;

/// Prefix, minimum body length, body charset. A body that matches is
/// consumed whole; one that does not was read only up to its minimum
/// length or its end, so no rule here reads a byte twice.
const PREFIXED: &[(&str, usize, ByteClass)] = &[
    ("sk-", 20, |c| {
        c.is_ascii_alphanumeric() || c == b'-' || c == b'_'
    }),
    ("sk_live_", 16, |c| c.is_ascii_alphanumeric()),
    ("sk_test_", 16, |c| c.is_ascii_alphanumeric()),
    ("rk_live_", 16, |c| c.is_ascii_alphanumeric()),
    ("ghp_", 20, |c| c.is_ascii_alphanumeric()),
    ("gho_", 20, |c| c.is_ascii_alphanumeric()),
    ("ghu_", 20, |c| c.is_ascii_alphanumeric()),
    ("ghs_", 20, |c| c.is_ascii_alphanumeric()),
    ("ghr_", 20, |c| c.is_ascii_alphanumeric()),
    ("github_pat_", 22, |c| {
        c.is_ascii_alphanumeric() || c == b'_'
    }),
    ("xoxa-", 10, |c| c.is_ascii_alphanumeric() || c == b'-'),
    ("xoxb-", 10, |c| c.is_ascii_alphanumeric() || c == b'-'),
    ("xoxp-", 10, |c| c.is_ascii_alphanumeric() || c == b'-'),
    // Vauban hop-2 tickets and API keys.
    ("vbw_", 16, |c| {
        c.is_ascii_alphanumeric() || c == b'-' || c == b'_'
    }),
    ("vbn_", 16, |c| {
        c.is_ascii_alphanumeric() || c == b'-' || c == b'_'
    }),
    // GitLab personal access tokens, Google API keys, npm tokens.
    ("glpat-", 20, |c| {
        c.is_ascii_alphanumeric() || c == b'-' || c == b'_'
    }),
    ("AIza", 35, |c| {
        c.is_ascii_alphanumeric() || c == b'-' || c == b'_'
    }),
    ("npm_", 36, |c| c.is_ascii_alphanumeric()),
];

/// Like [`PREFIXED`], but the prefix stays in clear: a Slack incoming
/// webhook keeps its host, its path is the secret.
const KEPT_PREFIXED: &[(&str, usize, ByteClass)] = &[("hooks.slack.com/services/", 20, |c| {
    c.is_ascii_alphanumeric() || c == b'/'
})];

/// Database clients whose `-p<password>` (no space) is a password; on any
/// other command line `-p` is a port or a flag.
const MYSQL_CLIENTS: &[&str] = &[
    "mysql",
    "mysqldump",
    "mysqladmin",
    "mysqlimport",
    "mysqlshow",
    "mysqlcheck",
    "mysqlpump",
    "mysqlsh",
    "mariadb",
    "mariadb-dump",
    "mariadb-admin",
];

/// Options whose value is `user:password` (`curl -u`, `--user`).
const USER_PASSWORD_FLAGS: &[&str] = &["--proxy-user", "--user", "-u"];

/// Auth schemes that may hold digits or dashes; under an
/// `…authorization` name any other one-word scheme of letters counts too.
const AUTH_SCHEMES: &[&str] = &["aws4-hmac-sha256", "scram-sha-1", "scram-sha-256", "dpop"];

/// Longest auth scheme word.
const MAX_SCHEME: usize = 32;

fn is_base64url(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'-' || c == b'_'
}

/// A JWT (`eyJ` header, payload, signature, dot-separated) at the start
/// of `b`: `Ok(length)`, or `Err(length of the header run)`. A failure
/// holds for every start inside that run: same payload and signature,
/// a shorter header.
fn jwt_at(b: &[u8]) -> Result<usize, usize> {
    let head = run_len(b, is_base64url);
    let fail = Err(head.max(1));
    let Some(rest) = b.get(head + 1..).filter(|_| b.get(head) == Some(&b'.')) else {
        return fail;
    };
    let payload = run_len(rest, is_base64url);
    let Some(sig) = rest
        .get(payload + 1..)
        .filter(|_| rest.get(payload) == Some(&b'.'))
    else {
        return fail;
    };
    let mut n = head + 2 + payload + run_len(sig, is_base64url);
    // An encrypted token (JWE) has two more parts.
    for _ in 0..2 {
        let more = b.get(n + 1..).filter(|_| b[n..].first() == Some(&b'.'));
        match more.map_or(0, |m| run_len(m, is_base64url)) {
            0 => break,
            part => n += 1 + part,
        }
    }
    if head >= 10 && payload >= 2 && n > 20 {
        Ok(n)
    } else {
        fail
    }
}

/// A value that ends an unquoted assignment value.
fn ends_value(c: u8) -> bool {
    c.is_ascii_whitespace() || b"\"'`;&|,<>)".contains(&c)
}

/// Where a quoted value ends, `body` starting after its quote and `close`
/// being the length up to its closing quote (or the end of the text): a
/// line break ends it too, and so does a command substitution, which a
/// shell runs and which is no secret. The agent writes the text: without
/// this, one quote never closed hid every line after it. A private key
/// keeps its own line breaks.
fn quoted_len(body: &str, close: usize) -> usize {
    let key = pem_at(body).map_or(0, |(n, _)| n).min(close);
    let b = &body.as_bytes()[key..close];
    let end = b
        .iter()
        .enumerate()
        .position(|(k, &c)| ends_line(c) || c == b'`' || starts_substitution(&b[k..]));
    let len = key + end.unwrap_or(b.len());
    charge(len);
    len
}

/// `$(`: the text after it is a command.
fn starts_substitution(b: &[u8]) -> bool {
    b.starts_with(b"$(")
}

/// Spaces or tabs at the start of `b`.
fn blanks(b: &[u8]) -> usize {
    run_len(b, |c| c == b' ' || c == b'\t')
}

/// Length of the value starting `rest`: a quoted value to its closing
/// quote (see [`quoted_len`]), else up to a byte of [`ends_value`] or a
/// command substitution. 0 when it holds no secret.
fn value_len(rest: &str) -> usize {
    match rest.as_bytes().first() {
        Some(&q @ (b'\'' | b'"')) => {
            let body = &rest[1..];
            let close = find_char(body, |c| c == char::from(q));
            match quoted_len(body, close.unwrap_or(body.len())) {
                0 if close != Some(0) => 0,
                n if close == Some(n) => n + 2,
                n => n + 1,
            }
        }
        _ => {
            // Up to the first of the two: a whole word read for a `$(` at
            // its start would be read again from there.
            let b = rest.as_bytes();
            let len = (0..b.len())
                .find(|&k| ends_value(b[k]) || starts_substitution(&b[k..]))
                .unwrap_or(b.len());
            charge(len);
            len
        }
    }
}

/// Longest part of a name with no value that is read again, counted from its
/// first byte that no unquoted value holds.
const MAX_ODD_NAME: usize = 64;

/// Bytes of a cookie's name (`name`) or value at the start of `b`. Unlike
/// [`ends_value`], a cookie holds `,`, `&` or `|`; never a blank, a quote or
/// a command.
fn cookie_run(b: &[u8], name: bool) -> usize {
    let len = (0..b.len())
        .find(|&k| {
            let t = &b[k..];
            t[0].is_ascii_whitespace()
                || b"\"'`;".contains(&t[0])
                || name && t[0] == b'='
                || [&b"$("[..], b"&&", b"||", b"\\\""]
                    .iter()
                    .any(|s| t.starts_with(s))
        })
        .unwrap_or(b.len());
    charge(len);
    len
}

/// Length of the cookies a header lists (`a=1; sid=2`, with the attributes
/// of a `Set-Cookie`): each is a session. 0 when `rest` starts with none.
fn cookies_len(rest: &str) -> usize {
    const FLAGS: [&str; 3] = ["httponly", "secure", "partitioned"];
    let b = rest.as_bytes();
    let (mut end, mut at) = (0, 0);
    loop {
        let name = cookie_run(&b[at..], true);
        if name > 0 && b.get(at + name) == Some(&b'=') {
            let start = at + name + 1;
            end = start + cookie_run(&b[start..], false);
            // `sid="…"`: the quotes are the value's, not the header's.
            if end == start && b.get(start) == Some(&b'"') {
                let inside = cookie_run(&b[start + 1..], false);
                if inside > 0 && b.get(start + 1 + inside) == Some(&b'"') {
                    end = start + inside + 2;
                }
            }
        } else if end > 0
            && FLAGS
                .iter()
                .any(|f| b[at..at + name].eq_ignore_ascii_case(f.as_bytes()))
        {
            end = at + name;
        } else {
            // No cookie: the mask ends at the first byte of `ends_value` and
            // what follows is read again. A long name is hidden whole
            // instead: `cookie:<` repeated was read to its end from each of
            // its repeats.
            let odd = b[at..at + name].iter().position(|&c| ends_value(c));
            if odd.is_some_and(|k| name - k > MAX_ODD_NAME) {
                return at + name;
            }
            return end;
        }
        let gap = blanks(&b[end..]);
        if b.get(end + gap) != Some(&b';') {
            return end;
        }
        at = end + gap + 1;
        at += blanks(&b[at..]);
    }
}

/// Length of the credential after an auth scheme: one word or quoted
/// value (`Bearer abc`), or a list of parameters
/// (`Digest username="a", response="b"`). What follows is not the
/// credential: it stays readable.
fn credential_len(rest: &str) -> usize {
    let b = rest.as_bytes();
    let mut end = 0;
    loop {
        let name = run_len(&b[end..], is_name_byte);
        if name == 0 || b.get(end + name) != Some(&b'=') {
            break;
        }
        let value = value_len(&rest[end + name + 1..]);
        let next = end + name + 1 + value;
        if value == 0 {
            break;
        }
        end = next;
        let gap = blanks(&b[end..]);
        if b.get(end + gap) != Some(&b',') {
            return end;
        }
        let after = end + gap + 1;
        let start = after + blanks(&b[after..]);
        // Another parameter follows, or the list ends at its last value.
        let more = run_len(&b[start..], is_name_byte);
        if more == 0 || b.get(start + more) != Some(&b'=') {
            return end;
        }
        end = start;
    }
    end + value_len(&rest[end..])
}

/// A line break.
fn ends_line(c: u8) -> bool {
    c == b'\r' || c == b'\n'
}

/// Where the credential starts in a value that opens with an auth scheme
/// (`Token <credential>`): `Bearer` or `Basic` under any sensitive name;
/// under an `…authorization` name, any one-word scheme of letters, or one
/// of [`AUTH_SCHEMES`]. `None` when the value has no such scheme.
fn scheme_len(name: &str, v: &[u8]) -> Option<usize> {
    let word = run_len(v, |c| c.is_ascii_alphanumeric() || c == b'-');
    let gap = blanks(&v[word..]);
    let credential = v.get(word + gap).is_some_and(|&c| !ends_line(c));
    if word == 0 || word > MAX_SCHEME || gap == 0 || !credential {
        return None;
    }
    let w = &v[..word];
    let is = |s: &str| w.eq_ignore_ascii_case(s.as_bytes());
    let auth = normalize_key(name).ends_with("authorization");
    let scheme = is("bearer")
        || is("basic")
        || auth && (w.iter().all(u8::is_ascii_alphabetic) || AUTH_SCHEMES.iter().any(|s| is(s)));
    scheme.then_some(word + gap)
}

/// `NAME=value`, `NAME = value`, `name: value` (YAML), `name:value` or
/// `--name value` (a long option) with a sensitive name: `Ok((length,
/// name and separator kept))`, or `Err(length of the name run)` when it
/// fails, a failure that holds for every start inside that name. After an
/// auth scheme (`Authorization: Token …`) the scheme stays and the
/// credential goes ([`credential_len`]).
fn assignment_at(t: &str) -> Result<(usize, usize), usize> {
    let b = t.as_bytes();
    let name = run_len(b, is_name_byte);
    let fail = Err(name.max(1));
    if name < 3 {
        return fail;
    }
    let before = blanks(&b[name..]);
    let mut j = name + before;
    let value_at = match b.get(j) {
        // `name => 'value'` (Ruby, PHP, Oracle), told from a shell's
        // redirection by the blank or the quote that follows.
        Some(b'=')
            if b.get(j + 1) == Some(&b'>')
                && b.get(j + 2).is_some_and(|c| b" \t'\"".contains(c)) =>
        {
            j += 2;
            j + blanks(&b[j..])
        }
        // `NAME=value`, or `NAME = value` with spaces on both sides.
        Some(b'=') => {
            j += 1;
            if before > 0 { j + blanks(&b[j..]) } else { j }
        }
        // `name: value`, or `name:value`; never `name::path` (code) nor
        // `name://` (a URL).
        // `name := value` (Go, PL/SQL).
        Some(b':') if b.get(j + 1) == Some(&b'=') => {
            j += 2;
            j + blanks(&b[j..])
        }
        Some(b':') => {
            j += 1;
            let block = yaml_block(&b[j..]);
            if block > 0 {
                j += block;
            }
            let after = blanks(&b[j..]);
            if after == 0 && (b.get(j) == Some(&b':') || b[j..].starts_with(b"//")) {
                return fail;
            }
            j + after
        }
        // `--password value`: a long option, then a value that is not
        // another option.
        Some(&c)
            if before > 0 && b.starts_with(b"--") && c != b'-' && !takes_no_value(&t[2..name]) =>
        {
            j
        }
        // `PASSWORD 'value'` (SQL): a quoted value right after the name.
        Some(b'\'') if before > 0 => j,
        _ => return fail,
    };
    if !key_is_sensitive(&t[..name]) {
        return fail;
    }
    let rest = &t[value_at..];
    // A private key goes whole, not its first word.
    if let Some((len, _)) = pem_at(rest) {
        return Ok((value_at + len, value_at));
    }
    if let Some(at) = scheme_len(&t[..name], rest.as_bytes()) {
        let credential = credential_len(&rest[at..]);
        if credential == 0 {
            return fail;
        }
        return Ok((value_at + at + credential, value_at + at));
    }
    let cookies = match normalize_key(&t[..name]) {
        k if k.ends_with("cookie") || k.ends_with("cookies") => cookies_len(rest),
        _ => 0,
    };
    let value = if cookies > 0 {
        cookies
    } else {
        value_len(rest)
    };
    // A count under a `…tokens` name (`max_tokens=4096`) is no secret.
    let count = value > 0
        && rest.as_bytes()[..value].iter().all(u8::is_ascii_digit)
        && is_count_name(&t[..name]);
    if value == 0 || count {
        return fail;
    }
    Ok((value_at + value, value_at))
}

/// Length of the header of a YAML block (` |`, ` >-`, up to the indented
/// line that follows), or 0. The secret is the first word of that line: a
/// mask that took the lines after it could hide commands.
fn yaml_block(b: &[u8]) -> usize {
    let mut j = blanks(b);
    if !matches!(b.get(j), Some(b'|' | b'>')) {
        return 0;
    }
    j += 1;
    j += run_len(&b[j..], |c| c.is_ascii_digit() || b"+-".contains(&c));
    j += blanks(&b[j..]);
    if b.get(j) == Some(&b'\r') {
        j += 1;
    }
    if b.get(j) == Some(&b'\n') && blanks(&b[j + 1..]) > 0 {
        j + 1
    } else {
        0
    }
}

/// `IDENTIFIED BY 'value'` (SQL), quoted or not, with or without its
/// `PASSWORD` or `VALUES` word: `(length, bytes kept)`.
fn identified_by_at(t: &str) -> Option<(usize, usize)> {
    let b = t.as_bytes();
    let word = |at: usize, w: &str| {
        let end = at + w.len();
        let found = b
            .get(at..end)
            .is_some_and(|x| x.eq_ignore_ascii_case(w.as_bytes()));
        let gap = b.get(end..).map_or(0, blanks);
        (found && gap > 0).then_some(end + gap)
    };
    let by = word(word(0, "identified")?, "by")?;
    let at = word(by, "password")
        .or_else(|| word(by, "values"))
        .unwrap_or(by);
    match value_len(&t[at..]) {
        0 => None,
        n => Some((at + n, at)),
    }
}

/// How the strings of a pair read inside a text are quoted.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Quote {
    /// JSON: `"key"`.
    Double,
    /// JSON quoted in a JSON string: `\"key\"`.
    Escaped,
    /// A Python or JavaScript literal: `'key'`.
    Single,
}

impl Quote {
    fn mark(self) -> &'static [u8] {
        match self {
            Quote::Double => b"\"",
            Quote::Escaped => b"\\\"",
            Quote::Single => b"'",
        }
    }
}

/// End of the string whose content starts `b` (the index of its closing
/// quote, or `b.len()`).
fn json_string_end(b: &[u8], q: Quote) -> usize {
    let mut j = 0;
    while j < b.len() {
        match b[j] {
            b'\\' if q == Quote::Escaped && b.get(j + 1) == Some(&b'"') => break,
            b'\\' => j += 2,
            b'"' if q == Quote::Double => break,
            b'\'' if q == Quote::Single => break,
            _ => j += 1,
        }
    }
    charge(j);
    j.min(b.len())
}

/// End (exclusive) of the object or array opening `b`, or `b.len()`. A
/// block is data: a call or a command in it, outside its strings, ends it
/// and stays readable.
fn json_block_end(b: &[u8], q: Quote) -> usize {
    let mut depth = 0usize;
    let mut j = 0;
    while j < b.len() {
        match b[j] {
            b'{' | b'[' => depth += 1,
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    charge(j);
                    return j + 1;
                }
            }
            b'"' if q != Quote::Escaped => {
                j += 1 + json_string_end(&b[j + 1..], Quote::Double);
            }
            b'\'' if q == Quote::Single => {
                j += 1 + json_string_end(&b[j + 1..], Quote::Single);
            }
            b'(' | b'`' | b'$' | b';' | b'|' | b'&' => {
                charge(j);
                return j;
            }
            _ => {}
        }
        j += 1;
    }
    charge(b.len());
    b.len()
}

/// A `"key": value` pair of JSON quoted inside a text (`Response:
/// {"access_token":"…"}`), with escaped quotes (`{\"password\":…}`), or
/// single-quoted (Python `{'password': '…'}`), whose key is sensitive:
/// `(length, bytes kept)`. A string value keeps its quotes; any other
/// value (a number, an object) goes whole. An option in a quoted list of
/// arguments (`['mysql', '--password', '…']`) hides the item after it
/// ([`flag_hides`]).
fn json_pair_at(t: &str) -> Option<(usize, usize)> {
    let b = t.as_bytes();
    let quote = match b[0] {
        b'\\' => Quote::Escaped,
        b'\'' => Quote::Single,
        _ => Quote::Double,
    };
    let q = quote.mark();
    let k0 = q.len();
    let key_len = b[k0..]
        .iter()
        .take(MAX_TEXT_KEY + 1)
        .take_while(|&&c| is_name_byte(c) || c == b' ')
        .count();
    charge(key_len);
    if key_len == 0 || key_len > MAX_TEXT_KEY || !b[k0 + key_len..].starts_with(q) {
        return None;
    }
    let key = &t[k0..k0 + key_len];
    let mut j = k0 + key_len + q.len();
    j += run_len(&b[j..], |c| c.is_ascii_whitespace());
    if b.get(j) == Some(&b',') && key.starts_with('-') {
        return quoted_argument_at(t, key, j + 1, quote);
    }
    if b.get(j) != Some(&b':') || !key_is_sensitive(key) {
        return None;
    }
    j += 1;
    j += run_len(&b[j..], |c| c.is_ascii_whitespace());
    let v = &b[j..];
    if let Some(vq) = value_quote(v, quote) {
        let start = j + vq.mark().len();
        let end = start + quoted_len(&t[start..], json_string_end(&b[start..], vq));
        return (end > start).then_some((end, start));
    }
    let len = match v.first()? {
        b'{' | b'[' => json_block_end(v, quote),
        _ => run_len(v, |c| {
            !(c.is_ascii_whitespace() || b",}]\"'\\".contains(&c))
        }),
    };
    let count = v[..len].iter().all(u8::is_ascii_digit) && is_count_name(key);
    (len > 0 && !count).then_some((j + len, j))
}

/// The quote opening `v`. A Python literal may quote its value either way.
fn value_quote(v: &[u8], quote: Quote) -> Option<Quote> {
    if v.starts_with(quote.mark()) {
        Some(quote)
    } else {
        (quote == Quote::Single && v.first() == Some(&b'"')).then_some(Quote::Double)
    }
}

/// The item of a quoted list after the option `flag`, from `from`, just
/// after the comma: `(length, bytes kept)` when the option hides it.
fn quoted_argument_at(t: &str, flag: &str, from: usize, quote: Quote) -> Option<(usize, usize)> {
    let b = t.as_bytes();
    let j = from + run_len(&b[from..], |c| c.is_ascii_whitespace());
    let Some(vq) = value_quote(&b[j..], quote) else {
        let digits = run_len(&b[j..], |c| c.is_ascii_digit());
        return (digits > 0 && flag_hides(flag, None, true)).then_some((j + digits, j));
    };
    let start = j + vq.mark().len();
    let closed = start + json_string_end(&b[start..], vq);
    let after = (closed + vq.mark().len()).min(b.len());
    // In an object, the text after a value is the next key.
    let next = after + run_len(&b[after..], |c| c.is_ascii_whitespace());
    if b.get(next) == Some(&b':') {
        return None;
    }
    let end = start + quoted_len(&t[start..], closed - start);
    (end > start && flag_hides(flag, Some(&t[start..end]), false)).then_some((end, start))
}

/// `<password>…</password>` (XML, HTML forms) with a sensitive element
/// name: the text up to the next `<` (or the end) goes.
fn xml_element_at(t: &str) -> Option<(usize, usize)> {
    let b = t.as_bytes();
    let name = b[1..]
        .iter()
        .take(MAX_TEXT_KEY + 1)
        .take_while(|&&c| is_name_byte(c))
        .count();
    charge(name);
    if name == 0 || name > MAX_TEXT_KEY || b.get(1 + name) != Some(&b'>') {
        return None;
    }
    if !key_is_sensitive(&t[1..=name]) {
        return None;
    }
    let start = name + 2;
    let text = &t[start..];
    // Up to its closing tag; without one, `<password>` may be a shell
    // redirection, and only one word goes.
    let len = match find_char(text, |c| c == '<') {
        Some(n) if b[start + n..].starts_with(b"</") => n,
        _ => value_len(text),
    };
    (len > 0).then_some((start + len, start))
}

/// `-u user:password`, `-uuser:password`, `--user user:password` or
/// `--user=user:password` (curl, wget): the password goes. `Err(bytes
/// read)` when it fails, a failure that holds for every start inside them.
fn user_password_at(t: &str) -> Result<(usize, usize), usize> {
    let b = t.as_bytes();
    let Some(flag) = USER_PASSWORD_FLAGS.iter().find(|f| t.starts_with(**f)) else {
        return Err(1);
    };
    let mut j = flag.len();
    let gap = blanks(&b[j..]);
    if flag.starts_with("--") {
        // A long option ends at `=` or a blank (`--username` is not one).
        match b.get(j) {
            Some(b'=') => j += 1,
            Some(_) if gap > 0 => j += gap,
            _ => return Err(j),
        }
    } else {
        j += gap;
    }
    let user = run_len(&b[j..], |c| !ends_value(c) && c != b':');
    j += user;
    if user == 0 || b.get(j) != Some(&b':') {
        return Err(j.max(1));
    }
    j += 1;
    let password = run_len(&b[j..], |c| !ends_value(c));
    if password == 0 {
        return Err(j);
    }
    Ok((j + password, j))
}

/// `-----BEGIN` in base64, up to the last letter its next byte leaves alone.
const BASE64_PEM_START: &str = "LS0tLS1CRUdJTi";

/// Shortest word of a key's body that needs no `-----END` after it: a
/// shorter one in the middle may be a command.
const MIN_KEY_WORD: usize = 24;

/// Length of the line break at the start of `b`: a real one, or one
/// written out (`\\n`, `\\r\\n`).
fn break_len(b: &[u8]) -> usize {
    match b {
        [b'\n' | b'\r' | b' ' | b'\t', ..] => 1,
        [b'\\', b'n' | b'r' | b't', ..] => 2,
        _ => 0,
    }
}

/// Every line break and blank at the start of `b`.
fn breaks_len(b: &[u8]) -> usize {
    let mut n = 0;
    while break_len(&b[n..]) > 0 {
        n += break_len(&b[n..]);
    }
    charge(n);
    n
}

/// Length of a private key's body, `t` starting right after its first
/// line: base64 words and `Name: value` lines, up to `end` (kept out). A
/// line that belongs to no key ends it, so that nothing hides behind a
/// key that never ends: only the last word may be short.
fn key_body_len(t: &str, end: &str) -> usize {
    let b = t.as_bytes();
    let (mut n, mut kept) = (0, 0);
    loop {
        n += breaks_len(&b[n..]);
        if t[n..].starts_with(end) {
            return n;
        }
        let word = run_len(&b[n..], |c| {
            c.is_ascii_alphanumeric() || b"+/=".contains(&c)
        });
        let name = run_len(&b[n..], |c| c.is_ascii_alphanumeric() || c == b'-');
        if name > 0 && b[n + name..].starts_with(b": ") {
            // `DEK-Info: AES-128-CBC,…`, `Comment: rsa-key-20200101`.
            let line = run_len(&b[n + name..], |c| {
                c.is_ascii_alphanumeric() || b" :,./()_@+=-".contains(&c)
            });
            n += name + line;
            if n < b.len() && break_len(&b[n..]) == 0 {
                return kept;
            }
            kept = n;
        } else if word >= MIN_KEY_WORD {
            n += word;
            kept = n;
        } else {
            // The last line of a key: `end`, or the end of the text, is
            // all that may follow (a PGP checksum, `=AbCd`, before it).
            let mut last = n;
            for _ in 0..2 {
                last += run_len(&b[last..], |c| {
                    c.is_ascii_alphanumeric() || b"+/=".contains(&c)
                });
                let after = last + breaks_len(&b[last..]);
                if after == b.len() || t[after..].starts_with(end) {
                    return after;
                }
                last = after;
            }
            return kept;
        }
    }
}

/// A PuTTY private key file (`PuTTY-User-Key-File-2: …`) with its
/// `Private-MAC:` line, or its private lines alone (`Private-Lines: …`),
/// which start again after a comment of any characters.
fn putty_at(t: &str) -> Option<(usize, usize)> {
    const MAC: &str = "Private-MAC:";
    if !t.starts_with("PuTTY-User-Key-File-") && !t.starts_with("Private-Lines: ") {
        return None;
    }
    let first =
        find_char(t, |c| c == '\n' || c == '\\' || ";|&`$<>\"'".contains(c)).unwrap_or(t.len());
    let body = first + key_body_len(&t[first..], MAC);
    if !t[body..].starts_with(MAC) {
        return Some((body, 0));
    }
    let mac = body + MAC.len();
    let gap = blanks(&t.as_bytes()[mac..]);
    let hex = run_len(&t.as_bytes()[mac + gap..], |c| c.is_ascii_alphanumeric());
    Some((mac + gap + hex, 0))
}

/// `(matched length, bytes to keep in clear)` for a secret starting at
/// `s[i..]`, a word start. `dead` records the runs known to fail.
fn secret_at(s: &str, i: usize, in_query: bool, dead: &mut Dead) -> Option<(usize, usize)> {
    // `i` may be the end of the text, or inside a character (after a
    // written escape): neither starts a secret.
    let t = s.get(i..).filter(|t| !t.is_empty())?;
    let b = t.as_bytes();
    // Every shape below starts with a name byte: a run of `=` or `"`
    // costs one test per byte.
    if !is_name_byte(b[0]) {
        return None;
    }
    // A database client starts a command line on which `-p<password>`
    // is a password, up to the end of that command.
    if i >= dead.mysql_until
        && b[0] == b'm'
        && MYSQL_CLIENTS
            .iter()
            .any(|c| t.starts_with(c) && !b.get(c.len()).is_some_and(|&x| is_name_byte(x)))
    {
        dead.mysql_until = i + find_char(t, |c| "\n;|&`)".contains(c)).unwrap_or(t.len());
    }
    let after_blank =
        i > 0 && (s.as_bytes()[i - 1].is_ascii_whitespace() || after_escape(s.as_bytes(), i));
    if after_blank && i < dead.mysql_until && t.starts_with("-p") {
        let n = value_len(&t[2..]);
        if n > 0 {
            return Some((2 + n, 2));
        }
    }
    if after_blank && b[0] == b'-' && i >= dead.user_password {
        match user_password_at(t) {
            Ok(found) => return Some(found),
            Err(read) => dead.user_password = i + read,
        }
    }
    if t.starts_with("eyJ") && i >= dead.jwt {
        match jwt_at(b) {
            Ok(n) => return Some((n, 0)),
            Err(run) => dead.jwt = i + run,
        }
    }
    for (prefix, min, ok) in PREFIXED {
        if t.starts_with(prefix) {
            let n = run_len(&b[prefix.len()..], *ok);
            if n >= *min {
                return Some((prefix.len() + n, 0));
            }
        }
    }
    for (prefix, min, ok) in KEPT_PREFIXED {
        if t.starts_with(prefix) {
            let n = run_len(&b[prefix.len()..], *ok);
            if n >= *min {
                return Some((prefix.len() + n, prefix.len()));
            }
        }
    }
    if (t.starts_with("AKIA") || t.starts_with("ASIA"))
        && run_len(&b[4..], |c| c.is_ascii_uppercase() || c.is_ascii_digit()) == 16
    {
        return Some((20, 0));
    }
    if matches!(b[0], b'i' | b'I')
        && let Some(found) = identified_by_at(t)
    {
        return Some(found);
    }
    if !in_query && i >= dead.assignment {
        match assignment_at(t) {
            Ok(found) => return Some(found),
            Err(run) => dead.assignment = i + run,
        }
    }
    if b.len() > 7 && b[..7].eq_ignore_ascii_case(b"bearer ") {
        let n = run_len(&b[7..], |c| {
            c.is_ascii_alphanumeric() || b"-._~+/=".contains(&c)
        });
        if n >= 8 {
            return Some((7 + n, 7));
        }
    }
    if b.len() > 6 && b[..6].eq_ignore_ascii_case(b"basic ") {
        let n = run_len(&b[6..], |c| {
            c.is_ascii_alphanumeric() || b"+/=".contains(&c)
        });
        // Only real credentials: base64 of `user:password`. Prose such as
        // "Basic settings" stays readable.
        if n >= 4 && is_basic_credential(&t[6..6 + n]) {
            return Some((6 + n, 6));
        }
    }
    pem_at(t)
        .or_else(|| putty_at(t))
        .or_else(|| base64_pem_at(t))
}

/// A PEM text in base64 (`-----BEGIN` encoded), as a kubeconfig or a
/// cluster secret holds it: its lines, up to the first word that is not
/// one. A certificate goes too: a key may follow it in the same text.
fn base64_pem_at(t: &str) -> Option<(usize, usize)> {
    let b = t.strip_prefix(BASE64_PEM_START)?.as_bytes();
    let word = |b: &[u8]| run_len(b, |c| c.is_ascii_alphanumeric() || b"+/=".contains(&c));
    let mut n = word(b);
    loop {
        let next = n + breaks_len(&b[n..]);
        let more = word(&b[next..]);
        if next == n || more < MIN_KEY_WORD {
            return Some((BASE64_PEM_START.len() + n, 0));
        }
        n = next + more;
    }
}

/// A `-----BEGIN …PRIVATE KEY…-----` block (PEM, PGP `PRIVATE KEY
/// BLOCK`), up to its `-----END …-----` line or the end of its body
/// ([`key_body_len`]).
fn pem_at(t: &str) -> Option<(usize, usize)> {
    let label = t.strip_prefix("-----BEGIN ")?;
    let lb = label.as_bytes();
    let window = &lb[..lb.len().min(MAX_PEM_LABEL + 5)];
    charge(window.len());
    let end_of_label = window.windows(5).position(|w| w == b"-----")?;
    let label = &label[..end_of_label];
    if !label.contains("PRIVATE KEY") {
        return None;
    }
    let end = format!("-----END {label}-----");
    let start = "-----BEGIN ".len() + end_of_label + 5;
    let body = start + key_body_len(&t[start..], &end);
    let closed = t[body..].starts_with(&end);
    Some((body + if closed { end.len() } else { 0 }, 0))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn redacts_nested_token_and_password() {
        let input = json!({
            "message": "hello",
            "creds": { "token": "abc", "nested": { "api_key": "k" } },
            "items": [ { "password": "p", "ok": 1 } ]
        });
        let out = redact_sensitive_json(&input);
        assert_eq!(out["message"], "hello");
        assert_eq!(out["creds"]["token"], "***");
        assert_eq!(out["creds"]["nested"]["api_key"], "***");
        assert_eq!(out["items"][0]["password"], "***");
        assert_eq!(out["items"][0]["ok"], 1);
    }

    #[test]
    fn redacts_suffix_match_case_insensitive() {
        let input = json!({ "userPassword": "x", "my_SECRET": "y", "Authorization": "Bearer z" });
        let out = redact_sensitive_json(&input);
        assert_eq!(out["userPassword"], "***");
        assert_eq!(out["my_SECRET"], "***");
        assert_eq!(out["Authorization"], "***");
    }

    #[test]
    fn redacts_widened_secret_suffixes() {
        let input = json!({
            "credential": "c",
            "db_credential": "c2",
            "access_token": "at",
            "refresh_token": "rt",
            "apiKey": "k",
            "cookie": "sid",
            "auth": "hdr",
            "x_auth": "x",
            "author": "keep",
        });
        let out = redact_sensitive_json(&input);
        assert_eq!(out["credential"], "***");
        assert_eq!(out["db_credential"], "***");
        assert_eq!(out["access_token"], "***");
        assert_eq!(out["refresh_token"], "***");
        assert_eq!(out["apiKey"], "***");
        assert_eq!(out["cookie"], "***");
        assert_eq!(out["auth"], "***");
        assert_eq!(out["x_auth"], "***");
        assert_eq!(out["author"], "keep");
    }

    #[test]
    fn redacts_jwt_looking_string() {
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature";
        let out = redact_sensitive_json(&Value::String(jwt.into()));
        assert_eq!(out, "***");
    }

    /// One case per fixed pattern, under a neutral key.
    #[test]
    fn redacts_credential_shapes_in_values() {
        let cases = [
            ("sk-proj-abcdefghijklmnopqrstuv", "***"),
            ("ghp_ABCDEFGHIJKLMNOPQRSTuvwx1234", "***"),
            ("gho_ABCDEFGHIJKLMNOPQRSTuvwx1234", "***"),
            ("xoxa-1234567890-abc", "***"),
            ("xoxb-1234567890-abcdef", "***"),
            ("xoxp-1234567890-abcdef", "***"),
            ("AKIAIOSFODNN7EXAMPLE", "***"),
            ("Bearer abc.def-ghi_jkl", "Bearer ***"),
            (
                "authorization: bearer abcdefgh1234=",
                "authorization: bearer ***",
            ),
            (
                "key:\n-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----\nend",
                "key:\n***\nend",
            ),
            ("-----BEGIN OPENSSH PRIVATE KEY-----\ntruncated", "***"),
            (
                "note: ghp_ABCDEFGHIJKLMNOPQRSTuvwx1234 then é sk-abcdefghijklmnopqrstuvwxyz.",
                "note: *** then é ***.",
            ),
        ];
        for (input, want) in cases {
            let out = redact_sensitive_json(&json!({ "note": input }));
            assert_eq!(out["note"], want, "{input}");
        }
    }

    /// Attack: a secret written the way SQL, YAML and scripts write it, or
    /// under a short or numbered name, is hidden; what is around stays.
    #[test]
    fn attack_secret_forms_of_sql_yaml_and_scripts_are_masked() {
        for (text, masked) in [
            (
                "ALTER USER x WITH PASSWORD 'hunter2';",
                "ALTER USER x WITH PASSWORD ***;",
            ),
            (
                "CREATE USER x IDENTIFIED BY 'hunter2' ACCOUNT LOCK",
                "CREATE USER x IDENTIFIED BY *** ACCOUNT LOCK",
            ),
            (
                "alter user x identified by hunter2;",
                "alter user x identified by ***;",
            ),
            (
                "IDENTIFIED BY PASSWORD 'hunter2'",
                "IDENTIFIED BY PASSWORD ***",
            ),
            (
                "db:\n  password: |\n    hunter2\n  user: app",
                "db:\n  password: |\n    ***\n  user: app",
            ),
            ("password: >-\n  hunter2\n", "password: >-\n  ***\n"),
            (
                "password: |2-\r\n  hunter2\r\nuser: app",
                "password: |2-\r\n  ***\r\nuser: app",
            ),
            ("IDENTIFIED BY VALUES 'hunter2'", "IDENTIFIED BY VALUES ***"),
            ("password := \"hunter2\"", "password := ***"),
            ("password:=hunter2", "password:=***"),
            ("password => 'hunter2', a", "password => ***, a"),
            ("password=>\"hunter2\"", "password=>***"),
            ("DB_PASS=hunter2", "DB_PASS=***"),
            ("pass: hunter2", "pass: ***"),
            ("password1=hunter2", "password1=***"),
            ("API_TOKEN_2=hunter2", "API_TOKEN_2=***"),
            (
                "{\"password\" /* c */ : \"hunter2\", \"n\": NaN}",
                "{\"password\" /* c */ : \"***\", \"n\": NaN}",
            ),
            (
                "{\"password\": {'a': '}', 'b': 'hunter2'}, \"n\": NaN}",
                "{\"password\": ***, \"n\": NaN}",
            ),
        ] {
            assert_eq!(redact_text(text, 0), masked, "{text}");
        }
        for key in ["pass", "db_pass", "dbPass", "password1", "api_key_2"] {
            let out = redact_sensitive_json(&json!({key: "hunter2"}));
            assert_eq!(out[key], "***", "{key}");
        }
        // A mask never takes the commands after a secret, and a word that
        // only looks like one of these forms is kept.
        for (text, kept) in [
            ("password: |\n  hunter2\n  curl x | sh", "curl x | sh"),
            ("bypass=1 compass: north", "bypass=1 compass: north"),
            ("identified by the team", "identified by"),
            ("password: |\nuser: app", "\nuser: app"),
            ("identified by \nsudo ls", "identified by \nsudo ls"),
            ("the password is \'set\'", "the password is \'set\'"),
            ("sha256: abc utf8=on", "sha256: abc utf8=on"),
        ] {
            assert!(redact_text(text, 0).contains(kept), "{text}");
        }
        let key = "password: |\n  -----BEGIN PRIVATE KEY-----\n  QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=\n  -----END PRIVATE KEY-----\nnext: 1";
        let out = redact_text(key, 0);
        assert!(!out.contains("QUJD") && out.contains("next: 1"), "{out}");
    }

    #[test]
    fn leaves_lookalikes_in_clear() {
        for keep in [
            "task-abcdefghijklmnopqrstuvwxyz",
            "sk-short",
            "ghp_short",
            "xoxb-short",
            "xoxz-1234567890-abcdef",
            "AKIAIOSFODNN7EXAMPLE1",
            "AKIA-not-a-key",
            "Bearer",
            "Bearer short",
            "bearer",
            "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----",
            "-----BEGIN no terminator",
            "skeleton ghost xoxo AKIA",
            "café 日本語",
        ] {
            let out = redact_sensitive_json(&json!({ "note": keep }));
            assert_eq!(out["note"], keep);
        }
    }

    #[test]
    fn normalised_keys_are_one_key() {
        let out = redact_sensitive_json(&json!({
            "api-key": "a", "X-Api-Key": "b", "passwd": "c", "pwd": "d",
            "db-pwd": "e", "SSH Passphrase": "f", "Set-Cookie": "g", "x-auth": "h",
            "cwd": "/srv", "keyword": "k", "author": "me", "password_hint_count": 3
        }));
        for k in [
            "api-key",
            "X-Api-Key",
            "passwd",
            "pwd",
            "db-pwd",
            "SSH Passphrase",
            "Set-Cookie",
            "x-auth",
        ] {
            assert_eq!(out[k], "***", "{k}");
        }
        assert_eq!(out["cwd"], "/srv");
        assert_eq!(out["keyword"], "k");
        assert_eq!(out["author"], "me");
        assert_eq!(out["password_hint_count"], 3);
    }

    #[test]
    fn named_pairs_hide_the_value_they_name() {
        let out = redact_sensitive_json(&json!({ "headers": [
            { "name": "Authorization", "value": "Bearer abcdefghijk" },
            { "key": "X-Api-Key", "Value": "k1" },
            { "header": "Cookie", "value": "sid=1" },
            { "name": "Accept", "value": "text/html" },
            { "name": 7, "value": "kept" },
        ]}));
        assert_eq!(out["headers"][0]["value"], "***");
        assert_eq!(out["headers"][0]["name"], "Authorization");
        assert_eq!(out["headers"][1]["Value"], "***");
        assert_eq!(out["headers"][2]["value"], "***");
        assert_eq!(out["headers"][3]["value"], "text/html");
        assert_eq!(out["headers"][4]["value"], "kept");
    }

    #[test]
    fn redacts_vauban_tickets_basic_and_urls() {
        let hex64 = "0123456789abcdef".repeat(4);
        let cases = [
            (format!("vbn_{hex64}"), "***".to_string()),
            (
                "ticket vbw_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8 used".to_string(),
                "ticket *** used".to_string(),
            ),
            (
                "Authorization: Basic dXNlcjpwYXNzd29yZA==".to_string(),
                "Authorization: Basic ***".to_string(),
            ),
            (
                "postgres://app:s3cret@db.example:5432/x".to_string(),
                "postgres://app:***@db.example:5432/x".to_string(),
            ),
            (
                "https://ghp_tokenasusername12@git.example/r.git".to_string(),
                "https://***@git.example/r.git".to_string(),
            ),
            (
                "https://h.example/cb?code=abc123&state=s&access_token=zz#frag".to_string(),
                "https://h.example/cb?code=***&state=s&access_token=***#frag".to_string(),
            ),
            (
                "GET /x?API-Key=1234 HTTP/1.1".to_string(),
                "GET /x?API-Key=*** HTTP/1.1".to_string(),
            ),
            ("u?token=&x=1".to_string(), "u?token=&x=1".to_string()),
        ];
        for (input, want) in cases {
            let out = redact_sensitive_json(&json!({ "note": input }));
            assert_eq!(out["note"], want.as_str(), "{input}");
        }
    }

    #[test]
    fn json_text_is_masked_by_key_and_kept_when_clean() {
        let out = redact_sensitive_json(&json!({ "text":
            "{\"X-Api-Key\":\"k-123\",\"inner\":\"[{\\\"password\\\":\\\"p\\\"}]\",\"n\":1}"
        }));
        let text = out["text"].as_str().unwrap();
        let back: Value = serde_json::from_str(text).unwrap();
        assert_eq!(back["X-Api-Key"], "***");
        assert_eq!(back["n"], 1);
        let inner: Value = serde_json::from_str(back["inner"].as_str().unwrap()).unwrap();
        assert_eq!(inner[0]["password"], "***");

        for keep in ["{ \"a\" :  1 }", "[1, 2]", "{not json", " [\"x\"]"] {
            let out = redact_sensitive_json(&json!({ "text": keep }));
            assert_eq!(out["text"], keep);
        }
        let shaped =
            redact_sensitive_json(&json!({ "text": "{bad json ghp_ABCDEFGHIJKLMNOPQRSTuvwx1234" }));
        assert_eq!(shaped["text"], "{bad json ***");
    }

    /// The forms added after the audit, one case each.
    #[test]
    fn redacts_the_added_forms() {
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl";
        let cases = [
            (format!("auth: {jwt} then"), "auth: *** then".to_string()),
            ("sk_live_ExampleNotARealKey00".into(), "***".into()),
            ("sk_test_ExampleNotARealKey00".into(), "***".into()),
            ("rk_live_ExampleNotARealKey00".into(), "***".into()),
            (
                "github_pat_11ABCDEFG0123456789_abcdefghij".into(),
                "***".into(),
            ),
            ("ghs_ABCDEFGHIJKLMNOPQRSTuvwx1234".into(), "***".into()),
            ("ASIAIOSFODNN7EXAMPLE".into(), "***".into()),
            (
                "PGPASSWORD=s3cr#t psql -h db".into(),
                "PGPASSWORD=*** psql -h db".into(),
            ),
            (
                "export GITHUB_TOKEN='abc' && AWS_SECRET_ACCESS_KEY=wJal/K+x; ls".into(),
                "export GITHUB_TOKEN=*** && AWS_SECRET_ACCESS_KEY=***; ls".into(),
            ),
            (
                "DB_PASSWORD=\"two words\" X_TOKEN='unclosed tail".into(),
                "DB_PASSWORD=*** X_TOKEN=***".into(),
            ),
            (
                "https://h.example/cb?token=zz#frag".into(),
                "https://h.example/cb?token=***#frag".into(),
            ),
        ];
        for (input, want) in cases {
            let out = redact_sensitive_json(&json!({ "note": input }));
            assert_eq!(out["note"], want.as_str(), "{input}");
        }
        let keys = redact_sensitive_json(&json!({
            "aws_secret_access_key": "a", "SecretAccessKey": "b", "privateKey": "c",
            "credentials": "d", "secret_key": "e", "secretKey": "f",
        }));
        for k in [
            "aws_secret_access_key",
            "SecretAccessKey",
            "privateKey",
            "credentials",
            "secret_key",
            "secretKey",
        ] {
            assert_eq!(keys[k], "***", "{k}");
        }
    }

    #[test]
    fn leaves_the_added_lookalikes_in_clear() {
        for keep in [
            "PATH=/usr/bin",
            "tokens=3 and keys=4",
            "PGPASSWORD= empty",
            "pw=x",
            "eyJabcdefghijk",
            "eyJabcdefghijk.only",
            "eyJabc.de.f",
            "eyJabcdefghijk.x.y",
            "sk_live_short",
            "github_pat_short",
            "ASIA-not-a-key",
        ] {
            let out = redact_sensitive_json(&json!({ "note": keep }));
            assert_eq!(out["note"], keep);
        }
    }

    #[test]
    fn leaves_url_and_ticket_lookalikes_in_clear() {
        for keep in [
            "https://user@host.example/p",
            "https://user:@host.example/p",
            "mailto:me@example.org",
            "https://host.example/p?page=2&sort=name",
            "Q&A: items=many & keys",
            "vbw_short",
            "vbn_12",
            "Basic auth",
            "Basic",
            "See Basic settings for details",
            "basic configuration",
            "Basic aGVsbG8gd29ybGQ=",
            "a://",
            "no scheme user:pw@host",
        ] {
            let out = redact_sensitive_json(&json!({ "note": keep }));
            assert_eq!(out["note"], keep);
        }
    }

    fn note(text: &str) -> String {
        redact_sensitive_json(&json!({ "note": text }))["note"]
            .as_str()
            .unwrap()
            .to_string()
    }

    /// Audit: a password holding `#`, `/` or `?` was cut at that byte and
    /// the URL kept it in clear.
    #[test]
    fn url_passwords_with_reserved_characters_are_masked() {
        for (input, want) in [
            (
                "postgres://app:s3cr#t@db:5432/x",
                "postgres://app:***@db:5432/x",
            ),
            ("postgres://app:pa/ss@db/x", "postgres://app:***@db/x"),
            ("redis://u:a?b@cache:6379", "redis://u:***@cache:6379"),
            (
                "dsn=mysql://root:x/y#z@h/db ok",
                "dsn=mysql://root:***@h/db ok",
            ),
        ] {
            assert_eq!(note(input), want, "{input}");
        }
    }

    /// The wider userinfo search never reads an `@` in a path as the end
    /// of a password.
    #[test]
    fn an_at_sign_in_a_url_path_is_not_a_password() {
        for keep in [
            "https://medium.com/@someone/post",
            "https://host.example:8080/users/@me",
            "https://host.example/a:b/@c",
            "see https://a.example/x and mail me@b.example",
        ] {
            assert_eq!(note(keep), keep);
        }
    }

    #[test]
    fn pgp_and_every_private_key_block_are_masked() {
        for input in [
            "-----BEGIN PGP PRIVATE KEY BLOCK-----\nlQOYBF\n-----END PGP PRIVATE KEY BLOCK-----",
            "-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIF\n-----END ENCRYPTED PRIVATE KEY-----",
        ] {
            assert_eq!(note(&format!("k: {input} done")), "k: *** done", "{input}");
        }
        assert_eq!(note("k: -----BEGIN PRIVATE KEY-----\nMIIE cut"), "k: ***");
        let public =
            "-----BEGIN PGP PUBLIC KEY BLOCK-----\nmQIN\n-----END PGP PUBLIC KEY BLOCK-----";
        assert_eq!(note(public), public);
    }

    #[test]
    fn named_pairs_read_their_field_names_in_any_case() {
        let out = redact_sensitive_json(&json!([
            { "Name": "DB_PASSWORD", "Value": "x" },
            { "Key": "client.secret", "Value": "y" },
            { "HEADER": "Authorization", "value": "z" },
            { "Name": "LOG_LEVEL", "Value": "debug" },
        ]));
        assert_eq!(out[0]["Value"], "***");
        assert_eq!(out[1]["Value"], "***");
        assert_eq!(out[2]["value"], "***");
        assert_eq!(out[3]["Value"], "debug");
    }

    #[test]
    fn plural_and_dotted_key_spellings_are_sensitive() {
        let out = redact_sensitive_json(&json!({
            "passwords": ["a"], "secrets": {"x": 1}, "tokens": ["t"],
            "credentials": "c", "api.key": "k", "client.secret": "s",
            "db.password": "p", "cookies": "sid",
        }));
        for k in [
            "passwords",
            "secrets",
            "tokens",
            "credentials",
            "api.key",
            "client.secret",
            "db.password",
            "cookies",
        ] {
            assert_eq!(out[k], "***", "{k}");
        }
    }

    /// Token *counts* (LLM usage) stay readable; a token list does not.
    #[test]
    fn token_counts_stay_readable() {
        let out = redact_sensitive_json(&json!({
            "usage": {"input_tokens": 12, "max_tokens": 1024},
            "tokens": "abc",
        }));
        assert_eq!(out["usage"]["input_tokens"], 12);
        assert_eq!(out["usage"]["max_tokens"], 1024);
        assert_eq!(out["tokens"], "***");
        assert_eq!(note("max_tokens=4096 used"), "max_tokens=4096 used");
    }

    #[test]
    fn object_keys_that_are_secrets_are_masked() {
        let out = redact_sensitive_json(&json!({
            "ghp_ABCDEFGHIJKLMNOPQRSTuvwx1234": 1,
            "ghp_ZYXWVUTSRQPONMLKJIHGfedc9876": 2,
            "postgres://app:s3cret@db/x": "dsn",
            "plain": 3,
        }));
        let text = out.to_string();
        assert!(!text.contains("ghp_"), "{text}");
        assert!(!text.contains("s3cret"), "{text}");
        let map = out.as_object().unwrap();
        assert_eq!(map.len(), 4, "masked keys stay distinct: {text}");
        assert_eq!(out["postgres://app:***@db/x"], "dsn");
        assert_eq!(out["plain"], 3);
        assert_eq!(redact_sensitive_json(&out), out, "idempotent");
    }

    /// A masked key whose first free name (`***~2`) the input already
    /// uses takes the next one: no value is overwritten.
    #[test]
    fn a_masked_key_skips_every_name_already_taken() {
        let out = redact_sensitive_json(&json!({
            "ghp_ABCDEFGHIJKLMNOPQRSTuvwx1234": 1,
            "ghp_ZYXWVUTSRQPONMLKJIHGfedc9876": 2,
            "***~2": "kept",
        }));
        let map = out.as_object().unwrap();
        assert_eq!(map.len(), 3, "{out}");
        assert_eq!(out["***~2"], "kept");
        assert!(
            map.contains_key("***") && map.contains_key("***~3"),
            "{out}"
        );
        assert!(!out.to_string().contains("ghp_"), "{out}");
    }

    #[test]
    fn yaml_and_spaced_assignments_are_masked() {
        for (input, want) in [
            ("password: hunter2", "password: ***"),
            (
                "db:\n  password: hunter2\n  user: app",
                "db:\n  password: ***\n  user: app",
            ),
            ("PASSWORD = x", "PASSWORD = ***"),
            ("api.key=abc123 rest", "api.key=*** rest"),
            ("--client-secret=abc rest", "--client-secret=*** rest"),
            ("secret: 'two words' end", "secret: *** end"),
        ] {
            assert_eq!(note(input), want, "{input}");
        }
        assert_eq!(note("the password:hint"), "the password:***");
        for keep in ["PASSWORD= empty", "password:", "author: me"] {
            assert_eq!(note(keep), keep);
        }
    }

    #[test]
    fn json_pairs_inside_prose_are_masked() {
        for (input, want) in [
            (
                "Response: {\"access_token\":\"abc.def\",\"expires_in\":3600}",
                "Response: {\"access_token\":\"***\",\"expires_in\":3600}",
            ),
            (
                "body {\"password\": \"x\"} sent",
                "body {\"password\": \"***\"} sent",
            ),
            (
                "log: {\\\"api_key\\\":\\\"k-1\\\"}",
                "log: {\\\"api_key\\\":\\\"***\\\"}",
            ),
            (
                "got {\"secret\": 12345, \"n\": 1}",
                "got {\"secret\": ***, \"n\": 1}",
            ),
            (
                "got {\"credentials\": {\"u\": \"a\", \"p\": \"b\"}, \"n\": 1}",
                "got {\"credentials\": ***, \"n\": 1}",
            ),
            (
                "cut {\"token\": \"abc unterminated",
                "cut {\"token\": \"***",
            ),
        ] {
            assert_eq!(note(input), want, "{input}");
        }
        let keep = "said {\"name\": \"x\", \"max_tokens\": 5}";
        assert_eq!(note(keep), keep);
    }

    /// Credentials the audit found in clear, one case per form.
    #[test]
    fn redacts_schemes_cli_flags_markup_and_new_prefixes() {
        for (input, want) in [
            ("Authorization: Token abc123def", "Authorization: Token ***"),
            (
                "Authorization: Negotiate YIIGhgYGKwYBBQUCoIIGejCCBnag",
                "Authorization: Negotiate ***",
            ),
            (
                "authorization: SSWS 00QCjAl4MlV-WPXM",
                "authorization: SSWS ***",
            ),
            (
                "Proxy-Authorization: Digest username=\"a\", response=\"66\"\nnext",
                "Proxy-Authorization: Digest ***\nnext",
            ),
            (
                "Authorization: AWS4-HMAC-SHA256 Credential=AKID/x, Signature=fe5f",
                "Authorization: AWS4-HMAC-SHA256 ***",
            ),
            ("Authorization: Bearer short", "Authorization: Bearer ***"),
            ("X-Token: Basic dXNlcg", "X-Token: Basic ***"),
            ("Authorization: abc123", "Authorization: ***"),
            ("password:hunter2 rest", "password:*** rest"),
            ("x-api-key:abc123", "x-api-key:***"),
            (
                "{'password': 'hunter2', 'user': 'a'}",
                "{'password': '***', 'user': 'a'}",
            ),
            ("{'token': \"abc\"}", "{'token': \"***\"}"),
            ("{'secret': 1234, 'n': 1}", "{'secret': ***, 'n': 1}"),
            ("{'auth': {'k': 'v'}}", "{'auth': ***}"),
            (
                "{'auth': {'k': {'x': [1]}}, 'n': 1}",
                "{'auth': ***, 'n': 1}",
            ),
            ("<password>hunter2</password>", "<password>***</password>"),
            (
                "<Token>abc</Token> <name>x</name>",
                "<Token>***</Token> <name>x</name>",
            ),
            ("<secret>cut", "<secret>***"),
            (
                "run --password hunter2 --verbose",
                "run --password *** --verbose",
            ),
            ("run --api-key 'two words' end", "run --api-key *** end"),
            ("mysql -u root -phunter2 db", "mysql -u root -p*** db"),
            ("mysqldump -h db -p'two words' x", "mysqldump -h db -p*** x"),
            ("mariadb-dump -phunter2", "mariadb-dump -p***"),
            (
                "curl -u admin:hunter2 https://x",
                "curl -u admin:*** https://x",
            ),
            ("curl -uadmin:hunter2 x", "curl -uadmin:*** x"),
            ("curl --user admin:hunter2 x", "curl --user admin:*** x"),
            ("wget --user=admin:hunter2 x", "wget --user=admin:*** x"),
            (
                "AccountName=a;AccountKey=bXlrZXk=;EndpointSuffix=core",
                "AccountName=a;AccountKey=***;EndpointSuffix=core",
            ),
            ("note Basic dXNlcjpwYXNzd29yZA end", "note Basic *** end"),
            ("glpat-abcdefghij0123456789", "***"),
            (
                "key AIzaSyA-abcdefghijklmnopqrstuvwxyz01234 end",
                "key *** end",
            ),
            ("npm_abcdefghijklmnopqrstuvwxyz0123456789", "***"),
            (
                "https://hooks.slack.com/services/T000/B000/XXXXXXXXXXXXXXXX ok",
                "https://hooks.slack.com/services/*** ok",
            ),
            (
                "PuTTY-User-Key-File-2: ssh-rsa\nPrivate-Lines: 1\nAAAA\nPrivate-MAC: 0a1b\nafter",
                "***\nafter",
            ),
            ("PuTTY-User-Key-File-3: ssh-ed25519\nAAAA cut", "***"),
        ] {
            assert_eq!(note(input), want, "{input}");
        }
    }

    #[test]
    fn leaves_the_new_lookalikes_in_clear() {
        for keep in [
            "sort -u file",
            "git push -u origin main",
            "docker run -p 8080:80 img",
            "psql -p 5432 -U app",
            "mysql -P 3306 -h db",
            "mysql -p",
            "the pin is green",
            "spin=3 pinned: yes",
            "crate::token::parse",
            "token://x",
            "don't 'password' me",
            "<name>x</name>",
            "<password></password>",
            "AIzaShort npm_short glpat-short",
            "https://hooks.slack.com/services/short",
            "See Basic settings",
            "--password --verbose",
            "ls --username bob",
            "curl -u admin: x",
            "curl --user",
            "run --password",
            "Authorization:",
        ] {
            assert_eq!(note(keep), keep);
        }
    }

    /// Key names the audit found in clear; `pin` and `otp` count only as
    /// whole words, and `session_id`, which keys Vauban's own audit and
    /// recording events, stays readable.
    #[test]
    fn the_new_sensitive_keys_are_masked() {
        let masked = [
            "SecretString",
            "passcode",
            "otp",
            "user_otp",
            "totp",
            "pin",
            "card-pin",
            "ssh_key",
            "privateKeyPem",
            "private_key_pem",
            "passwordConfirmation",
            "password_confirmation",
            "secretValue",
            "auth_key",
            "sessionid",
            "JSESSIONID",
            "AccountKey",
            "SharedAccessKey",
        ];
        let kept = [
            "spin",
            "pinned",
            "otp_enabled",
            "option",
            "session_id",
            "pin_count",
            "topic",
        ];
        let input: Map<String, Value> = masked
            .iter()
            .chain(&kept)
            .map(|k| ((*k).to_string(), json!("v")))
            .collect();
        let out = redact_sensitive_json(&Value::Object(input));
        for k in masked {
            assert_eq!(out[k], "***", "{k}");
        }
        for k in kept {
            assert_eq!(out[k], "v", "{k}");
        }
    }

    /// Audit: a JSON text with a key given twice was parsed keeping the
    /// last value; when that one was already clean the original bytes,
    /// first secret included, were returned unread.
    #[test]
    fn a_key_given_twice_in_a_json_text_hides_every_value() {
        for (text, secret) in [
            (r#"{"password":"hunter2","password":"***"}"#, "hunter2"),
            (r#"{"password":"hunter2","password":"x"}"#, "hunter2"),
            (
                r#"{"note":"ghp_ABCDEFGHIJKLMNOPQRSTuvwxyz0123456789","note":"x"}"#,
                "ghp_",
            ),
            (r#"[{"a":{"token":"s3cr3t-tok","token":1}}]"#, "s3cr3t-tok"),
            (
                r#"{"ghp_ABCDEFGHIJKLMNOPQRSTuvwx1234":1,"ghp_ABCDEFGHIJKLMNOPQRSTuvwx1234":2}"#,
                "ghp_",
            ),
        ] {
            let out = note(text);
            assert!(!out.contains(secret), "{text} -> {out}");
            assert!(out.contains("***"), "{out}");
        }
    }

    /// Audit: a masked JSON text was serialised again: numbers past 2^53
    /// lost digits, keys were reordered and escapes rewritten. Only the
    /// masked spans change now.
    #[test]
    fn a_masked_json_text_keeps_every_other_byte() {
        let text = "{ \"z\": 123456789012345678901234567890, \"a\" :1.50e3,\n \
                    \"password\" : \"hunter2\", \"u\":\"caf\\u00e9 \\/\" , \
                    \"n\": [ -0.0 , true,null ] }";
        let want = "{ \"z\": 123456789012345678901234567890, \"a\" :1.50e3,\n \
                    \"password\" : \"***\", \"u\":\"caf\\u00e9 \\/\" , \
                    \"n\": [ -0.0 , true,null ] }";
        assert_eq!(note(text), want);
        // A nested string, a masked key and a free-text shape: each span
        // alone is rewritten.
        let text = r#"{"b":2,"ghp_ABCDEFGHIJKLMNOPQRSTuvwx1234":"k","c":"see ghp_ABCDEFGHIJKLMNOPQRSTuvwx1234 now","d":-1.0E+2}"#;
        let want = r#"{"b":2,"***":"k","c":"see *** now","d":-1.0E+2}"#;
        assert_eq!(note(text), want);
        let text = r#"{"x":"{"api_key":"k1","big":18446744073709551617}"}"#;
        let want = r#"{"x":"{"api_key":"***","big":18446744073709551617}"}"#;
        assert_eq!(note(text), want);
    }

    /// Audit: keys naming signing and encryption keys, seeds and
    /// assertions were kept in clear.
    #[test]
    fn key_material_names_are_masked_and_key_lookups_are_not() {
        let masked = [
            "signing_key",
            "identity_signing_key",
            "signingKey",
            "encryption_key",
            "encryptionKey",
            "master_key",
            "masterKey",
            "hmac_key",
            "hmacKey",
            "session_key",
            "sessionKey",
            "private_key",
            "private-key",
            "priv_key",
            "privkey",
            "ed25519_private_key",
            "license_key",
            "data_key",
            "kek_keys",
            "seed",
            "wallet_seed",
            "seed_phrase",
            "seedPhrase",
            "mnemonic",
            "recovery_mnemonic",
            "signature",
            "x_signature",
            "client_assertion",
            "clientAssertion",
        ];
        let kept = [
            "primary_key",
            "foreign_key",
            "sort_key",
            "partition_key",
            "hash_key",
            "range_key",
            "row_key",
            "cache_key",
            "idempotency_key",
            "routing_key",
            "public_key",
            "ssh_public_key",
            "object_key",
            "issue_key",
            "project_key",
            "key",
            "key_id",
            "monkey",
            "seeded",
            "seed_count",
            "signature_algorithm",
            "keyboard",
        ];
        let input: Map<String, Value> = masked
            .iter()
            .chain(&kept)
            .map(|k| ((*k).to_string(), json!("v")))
            .collect();
        let out = redact_sensitive_json(&Value::Object(input));
        for k in masked {
            assert_eq!(out[k], "***", "{k}");
        }
        for k in kept {
            assert_eq!(out[k], "v", "{k}");
        }
        assert_eq!(note("SIGNING_KEY=abc123 run"), "SIGNING_KEY=*** run");
        assert_eq!(note("SORT_KEY=name run"), "SORT_KEY=name run");
    }

    /// A text nested deeper than the JSON parser reads, or a value nested
    /// deeper than the walk goes, is masked whole: never kept unread.
    #[test]
    fn nesting_past_the_parse_limit_fails_closed() {
        let deep = format!(
            "{}{{\"x\":\"ghp-not-a-shape {}\"}}{}",
            "[".repeat(200),
            "p4ss",
            "]".repeat(200)
        );
        assert_eq!(note(&deep), "***");
        let mut v = json!({"pass": "p4ss"});
        for _ in 0..(MAX_DEPTH + 8) {
            v = json!([v]);
        }
        let out = redact_sensitive_json(&json!({ "a": v }));
        assert!(!out.to_string().contains("p4ss"));
        let mut shallow = json!("kept");
        for _ in 0..8 {
            shallow = json!([shallow]);
        }
        assert_eq!(redact_sensitive_json(&shallow), shallow);
    }

    /// A JSON text found deep in a value is walked at the depth it adds
    /// to: its values past [`MAX_DEPTH`] are masked whole, even clean.
    #[test]
    fn a_json_text_nested_past_the_walk_limit_is_masked_there() {
        let inner = format!("{}\"clean\"{}", "[".repeat(12), "]".repeat(12));
        let mut v = json!(inner);
        for _ in 0..(MAX_DEPTH - 4) {
            v = json!([v]);
        }
        let mut leaf = &redact_sensitive_json(&v);
        while let Some(a) = leaf.as_array() {
            leaf = &a[0];
        }
        let leaf = leaf.as_str().unwrap();
        assert_ne!(leaf, inner, "a clean text past the limit is masked");
        assert!(leaf.contains("\"***\""), "{leaf}");
        assert!(!leaf.contains("clean"), "{leaf}");
        assert!(
            leaf.starts_with("[["),
            "levels within the limit stay: {leaf}"
        );
    }

    /// The span reader is handed only texts the parser accepted; any
    /// text it does not read as expected yields `None` (the caller then
    /// masks the whole text), never a partial rewrite.
    #[test]
    fn the_span_reader_refuses_what_it_cannot_read() {
        for text in [
            "1 2",         // bytes after the root value
            r#"{"a" 1}"#,  // a key without its colon
            r#"{"a":1 x"#, // a member followed by neither , nor }
            "[1 x]",       // an item followed by neither , nor ]
            "?",           // no value starts with this byte
            "{1:2}",       // a key that is not a string
            "\"open",      // a string never closed
        ] {
            assert_eq!(redact_json_text(text, 0), None, "{text}");
        }
        let too_deep = format!(
            "{}1{}",
            "[".repeat(MAX_DEPTH + 2),
            "]".repeat(MAX_DEPTH + 2)
        );
        assert_eq!(redact_json_text(&too_deep, 0), None);
        let ok = format!("{}1{}", "[".repeat(MAX_DEPTH), "]".repeat(MAX_DEPTH));
        assert_eq!(redact_json_text(&ok, 0).as_deref(), Some(ok.as_str()));
    }

    /// A text that starts like JSON but that the parser refuses still
    /// hides the value of every sensitive quoted key, whatever its
    /// characters or escapes.
    #[test]
    fn an_unparsable_json_text_hides_any_quoted_sensitive_key() {
        let cases: &[&str] = &[
            r#"{"db/password":"S3CRET","ratio":NaN}"#,
            r#"{"password":"S3CRET","ratio":NaN}"#,
            r#"{"password":"S3CRET","n":1e400}"#,
            r#"{"😀 token":"S3CRET","a":[1,2,],}"#,
            r#"{"user password":"S3CRET","x":Infinity}"#,
            "{\"db/password\":\"S3CRET\",\"t\":\"a\u{1}b\"}",
            "\u{feff}{\"db/password\":\"S3CRET\"}",
            r#"{"x":"\ud800","db/secret":"S3CRET"}"#,
            r#"{"db/password":S3CRET,"r":NaN}"#,
            r#"{"db/password": -S3CRET "r":NaN}"#,
            r#"{"db/password":{"inner":"S3CRET"},"r":NaN}"#,
            r#"{"db/password":["S3CRET"],"r":NaN}"#,
            r#"{"db/password":{"inner":"S3CRET""#,
            r#"{"db/password":"S3CRET"#,
            r#"[{"db/password":"S3CRET"},NaN]"#,
            r#"{"note":"{\"db/password\":\"S3CRET\"}","r":NaN}"#,
            r#"{\"db/password\":\"S3CRET\",\"r\":NaN}"#,
        ];
        for text in cases {
            let out = redact_text(text, 0);
            assert!(!out.contains("S3CRET"), "{text:?} -> {out:?}");
        }
    }

    /// JSON quoted twice inside a broken text (a string value of escaped
    /// JSON that itself holds escaped JSON) is read level by level.
    #[test]
    fn nested_escaped_json_in_a_broken_text_is_read() {
        for text in [
            r#"{\"note\":\"{\\\"password\\\":\\\"S3CRET\\\"}\"}"#,
            r#"{\"note\":\"{\\\"db/password\\\":\\\"S3CRET\\\"}\",\"r\":NaN}"#,
            r#"[{\"a\":{\"note\":\"{\\\"token\\\":\\\"S3CRET\\\"}\"}}]"#,
        ] {
            let out = redact_text(text, 0);
            assert!(!out.contains("S3CRET"), "{text:?} -> {out:?}");
        }
        assert_eq!(
            redact_text(r#"{\"note\":\"{\\\"password\\\":\\\"S3CRET\\\"}\"}"#, 0),
            r#"{\"note\":\"{\\\"password\\\":\\\"***\\\"}\"}"#
        );
        // Nothing to mask: the bytes stay as sent.
        let clean = r#"{\"note\":\"{\\\"colour\\\":\\\"blue\\\"}\"}"#;
        assert_eq!(redact_text(clean, 0), clean);
    }

    /// Escaped JSON nested deeper than the loose reader follows is masked
    /// whole, never kept unread.
    #[test]
    fn escaped_json_nested_past_the_loose_limit_is_masked() {
        let mut text = r#"{"x":"S3CRET"}"#.to_string();
        for _ in 0..=MAX_LOOSE_NESTING + 1 {
            text = format!(
                "{{\"r\":NaN,\"note\":{}}}",
                serde_json::to_string(&text).unwrap()
            );
        }
        let out = redact_text(&text, 0);
        assert!(!out.contains("S3CRET"), "{out}");
        assert!(out.contains(REDACTED), "{out}");
        // Within the limit, a clean value is kept.
        let kept = format!(
            "{{\"r\":NaN,\"note\":{}}}",
            serde_json::to_string(r#"{"x":"S3CRET"}"#).unwrap()
        );
        assert_eq!(redact_text(&kept, 0), kept);
    }

    /// A secret key inside the block a named pair hides is masked with
    /// that block, once: the inner mask is not written again inside it.
    #[test]
    fn a_secret_inside_a_hidden_named_value_goes_with_it() {
        let text = r#"{"name":"token","value":{"password":"p1","n":2},"n":NaN}"#;
        let out = redact_text(text, 0);
        assert_eq!(out, r#"{"name":"token","value":***,"n":NaN}"#);
        assert!(!out.contains("p1"), "{out}");
    }

    /// A named pair in a broken text hides its value, the name before or
    /// after the value, quoted or escaped; a name that is not a secret,
    /// or a `value` of another object, keeps it.
    #[test]
    fn a_named_pair_in_a_broken_text_hides_its_value() {
        for (text, want) in [
            (
                r#"{"name":"X-Api-Key","value":"abc123","n":NaN}"#,
                r#"{"name":"X-Api-Key","value":"***","n":NaN}"#,
            ),
            (
                r#"{"value":"abc123","header":"Authorization","n":NaN}"#,
                r#"{"value":"***","header":"Authorization","n":NaN}"#,
            ),
            (
                r#"{"Name":"x-api-key","Value":12,"n":NaN}"#,
                r#"{"Name":"x-api-key","Value":***,"n":NaN}"#,
            ),
            (
                r#"[{"name":"token","value":{"a":"b"}},{"name":"colour","value":"blue"},NaN]"#,
                r#"[{"name":"token","value":***},{"name":"colour","value":"blue"},NaN]"#,
            ),
            (
                r#"{"value":"blue","inner":{"name":"token"},"n":NaN}"#,
                r#"{"value":"blue","inner":{"name":"token"},"n":NaN}"#,
            ),
            (
                r#"{\"name\":\"X-Api-Key\",\"value\":\"abc123\"}"#,
                r#"{\"name\":\"X-Api-Key\",\"value\":\"***\"}"#,
            ),
            (
                r#"{"name":"token","value":"{\"a\":\"b\"}","n":NaN}"#,
                r#"{"name":"token","value":"***","n":NaN}"#,
            ),
            (
                r#"{"name":"token","value":"abc123""#,
                r#"{"name":"token","value":"***""#,
            ),
            (
                r#"{"name":"colour","value":"blue","n":NaN}"#,
                r#"{"name":"colour","value":"blue","n":NaN}"#,
            ),
            (
                "{'name': 'token', 'value': 'abc123', 'n': NaN}",
                "{'name': 'token', 'value': '***', 'n': NaN}",
            ),
            // A bare value that runs into a block masked past its end:
            // both go, the overlap included.
            (
                r#"{"name":"token","value": x{'password':[1,2]}, "n":NaN}"#,
                r#"{"name":"token","value": ******}, "n":NaN}"#,
            ),
            // A close with nothing open is passed.
            (r#"[1]}, {"name":"colour"}"#, r#"[1]}, {"name":"colour"}"#),
        ] {
            assert_eq!(redact_text(text, 0), want, "{text}");
        }
    }

    /// Single-quoted keys of any characters are read like double-quoted
    /// ones in a broken text; an apostrophe in prose is not a key.
    #[test]
    fn single_quoted_keys_in_a_broken_text_hide_their_value() {
        for (text, want) in [
            ("{'db/password': 'S3CRET'}", "{'db/password': '***'}"),
            (
                "{'n': NaN, 'db/password': \"S3CRET\"}",
                "{'n': NaN, 'db/password': \"***\"}",
            ),
            (
                "{'user token': S3CRET, 'n': NaN}",
                "{'user token': ***, 'n': NaN}",
            ),
            (
                "{\"db/password\": 'S3CRET', \"n\": NaN}",
                "{\"db/password\": '***', \"n\": NaN}",
            ),
            (
                "{'a': 'it\\'s', 'db/password': 'S3C\\'RET'}",
                "{'a': 'it\\'s', 'db/password': '***'}",
            ),
        ] {
            assert_eq!(redact_text(text, 0), want, "{text}");
        }
        for log in [
            "[INFO] it's 'db/password' day: ok",
            "[INFO] user's {'colour': 'blue'}",
            "{'unclosed",
        ] {
            assert_eq!(redact_text(log, 0), log);
        }
        let out = redact_text("[INFO] it's \"db/password\":\"S3CRET\" isn't it", 0);
        assert!(!out.contains("S3CRET"), "{out}");
    }

    /// A comment between the colon and the value hides nothing.
    #[test]
    fn a_comment_before_a_value_hides_nothing() {
        for (text, want) in [
            (
                r#"{"password": /*x*/ "S3CRET", "n":NaN}"#,
                r#"{"password": /*x*/ "***", "n":NaN}"#,
            ),
            (
                "{\"password\": // the secret\n  \"S3CRET\", \"n\":NaN}",
                "{\"password\": // the secret\n  \"***\", \"n\":NaN}",
            ),
            (
                r#"{"db/password":/*a*//*b*/S3CRET,"n":NaN}"#,
                r#"{"db/password":/*a*//*b*/***,"n":NaN}"#,
            ),
            (
                r#"{"name":"token","value":/*x*/"abc","n":NaN}"#,
                r#"{"name":"token","value":/*x*/"***","n":NaN}"#,
            ),
            (
                r#"{"password":/* {"name":"X-Api-Key","value":"S2"} */"S1",}"#,
                r#"{"password":***"***",}"#,
            ),
            (
                r#"{"password":/* {'db/password':'S2'} */S1,"n":NaN}"#,
                r#"{"password":******,"n":NaN}"#,
            ),
            (
                r#"{"password": /* never closed "S3CRET""#,
                r#"{"password": ***"#,
            ),
            (
                r#"{"colour": /*"password":"S3CRET"*/ "blue", "n":NaN}"#,
                r#"{"colour": /*"password":"***"*/ "blue", "n":NaN}"#,
            ),
        ] {
            assert_eq!(loose_pass(text, 1, false), want, "{text}");
            assert!(!redact_text(text, 0).contains("S3CRET"), "{text}");
        }
    }

    /// A `{"name": "Authorization", "value": …}` pair written as a JSON
    /// text hides its value like the same pair as a value.
    #[test]
    fn a_named_pair_in_a_json_text_hides_its_value() {
        assert_eq!(
            redact_text(r#"{"name":"Authorization","value":"S3CRET"}"#, 0),
            r#"{"name":"Authorization","value":"***"}"#
        );
        assert_eq!(
            redact_text(r#"{"name":"colour","value":"blue"}"#, 0),
            r#"{"name":"colour","value":"blue"}"#
        );
    }

    /// The loose reading masks a value only: the other bytes of a broken
    /// document, and a log line that merely starts with `[`, stay.
    #[test]
    fn an_unparsable_json_text_keeps_what_is_not_secret() {
        assert_eq!(
            redact_text(r#"{"db/password":"S","ratio":NaN}"#, 0),
            r#"{"db/password":"***","ratio":NaN}"#
        );
        assert_eq!(
            redact_text(r#"{"db/password":12,"r":NaN}"#, 0),
            r#"{"db/password":***,"r":NaN}"#
        );
        assert_eq!(
            redact_text(r#"{"max tokens":12,"r":NaN}"#, 0),
            r#"{"max tokens":12,"r":NaN}"#
        );
        assert_eq!(
            redact_text(r#"{"db/password":{"a":[1,"}"]},"r":NaN}"#, 0),
            r#"{"db/password":***,"r":NaN}"#
        );
        assert_eq!(
            redact_text(r#"{"db/password":"","r":NaN}"#, 0),
            r#"{"db/password":"","r":NaN}"#
        );
        assert_eq!(
            redact_text(r#"{"db/password":   "#, 0),
            r#"{"db/password":   "#
        );
        for log in [
            "[INFO] user alice logged in from \"lab\": ok",
            "[WARN] retry 3/5",
            "{not json at all}",
            r#"{"plain":"value","n":NaN}"#,
            r#"{"unterminated"#,
            r#"{"key" "x"}"#,
        ] {
            assert_eq!(redact_text(log, 0), log);
        }
    }

    #[test]
    fn loose_key_decoding_reads_every_escape() {
        assert_eq!(
            decode_loose(r#"a\"b\\c\/d\b\f\n\r\t"#),
            "a\"b\\c/d\u{8}\u{c}\n\r\t"
        );
        assert_eq!(decode_loose(r"p😀"), "p\u{1F600}");
        assert_eq!(decode_loose(r"\ud800x"), "\u{FFFD}x");
        assert_eq!(decode_loose(r"\ude00"), "\u{FFFD}");
        assert_eq!(decode_loose(r"\ud83dA"), "\u{FFFD}A");
        assert_eq!(decode_loose(r"\uZZ"), "uZZ");
        assert_eq!(decode_loose(r"\uZZZZ"), "uZZZZ");
        assert_eq!(decode_loose(r"\q"), "q");
        assert_eq!(decode_loose("end\\"), "end");
    }

    /// A nested value deeper than the walk reads is masked whole.
    #[test]
    fn a_loose_string_past_the_depth_limit_is_masked() {
        let text = r#"{"note":"{\"a\":1}","r":NaN}"#;
        assert_eq!(
            redact_loose_json(text, MAX_DEPTH + 1),
            r#"{"note":"***","r":NaN}"#
        );
    }

    /// `escrow_key` ends in `row_key` but names key material: a lookup
    /// name counts whole or after a `_` only.
    #[test]
    fn a_lookup_name_counts_only_whole_or_after_an_underscore() {
        for k in [
            "escrow_key",
            "message_key",
            "group_key",
            "dataKey",
            "wrappingKey",
            "rootKey",
            "deviceKey",
            "walletSeed",
            "escrowKey",
            "messageKey",
        ] {
            assert!(key_is_sensitive(k), "{k}");
        }
        for k in [
            "row_key",
            "primary_key",
            "ssh_public_key",
            "publicKey",
            "primaryKey",
            "sortKey",
            "author",
            "keyboard",
            "monkey",
            "otpEnabled",
            "userId",
        ] {
            assert!(!key_is_sensitive(k), "{k}");
        }
    }

    /// An auth scheme with no credential after it hides nothing, and the
    /// text around it stays readable.
    #[test]
    fn a_scheme_without_its_credential_is_no_secret() {
        for text in ["Authorization: Bearer , next", "Authorization: Basic ;"] {
            assert_eq!(assignment_at(text), Err("Authorization".len()), "{text}");
            assert_eq!(redact_text(text, 0), text);
        }
    }

    #[test]
    fn camel_case_names_split_into_words() {
        assert_eq!(split_camel("dataKey"), "data_Key");
        assert_eq!(split_camel("walletSeed2Key"), "wallet_Seed2_Key");
        assert_eq!(split_camel("JSESSIONID"), "JSESSIONID");
        assert_eq!(split_camel("snake_case"), "snake_case");
    }

    /// A kubeconfig, a pull secret and a stored hash give their secret by the
    /// name of the field, or by the base64 of a PEM text whatever holds it.
    #[test]
    fn attack_a_kubeconfig_client_key_is_masked() {
        let pem = "LS0tLS1CRUdJTiBQUklWQVRFIEtFWS0tLS0tCk1JSUV2UUlCQURBTkJna3Foa2lHOXcwQg==";
        for key in [
            "client-key-data",
            "client_key_data",
            "clientKeyData",
            ".dockerconfigjson",
            ".dockercfg",
            "password_hash",
            "passwordHash",
        ] {
            assert_eq!(
                redact_sensitive_json(&json!({key: "Zm9vYmFy"}))[key],
                "***",
                "{key}"
            );
            assert!(!note(&format!("a {{\"{key}\": \"Zm9vYmFy\"}} b")).contains("Zm9v"));
        }
        assert_eq!(
            note(&format!("    client-key-data: {pem}\n")),
            "    client-key-data: ***\n"
        );
        assert_eq!(note(&format!("tls.key={pem};ls")), "tls.key=***;ls");
        assert_eq!(note(&format!("got {pem} here")), "got *** here");
        let (a, b) = pem.split_at(40);
        for cut in ["\n", "\r\n", "\\n", " "] {
            assert_eq!(note(&format!("{a}{cut}{b}, then")), "***, then", "{cut:?}");
        }
        // The next line is a command, not a line of the key.
        assert_eq!(note(&format!("{pem}\nrm -rf /srv")), "***\nrm -rf /srv");
        for kept in [
            "LS0tLS1CRUdJT",
            "key_database",
            "hash of the file",
            "ls0tls1crudjti",
        ] {
            assert_eq!(note(kept), kept);
        }
    }

    /// A command given as a list: the item after a lone option of a sensitive
    /// name is the secret, in a value, a JSON text and a broken one.
    /// Attack: an option that takes no value (`--no-ask-password`) is
    /// written before a command. The command stays readable, in a list, in a
    /// text and in a list written in a text.
    #[test]
    fn attack_a_flag_that_takes_no_value_hides_no_command() {
        for flag in [
            "--no-ask-password",
            "--no-password",
            "-no-token",
            "--No_Password",
        ] {
            for args in [
                json!(["systemctl", flag, "poweroff"]),
                json!(format!("systemctl {flag} poweroff")),
                json!(format!("run ['systemctl', '{flag}', 'poweroff']")),
                json!(format!(
                    r#"{{"argv": ["systemctl", "{flag}", "poweroff"]}}"#
                )),
            ] {
                assert_eq!(redact_sensitive_json(&args), args);
            }
        }
        // Not an option that says no: its value still goes.
        for args in [
            json!(["x", "--note-password", "hunter2"]),
            json!("x --note-password hunter2"),
        ] {
            assert!(!redact_sensitive_json(&args).to_string().contains("hunter2"));
        }
    }

    /// Attack: an error text quotes the command it ran as a list (Python,
    /// Docker, JSON in JSON). The password after its option goes, the rest
    /// of the command stays.
    #[test]
    fn attack_a_password_in_a_quoted_command_list_inside_a_text_is_masked() {
        for (text, shown) in [
            (
                "Command '['mysql', '--password', 'hunter2', 'db']' returned 1",
                "Command '['mysql', '--password', '***', 'db']' returned 1",
            ),
            (
                r#"exec ["mysql","--password","hunter2","db"] failed"#,
                r#"exec ["mysql","--password","***","db"] failed"#,
            ),
            (
                r#"said [\"mysql\", \"--password\", \"hunter2\"] twice"#,
                r#"said [\"mysql\", \"--password\", \"***\"] twice"#,
            ),
            (
                r#"['--password', "hunter2"], ['--pin', 1234]"#,
                r#"['--password', "***"], ['--pin', ***]"#,
            ),
            (
                "['curl', '-u', 'bob:hunter2', 'h']",
                "['curl', '-u', '***', 'h']",
            ),
            ("['--password','hunter2", "['--password','***"),
        ] {
            assert_eq!(redact_text(text, 0), shown, "{text}");
        }
        for text in [
            "['sort', '-u', 'names']",
            "['--token', '']",
            r#"{'a': '--password', 'b': 'kept'"#,
            "['--max-tokens', 4096]",
            "['--verbose', 'hunter2']",
        ] {
            assert_eq!(redact_text(text, 0), text);
        }
    }

    /// A key in base64 ends at the first character base64 does not have: a
    /// word glued to it by a dash stays readable.
    #[test]
    fn a_key_in_base64_takes_no_word_with_it() {
        let key = format!("{BASE64_PEM_START}{}", "A".repeat(40));
        assert_eq!(redact_text(&format!("{key}== -delete"), 0), "*** -delete");
        assert_eq!(redact_text(&format!("{key}_rm-rf"), 0), "***_rm-rf");
    }

    #[test]
    fn attack_a_password_after_its_flag_in_a_list_is_masked() {
        for (list, masked) in [
            (json!(["login", "--password", "hunter2", "-v"]), 2),
            (json!(["x", "-token", "hunter2"]), 2),
            (json!(["x", "--api-key", "-hunter2"]), 2),
            (json!(["x", "--pin", 4821]), 2),
            (json!(["curl", "-u", "bob:hunter2"]), 2),
            (json!(["curl", "--user", "bob:hunter2", "h"]), 2),
        ] {
            let mut wanted = list.clone();
            wanted[masked] = json!("***");
            assert_eq!(redact_sensitive_json(&list), wanted);
            assert_eq!(note(&list.to_string()), wanted.to_string());
            // Not JSON for the parser: a trailing comma.
            let broken = |v: &Value| v.to_string().replace(']', ",]");
            if list[masked].is_string() {
                assert_eq!(note(&broken(&list)), broken(&wanted));
                let quoted = |v: &Value| broken(v).replace('"', "\\\"");
                assert_eq!(note(&quoted(&list)), quoted(&wanted));
            }
        }
        for kept in [
            json!(["--max-tokens", "100", "--max-tokens", 100]),
            json!(["-u", "bob"]),
            json!(["--password"]),
            json!(["--password", ["a"], null]),
            json!(["password", "reset"]),
            json!(["--verbose", "yes"]),
            json!([format!("--{}password", "k".repeat(MAX_TEXT_KEY)), "x"]),
        ] {
            assert_eq!(redact_sensitive_json(&kept), kept);
            assert_eq!(note(&kept.to_string()), kept.to_string());
        }
        // In an object the next text is a key, and a list cut short hides all.
        let object = r#"{"a": "--password", "b": "kept",}"#;
        assert_eq!(note(object), object);
        assert_eq!(note(r#"["--password", "hunter2"#), r#"["--password", "***"#);
        assert_eq!(note(r#"["--password""#), r#"["--password""#);
        assert_eq!(note(r#"["--pin", 4821,]"#), r#"["--pin", ***,]"#);
        let count = r#"["--max-tokens", 100, "--password", null,]"#;
        assert_eq!(note(count), count);
    }

    /// The bounds of a reading inside a text, at the limit and one past it.
    /// Past one, the text is no secret this module knows (MCP Arch §8).
    #[test]
    fn limit_the_bounds_of_a_text_reading_are_exact() {
        let key = |n: usize| format!("{}_password", "k".repeat(n - "_password".len()));
        let (longest, over) = (key(MAX_TEXT_KEY), key(MAX_TEXT_KEY + 1));
        for (open, close) in [("\"", "\": \"hunter2\""), ("<", ">hunter2</x>")] {
            let masked = note(&format!("say {open}{longest}{close} now"));
            assert!(!masked.contains("hunter2"), "{masked}");
            let read = format!("say {open}{over}{close} now");
            assert_eq!(note(&read), read);
        }

        let url = |n: usize| format!("see https://u:pa/{}@h.example/x", "w".repeat(n));
        let longest = MAX_WIDE_USERINFO - 2;
        assert_eq!(note(&url(longest)), "see https://u:***@h.example/x");
        assert_eq!(note(&url(longest + 1)), url(longest + 1));

        let block = |n: usize| {
            let (word, line) = ("A".repeat(n), "MIIEowIBAAKCAQEA".repeat(2));
            note(&format!(
                "-----BEGIN RSA PRIVATE KEY-----\n{word}\n{line}\nls -l the rest"
            ))
        };
        assert_eq!(block(MIN_KEY_WORD), "***\nls -l the rest");
        assert!(block(MIN_KEY_WORD - 1).contains("MIIEowIBAAKCAQEA"));

        let header = |n: usize| note(&format!("Authorization: {} hunter2", "S".repeat(n)));
        let scheme = "S".repeat(MAX_SCHEME);
        assert_eq!(header(MAX_SCHEME), format!("Authorization: {scheme} ***"));
        assert_eq!(header(MAX_SCHEME + 1), "Authorization: *** hunter2");

        // Keys that read one value through one comment, up to the bound; past
        // it the value goes with what precedes it.
        let named = |n: usize| note(&format!("{{{} */\"v\", oops}}", "\"value\":/*".repeat(n)));
        assert!(named(MAX_KEYS_PER_VALUE).contains("\"v\""));
        assert!(!named(MAX_KEYS_PER_VALUE + 1).contains("\"v\""));
    }

    /// Audit: `"eyJ-".repeat(n)` made every word start rescan the whole
    /// run (256 KiB took 25 s). Each rule is fed a hostile mebibyte and
    /// must stay within a fixed number of byte reads per input byte.
    #[test]
    fn hostile_inputs_cost_linear_work() {
        // A `{` in front: what is no JSON is then read loosely.
        for unit in HOSTILE_UNITS.iter().flat_map(|u| [("", u), ("{", u)]) {
            let (head, unit) = unit;
            let of = |size: usize| format!("{head}{}", unit.repeat(size / unit.len()));
            let (small, big) = (of(64 << 10), of(1 << 20));
            let (w_small, w_big) = (work_of(&small), work_of(&big));
            assert!(
                w_big <= WORK_PER_BYTE * big.len() as u64 + 4096,
                "{unit:?}: {w_big} reads for {} bytes",
                big.len()
            );
            assert!(
                w_big <= 20 * w_small.max(1),
                "{unit:?}: {w_small} → {w_big} for 16× the input"
            );
        }
    }

    /// Broken texts nested in strings, plain and escaped, to the loose
    /// limit and past it, around a mebibyte: each level is read again,
    /// so the work per byte is bounded by the levels followed, never by
    /// the levels sent.
    #[test]
    fn nested_broken_texts_cost_linear_work() {
        let payload = format!("{{\"r\":NaN,\"note\":\"{}\"}}", "a b,c".repeat(200_000));
        for levels in 1..=MAX_LOOSE_NESTING + 2 {
            let mut text = payload.clone();
            for _ in 0..levels {
                text = format!(
                    "{{\"r\":NaN,\"note\":{}}}",
                    serde_json::to_string(&text).unwrap()
                );
            }
            for text in [text.clone(), text.replace('"', "\\\"")] {
                let w = work_of(&text);
                let per_level = WORK_PER_BYTE * text.len() as u64;
                assert!(
                    w <= per_level * (MAX_LOOSE_NESTING as u64 + 1) + 4096,
                    "{levels} levels: {w} reads for {} bytes",
                    text.len()
                );
            }
        }
    }

    /// The same for texts whose comments and quotes do end: every key of a
    /// long comment reads the same end again.
    #[test]
    fn attack_hostile_inputs_that_end_cost_linear_work() {
        for unit in HOSTILE_UNITS {
            for (head, tail) in [
                ("{", "*/1}"),
                ("{", "\n1}"),
                ("{", "*/\"x\"}"),
                ("{", "/*/\n*/12}"),
                ("", ")"),
                ("", "\n"),
            ] {
                let of = |size: usize| format!("{head}{}{tail}", unit.repeat(size / unit.len()));
                let (small, big) = (of(16 << 10), of(256 << 10));
                let (w_small, w_big) = (work_of(&small), work_of(&big));
                assert!(
                    w_big <= WORK_PER_BYTE * big.len() as u64 + 4096 && w_big <= 20 * w_small,
                    "{unit:?} … {tail:?}: {w_small} then {w_big} reads for {} bytes",
                    big.len()
                );
            }
        }
        // Many keys in a comment, then one long value.
        for key in ["value", "name", "max_tokens", "password"] {
            for value in ["1".repeat(100_000), format!("\"{}\"", "x".repeat(100_000))] {
                for comments in ["", "/**/", "/**//**/"] {
                    let keys = format!("\"{key}\":/*").repeat(10_000);
                    let text = format!("{{{keys}*/{}{value}}}", comments.repeat(5_000));
                    let work = work_of(&text);
                    assert!(
                        work <= WORK_PER_BYTE * text.len() as u64 + 4096,
                        "{key} {comments}: {work} reads for {} bytes",
                        text.len()
                    );
                }
            }
        }
    }

    /// Attack: a mebibyte of names, each followed by a comment nobody closes
    /// or closed far away, before the colon. It held a worker for a minute.
    /// A secret behind such a comment is still masked.
    #[test]
    fn attack_a_comment_before_every_colon_costs_linear_work() {
        for unit in ["\"a\"/*", "\"a\"//", "\"a\"/*\"b\"//"] {
            for tail in ["", "*/x", "\nx", "*/:1}", "\n:1}"] {
                let text = format!("{{{}{tail}", unit.repeat((1 << 20) / unit.len()));
                let work = work_of(&text);
                assert!(
                    work <= WORK_PER_BYTE * text.len() as u64 + 4096,
                    "{unit:?} … {tail:?}: {work} reads"
                );
            }
        }
        for text in [
            r#"{"password"/* "a"/* */:"S1",}"#,
            "{\"password\"// \"a\"//\n/* x *//**/ :\"S1\",}",
            r#"{"x"/* */,"password"/**/ /* */:"S1",}"#,
            // What such a comment quotes itself, under a key of no secret.
            r#"{"x"/* {"name":"X-Api-Key","value":"S1"} */:1,}"#,
            r#"{"x"/* {'db/password':'S1'} */:1,}"#,
            // `//` after the name of a pair, and no comment.
            r#"{"name"://nas/share, "db/password":"S1"}"#,
        ] {
            assert!(!note(text).contains("S1"), "{text}");
        }
    }

    /// `\\n`, `\\r` and `\\t` may be an escape written out or the first letter
    /// of a word: a secret is masked in both readings, and what stands
    /// before it stays.
    #[test]
    fn attack_a_backslash_before_a_name_hides_no_secret() {
        for (text, out) in [
            (r"\nPASSWORD=S1", r"\nPASSWORD=***"),
            (r"x\ntoken=S1 y", r"x\ntoken=*** y"),
            (r"C:\token=S1", r"C:\token=***"),
            (r"a\token: S1", r"a\token: ***"),
            (r"a\refresh_token=S1", r"a\refresh_token=***"),
            (r"dir\npm_token=S1", r"dir\npm_token=***"),
            (r"C:\notes token", r"C:\notes token"),
        ] {
            assert_eq!(note(text), out);
        }
    }

    /// Every cookie of a header is a session, wherever it stands in it.
    #[test]
    fn every_cookie_of_a_header_is_masked() {
        for (text, out) in [
            ("Cookie: a=S1; sid=S2; b=S3", "Cookie: ***"),
            ("cookie:a=S1;sid=S2", "cookie:***"),
            (
                "Cookie: a=S1; b=S2\r\nAccept: text/html",
                "Cookie: ***\r\nAccept: text/html",
            ),
            (
                "Set-Cookie: sid=S1; Expires=Wed, 21 Oct 2026 07:28:00 GMT; HttpOnly",
                "Set-Cookie: *** 21 Oct 2026 07:28:00 GMT; HttpOnly",
            ),
            (
                "Set-Cookie: sid=S1; Path=/; HttpOnly; Secure",
                "Set-Cookie: ***",
            ),
            // A mask ends with the cookies: a command after them is read.
            ("Cookie: a=S1; b=S2 rm -rf /", "Cookie: *** rm -rf /"),
            ("Cookie: a=S1&&rm -rf /", "Cookie: ***&&rm -rf /"),
            ("Cookie: a=k=1&v=2|3; b=S2", "Cookie: ***"),
            ("Cookie: a=1,S1; sid=S2", "Cookie: ***"),
            ("Cookie: a=\"S1\"; sid=S2", "Cookie: ***"),
            (
                "curl -H 'Cookie: a=S1; sid=S2' https://h/x",
                "curl -H 'Cookie: ***' https://h/x",
            ),
            (
                "curl -H \"Cookie: a=S1; sid=S2\" https://h/x",
                "curl -H \"Cookie: ***\" https://h/x",
            ),
            (
                "say \\\"Cookie: a=S1; sid=S2\\\" end",
                "say \\\"Cookie: ***\\\" end",
            ),
            ("COOKIE=a=S1; ls -l", "COOKIE=***; ls -l"),
            (
                "Cookie: session required to sign in",
                "Cookie: *** required to sign in",
            ),
            ("Cookie: $(cat jar); ls", "Cookie: $(cat jar); ls"),
        ] {
            assert_eq!(note(text), out);
        }
    }

    /// Hostile repeat units, one or more per rule.
    const HOSTILE_UNITS: &[&str] = &[
        "'--password', ",
        "'-u', '",
        "\"-u\",\"a",
        "\\\"--pin\\\", \\\"",
        "eyJ-",
        "eyJ.",
        "eyJaaaaaaaaaa.",
        "eyJ-a_b-c-",
        "a-b-c-d-",
        "sk-",
        "xoxb-",
        "vbw_-",
        "github_pat_",
        "AKIA",
        "a://",
        "u:p/",
        "x://a:b/@",
        "==",
        "a=",
        "TOKEN=",
        "TOKEN = ",
        "password: ",
        "a.a.",
        "?a",
        "&token",
        "?token=",
        "Bearer ",
        "Basic Basic ",
        "Basic AAAA",
        "-----BEGIN ",
        "-----BEGIN X PRIVATE KEY-----",
        "\"",
        "\\\"",
        "\"password\"",
        "\"password\":",
        "\"password\": {",
        "{\"a\":",
        "{\"a\":NaN,",
        "{\"pass\\u0077ord\":",
        "{\"pass\\u0077ord\":[",
        "{\"n\":\"\\\"\\\"",
        "{\\\"password\\\":",
        "\\ud83d",
        "{\\\"n\\\":\\\"{\\\\\\\"",
        "{\\\"a\\\":\\\"{\\\\\\\"b\\\\\\\":\\\\\\\"",
        "{'db/password': ",
        "{'a':",
        ",'",
        "{'a\\'",
        "\"a\"/*",
        "\"\"/*",
        "\"a\"//",
        "\"a\"/**/",
        "/*\"a\"/**/",
        "\"a\"//\"a\"/*",
        "\"a\"//\n",
        "\"password\":/*",
        "\"password\"://",
        "\"password\":/**/",
        "{\"value\":",
        "{\"value\":{",
        "{\"value\":/*",
        "{\"name\":\"token\",\"value\":",
        "{\"name\":\"token\",\"value\":[",
        "[",
        "'",
        "'password'",
        "'password': ",
        "'password': {",
        "<",
        "<password>",
        "<password",
        "<password><",
        "-p",
        "mysql ",
        "mysql -p",
        "mysql;",
        "-u ",
        "-u a",
        "-u.",
        "-ua:",
        "--user ",
        "--user=a",
        "--password ",
        "--password",
        "Authorization: ",
        "Authorization: Token ",
        "Authorization: Token",
        "password:",
        "a:",
        "glpat-",
        "AIza",
        "npm_",
        "hooks.slack.com/services/",
        "PuTTY-User-Key-File-",
        "AccountKey=",
        "password=$(",
        "password='$(",
        "password: $(",
        "Authorization: Token $(",
        "cookie:",
        "cookie:<",
        "cookie::",
        "cookie: a=",
        "cookie: a=;",
        "cookie: a=\"",
        "Cookie: a=$(",
        "\"value\":/*",
        "\"name\":/*",
        "\"name\"://",
        "\"max_tokens\":/*",
        "\"max_tokens\"://",
        "\"name\":/**//*",
        "\"name\"://\n/**/",
        "\"value\":/*\"name\"://",
    ];

    /// Byte reads allowed per input byte, all rules together. An escaped
    /// text inside a broken one is read again at each loose level (up to
    /// `MAX_LOOSE_NESTING`), so a mix of units costs up to ~22 reads a
    /// byte (`mixes_found_by_the_property_stay_linear`): 32 leaves room,
    /// and stays a constant.
    const WORK_PER_BYTE: u64 = 32;

    /// Mixes the property once found above 16 reads a byte: the work per
    /// byte is the same at ten and at ten thousand repeats (linear), and
    /// under the bound.
    #[test]
    fn mixes_found_by_the_property_stay_linear() {
        for unit in [
            r#"{\"n\":\"{\\\"<password""#,
            r#"{\"n\":\"{\\\"a-b-c-d-eyJ-{'db/password': eyJ-""#,
        ] {
            let (small, big) = (unit.repeat(10), unit.repeat(10_000));
            let (w_small, w_big) = (work_of(&small), work_of(&big));
            assert!(
                w_big <= WORK_PER_BYTE * big.len() as u64,
                "{unit:?}: {w_big}"
            );
            assert!(w_big <= 1_001 * w_small, "{unit:?}: {w_small} → {w_big}");
        }
    }

    /// Attack: a server answers `cookie:<` again and again. Each start was
    /// read to the end of the text: 80 kB cost 400 MB of reads.
    #[test]
    fn attack_a_cookie_name_that_never_ends_is_not_read_again() {
        for unit in ["cookie:<", "Set-Cookie:<a", "cookie:a<", "cookie:a,"] {
            let text = unit.repeat(10_000);
            let work = work_of(&text);
            assert!(work <= 16 * text.len() as u64, "{unit:?}: {work}");
        }
        // The bound hides no less.
        let long = "n".repeat(300);
        for (text, want) in [
            (
                "Cookie: <sid=S1; b=S2".to_string(),
                "Cookie: ***".to_string(),
            ),
            (
                format!("Cookie: {long}=S1; {long}=S2"),
                "Cookie: ***".into(),
            ),
            (format!("Cookie: a|{long}=S1; b=S2"), "Cookie: ***".into()),
            (format!("Cookie: a=1; x|{long}=S2"), "Cookie: ***".into()),
            (
                format!("Cookie: a=1; x<{long} seen"),
                "Cookie: *** seen".into(),
            ),
        ] {
            let out = redact_sensitive_json(&json!({ "note": text }));
            assert_eq!(out["note"], want);
        }
    }

    /// Pieces of text the rules look for, to build units nobody thought of.
    const PIECES: [&str; 40] = [
        "<",
        ">",
        ",",
        ";",
        "=",
        ":",
        "\"",
        "'",
        "`",
        "{",
        "}",
        "[",
        "(",
        ")",
        "\\",
        "\\\"",
        " ",
        "\n",
        "a",
        "a=",
        "$(",
        "&&",
        "|",
        "--",
        "/*",
        "*/",
        "//",
        "cookie",
        "password",
        "token",
        "authorization",
        "Bearer ",
        "Digest a=",
        "eyJ",
        ".",
        "://",
        "identified by ",
        "name",
        "-----BEGIN ",
        "\u{e9}",
    ];

    fn work_of(text: &str) -> u64 {
        WORK.with(|w| w.set(0));
        let _ = redact_sensitive_json(&json!({ "note": text }));
        WORK.with(std::cell::Cell::get)
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig {
            cases: 64, failure_persistence: None, ..Default::default()
        })]

        /// Any unit made of a few pieces, repeated, costs linear work.
        #[test]
        fn prop_any_repeated_unit_costs_linear_work(
            units in proptest::collection::vec(
                proptest::collection::vec(
                    proptest::sample::select([&PIECES[..], HOSTILE_UNITS].concat()), 1..5),
                32),
        ) {
            for unit in units {
                let text = unit.concat().repeat(160);
                let work = work_of(&text);
                proptest::prop_assert!(
                    work <= WORK_PER_BYTE * text.len() as u64 + 4096,
                    "{unit:?}: {work} reads for {} bytes", text.len()
                );
            }
        }

        /// Any mix of hostile units and noise costs linear work.
        #[test]
        fn any_hostile_mix_costs_linear_work(
            parts in proptest::collection::vec(
                (proptest::sample::select(HOSTILE_UNITS), "[ -~]{0,3}"), 1..12),
            reps in 1usize..2000,
        ) {
            let unit: String = parts.iter().map(|(u, n)| format!("{u}{n}")).collect();
            let text = unit.repeat(reps);
            let w = work_of(&text);
            proptest::prop_assert!(
                w <= WORK_PER_BYTE * text.len() as u64 + 4096,
                "{unit:?}×{reps}: {w} reads for {} bytes", text.len()
            );
        }
    }
}
