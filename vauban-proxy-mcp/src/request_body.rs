//! What the server is sent: only the fields Vauban read and checked.
//!
//! Vauban reads a request with exact keys. Some servers do not: Go's
//! `encoding/json` and .NET match keys without case, and fold `ſ` onto
//! `s` and `K` (Kelvin) onto `k`. A request that carries `"paramſ"` next to
//! `"params"`, or `"PATH"` next to the checked `"path"`, would be read one
//! way by Vauban and another way by the server. So:
//!
//! - a request with a key outside the JSON-RPC envelope of its method is
//!   refused, and so is any object holding two keys that fold together;
//! - an argument key spelled like a declared property but not equal to it
//!   is refused;
//! - `params._meta` lies outside every digest a human approves (HITL args,
//!   Mission Seal call): only `progressToken` goes to the server, Vauban's
//!   own `_meta.vauban` stays here, and any other key is left out. MCP
//!   lets a client put its own keys there (Claude Code marks every call
//!   with one): the request goes on, the key does not;
//! - what the server receives beyond the checked fields is bounded and
//!   recorded: the JSON-RPC `id` (a string of at most [`MAX_ID_BYTES`] or
//!   an integer, required on the requests the server answers), the
//!   `progressToken` (the same bound), and the `initialize` parameters
//!   (`clientInfo` at most [`MAX_CLIENT_INFO_BYTES`], `capabilities` at
//!   most [`MAX_CAPABILITIES_BYTES`]);
//! - the body the server receives is rebuilt from the checked fields only.

use serde_json::{Map, Value};
use std::collections::{HashMap, HashSet};

use crate::mandate;

/// `data.reason` of the refusal (wire, frozen).
pub const UNKNOWN_KEY: &str = "unknown_key";
/// `data.reason` of a request whose `id` is not a bounded string or an
/// integer (wire, frozen).
pub const INVALID_ID: &str = "invalid_id";
/// `data.reason` of a `tools/call` or `initialize` without an `id`
/// (wire, frozen).
pub const MISSING_ID: &str = "missing_id";
/// `data.reason` of an `initialize` whose `clientInfo` or `capabilities`,
/// or a `tools/call` whose tool name, is over its bound (wire, frozen).
pub const PARAM_TOO_LARGE: &str = "param_too_large";

/// Longest string `id` or `progressToken`, in bytes.
pub const MAX_ID_BYTES: usize = 128;
/// Longest `tools/call` tool name, in bytes. The catalogue holds names of
/// at most 128 characters (web, `MAX_TOOL_NAME_CHARS`), four bytes each at
/// most: no approved tool is over it.
pub const MAX_TOOL_NAME_BYTES: usize = 512;
/// Largest `initialize` `clientInfo`, serialized.
pub const MAX_CLIENT_INFO_BYTES: usize = 1024;
/// Largest `initialize` `capabilities`, serialized.
pub const MAX_CAPABILITIES_BYTES: usize = 4096;

/// Most memory one request may take once parsed
/// ([`ParsedSize`](crate::upstream_http::ParsedSize)). Lower than for an
/// answer: a visit has eight requests in flight, each kept while the server
/// works. 1 MiB of text, or of numbers of eight digits, stays under it.
pub const MAX_REQUEST_PARSED_BYTES: usize = 8 << 20;

/// The requests that need an answer: without an `id`, a relayed one would
/// be a notification the server still runs, and no answer could be tied
/// to the request. A notification (`notifications/...`) carries none.
const ID_REQUIRED: &[&str] = &["tools/call", "initialize", "ping"];

const ROOT_KEYS: &[&str] = &["jsonrpc", "id", "method", "params"];

/// The `_meta` keys the server may receive (wire, frozen).
pub const FORWARDED_META_KEYS: &[&str] = &[PROGRESS_TOKEN];
const PROGRESS_TOKEN: &str = "progressToken";
/// The `_meta` key Vauban reads itself and never forwards.
const VAUBAN_META_KEY: &str = "vauban";

/// The client `capabilities` the server is told. The others (`elicitation`,
/// `sampling`, `roots`, `tasks`…) promise answers to requests Vauban does
/// not relay: a server that reads them would wait for ever.
const FORWARDED_CAPABILITIES: &[&str] = &["experimental"];

/// The `params` keys each relayed method may carry (MCP 2025-03-26 and
/// later). Anything else stays with Vauban.
fn params_keys(method: &str) -> &'static [&'static str] {
    match method {
        "initialize" => &["protocolVersion", "capabilities", "clientInfo", "_meta"],
        "tools/call" => &["name", "arguments", "_meta"],
        "tools/list" => &["cursor", "_meta"],
        _ => &["_meta"],
    }
}

/// Why a request was refused: the key, and a sentence the agent can relay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyRefusal {
    pub key: String,
    pub message: String,
}

/// The key as a case-blind server reads it: ASCII upper-cased, any other
/// character lowered then raised (Go's `foldName`), so `ſ` reads as `S`
/// and `K` (Kelvin) as `K`.
pub fn fold_key(key: &str) -> String {
    let mut out = String::with_capacity(key.len());
    for c in key.chars() {
        if c.is_ascii() {
            out.push(c.to_ascii_uppercase());
        } else {
            for l in c.to_lowercase() {
                out.extend(l.to_uppercase());
            }
        }
    }
    out
}

pub(crate) fn refusal(key: &str, message: String) -> KeyRefusal {
    KeyRefusal {
        key: key.to_string(),
        message,
    }
}

/// Refuse a request the server could read differently from Vauban: a key
/// outside the envelope of `method`, or two keys anywhere that fold
/// together.
pub fn check_request_keys(method: &str, body: &Value) -> Result<(), KeyRefusal> {
    let Value::Object(root) = body else {
        return Ok(());
    };
    for k in root.keys() {
        if !ROOT_KEYS.contains(&k.as_str()) {
            return Err(refusal(
                k,
                format!(
                    "Vauban refused this request: the key `{k}` is not part of a JSON-RPC request."
                ),
            ));
        }
    }
    match root.get("params") {
        None | Some(Value::Null) => {}
        Some(Value::Object(params)) => {
            let allowed = params_keys(method);
            for k in params.keys() {
                if !allowed.contains(&k.as_str()) {
                    // Vauban's own fields travel in `_meta.vauban`: say so
                    // to an agent that put them elsewhere.
                    let hint = if matches!(k.as_str(), "vauban" | "meta") {
                        " Send Vauban's fields (pending_id, story, contract) in `_meta.vauban`."
                    } else {
                        ""
                    };
                    return Err(refusal(
                        k,
                        format!(
                            "Vauban refused this request: `params.{k}` is not a field of {method}.{hint}"
                        ),
                    ));
                }
            }
            if let Some(meta) = params.get("_meta") {
                check_meta(meta)?;
            }
        }
        Some(_) => {
            return Err(refusal(
                "params",
                "Vauban refused this request: `params` must be an object.".to_string(),
            ));
        }
    }
    no_folded_twins(body)
}

/// A JSON-RPC `id` or `progressToken` the server may receive: a string of
/// at most [`MAX_ID_BYTES`], or an integer.
pub fn bounded_token(v: &Value) -> bool {
    match v {
        Value::String(s) => s.len() <= MAX_ID_BYTES,
        Value::Number(n) => n.is_i64() || n.is_u64(),
        _ => false,
    }
}

/// Why a request was refused on its `id` or a value over its bound: the
/// `data.reason`, the key, and a sentence the agent can relay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundRefusal {
    pub reason: &'static str,
    pub key: String,
    pub message: String,
}

impl BoundRefusal {
    /// The refusal names no `id` it could echo: the agent reads
    /// `id: null` (an `id` refused, or none).
    pub fn about_id(&self) -> bool {
        self.key == "id"
    }
}

/// Refuse what the server would receive unbounded or could not answer:
/// a `tools/call`, an `initialize` or a `ping` without an `id`; an `id` that is not
/// a bounded string or an integer (`null` included); an `initialize`
/// `clientInfo` or `capabilities` over its bound; a `tools/call` tool name
/// over [`MAX_TOOL_NAME_BYTES`].
pub fn check_bounds(method: &str, body: &Value) -> Result<(), BoundRefusal> {
    match body.get("id") {
        None if ID_REQUIRED.contains(&method) => {
            return Err(BoundRefusal {
                reason: MISSING_ID,
                key: "id".into(),
                message: format!(
                    "Vauban refused this request: `{method}` needs an `id` (a string of at most {MAX_ID_BYTES} bytes or an integer)."
                ),
            });
        }
        Some(id) if !bounded_token(id) => {
            return Err(BoundRefusal {
                reason: INVALID_ID,
                key: "id".into(),
                message: format!(
                    "Vauban refused this request: `id` must be a string of at most {MAX_ID_BYTES} bytes or an integer."
                ),
            });
        }
        _ => {}
    }
    if method == "tools/call"
        && let Some(name) = body.pointer("/params/name").and_then(Value::as_str)
        && name.len() > MAX_TOOL_NAME_BYTES
    {
        return Err(BoundRefusal {
            reason: PARAM_TOO_LARGE,
            key: "params.name".into(),
            message: format!(
                "Vauban refused this request: `params.name` is over {MAX_TOOL_NAME_BYTES} bytes."
            ),
        });
    }
    if method == "initialize" {
        for (key, cap) in [
            ("clientInfo", MAX_CLIENT_INFO_BYTES),
            ("capabilities", MAX_CAPABILITIES_BYTES),
        ] {
            if let Some(v) = body.get("params").and_then(|p| p.get(key))
                && v.to_string().len() > cap
            {
                return Err(BoundRefusal {
                    reason: PARAM_TOO_LARGE,
                    key: format!("params.{key}"),
                    message: format!(
                        "Vauban refused this request: `params.{key}` is over {cap} bytes."
                    ),
                });
            }
        }
    }
    Ok(())
}

/// Why the body of a request was not read.
#[derive(Debug)]
pub enum Unread {
    /// Not JSON, not said to be JSON, or too long: the HTTP answer.
    Rejected(Box<axum::response::Response>),
    /// It would take more memory than a request may.
    TooManyValues(BoundRefusal),
}

/// The JSON body of `request`. A body made of so many values that reading
/// it would take [`MAX_REQUEST_PARSED_BYTES`]
/// is refused before it is parsed: 1 MiB of `{"":0},` takes about 100 MiB.
pub async fn read_json(request: axum::extract::Request) -> Result<Value, Unread> {
    use axum::Json;
    use axum::extract::FromRequest;
    use axum::response::IntoResponse;
    let rejected = |r: axum::response::Response| Unread::Rejected(Box::new(r));
    let (parts, body) = request.into_parts();
    let whole = axum::extract::Request::from_parts(parts.clone(), body);
    let bytes = axum::body::Bytes::from_request(whole, &())
        .await
        .map_err(|e| rejected(e.into_response()))?;
    if crate::upstream_http::ParsedSize::of(&bytes) > MAX_REQUEST_PARSED_BYTES {
        return Err(Unread::TooManyValues(BoundRefusal {
            reason: PARAM_TOO_LARGE,
            key: "request".into(),
            message: "Vauban refused this request: it is made of too many JSON values. Send less at once."
                .into(),
        }));
    }
    let read = axum::extract::Request::from_parts(parts, axum::body::Body::from(bytes));
    match Json::<Value>::from_request(read, &()).await {
        Ok(Json(body)) => Ok(body),
        Err(e) => Err(rejected(e.into_response())),
    }
}

/// Drop the client's own `_meta` keys as soon as the request is read. They
/// are never forwarded nor recorded, and MCP bounds them nowhere: kept, they
/// would weigh on Vauban for as long as the server takes to answer. A key
/// that Vauban reads under another spelling stays, to be refused
/// ([`check_meta`]).
pub fn drop_client_meta(body: &mut Value) {
    if let Some(Value::Object(meta)) = body.pointer_mut("/params/_meta") {
        meta.retain(|k, _| {
            [VAUBAN_META_KEY, PROGRESS_TOKEN]
                .into_iter()
                .any(|known| fold_key(k) == fold_key(known))
        });
    }
}

/// The tool name a refused call is recorded under: as sent, or its first
/// bytes when it is over [`MAX_TOOL_NAME_BYTES`].
pub fn recorded_tool_name(name: &str) -> &str {
    let end = (0..=name.len().min(MAX_TOOL_NAME_BYTES))
        .rev()
        .find(|i| name.is_char_boundary(*i))
        .unwrap_or(0);
    &name[..end]
}

/// What the line of a relayed request records of the body the server
/// receives, beyond the method and (for `tools/call`) the tool and its
/// arguments: the `id` (`rpc_id`), the `progressToken` (`progress`), and
/// for `initialize` the protocol version the server is asked for, its
/// `clientInfo` and the size and BLAKE3 of all its parameters
/// (`params_digest`). Absent values are left out. What the agent sent is
/// redacted like its arguments, each value read under its wire name
/// ([`redacted_as`]): a `progressToken` is a `…Token`, so it is recorded
/// `***`; a secret in `clientInfo` is masked by its key or its shape.
pub fn recorded_fields(method: &str, upstream: &Value) -> Map<String, Value> {
    let mut out = Map::new();
    if let Some(id) = upstream.get("id") {
        out.insert("rpc_id".into(), recorded_id(id));
    }
    if let Some(t) = upstream.pointer("/params/_meta/progressToken") {
        out.insert("progress".into(), redacted_as("progressToken", t));
    }
    if method == "initialize"
        && let Some(params) = upstream.get("params")
    {
        if let Some(v) = params.get("protocolVersion") {
            out.insert("protocol_version".into(), v.clone());
        }
        if let Some(v) = params.get("clientInfo") {
            out.insert("client_info".into(), redacted_as("clientInfo", v));
        }
        let s = params.to_string();
        out.insert(
            "params_digest".into(),
            serde_json::json!({
                "bytes": s.len(),
                "blake3": blake3::hash(s.as_bytes()).to_hex().to_string(),
            }),
        );
    }
    out
}

/// The `id` of a request as every line about it records it.
pub fn recorded_id(id: &Value) -> Value {
    redacted_as("id", id)
}

/// `value` as the redaction reads it under its wire name `key`: the
/// recorded name (`progress`, `client_info`) never escapes a rule the
/// wire name falls under.
fn redacted_as(key: &str, value: &Value) -> Value {
    shared::json_redact::redact_sensitive_json(&serde_json::json!({ key: value }))[key].clone()
}

/// `params._meta`: an object. Its `progressToken` is a string of at most
/// [`MAX_ID_BYTES`] or an integer. Any other key is the client's own: it
/// is never forwarded ([`upstream_request_body`]), so it is no reason to
/// refuse, unless it is a key Vauban reads with another spelling, which
/// would be lost without a word.
fn check_meta(meta: &Value) -> Result<(), KeyRefusal> {
    let Value::Object(meta) = meta else {
        return Err(refusal(
            "_meta",
            "Vauban refused this request: `params._meta` must be an object.".to_string(),
        ));
    };
    for (k, v) in meta {
        if let Some(known) = [VAUBAN_META_KEY, PROGRESS_TOKEN]
            .into_iter()
            .find(|known| k != known && fold_key(k) == fold_key(known))
        {
            return Err(refusal(
                &format!("_meta.{k}"),
                format!(
                    "Vauban refused this request: `params._meta.{k}` must be spelled `{known}`."
                ),
            ));
        }
        if k == PROGRESS_TOKEN && !bounded_token(v) {
            return Err(refusal(
                &format!("_meta.{k}"),
                format!(
                    "Vauban refused this request: `params._meta.{k}` is not passed to the server (only `progressToken`, a string of at most {MAX_ID_BYTES} bytes or an integer)."
                ),
            ));
        }
    }
    Ok(())
}

fn no_folded_twins(value: &Value) -> Result<(), KeyRefusal> {
    match value {
        Value::Object(map) => {
            let mut seen: HashMap<String, &str> = HashMap::with_capacity(map.len());
            for (k, v) in map {
                if let Some(first) = seen.insert(fold_key(k), k) {
                    return Err(refusal(
                        k,
                        format!(
                            "Vauban refused this request: the keys `{first}` and `{k}` differ only by case, which some servers read as one key."
                        ),
                    ));
                }
                no_folded_twins(v)?;
            }
            Ok(())
        }
        Value::Array(items) => items.iter().try_for_each(no_folded_twins),
        _ => Ok(()),
    }
}

/// Every property name the schema declares, at any depth.
fn declared_names(schema: &Value, out: &mut HashSet<String>) {
    match schema {
        Value::Object(map) => {
            if let Some(Value::Object(props)) = map.get("properties") {
                out.extend(props.keys().cloned());
            }
            if let Some(Value::Array(required)) = map.get("required") {
                out.extend(required.iter().filter_map(Value::as_str).map(String::from));
            }
            map.values().for_each(|v| declared_names(v, out));
        }
        Value::Array(items) => items.iter().for_each(|v| declared_names(v, out)),
        _ => {}
    }
}

/// Refuse an argument key that a case-blind server would read as a
/// declared property it is not: `PATH` when the schema checked `path`.
pub fn check_declared_spelling(args: &Value, schema: &Value) -> Result<(), KeyRefusal> {
    let mut names = HashSet::new();
    declared_names(schema, &mut names);
    if names.is_empty() {
        return Ok(());
    }
    let folds: HashMap<String, &str> = names.iter().map(|n| (fold_key(n), n.as_str())).collect();
    spelled_as_declared(args, &names, &folds)?;
    // Two spellings of one name, each declared somewhere: the right one
    // depends on the object it is in.
    if folds.len() < names.len() {
        crate::spelling::check(args, schema)?;
    }
    Ok(())
}

pub(crate) fn misspelled(key: &str, declared: &str) -> KeyRefusal {
    refusal(
        key,
        format!(
            "Vauban refused this call: the argument `{key}` is spelled differently from the declared `{declared}`."
        ),
    )
}

fn spelled_as_declared(
    value: &Value,
    names: &HashSet<String>,
    folds: &HashMap<String, &str>,
) -> Result<(), KeyRefusal> {
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                if !names.contains(k)
                    && let Some(declared) = folds.get(&fold_key(k))
                {
                    return Err(misspelled(k, declared));
                }
                spelled_as_declared(v, names, folds)?;
            }
            Ok(())
        }
        Value::Array(items) => items
            .iter()
            .try_for_each(|v| spelled_as_declared(v, names, folds)),
        _ => Ok(()),
    }
}

/// The body sent to the server: the JSON-RPC envelope rebuilt from the
/// fields Vauban checked, `params` limited to the fields of `method`,
/// `_meta` limited to [`FORWARDED_META_KEYS`], `arguments.vauban` removed.
pub fn upstream_request_body(method: &str, body: &Value) -> Value {
    let mut out = Map::new();
    out.insert("jsonrpc".into(), Value::String("2.0".into()));
    if let Some(id) = body.get("id") {
        out.insert("id".into(), id.clone());
    }
    out.insert("method".into(), Value::String(method.to_string()));
    if let Some(Value::Object(params)) = body.get("params") {
        let kept: Map<String, Value> = params_keys(method)
            .iter()
            .filter_map(|k| match (*k, params.get(*k)) {
                ("_meta", Some(Value::Object(meta))) => {
                    let fwd: Map<String, Value> = FORWARDED_META_KEYS
                        .iter()
                        .filter_map(|m| meta.get(*m).map(|v| ((*m).to_string(), v.clone())))
                        .collect();
                    (!fwd.is_empty()).then(|| ("_meta".to_string(), Value::Object(fwd)))
                }
                ("_meta", _) => None,
                ("capabilities", Some(Value::Object(caps))) => {
                    let told: Map<String, Value> = FORWARDED_CAPABILITIES
                        .iter()
                        .filter_map(|c| caps.get(*c).map(|v| ((*c).to_string(), v.clone())))
                        .collect();
                    Some(("capabilities".to_string(), Value::Object(told)))
                }
                (k, v) => v.map(|v| (k.to_string(), v.clone())),
            })
            .collect();
        out.insert("params".into(), Value::Object(kept));
    }
    let mut out = Value::Object(out);
    mandate::strip_vauban_from_rpc_body(&mut out);
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn fold_reads_keys_like_a_case_blind_server() {
        assert_eq!(fold_key("params"), "PARAMS");
        assert_eq!(fold_key("paramſ"), "PARAMS");
        assert_eq!(fold_key("\u{212a}ey"), "KEY");
        assert_eq!(fold_key("Path"), fold_key("pATH"));
        assert_ne!(fold_key("path"), fold_key("paths"));
    }

    #[test]
    fn a_recorded_tool_name_is_bounded_on_a_character() {
        assert_eq!(recorded_tool_name("echo"), "echo");
        assert_eq!(recorded_tool_name(""), "");
        let whole = "a".repeat(MAX_TOOL_NAME_BYTES);
        assert_eq!(recorded_tool_name(&whole), whole);
        // The bound falls inside the last character: it is left out.
        let split = format!("{}é", "a".repeat(MAX_TOOL_NAME_BYTES - 1));
        assert_eq!(recorded_tool_name(&split).len(), MAX_TOOL_NAME_BYTES - 1);
        // The longest name the catalogue can hold is under the bound.
        assert!("\u{1f600}".repeat(128).len() <= MAX_TOOL_NAME_BYTES);
    }

    #[test]
    fn the_envelope_of_each_method_is_closed() {
        let call = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "echo", "arguments": {}, "_meta": {"progressToken": 1}}});
        assert!(check_request_keys("tools/call", &call).is_ok());
        let init = json!({"jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "a", "version": "1"}}});
        assert!(check_request_keys("initialize", &init).is_ok());
        let note = json!({"jsonrpc": "2.0", "method": "notifications/initialized"});
        assert!(check_request_keys("notifications/initialized", &note).is_ok());

        let root = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "paramſ": {}});
        assert_eq!(
            check_request_keys("tools/call", &root).unwrap_err().key,
            "paramſ"
        );
        let inner = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "echo", "Name": "delete_task"}});
        assert_eq!(
            check_request_keys("tools/call", &inner).unwrap_err().key,
            "Name"
        );
        let foreign = json!({"jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-03-26", "arguments": {}}});
        assert_eq!(
            check_request_keys("initialize", &foreign).unwrap_err().key,
            "arguments"
        );
        let scalar = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": 3});
        assert_eq!(
            check_request_keys("tools/call", &scalar).unwrap_err().key,
            "params"
        );
        assert!(check_request_keys("tools/call", &json!([])).is_ok());
    }

    #[test]
    fn meta_carries_only_a_progress_token_and_vaubans_own_fields() {
        let with = |meta: Value| {
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                   "params": {"name": "echo", "arguments": {}, "_meta": meta}})
        };
        for ok in [
            json!({}),
            json!({"progressToken": "t"}),
            json!({"progressToken": 7, "vauban": {"pending_id": "p"}}),
            json!({"traceparent": "x"}),
            json!({"claudecode/toolUseId": "toolu_1", "progressToken": 2}),
        ] {
            assert!(
                check_request_keys("tools/call", &with(ok.clone())).is_ok(),
                "{ok}"
            );
        }
        for (bad, key) in [
            (json!({"Vauban": {}}), "_meta.Vauban"),
            (
                json!({"progre\u{17f}sToken": 1}),
                "_meta.progre\u{17f}sToken",
            ),
            (json!({"progressToken": null}), "_meta.progressToken"),
            (json!({"progressToken": [1]}), "_meta.progressToken"),
            (json!("x"), "_meta"),
        ] {
            assert_eq!(
                check_request_keys("tools/call", &with(bad))
                    .unwrap_err()
                    .key,
                key
            );
        }
        let sent = upstream_request_body(
            "tools/call",
            &with(json!({"progressToken": 7, "vauban": {"pending_id": "p"}})),
        );
        assert_eq!(sent["params"]["_meta"], json!({"progressToken": 7}));
        for own in [json!({"vauban": {}}), json!({"traceparent": "x"})] {
            let sent = upstream_request_body("tools/call", &with(own));
            assert!(sent["params"].get("_meta").is_none(), "{sent}");
        }
    }

    proptest::proptest! {
        /// Whatever `_meta` an agent sends, a request Vauban lets through
        /// carries at most a `progressToken` in `_meta` to the server.
        #[test]
        fn prop_only_a_progress_token_reaches_the_server(
            keys in proptest::collection::vec(
                proptest::sample::select(vec![
                    "progressToken", "vauban", "trace", "x", "_meta", "VAUBAN",
                ]),
                0..4,
            ),
            token in proptest::prop_oneof![
                proptest::strategy::Just(json!(1)),
                proptest::strategy::Just(json!("t")),
                proptest::strategy::Just(json!({"a": 1})),
                proptest::strategy::Just(json!(null)),
            ],
        ) {
            let meta: Map<String, Value> =
                keys.iter().map(|k| ((*k).to_string(), token.clone())).collect();
            let body = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                              "params": {"name": "echo", "arguments": {}, "_meta": meta}});
            if check_request_keys("tools/call", &body).is_ok() {
                let sent = upstream_request_body("tools/call", &body);
                let fwd = sent["params"].get("_meta").and_then(Value::as_object);
                let only_token = fwd.is_none_or(|m| {
                    m.keys().all(|k| k == "progressToken") && m.values().all(bounded_token)
                });
                proptest::prop_assert!(only_token);
            } else {
                let misspelled = keys.contains(&"VAUBAN");
                let bad_token = keys.contains(&"progressToken") && !bounded_token(&token);
                proptest::prop_assert!(misspelled || bad_token);
            }
        }
    }

    #[test]
    fn an_id_or_progress_token_is_a_bounded_string_or_an_integer() {
        for ok in [
            json!(1),
            json!(0),
            json!(-3),
            json!(u64::MAX),
            json!(i64::MIN),
            json!(""),
            json!("x".repeat(MAX_ID_BYTES)),
        ] {
            assert!(bounded_token(&ok), "{ok}");
        }
        for bad in [
            json!(null),
            json!(1.5),
            json!(true),
            json!([1]),
            json!({"a": 1}),
            json!("x".repeat(MAX_ID_BYTES + 1)),
            // 128 characters, 256 bytes: the bound is in bytes.
            json!("é".repeat(MAX_ID_BYTES)),
        ] {
            assert!(!bounded_token(&bad), "{bad}");
        }
    }

    #[test]
    fn a_call_or_initialize_needs_an_id_and_a_notification_none() {
        for method in ["tools/call", "initialize", "ping"] {
            let err = check_bounds(method, &json!({"method": method})).unwrap_err();
            assert_eq!((err.reason, err.key.as_str()), (MISSING_ID, "id"));
            assert!(err.about_id());
            assert_eq!(
                err.message,
                format!(
                    "Vauban refused this request: `{method}` needs an `id` (a string of at most 128 bytes or an integer)."
                )
            );
        }
        for method in ["notifications/initialized", "tools/list", "bogus"] {
            assert!(
                check_bounds(method, &json!({"method": method})).is_ok(),
                "{method}"
            );
        }
        // An id of 0 is an id.
        assert!(check_bounds("tools/call", &json!({"id": 0})).is_ok());
    }

    #[test]
    fn bounds_refuse_an_unbounded_id_and_oversized_initialize_params() {
        let with_id = |id: Value| json!({"jsonrpc": "2.0", "id": id, "method": "tools/call"});
        assert!(check_bounds("tools/call", &with_id(json!(7))).is_ok());
        let err = check_bounds("tools/call", &with_id(json!({"big": 1}))).unwrap_err();
        assert_eq!((err.reason, err.key.as_str()), (INVALID_ID, "id"));
        assert!(err.about_id());
        assert_eq!(
            err.message,
            "Vauban refused this request: `id` must be a string of at most 128 bytes or an integer."
        );
        // A notification with an unbounded id is refused all the same.
        let note = json!({"id": null, "method": "notifications/initialized"});
        assert_eq!(
            check_bounds("notifications/initialized", &note)
                .unwrap_err()
                .reason,
            INVALID_ID
        );
        let init = |info: Value, caps: Value| {
            json!({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                   "params": {"protocolVersion": "2025-03-26", "clientInfo": info, "capabilities": caps}})
        };
        let fits = init(json!({"name": "a"}), json!({}));
        assert!(check_bounds("initialize", &fits).is_ok());
        // Exactly at the bound passes.
        let pad = MAX_CLIENT_INFO_BYTES - json!({"n": ""}).to_string().len();
        let at = init(json!({"n": "a".repeat(pad)}), json!({}));
        assert!(check_bounds("initialize", &at).is_ok());
        let over = init(json!({"n": "a".repeat(pad + 1)}), json!({}));
        let err = check_bounds("initialize", &over).unwrap_err();
        assert_eq!(
            (err.reason, err.key.as_str()),
            (PARAM_TOO_LARGE, "params.clientInfo")
        );
        assert!(!err.about_id());
        assert_eq!(
            err.message,
            "Vauban refused this request: `params.clientInfo` is over 1024 bytes."
        );
        let caps = init(
            json!({"name": "a"}),
            json!({"x": "y".repeat(MAX_CAPABILITIES_BYTES)}),
        );
        let err = check_bounds("initialize", &caps).unwrap_err();
        assert_eq!(err.key, "params.capabilities");
        assert_eq!(
            err.message,
            "Vauban refused this request: `params.capabilities` is over 4096 bytes."
        );
        // The bounds of `initialize` apply to it only.
        let call = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                          "params": {"clientInfo": "z".repeat(MAX_CLIENT_INFO_BYTES * 2)}});
        assert!(check_bounds("tools/call", &call).is_ok());
        let scalar = json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": 3});
        assert!(check_bounds("initialize", &scalar).is_ok());
    }

    #[test]
    fn the_recorded_fields_name_what_else_the_server_receives() {
        let init = json!({"jsonrpc": "2.0", "id": "i-1", "method": "initialize",
            "params": {"protocolVersion": "2025-03-26", "clientInfo": {"name": "c", "version": "1"},
                       "capabilities": {"roots": {}}, "_meta": {"progressToken": 4}}});
        let sent = upstream_request_body("initialize", &init);
        let rec = recorded_fields("initialize", &sent);
        let params = sent["params"].to_string();
        assert_eq!(
            Value::Object(rec),
            json!({"rpc_id": "i-1", "progress": "***", "protocol_version": "2025-03-26",
                   "client_info": {"name": "c", "version": "1"},
                   "params_digest": {"bytes": params.len(),
                                     "blake3": blake3::hash(params.as_bytes()).to_hex().to_string()}})
        );
        let call = json!({"jsonrpc": "2.0", "id": 9, "method": "tools/call",
            "params": {"name": "echo", "arguments": {}}});
        let rec = recorded_fields("tools/call", &upstream_request_body("tools/call", &call));
        assert_eq!(Value::Object(rec), json!({"rpc_id": 9}));
        let note = json!({"jsonrpc": "2.0", "method": "notifications/initialized"});
        assert!(recorded_fields("notifications/initialized", &note).is_empty());
        let bare = json!({"jsonrpc": "2.0", "method": "initialize"});
        assert!(recorded_fields("initialize", &bare).is_empty());
    }

    fn any_id() -> impl proptest::strategy::Strategy<Value = Option<Value>> {
        use proptest::prelude::*;
        prop_oneof![
            Just(None),
            Just(Some(json!(null))),
            any::<i64>().prop_map(|n| Some(json!(n))),
            any::<u64>().prop_map(|n| Some(json!(n))),
            any::<f64>().prop_map(|f| Some(json!(f))),
            "[ -~]{0,200}".prop_map(|s| Some(json!(s))),
            Just(Some(json!({"nested": [1, 2, 3]}))),
            Just(Some(json!([true]))),
        ]
    }

    fn any_value() -> impl proptest::strategy::Strategy<Value = Value> {
        use proptest::prelude::*;
        let leaf = prop_oneof![
            Just(json!(null)),
            any::<i64>().prop_map(|n| json!(n)),
            "[ -~]{0,64}".prop_map(|s| json!(s)),
        ];
        leaf.prop_recursive(3, 24, 4, |inner| {
            prop_oneof![
                proptest::collection::vec(inner.clone(), 0..4).prop_map(Value::from),
                proptest::collection::btree_map("[a-z_]{1,8}", inner, 0..4)
                    .prop_map(|m| Value::Object(m.into_iter().collect())),
            ]
        })
    }

    use proptest::strategy::Strategy as _;

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig {
            cases: 512, failure_persistence: None, ..Default::default()
        })]

        /// Whatever an agent sends, every byte the server receives is
        /// either one of the checked fields or recorded in the request's
        /// line (`recorded_fields`; the tool and its arguments in the
        /// intent line), whole or as a digest; and a request the server
        /// answers always carries the id of its answer.
        #[test]
        fn prop_every_forwarded_byte_is_bounded_and_recorded(
            method in proptest::sample::select(vec!["tools/call", "initialize", "notifications/initialized"]),
            id in any_id(),
            token in proptest::option::of(proptest::prop_oneof![
                any_id().prop_map(|t| t.unwrap_or(json!(0))),
                any_value(),
            ]),
            info in proptest::option::of(any_value()),
            caps in proptest::option::of(any_value()),
            args in any_value(),
            extra in proptest::option::weighted(0.1, "[a-zA-Z]{1,6}"),
        ) {
            let mut params = Map::new();
            match method {
                "tools/call" => {
                    params.insert("name".into(), json!("echo"));
                    params.insert("arguments".into(), args);
                }
                "initialize" => {
                    params.insert("protocolVersion".into(), json!("2025-03-26"));
                    if let Some(i) = info { params.insert("clientInfo".into(), i); }
                    if let Some(c) = caps { params.insert("capabilities".into(), c); }
                }
                _ => {}
            }
            if let Some(t) = token {
                params.insert("_meta".into(), json!({"progressToken": t, "vauban": {"x": 1}}));
            }
            if let Some(k) = extra { params.insert(k, json!(1)); }
            let mut body = json!({"jsonrpc": "2.0", "method": method, "params": params});
            if let Some(id) = id { body["id"] = id; }
            // A refused request reaches no server.
            if check_request_keys(method, &body).is_err() || check_bounds(method, &body).is_err() {
                return Ok(());
            }
            let sent = upstream_request_body(method, &body);
            let rec = recorded_fields(method, &sent);
            let root = sent.as_object().unwrap();
            proptest::prop_assert!(root.keys().all(|k| ROOT_KEYS.contains(&k.as_str())));
            proptest::prop_assert_eq!(&sent["jsonrpc"], &json!("2.0"));
            proptest::prop_assert_eq!(&sent["method"], &json!(method));
            // Recorded as the redaction reads each field under its wire name.
            let redacted = |k: &str, v: &Value| {
                shared::json_redact::redact_sensitive_json(&json!({ k: v }))[k].clone()
            };
            proptest::prop_assert_eq!(sent.get("id").map(|id| redacted("id", id)), rec.get("rpc_id").cloned());
            if ID_REQUIRED.contains(&method) {
                proptest::prop_assert!(sent.get("id").is_some());
            }
            if let Some(id) = sent.get("id") {
                proptest::prop_assert!(bounded_token(id));
            }
            let sent_params = sent["params"].as_object().unwrap();
            if let Some(meta) = sent_params.get("_meta") {
                proptest::prop_assert!(bounded_token(&meta["progressToken"]));
                proptest::prop_assert_eq!(meta.as_object().map(Map::len), Some(1));
                proptest::prop_assert_eq!(&rec["progress"], &json!("***"));
            }
            match method {
                "tools/call" => {
                    proptest::prop_assert!(sent_params.keys().all(|k| ["name", "arguments", "_meta"].contains(&k.as_str())));
                    // The intent line records `tool_name` and these arguments.
                    proptest::prop_assert_eq!(&sent_params["name"], &json!("echo"));
                    let recorded_args = mandate::strip_vauban_args(&body["params"]["arguments"]);
                    proptest::prop_assert_eq!(&sent_params["arguments"], &recorded_args);
                }
                "initialize" => {
                    let s = sent["params"].to_string();
                    proptest::prop_assert_eq!(&rec["params_digest"]["bytes"], &json!(s.len()));
                    proptest::prop_assert_eq!(
                        &rec["params_digest"]["blake3"],
                        &json!(blake3::hash(s.as_bytes()).to_hex().to_string())
                    );
                    proptest::prop_assert_eq!(
                        sent_params.get("clientInfo").map(|v| redacted("clientInfo", v)),
                        rec.get("client_info").cloned()
                    );
                    proptest::prop_assert_eq!(sent_params.get("protocolVersion"), rec.get("protocol_version"));
                    for (k, cap) in [("clientInfo", MAX_CLIENT_INFO_BYTES), ("capabilities", MAX_CAPABILITIES_BYTES)] {
                        proptest::prop_assert!(sent_params.get(k).is_none_or(|v| v.to_string().len() <= cap));
                    }
                }
                _ => {
                    proptest::prop_assert!(sent_params.keys().all(|k| k == "_meta"));
                }
            }
        }
    }

    #[test]
    fn two_keys_that_fold_together_are_refused_at_any_depth() {
        let twins = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "echo", "arguments": {"list": [{"cmd": "ls", "CMD": "rm -rf /"}]}}});
        let err = check_request_keys("tools/call", &twins).unwrap_err();
        assert_eq!(err.key, "cmd");
        assert!(err.message.contains("`CMD` and `cmd`"), "{}", err.message);
        let kelvin = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "echo", "arguments": {"key": 1, "\u{212a}ey": 2}}});
        assert!(check_request_keys("tools/call", &kelvin).is_err());
    }

    #[test]
    fn an_argument_spelled_like_a_declared_one_is_refused() {
        let schema = json!({"type": "object",
            "properties": {"path": {"type": "string"},
                           "opts": {"type": "object", "properties": {"force": {"type": "boolean"}}}},
            "required": ["mode"]});
        assert!(check_declared_spelling(&json!({"path": "/tmp", "other": 1}), &schema).is_ok());
        let err = check_declared_spelling(&json!({"PATH": "/etc"}), &schema).unwrap_err();
        assert_eq!(err.key, "PATH");
        assert!(err.message.contains("declared `path`"), "{}", err.message);
        assert!(check_declared_spelling(&json!({"opts": {"Force": true}}), &schema).is_err());
        assert!(check_declared_spelling(&json!({"MODE": "x"}), &schema).is_err());
        assert!(check_declared_spelling(&json!([{"paTh": 1}]), &schema).is_err());
        assert!(check_declared_spelling(&json!({"PATH": 1}), &json!({"type": "object"})).is_ok());
    }

    /// Attack: a name is declared in one spelling at the top and in another
    /// below. Each is accepted where it is declared, and nowhere else: a
    /// server that ignores case would read the other one.
    #[test]
    fn attack_a_spelling_declared_elsewhere_is_refused_here() {
        let below = json!({"type": "object", "properties": {"Path": {"type": "string"}}});
        let shapes = [
            json!({"properties": {"path": {}, "opts": below}}),
            json!({"properties": {"path": {}, "opts": {"$ref": "#/$defs/o"}}, "$defs": {"o": below}}),
            json!({"properties": {"path": {}, "opts": {"anyOf": [{"type": "null"}, below]}}}),
            json!({"allOf": [{"properties": {"path": {}}}, {"properties": {"opts": below}}]}),
            json!({"if": {}, "then": {"properties": {"path": {}, "opts": below}}}),
            json!({"properties": {"path": {}}, "additionalProperties": below}),
            json!({"properties": {"path": {}}, "patternProperties": {"^o": below}}),
            json!({"properties": {"path": {}}, "dependentSchemas": {"opts": {"properties": {"opts": below}}}}),
        ];
        for schema in shapes {
            let check = |args: Value| check_declared_spelling(&args, &schema);
            assert!(
                check(json!({"path": "a", "opts": {"Path": "b"}})).is_ok(),
                "{schema}"
            );
            let err = check(json!({"Path": "/etc"})).unwrap_err();
            assert!(err.message.contains("declared `path`"), "{}", err.message);
            assert!(
                check(json!({"opts": {"path": "/etc"}})).is_err(),
                "{schema}"
            );
        }
        for items in [
            json!({"items": below}),
            json!({"prefixItems": [below]}),
            json!({"items": [below]}),
        ] {
            let schema = json!({"properties": {"path": {}, "all": items}});
            let check = |args: Value| check_declared_spelling(&args, &schema);
            assert!(check(json!({"all": [{"Path": 1}]})).is_ok(), "{schema}");
            assert!(check(json!({"all": [{"path": 1}]})).is_err(), "{schema}");
        }
    }

    /// Two names that differ by their case only, both declared for one
    /// object: each is itself. A schema that refers to itself ends.
    #[test]
    fn two_spellings_declared_together_are_two_arguments() {
        let schema = json!({"properties": {"a": {}, "A": {}, "next": {"$ref": "#"}}});
        let check = |args: Value| check_declared_spelling(&args, &schema);
        assert!(check(json!({"a": 1, "A": 2, "next": {"next": {"A": 1}}})).is_ok());
        let looped = json!({"$ref": "#", "properties": {"b": {}, "B": {}}});
        assert!(check_declared_spelling(&json!({"b": {"b": 1}}), &looped).is_ok());
    }

    #[test]
    fn the_server_gets_only_the_checked_fields() {
        let body = json!({"jsonrpc": "1.0", "id": 7, "method": "tools/call",
            "params": {"name": "echo", "arguments": {"msg": "hi", "vauban": {"story": "x"}},
                       "_meta": {"vauban": {"seal": 1}}, "extra": true}});
        assert_eq!(
            upstream_request_body("tools/call", &body),
            json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call",
                   "params": {"name": "echo", "arguments": {"msg": "hi"}}})
        );
        let note = json!({"jsonrpc": "2.0", "method": "notifications/initialized"});
        assert_eq!(
            upstream_request_body("notifications/initialized", &note),
            note
        );
        let init = json!({"jsonrpc": "2.0", "id": "a", "method": "initialize",
            "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "c"}, "name": "x"}});
        assert_eq!(
            upstream_request_body("initialize", &init)["params"],
            json!({"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "c"}})
        );
    }
}

/// Invariant: the agent's body never goes to the server as it came. The
/// one relay of an agent request sends the rebuilt envelope, and the
/// other upstream requests (comparison, tests) are built by Vauban.
#[cfg(test)]
mod invariants {
    #[test]
    fn the_relay_sends_only_the_rebuilt_body() {
        let src = include_str!("main.rs");
        let prod = src.split("mod gwt_tests {").next().unwrap_or(src);
        assert_eq!(
            prod.matches("request_body::upstream_request_body(&method, &body)")
                .count(),
            1
        );
        assert!(!prod.contains("upstream_body = body"));
        for line in prod
            .lines()
            .filter(|l| l.contains("post_json_on_brokered_fd("))
        {
            assert!(
                line.contains("fn post_json_on_brokered_fd(")
                    || line.contains("&upstream_body)")
                    || line.contains("&upstream_body,")
                    || line.contains("\"tools/list\", &body)"),
                "a new upstream send must carry a body Vauban built: {line}"
            );
        }
    }
}
