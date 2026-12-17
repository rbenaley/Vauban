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
//!   own `_meta.vauban` stays here, any other key is refused;
//! - the body the server receives is rebuilt from the checked fields only.

use serde_json::{Map, Value};
use std::collections::{HashMap, HashSet};

use crate::mandate;

/// `data.reason` of the refusal (wire, frozen).
pub const UNKNOWN_KEY: &str = "unknown_key";

const ROOT_KEYS: &[&str] = &["jsonrpc", "id", "method", "params"];

/// The `_meta` keys the server may receive (wire, frozen).
pub const FORWARDED_META_KEYS: &[&str] = &["progressToken"];
/// The `_meta` key Vauban reads itself and never forwards.
const VAUBAN_META_KEY: &str = "vauban";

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

fn refusal(key: &str, message: String) -> KeyRefusal {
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

/// `params._meta`: an object holding `progressToken` (a string or a
/// number) and Vauban's own `vauban`, nothing else.
fn check_meta(meta: &Value) -> Result<(), KeyRefusal> {
    let Value::Object(meta) = meta else {
        return Err(refusal(
            "_meta",
            "Vauban refused this request: `params._meta` must be an object.".to_string(),
        ));
    };
    for (k, v) in meta {
        let readable = match k.as_str() {
            VAUBAN_META_KEY => true,
            "progressToken" => v.is_string() || v.is_number(),
            _ => false,
        };
        if !readable {
            return Err(refusal(
                &format!("_meta.{k}"),
                format!(
                    "Vauban refused this request: `params._meta.{k}` is not passed to the server (only `progressToken`, a string or a number)."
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
    spelled_as_declared(args, &names, &folds)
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
                    return Err(refusal(
                        k,
                        format!(
                            "Vauban refused this call: the argument `{k}` is spelled differently from the declared `{declared}`."
                        ),
                    ));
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
        ] {
            assert!(
                check_request_keys("tools/call", &with(ok.clone())).is_ok(),
                "{ok}"
            );
        }
        for (bad, key) in [
            (json!({"traceparent": "x"}), "_meta.traceparent"),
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
        let sent = upstream_request_body("tools/call", &with(json!({"vauban": {}})));
        assert!(sent["params"].get("_meta").is_none(), "{sent}");
    }

    proptest::proptest! {
        /// Whatever `_meta` an agent sends, a request Vauban lets through
        /// carries at most a `progressToken` in `_meta` to the server.
        #[test]
        fn prop_only_a_progress_token_reaches_the_server(
            keys in proptest::collection::vec(
                proptest::sample::select(vec!["progressToken", "vauban", "trace", "x", "_meta"]),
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
                    m.keys().all(|k| k == "progressToken")
                        && m.values().all(|v| v.is_string() || v.is_number())
                });
                proptest::prop_assert!(only_token);
            } else {
                let unlisted = keys.iter().any(|k| *k != "vauban" && *k != "progressToken");
                let bad_token = !(token.is_string() || token.is_number());
                proptest::prop_assert!(unlisted || bad_token);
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
