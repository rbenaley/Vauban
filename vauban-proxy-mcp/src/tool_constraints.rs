// Relax strict clippy lints in test code where unwrap/expect/panic are idiomatic.
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::print_stdout,
        clippy::print_stderr
    )
)]

//! Tool argument gates (03 §5 / M10).
//!
//! Every approved tool's arguments are checked against its approved input
//! schema by `shared::json_schema` (verify or refuse, never ignore), plus
//! `forbidden_keys` (case-insensitive, any depth). Failure → the caller
//! answers JSON-RPC `-32602`: `invalid_params`, or `unsupported_schema`
//! when Vauban cannot check the schema at all.

use serde_json::Value;
use shared::json_schema::{Compiled, compile};
use shared::mcp_tool_fingerprint::{INSTRUCTIONS_KEY, RESERVED_PREFIX};
use std::collections::HashMap;
use std::sync::{Arc, OnceLock};

const MAX_DEPTH: usize = 6;

/// The approved schema, read once at open.
#[derive(Debug, Clone, Default)]
pub enum SchemaCheck {
    /// No schema sent: no rule on the arguments.
    #[default]
    None,
    Checked(Arc<Compiled>),
    /// Vauban cannot check it: every call is refused.
    Unverifiable(String),
}

impl SchemaCheck {
    pub fn of(schema: &Value) -> Self {
        if schema.is_null() || schema.as_object().is_some_and(|o| o.is_empty()) {
            return SchemaCheck::None;
        }
        match compile(schema) {
            Ok(c) => SchemaCheck::Checked(Arc::new(c)),
            Err(e) => SchemaCheck::Unverifiable(e.0),
        }
    }
}

/// Why a call's arguments are refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArgsRefusal {
    /// The arguments break the approved schema or a forbidden key.
    Invalid(String),
    /// Vauban cannot check the approved schema.
    Unsupported(String),
}

impl ArgsRefusal {
    /// `data.reason` the agent reads.
    pub fn wire_reason(&self) -> &'static str {
        match self {
            ArgsRefusal::Invalid(_) => "invalid_params",
            ArgsRefusal::Unsupported(_) => "unsupported_schema",
        }
    }

    pub fn detail(&self) -> &str {
        match self {
            ArgsRefusal::Invalid(d) | ArgsRefusal::Unsupported(d) => d,
        }
    }
}

/// `input_schema`, compiled on first use and shared by every copy of the
/// visit's constraints.
#[derive(Debug, Clone, Default)]
pub struct SchemaCache(Arc<OnceLock<SchemaCheck>>);

#[derive(Debug, Clone, Default)]
pub struct ToolConstraint {
    pub input_schema: Value,
    /// Compiled `input_schema`: read it with [`ToolConstraint::schema_check`].
    pub compiled: SchemaCache,
    pub forbidden_keys: Vec<String>,
    /// Catalogue / rule HITL flag (09 §5): `tools/call` needs human approve.
    pub hitl: bool,
    /// Mission Seal: tools/call must carry a Contract (`require_plan`).
    pub require_plan: bool,
    /// TOFU status: `approved` | `pending` | `tombstone` | `disapproved`
    /// (Phase 3.2). Only `approved` tools are in the allow-list.
    pub status: Option<String>,
    /// Frozen BLAKE3 schema fingerprint from catalogue.
    pub schema_fingerprint: Option<String>,
    /// Approved description: with `input_schema` and `extras`, the card
    /// the proxy serves as `tools/list`. `None`: no card sent.
    pub description: Option<String>,
    /// Approved `title` / `annotations` / `outputSchema`; `Some({})` when
    /// the approval saw none, `None` when it predates extras.
    pub extras: Option<Value>,
    /// The approved card's fingerprint as web froze it: `extras` went
    /// through the database, which rewrites some numbers. `None` from a
    /// catalogue that froze none.
    pub card_fingerprint: Option<String>,
}

/// The card of an approved tool as the agent reads it: name, approved
/// description, schema and extras. `None` when no card was sent.
pub fn served_card(name: &str, c: &ToolConstraint) -> Option<Value> {
    if c.status.as_deref() != Some("approved") {
        return None;
    }
    let description = c.description.as_ref()?;
    let mut tool = serde_json::Map::new();
    tool.insert("name".into(), Value::String(name.to_string()));
    tool.insert("description".into(), Value::String(description.clone()));
    if c.input_schema.is_object() {
        tool.insert("inputSchema".into(), c.input_schema.clone());
    }
    if let Some(Value::Object(extras)) = &c.extras {
        for (k, v) in extras {
            if shared::mcp_tool_fingerprint::EXTRA_FIELDS.contains(&k.as_str()) {
                tool.insert(k.clone(), v.clone());
            }
        }
    }
    Some(Value::Object(tool))
}

/// The card fingerprint the approval pinned (definition, plus extras when
/// pinned): what a live comparison must find again.
pub fn approved_card_fp(c: &ToolConstraint) -> Option<String> {
    let fp = c.schema_fingerprint.as_ref()?;
    if c.card_fingerprint.is_some() {
        return c.card_fingerprint.clone();
    }
    Some(shared::mcp_tool_fingerprint::card_fingerprint(
        fp,
        c.extras.as_ref(),
    ))
}

/// The server card kept at discovery, under `SERVER_CARD_KEY`.
pub fn server_card(raw: &str) -> Option<Value> {
    serde_json::from_str::<Value>(raw)
        .ok()?
        .get(shared::mcp_tool_fingerprint::SERVER_CARD_KEY)
        .filter(|v| v.is_object())
        .cloned()
}

impl ToolConstraint {
    /// The approved schema, compiled once.
    pub fn schema_check(&self) -> &SchemaCheck {
        self.compiled
            .0
            .get_or_init(|| SchemaCheck::of(&self.input_schema))
    }
}

/// Parse `tool_constraints_json` from `McpSessionOpen`.
///
/// Accepted per-tool shapes:
/// - plain schema object (`{"type":"object",...}`)
/// - wrapper `{"input_schema":{...},"forbidden_keys":[...],"hitl":true,"require_plan":true,...}`
///
/// Blank input means no constraints. Anything else that is not a JSON
/// object is an error: dropping it would silently remove HITL, plan and
/// schema gates.
pub fn parse_constraints_json(raw: &str) -> Result<HashMap<String, ToolConstraint>, String> {
    if raw.trim().is_empty() {
        return Ok(HashMap::new());
    }
    if let Some((parts, _)) = shared::mcp_constraint_parts::parse_marker(raw) {
        return Err(format!("the {parts} constraint parts did not arrive whole"));
    }
    let map = match serde_json::from_str::<Value>(raw) {
        Ok(Value::Object(map)) => map,
        Ok(_) => return Err("tool_constraints_json is not a JSON object".to_string()),
        Err(e) => return Err(format!("tool_constraints_json is not valid JSON: {e}")),
    };
    let mut out = HashMap::new();
    for (name, val) in map {
        if name.is_empty() || name.starts_with(RESERVED_PREFIX) {
            continue;
        }
        let constraint = match val {
            Value::Object(ref o)
                if o.contains_key("input_schema")
                    || o.contains_key("schema")
                    || o.contains_key("hitl")
                    || o.contains_key("require_plan")
                    || o.contains_key("status")
                    || o.contains_key("schema_fingerprint")
                    || o.contains_key("description") =>
            {
                let schema = o
                    .get("input_schema")
                    .or_else(|| o.get("schema"))
                    .cloned()
                    .unwrap_or(Value::Object(Default::default()));
                let forbidden = o
                    .get("forbidden_keys")
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(Value::as_str)
                            .map(|s| s.to_ascii_lowercase())
                            .collect()
                    })
                    .unwrap_or_default();
                let hitl = o.get("hitl").and_then(Value::as_bool).unwrap_or(false);
                let require_plan = o
                    .get("require_plan")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let status = o.get("status").and_then(Value::as_str).map(str::to_string);
                let schema_fingerprint = o
                    .get("schema_fingerprint")
                    .and_then(Value::as_str)
                    .map(str::to_string);
                let description = o
                    .get("description")
                    .and_then(Value::as_str)
                    .map(str::to_string);
                let extras = o.get("extras").filter(|v| v.is_object()).cloned();
                let card_fingerprint = o
                    .get("card_fingerprint")
                    .and_then(Value::as_str)
                    .map(str::to_string);
                ToolConstraint {
                    compiled: SchemaCache::default(),
                    input_schema: schema,
                    forbidden_keys: forbidden,
                    // require_plan implies HITL (Approve Contract).
                    hitl: hitl || require_plan,
                    require_plan,
                    status,
                    schema_fingerprint,
                    description,
                    extras,
                    card_fingerprint,
                }
            }
            other => ToolConstraint {
                compiled: SchemaCache::default(),
                input_schema: other,
                forbidden_keys: Vec::new(),
                hitl: false,
                require_plan: false,
                status: None,
                schema_fingerprint: None,
                description: None,
                extras: None,
                card_fingerprint: None,
            },
        };
        out.insert(name, constraint);
    }
    Ok(out)
}

/// Approved upstream-instructions fingerprint carried under the reserved
/// `INSTRUCTIONS_KEY` of `tool_constraints_json` (`{"fingerprint": "…"}`).
pub fn approved_instructions_fp(raw: &str) -> Option<String> {
    serde_json::from_str::<Value>(raw)
        .ok()?
        .get(INSTRUCTIONS_KEY)?
        .get("fingerprint")?
        .as_str()
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// Text of the approved upstream instructions, carried next to their
/// fingerprint under `INSTRUCTIONS_KEY` (`{"text": "…"}`).
pub fn approved_instructions_text(raw: &str) -> Option<String> {
    serde_json::from_str::<Value>(raw)
        .ok()?
        .get(INSTRUCTIONS_KEY)?
        .get("text")?
        .as_str()
        .map(str::to_string)
}

/// Mid-session tighten: merge incoming constraints into the live map.
///
/// - Unknown tools in `incoming` are inserted.
/// - `hitl` / `require_plan` may only go **false → true** (never clear mid-flight).
/// - `forbidden_keys` are unioned; schema/status/fingerprint take incoming when set.
/// - Empty `incoming` is a no-op (callers send `"{}"` when only shrinking tools).
pub fn merge_constraints_tighten(
    current: &mut HashMap<String, ToolConstraint>,
    incoming: HashMap<String, ToolConstraint>,
) {
    for (name, new_c) in incoming {
        match current.get_mut(&name) {
            Some(cur) => {
                cur.hitl = cur.hitl || new_c.hitl;
                cur.require_plan = cur.require_plan || new_c.require_plan;
                if cur.require_plan {
                    cur.hitl = true;
                }
                for k in new_c.forbidden_keys {
                    if !cur.forbidden_keys.iter().any(|e| e == &k) {
                        cur.forbidden_keys.push(k);
                    }
                }
                if !new_c.input_schema.is_null() {
                    cur.input_schema = new_c.input_schema;
                    cur.compiled = SchemaCache::default();
                }
                if new_c.status.is_some() {
                    cur.status = new_c.status;
                }
                let new_fp = new_c.schema_fingerprint.is_some()
                    && new_c.schema_fingerprint != cur.schema_fingerprint;
                if new_c.description.is_some() {
                    // A full card: it replaces the served one as a whole.
                    cur.description = new_c.description;
                    cur.extras = new_c.extras;
                    cur.card_fingerprint = new_c.card_fingerprint;
                } else if new_fp {
                    // A new approval without its card: never serve the old
                    // card under the new fingerprint; the tool leaves the
                    // agent's list until a visit carries the new card.
                    cur.description = None;
                    cur.extras = None;
                    cur.card_fingerprint = None;
                }
                if new_c.schema_fingerprint.is_some() {
                    cur.schema_fingerprint = new_c.schema_fingerprint;
                }
            }
            None => {
                current.insert(name, new_c);
            }
        }
    }
}

/// Validate `arguments` for a tool that has a constraint entry.
/// Absent arguments read as `{}` (MCP: `arguments` is optional).
pub fn validate_tool_args(
    constraint: &ToolConstraint,
    args: Option<&Value>,
) -> Result<(), ArgsRefusal> {
    let schema = constraint.schema_check();
    if let SchemaCheck::Unverifiable(why) = schema {
        return Err(ArgsRefusal::Unsupported(format!(
            "Vauban cannot check this tool's input schema: {why}"
        )));
    }
    let empty = Value::Object(Default::default());
    let args = args.unwrap_or(&empty);
    check_forbidden(args, &constraint.forbidden_keys, 0).map_err(ArgsRefusal::Invalid)?;
    match schema {
        SchemaCheck::Checked(c) => c.validate(args).map_err(|e| ArgsRefusal::Invalid(e.0)),
        _ => Ok(()),
    }
}

fn check_forbidden(value: &Value, forbidden: &[String], depth: usize) -> Result<(), String> {
    if forbidden.is_empty() {
        return Ok(());
    }
    if depth > MAX_DEPTH {
        return Err("arguments exceed max nesting depth".into());
    }
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                // Compared as a case-blind server reads keys (`ſ` as `s`,
                // the Kelvin sign as `k`), not only ASCII case: otherwise
                // `ſkip_checks` passes a forbidden `skip_checks`.
                let folded = crate::request_body::fold_key(k);
                if forbidden
                    .iter()
                    .any(|f| crate::request_body::fold_key(f) == folded)
                {
                    return Err(format!("forbidden argument key: {k}"));
                }
                check_forbidden(v, forbidden, depth + 1)?;
            }
            Ok(())
        }
        Value::Array(items) => {
            for item in items {
                check_forbidden(item, forbidden, depth + 1)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// The pin web froze is the one compared: the extras next to it went
    /// through the database. A new card brings its own, and a card that is
    /// gone takes its pin with it.
    #[test]
    fn the_frozen_pin_of_a_card_is_the_one_compared() {
        let of = |raw: &str| parse_constraints_json(raw).unwrap();
        let pin = |m: &HashMap<String, ToolConstraint>| approved_card_fp(&m["echo"]);
        let mut cur = of(r#"{"echo":{"schema_fingerprint":"a","description":"d",
            "extras":{"title":"T"},"card_fingerprint":"frozen","input_schema":{}}}"#);
        assert_eq!(pin(&cur).as_deref(), Some("frozen"));
        merge_constraints_tighten(
            &mut cur,
            of(
                r#"{"echo":{"schema_fingerprint":"a","description":"d","extras":{"title":"U"},
                "card_fingerprint":"next"}}"#,
            ),
        );
        assert_eq!(pin(&cur).as_deref(), Some("next"));
        merge_constraints_tighten(&mut cur, of(r#"{"echo":{"schema_fingerprint":"b"}}"#));
        assert_eq!(pin(&cur).as_deref(), Some("b"));
        let old = of(r#"{"echo":{"schema_fingerprint":"a","extras":{"title":"T"}}}"#);
        let computed =
            shared::mcp_tool_fingerprint::card_fingerprint("a", Some(&json!({"title": "T"})));
        assert_eq!(pin(&old), Some(computed));
    }

    #[test]
    fn rejects_missing_required() {
        let schema = json!({
            "type": "object",
            "required": ["path"],
            "properties": { "path": { "type": "string" } },
            "additionalProperties": false
        });
        let c = ToolConstraint {
            input_schema: schema,
            ..Default::default()
        };
        assert!(validate_tool_args(&c, Some(&json!({}))).is_err());
        assert!(validate_tool_args(&c, Some(&json!({"path": "/tmp/x"}))).is_ok());
    }

    #[test]
    fn forbidden_keys_are_compared_as_a_case_blind_server_reads_them() {
        let c = ToolConstraint {
            forbidden_keys: vec!["skip_checks".into(), "kind".into()],
            ..Default::default()
        };
        for spelled in ["SKIP_CHECKS", "\u{17f}kip_checks", "\u{212a}ind", "KIND"] {
            let args = json!({ "nested": { spelled: true } });
            let err = check_forbidden(&args, &c.forbidden_keys, 0).unwrap_err();
            assert!(err.contains("forbidden argument key"), "{spelled}: {err}");
        }
        assert!(check_forbidden(&json!({"skip": 1}), &c.forbidden_keys, 0).is_ok());
    }

    #[test]
    fn rejects_forbidden_nested_key() {
        let c = ToolConstraint {
            input_schema: json!({"type": "object"}),
            forbidden_keys: vec!["force".into()],
            ..Default::default()
        };
        assert!(validate_tool_args(&c, Some(&json!({"meta": {"Force": true}}))).is_err());
    }

    #[test]
    fn parse_wrapper_and_plain() {
        let map = parse_constraints_json(
            r#"{"a":{"type":"object"},"b":{"input_schema":{"type":"string"},"forbidden_keys":["x"]}}"#,
        )
        .unwrap();
        assert!(map.contains_key("a"));
        assert_eq!(map["b"].forbidden_keys, vec!["x"]);
    }

    #[test]
    fn blank_constraints_are_empty_and_garbage_is_refused() {
        assert!(parse_constraints_json("").unwrap().is_empty());
        assert!(parse_constraints_json("  ").unwrap().is_empty());
        assert!(parse_constraints_json("{}").unwrap().is_empty());
        assert!(parse_constraints_json("not json").is_err());
        // Constraints that never arrived are not "no constraint".
        let marker = shared::mcp_constraint_parts::marker(3, "d");
        assert!(parse_constraints_json(&marker).is_err());
        assert!(parse_constraints_json("[1,2]").is_err());
        assert!(parse_constraints_json(r#""echo""#).is_err());
    }

    #[test]
    fn reserved_instructions_key_is_not_a_tool() {
        let raw = r#"{"echo":{"status":"approved"},"__vauban_upstream_instructions":{"fingerprint":"abc"}}"#;
        let map = parse_constraints_json(raw).unwrap();
        assert_eq!(map.len(), 1);
        assert!(map.contains_key("echo"));
        assert_eq!(approved_instructions_fp(raw).as_deref(), Some("abc"));
        assert_eq!(approved_instructions_fp(r#"{"echo":{}}"#), None);
        assert_eq!(
            approved_instructions_fp(r#"{"__vauban_upstream_instructions":{"fingerprint":""}}"#),
            None
        );
        assert_eq!(approved_instructions_fp("not json"), None);
        let with_text =
            r#"{"__vauban_upstream_instructions":{"fingerprint":"abc","text":"Use list first."}}"#;
        assert_eq!(
            approved_instructions_text(with_text).as_deref(),
            Some("Use list first.")
        );
        assert_eq!(approved_instructions_text(raw), None, "no text sent");
        assert_eq!(approved_instructions_text(r#"{"echo":{}}"#), None);
        assert_eq!(approved_instructions_text("not json"), None);
    }

    #[test]
    fn merge_constraints_tightens_hitl_only() {
        let mut cur =
            parse_constraints_json(r#"{"echo":{"hitl":false,"input_schema":{}}}"#).unwrap();
        let incoming =
            parse_constraints_json(r#"{"echo":{"hitl":true,"input_schema":{}}}"#).unwrap();
        merge_constraints_tighten(&mut cur, incoming);
        assert!(cur["echo"].hitl, "HITL must enable mid-session");

        let clear_attempt =
            parse_constraints_json(r#"{"echo":{"hitl":false,"input_schema":{}}}"#).unwrap();
        merge_constraints_tighten(&mut cur, clear_attempt);
        assert!(
            cur["echo"].hitl,
            "HITL must not clear mid-session (tighten-only)"
        );
    }

    /// A tool the live map did not hold yet arrives with its constraint:
    /// from then on its calls are checked against it, the other tools
    /// keep theirs.
    #[test]
    fn a_tighten_adds_the_constraint_of_a_new_tool() {
        let mut cur =
            parse_constraints_json(r#"{"echo":{"hitl":true,"input_schema":{}}}"#).unwrap();
        let incoming = parse_constraints_json(
            r#"{"rm":{"hitl":true,"forbidden_keys":["force"],"input_schema":{"type":"object"}}}"#,
        )
        .unwrap();
        merge_constraints_tighten(&mut cur, incoming);
        assert!(cur["echo"].hitl, "the tool already held is untouched");
        assert!(cur["rm"].hitl, "the new tool needs approval");
        let err = validate_tool_args(&cur["rm"], Some(&json!({"path": "/x", "force": true})))
            .unwrap_err();
        assert!(
            matches!(&err, ArgsRefusal::Invalid(m) if m.contains("forbidden argument key: force")),
            "{err:?}"
        );
        assert!(validate_tool_args(&cur["rm"], Some(&json!({"path": "/x"}))).is_ok());
    }

    /// A forbidden key is found inside an array of objects too; an array
    /// that holds none passes.
    #[test]
    fn forbidden_keys_are_found_inside_arrays() {
        let c = ToolConstraint {
            input_schema: json!({"type": "object"}),
            forbidden_keys: vec!["force".into()],
            ..Default::default()
        };
        let hidden = json!({"ops": [{"path": "/a"}, {"path": "/b", "force": true}]});
        let err = validate_tool_args(&c, Some(&hidden)).unwrap_err();
        assert!(
            matches!(&err, ArgsRefusal::Invalid(m) if m.contains("forbidden argument key: force")),
            "{err:?}"
        );
        let clean = json!({"ops": [{"path": "/a"}, ["x", 1], {"path": "/b"}]});
        assert!(validate_tool_args(&c, Some(&clean)).is_ok());
    }

    #[test]
    fn an_update_never_serves_a_mixed_card() {
        let mut cur = parse_constraints_json(
            r#"{"echo":{"status":"approved","schema_fingerprint":"a","description":"old",
                "extras":{"title":"Old"},"input_schema":{}}}"#,
        )
        .unwrap();
        let same = parse_constraints_json(r#"{"echo":{"schema_fingerprint":"a"}}"#).unwrap();
        merge_constraints_tighten(&mut cur, same);
        assert_eq!(
            cur["echo"].description.as_deref(),
            Some("old"),
            "same approval keeps its card"
        );

        let full = parse_constraints_json(
            r#"{"echo":{"schema_fingerprint":"b","description":"new","extras":{"title":"New"}}}"#,
        )
        .unwrap();
        merge_constraints_tighten(&mut cur, full);
        assert_eq!(cur["echo"].description.as_deref(), Some("new"));
        assert_eq!(cur["echo"].extras, Some(json!({"title": "New"})));
        assert!(served_card("echo", &cur["echo"]).is_some());

        let bare = parse_constraints_json(r#"{"echo":{"schema_fingerprint":"c"}}"#).unwrap();
        merge_constraints_tighten(&mut cur, bare);
        assert_eq!(cur["echo"].schema_fingerprint.as_deref(), Some("c"));
        assert!(cur["echo"].description.is_none() && cur["echo"].extras.is_none());
        assert!(
            served_card("echo", &cur["echo"]).is_none(),
            "no card is served under a fingerprint it was not approved with"
        );
    }

    #[test]
    fn every_keyword_is_checked_or_the_tool_is_refused() {
        let map = parse_constraints_json(
            r#"{"ok":{"input_schema":{"type":"object","properties":{"n":{"type":"integer","maximum":3}}}},
                "odd":{"input_schema":{"type":"object","unevaluatedProperties":false}},
                "none":{"status":"approved"}}"#,
        )
        .unwrap();
        assert!(validate_tool_args(&map["ok"], Some(&json!({"n": 3}))).is_ok());
        assert!(
            validate_tool_args(&map["ok"], None).is_ok(),
            "absent arguments read as {{}}"
        );
        let e = validate_tool_args(&map["ok"], Some(&json!({"n": 4}))).unwrap_err();
        assert_eq!(
            e,
            ArgsRefusal::Invalid("number is above maximum (at /n)".into())
        );
        assert_eq!(e.wire_reason(), "invalid_params");
        let e = validate_tool_args(&map["odd"], Some(&json!({}))).unwrap_err();
        assert_eq!(e.wire_reason(), "unsupported_schema");
        assert_eq!(
            e.detail(),
            "Vauban cannot check this tool's input schema: it uses unevaluatedProperties, which Vauban does not check"
        );
        assert!(validate_tool_args(&map["none"], Some(&json!({"any": 1}))).is_ok());
    }

    #[test]
    fn a_tightened_schema_is_compiled_again() {
        let incoming_again = || {
            parse_constraints_json(r#"{"t":{"input_schema":{"type":"object","nullable":true}}}"#)
                .unwrap()
        };
        let mut cur =
            parse_constraints_json(r#"{"t":{"input_schema":{"type":"object"}}}"#).unwrap();
        assert!(matches!(cur["t"].schema_check(), SchemaCheck::Checked(_)));
        merge_constraints_tighten(&mut cur, incoming_again());
        assert!(matches!(
            cur["t"].schema_check(),
            SchemaCheck::Unverifiable(_)
        ));
    }
}
