//! MCP tool and upstream-instructions fingerprints (CIS MCP 4.1.1 / 1.3).
//!
//! vauban-web computes them at discovery and freezes the approved value in
//! the asset catalogue; vauban-proxy-mcp recomputes them on every live
//! `tools/list` / `initialize`. Both sides MUST call this module so the
//! bytes hashed are identical. Changing the algorithm invalidates every
//! approved catalogue on deployed appliances.

use serde_json::Value;

/// Prefix reserved for Vauban keys inside `tool_constraints_json` and the
/// catalogue. Upstream tool names with this prefix are refused.
pub const RESERVED_PREFIX: &str = "__vauban";

/// Reserved `tool_constraints_json` key carrying the approved upstream
/// instructions fingerprint, and the `tool` value of an instructions drift.
pub const INSTRUCTIONS_KEY: &str = "__vauban_upstream_instructions";

/// `tool` of the acknowledgement web sends for an unverifiable server
/// (`McpToolDefinitionDriftAck`, with an empty `live_fp`).
pub const SERVER_UNVERIFIABLE_KEY: &str = "__vauban_server_unverifiable";

/// Told to the agent (`data.message` of `-32001`) and to the visit owner
/// (sidebar notice) when an administrator disapproves a tool.
pub const DISAPPROVED_TOOL_MESSAGE: &str = "This tool was disapproved by an administrator and can no longer be used. Ask an administrator if you need it.";

/// `live_fp` of a drift report for an approved tool the server no longer
/// lists.
pub const ABSENT_LIVE_FP: &str = "absent";

/// `live_fp` of a drift report for an approved tool whose card is unchanged
/// but whose name the server now gives to another tool too.
pub const DUPLICATE_LIVE_FP: &str = "duplicate";

/// Key the proxy adds to a reported definition when the server gives the
/// tool's name (case ignored) to several tools: the other names.
pub const SAME_NAME_KEY: &str = "__vauban_same_name";

/// Text shown to the agent (`-32002` `data.message`) and to the session
/// owner (web sidebar) when an approved tool is quarantined after an
/// upstream definition change.
pub const QUARANTINED_TOOL_MESSAGE: &str = "This tool is temporarily unavailable: its definition changed on the upstream server since it was approved. An administrator must review and re-approve it.";

/// BLAKE3 hex over `name \0 description \0 serde_json(inputSchema)`.
///
/// `serde_json` is built without `preserve_order` in every Vauban crate, so
/// object keys serialize sorted and the schema bytes are canonical.
pub fn schema_fingerprint(name: &str, description: &str, input_schema: Option<&Value>) -> String {
    let schema_bytes = input_schema
        .map(|v| serde_json::to_vec(v).unwrap_or_default())
        .unwrap_or_default();
    let mut hasher = blake3::Hasher::new();
    hasher.update(name.as_bytes());
    hasher.update(&[0]);
    hasher.update(description.as_bytes());
    hasher.update(&[0]);
    hasher.update(&schema_bytes);
    hasher.finalize().to_hex().to_string()
}

/// BLAKE3 hex of upstream `initialize.result.instructions`, domain-separated
/// from tool fingerprints.
pub fn instructions_fingerprint(text: &str) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(INSTRUCTIONS_KEY.as_bytes());
    hasher.update(&[0]);
    hasher.update(text.as_bytes());
    hasher.finalize().to_hex().to_string()
}

/// The fields of one upstream `tools/list` entry that the fingerprint covers.
#[derive(Debug, Clone, PartialEq)]
pub struct ToolDefinition {
    pub name: String,
    pub description: String,
    pub input_schema: Option<Value>,
}

impl ToolDefinition {
    /// Extract from a raw `tools/list` entry: trimmed non-empty `name`,
    /// `description` (default empty), non-null `inputSchema`.
    pub fn from_tool(tool: &Value) -> Option<Self> {
        let name = tool
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())?;
        Some(Self {
            name: name.to_string(),
            description: tool
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            input_schema: tool.get("inputSchema").cloned().filter(|v| !v.is_null()),
        })
    }

    pub fn fingerprint(&self) -> String {
        schema_fingerprint(&self.name, &self.description, self.input_schema.as_ref())
    }
}

/// Fields of a tool, besides `name`, `description` and `inputSchema`, that
/// an approval covers and Vauban serves once approved. Anything
/// else a server adds (`_meta`, unknown fields) is never served.
pub const EXTRA_FIELDS: [&str; 3] = ["title", "annotations", "outputSchema"];

/// Largest tool definition (the fields above, serialised) Vauban approves
/// and carries to the proxy.
pub const MAX_CARD_BYTES: usize = 16 * 1024;

/// Reserved key of `tool_constraints_json` carrying the server card kept at
/// discovery (`{"name", "version", "capabilities"}`).
pub const SERVER_CARD_KEY: &str = "__vauban_server_card";

/// Reserved key of a `tool_constraints_json` sent in parts
/// (`{"parts": n, "digest": "<blake3 hex>"}`), see `McpSessionCards`.
pub const CONSTRAINTS_PARTS_KEY: &str = "__vauban_constraints_parts";

/// The [`EXTRA_FIELDS`] a tool object carries; `None` when it has none.
pub fn tool_extras(tool: &Value) -> Option<Value> {
    let mut out = serde_json::Map::new();
    for k in EXTRA_FIELDS {
        if let Some(v) = tool.get(k).filter(|v| !v.is_null()) {
            out.insert(k.to_string(), v.clone());
        }
    }
    (!out.is_empty()).then_some(Value::Object(out))
}

/// Fingerprint of a whole approved card: the definition's
/// [`schema_fingerprint`] alone when `extras` is `None` (an approval that
/// saw no extras, or a legacy one), otherwise bound to the extras too.
/// `Some({})` (approved with none) differs from `None`.
pub fn card_fingerprint(schema_fp: &str, extras: Option<&Value>) -> String {
    let text = extras.map(|e| serde_json::to_string(e).unwrap_or_default());
    card_fingerprint_of_text(schema_fp, text.as_deref())
}

/// [`card_fingerprint`] of extras already written as text. A JSONB column
/// rewrites some numbers (`1e18` comes back as an integer): the text of what
/// the server sent keeps the fingerprint it had.
pub fn card_fingerprint_of_text(schema_fp: &str, extras: Option<&str>) -> String {
    let Some(extras) = extras else {
        return schema_fp.to_string();
    };
    let mut hasher = blake3::Hasher::new();
    // The domain string keeps its first spelling on purpose: changing it
    // would change every stored card fingerprint and unapprove every tool.
    hasher.update(b"vauban-mcp-fiche\0");
    hasher.update(schema_fp.as_bytes());
    hasher.update(&[0]);
    hasher.update(extras.as_bytes());
    hasher.finalize().to_hex().to_string()
}

/// The server card an `initialize` result shows: name and version from
/// `serverInfo`, and `capabilities`. Instructions are pinned on their own.
pub fn server_card(initialize_result: &Value) -> Value {
    let info = initialize_result.get("serverInfo");
    serde_json::json!({
        "name": info.and_then(|i| i.get("name")).cloned().unwrap_or(Value::Null),
        "version": info.and_then(|i| i.get("version")).cloned().unwrap_or(Value::Null),
        "capabilities": initialize_result.get("capabilities").cloned().unwrap_or(Value::Null),
    })
}

/// The part of a server card whose change is a signal: name, version and
/// the `tools` capability. Other capabilities may follow the protocol
/// version a client negotiates, so they would signal on every connection.
pub fn server_card_signal_part(card: &Value) -> Value {
    serde_json::json!({
        "name": card.get("name").cloned().unwrap_or(Value::Null),
        "version": card.get("version").cloned().unwrap_or(Value::Null),
        "tools": card.pointer("/capabilities/tools").cloned().unwrap_or(Value::Null),
    })
}

/// Non-empty `instructions` string of an `initialize` result.
pub fn upstream_instructions(initialize_result: &Value) -> Option<&str> {
    initialize_result
        .get("instructions")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn extras_are_the_approved_fields_only() {
        let t = json!({"name": "t", "title": "T", "annotations": {"readOnlyHint": true},
                       "outputSchema": {"type": "object"}, "_meta": {"x": 1}, "icon": "i",
                       "description": "d"});
        assert_eq!(
            tool_extras(&t),
            Some(json!({"title": "T", "annotations": {"readOnlyHint": true},
                        "outputSchema": {"type": "object"}}))
        );
        assert_eq!(tool_extras(&json!({"name": "t", "title": null})), None);
    }

    #[test]
    fn card_fingerprint_binds_extras_and_tells_none_from_empty() {
        let fp = schema_fingerprint("t", "d", None);
        assert_eq!(card_fingerprint(&fp, None), fp);
        let empty = card_fingerprint(&fp, Some(&json!({})));
        assert_ne!(empty, fp);
        let titled = card_fingerprint(&fp, Some(&json!({"title": "T"})));
        assert_ne!(titled, empty);
        assert_eq!(titled, card_fingerprint(&fp, Some(&json!({"title": "T"}))));
        assert_eq!(titled, {
            let mut h = blake3::Hasher::new();
            h.update(b"vauban-mcp-fiche\0");
            h.update(fp.as_bytes());
            h.update(b"\0{\"title\":\"T\"}");
            h.finalize().to_hex().to_string()
        });
    }

    #[test]
    fn server_card_reads_name_version_and_capabilities() {
        let init = json!({"serverInfo": {"name": "ops", "version": "1"},
                          "capabilities": {"tools": {"listChanged": true}}, "instructions": "x"});
        assert_eq!(
            server_card(&init),
            json!({"name": "ops", "version": "1", "capabilities": {"tools": {"listChanged": true}}})
        );
        assert_eq!(
            server_card(&json!({})),
            json!({"name": null, "version": null, "capabilities": null})
        );
    }

    #[test]
    fn schema_fingerprint_is_stable_and_field_sensitive() {
        let a = schema_fingerprint("echo", "E", Some(&json!({"type": "object"})));
        assert_eq!(
            a,
            schema_fingerprint("echo", "E", Some(&json!({"type": "object"})))
        );
        assert_ne!(
            a,
            schema_fingerprint("echo", "E2", Some(&json!({"type": "object"})))
        );
        assert_ne!(a, schema_fingerprint("echo", "E", None));
        assert_ne!(
            a,
            schema_fingerprint("echo2", "E", Some(&json!({"type": "object"})))
        );
    }

    #[test]
    fn schema_fingerprint_is_frozen() {
        // Approved catalogues on deployed appliances hold this value.
        assert_eq!(
            schema_fingerprint("echo", "E", Some(&json!({"type": "object"}))),
            {
                let mut h = blake3::Hasher::new();
                h.update(b"echo\0E\0{\"type\":\"object\"}");
                h.finalize().to_hex().to_string()
            }
        );
    }

    #[test]
    fn schema_key_order_does_not_matter() {
        let a: Value =
            serde_json::from_str(r#"{"type":"object","properties":{"b":{},"a":{}}}"#).unwrap();
        let b: Value =
            serde_json::from_str(r#"{"properties":{"a":{},"b":{}},"type":"object"}"#).unwrap();
        assert_eq!(
            schema_fingerprint("t", "", Some(&a)),
            schema_fingerprint("t", "", Some(&b))
        );
    }

    #[test]
    fn definition_from_tool_entry() {
        let d = ToolDefinition::from_tool(&json!({
            "name": "  echo ", "description": "E", "inputSchema": {"type": "object"}
        }))
        .unwrap();
        assert_eq!(d.name, "echo");
        assert_eq!(
            d.fingerprint(),
            schema_fingerprint("echo", "E", Some(&json!({"type": "object"})))
        );
        let bare = ToolDefinition::from_tool(&json!({"name": "x", "inputSchema": null})).unwrap();
        assert_eq!(bare.description, "");
        assert!(bare.input_schema.is_none());
        assert!(ToolDefinition::from_tool(&json!({"name": "  "})).is_none());
        assert!(ToolDefinition::from_tool(&json!({"description": "no name"})).is_none());
    }

    #[test]
    fn instructions_fingerprint_is_domain_separated() {
        let fp = instructions_fingerprint("Use tools carefully.");
        assert_eq!(fp, instructions_fingerprint("Use tools carefully."));
        assert_ne!(fp, instructions_fingerprint("Use tools carefully!"));
        assert_ne!(fp, schema_fingerprint("Use tools carefully.", "", None));
    }

    #[test]
    fn upstream_instructions_reads_non_empty_string() {
        assert_eq!(
            upstream_instructions(&json!({"instructions": "hi"})),
            Some("hi")
        );
        assert_eq!(upstream_instructions(&json!({"instructions": ""})), None);
        assert_eq!(upstream_instructions(&json!({"instructions": 3})), None);
        assert_eq!(upstream_instructions(&json!({})), None);
    }

    #[test]
    fn a_server_card_signals_on_name_version_and_tools_only() {
        let card = |caps: Value, version: &str| {
            server_card(&serde_json::json!({
                "serverInfo": {"name": "ops", "version": version},
                "capabilities": caps
            }))
        };
        let part = |c: &Value| server_card_signal_part(c);
        let base = card(serde_json::json!({"tools": {}}), "1");
        assert_eq!(
            part(&base),
            part(&card(
                serde_json::json!({"tools": {}, "completions": {}}),
                "1"
            ))
        );
        assert_ne!(
            part(&base),
            part(&card(serde_json::json!({"tools": {}}), "2"))
        );
        assert_ne!(
            part(&base),
            part(&card(
                serde_json::json!({"tools": {"listChanged": true}}),
                "1"
            ))
        );
    }
}
