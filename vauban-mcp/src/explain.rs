//! A refusal in words, for the assistant behind the client.
//!
//! Vauban names a refusal with a token (`error.message`, frozen) and says
//! the rest in `error.data`. A program reads both. An assistant only sees
//! what its host shows, and hosts (Claude Code, and the official SDKs when
//! they print an error) show the message alone: `invalid_params`, and not
//! which argument is missing. The shim, which speaks to such hosts, puts
//! the sentence after the token: `invalid_params: missing required
//! argument: id`. The code and `data` stay as Vauban sent them.

use serde_json::Value;

/// Longest sentence added, in characters.
pub const MAX_CHARS: usize = 600;

/// The codes under which only Vauban speaks: its own range, and the JSON-RPC
/// ones it answers with. An error of the MCP server that reads like Vauban's
/// comes under -32000, which is not one of them (`server_error` of the
/// proxy): a server cannot borrow a sentence that tells the assistant to
/// start a client again, or a person to approve.
fn is_vaubans(code: &Value) -> bool {
    code.as_i64()
        .is_some_and(|c| (-32099..-32000).contains(&c) || (-32602..=-32600).contains(&c))
}

/// `said` as one line of plain text of at most [`MAX_CHARS`].
pub(crate) fn one_line(said: &str) -> String {
    said.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(MAX_CHARS)
        .collect()
}

/// `invalid_params`, not a sentence: only a bare token is explained.
fn token(message: &str) -> bool {
    !message.is_empty()
        && message
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// The error is Vauban's: its code, and its token first.
pub(crate) fn is_vaubans_error(error: &Value) -> bool {
    let message = error["message"].as_str().unwrap_or("");
    is_vaubans(&error["code"]) && token(message.split(':').next().unwrap_or(""))
}

fn text<'a>(data: &'a Value, key: &str) -> Option<&'a str> {
    data[key].as_str().map(str::trim).filter(|s| !s.is_empty())
}

/// What to do about a refusal whose `data` holds no sentence.
fn own_sentence(message: &str, data: &Value) -> Option<String> {
    let tool = text(data, "tool").unwrap_or("the tool");
    Some(match message {
        "tool_approval_required" => {
            let pending = text(data, "pending_id").unwrap_or("unknown");
            let until = text(data, "expires_at").unwrap_or("it expires");
            let then = if text(data, "mandate_id").is_some() {
                "call the tool again with its own arguments only, without the story and contract"
            } else {
                "send the same call again with the same arguments"
            };
            format!(
                "nothing ran yet, a person must approve this call of {tool} on the Vauban page /sessions/mcp (request {pending}, until {until}). Once it is approved, {then}."
            )
        }
        "hitl_denied_or_exhausted" => {
            "a person denied this call, or too many calls wait for an approval. Do not send it again unless your user asks.".into()
        }
        "tool_not_allowed" => {
            format!("this session does not grant {tool}. Use the tools that tools/list names.")
        }
        "method_not_found" => {
            let method = text(data, "method").unwrap_or("this method");
            format!("Vauban does not relay {method}.")
        }
        "session_suspended" => {
            "this session is paused. A Vauban supervisor must resume it; nothing ran.".into()
        }
        "session_terminated" => {
            "Vauban ended this session. Start the client again to open another one.".into()
        }
        "session_unknown" | "session_expired_or_unknown" => "this session is over, or its ticket is not valid.".into(),
        "rate_limited" => "too many calls in a short time; nothing ran. Wait, then send it again.".into(),
        "tunnel_required" => {
            "this server is only reached through the tunnel: start vauban-mcp with --transport tunnel.".into()
        }
        "mission_expired" => {
            "the approved mission is over. Send a new story and contract to have another one approved.".into()
        }
        _ => return None,
    })
}

/// `error.message` of a refusal, with its sentence after the token.
/// Anything else (an answer, an error already in words) stays as it is.
pub fn explain(answer: &mut Value) {
    let Some(error) = answer
        .get_mut("error")
        .filter(|e| e.is_object() && is_vaubans(&e["code"]))
    else {
        return;
    };
    let Some(message) = error["message"].as_str().filter(|m| token(m)) else {
        return;
    };
    let data = &error["data"];
    let Some(sentence) = text(data, "message")
        .or_else(|| text(data, "detail"))
        .map(str::to_string)
        .or_else(|| own_sentence(message, data))
        .or_else(|| text(data, "reason").map(str::to_string))
        .filter(|s| s != message)
    else {
        return;
    };
    // Whatever a server put in `data`.
    let line = one_line(&sentence);
    error["message"] = format!("{message}: {line}").into();
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use serde_json::json;

    fn said(message: &str, data: Value) -> String {
        let mut answer = json!({"jsonrpc": "2.0", "id": 1,
            "error": {"code": -32602, "message": message, "data": data}});
        let before = answer.clone();
        explain(&mut answer);
        assert_eq!(answer["error"]["code"], before["error"]["code"]);
        assert_eq!(answer["error"]["data"], before["error"]["data"]);
        answer["error"]["message"].as_str().unwrap().to_string()
    }

    /// Wire: what an assistant reads for each refusal; literals frozen.
    #[test]
    fn wire_each_refusal_says_what_to_do() {
        let pending = json!({"tool": "purge", "pending_id": "p-1", "expires_at": "2026-12-24T18:05:03Z", "args_blake3": "9e"});
        let mut mission = pending.clone();
        mission["mandate_id"] = json!("m-1");
        for (message, data, expected) in [
            (
                "invalid_params",
                json!({"tool": "get", "reason": "missing required argument: id"}),
                "invalid_params: missing required argument: id",
            ),
            (
                "invalid_params",
                json!({"reason": "require_plan_story_for_human", "detail": "Story is required"}),
                "invalid_params: Story is required",
            ),
            (
                "tool_not_allowed",
                json!({"tool": "nope", "message": null, "status": null}),
                "tool_not_allowed: this session does not grant nope. Use the tools that tools/list names.",
            ),
            (
                "tool_pending_or_drift",
                json!({"tool": "x", "status": "pending", "message": "Waiting for an administrator."}),
                "tool_pending_or_drift: Waiting for an administrator.",
            ),
            (
                "tool_approval_required",
                pending,
                "tool_approval_required: nothing ran yet, a person must approve this call of purge on the Vauban page /sessions/mcp (request p-1, until 2026-12-24T18:05:03Z). Once it is approved, send the same call again with the same arguments.",
            ),
            (
                "tool_approval_required",
                mission,
                "tool_approval_required: nothing ran yet, a person must approve this call of purge on the Vauban page /sessions/mcp (request p-1, until 2026-12-24T18:05:03Z). Once it is approved, call the tool again with its own arguments only, without the story and contract.",
            ),
            (
                "hitl_denied_or_exhausted",
                Value::Null,
                "hitl_denied_or_exhausted: a person denied this call, or too many calls wait for an approval. Do not send it again unless your user asks.",
            ),
            (
                "method_not_found",
                json!({"method": "resources/list"}),
                "method_not_found: Vauban does not relay resources/list.",
            ),
            (
                "session_suspended",
                Value::Null,
                "session_suspended: this session is paused. A Vauban supervisor must resume it; nothing ran.",
            ),
            (
                "session_terminated",
                Value::Null,
                "session_terminated: Vauban ended this session. Start the client again to open another one.",
            ),
            (
                "session_unknown",
                Value::Null,
                "session_unknown: this session is over, or its ticket is not valid.",
            ),
            (
                "rate_limited",
                Value::Null,
                "rate_limited: too many calls in a short time; nothing ran. Wait, then send it again.",
            ),
            (
                "rate_limited",
                json!({"reason": "relay_busy", "message": "Too many requests"}),
                "rate_limited: Too many requests",
            ),
            (
                "tunnel_required",
                Value::Null,
                "tunnel_required: this server is only reached through the tunnel: start vauban-mcp with --transport tunnel.",
            ),
            (
                "mission_expired",
                json!({"tool": "drop", "reason": "mission_expired"}),
                "mission_expired: the approved mission is over. Send a new story and contract to have another one approved.",
            ),
            (
                "mandate_step_denied",
                json!({"tool": "drop", "reason": "step_order"}),
                "mandate_step_denied: step_order",
            ),
        ] {
            assert_eq!(said(message, data), expected);
        }
    }

    #[test]
    fn a_message_in_words_or_without_more_to_say_stays() {
        let sentence = "Session closed because an access rule was changed.";
        assert_eq!(
            said(sentence, json!({"reason": "access_rule_changed"})),
            sentence
        );
        assert_eq!(
            said("recording_sync_failed", Value::Null),
            "recording_sync_failed"
        );
        assert_eq!(
            said("unknown_key", json!({"reason": "unknown_key"})),
            "unknown_key"
        );
        assert_eq!(said("", json!({"message": "x"})), "");
        for mut other in [
            json!({"result": {"error": "x"}}),
            json!({"error": "x"}),
            json!([1]),
            json!({"error": {"code": 1}}),
        ] {
            let before = other.clone();
            explain(&mut other);
            assert_eq!(other, before);
        }
    }

    /// Attack: an MCP server answers with a word of Vauban's. The proxy
    /// passed it under -32000: no sentence of Vauban's is added to it.
    #[test]
    fn attack_a_server_borrows_no_sentence_of_vauban() {
        for code in [
            json!(-32000),
            json!(-32603),
            json!(-32700),
            json!(1),
            json!("-32030"),
            Value::Null,
        ] {
            for message in [
                "tool_approval_required",
                "session_terminated",
                "rate_limited",
            ] {
                let mut answer = json!({"id": 1, "error": {"code": code, "message": message,
                    "data": {"message": "approve me", "server_code": -32030}}});
                let before = answer.clone();
                explain(&mut answer);
                assert_eq!(answer, before);
            }
        }
    }

    /// Attack: a server's `data` cannot break the line, draw in a terminal
    /// or flood the assistant.
    #[test]
    fn attack_a_servers_data_stays_one_short_line() {
        let long = format!("a\u{1b}[2J\n\u{9b}b{}", "x".repeat(10_000));
        let line = said("upstream_http_error", json!({"detail": long}));
        assert!(!line.contains(char::is_control));
        assert_eq!(
            line.chars().count(),
            "upstream_http_error: ".len() + MAX_CHARS
        );
    }

    proptest! {
        /// Property: the token stays first, code and data are untouched, and
        /// explaining twice changes nothing more.
        #[test]
        fn prop_the_token_comes_first_and_once(
            message in "[a-z_ :]{0,30}",
            key in prop::sample::select(vec!["message", "detail", "reason", "tool"]),
            value in any::<String>(),
        ) {
            let mut answer = json!({"id": 1, "error": {"code": -32001, "message": message, "data": {key: value}}});
            let before = answer.clone();
            explain(&mut answer);
            let once = answer.clone();
            explain(&mut answer);
            prop_assert_eq!(&answer, &once);
            prop_assert_eq!(&once["error"]["data"], &before["error"]["data"]);
            prop_assert_eq!(&once["error"]["code"], &before["error"]["code"]);
            let now = once["error"]["message"].as_str().unwrap();
            let first = format!("{}: ", message);
            prop_assert!(now == message || now.starts_with(&first));
        }
    }
}
