#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

//! Local MCP shim.
//!
//! Speaks newline-delimited JSON-RPC on stdio. Hop 1 and the inner TLS
//! tunnel live in the binary; this library owns the pieces that must be
//! tested without a network: framing, the SPKI pin compare, and the
//! trust-on-first-use store.

pub mod cli;
pub mod explain;
pub mod hop;
pub mod inner;
pub mod pin;
pub mod relay;
pub mod session;
pub mod tofu;
pub mod trust;
pub mod visit;

/// `e` and its sources, so a TLS refusal is not hidden behind
/// "error sending request".
pub fn error_chain(e: &dyn std::error::Error) -> String {
    let mut out = e.to_string();
    let mut source = e.source();
    while let Some(s) = source {
        out.push_str(": ");
        out.push_str(&s.to_string());
        source = s.source();
    }
    out
}

/// Longest request Vauban reads, in bytes.
pub const MAX_LINE_BYTES: usize = 1_048_576;

/// One stdio line: the request, or the answer to a line that is none. A
/// bad line is the client's error, told to the client: it ends neither the
/// shim nor the visit. The answer names the request it is for when the
/// line says it (JSON-RPC: `null` when it cannot be read).
pub fn parse_line(line: &[u8]) -> Result<serde_json::Value, String> {
    let refused = |id: &serde_json::Value, code: i64, message: String| {
        let id = Some(id).filter(|id| id.is_string() || id.is_number());
        serde_json::json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
            .to_string()
    };
    let request: serde_json::Value = serde_json::from_slice(line).map_err(|e| {
        refused(
            &serde_json::Value::Null,
            -32700,
            format!("not a JSON message: {e}"),
        )
    })?;
    if line.trim_ascii().len() > MAX_LINE_BYTES {
        let text = "the request is over 1 MiB, the most Vauban relays; it was not sent";
        return Err(refused(&request["id"], -32600, text.to_string()));
    }
    // Vauban answers these without an `id`, which no client can tie to what
    // it asked: said here, before anything is opened or sent.
    let none = &serde_json::Value::Null;
    if request.is_array() {
        let text = "batches are not supported: send one request per line; nothing was sent";
        return Err(refused(none, -32600, text.to_string()));
    }
    if !request.is_object() || request.get("id") == Some(none) && request.get("method").is_some() {
        let text =
            "not a JSON-RPC request (an object, its id a string or a number); it was not sent";
        return Err(refused(none, -32600, text.to_string()));
    }
    Ok(request)
}

/// A JSON-RPC answer: a `result`, or an `error` that is an object.
fn answers(v: &serde_json::Value) -> bool {
    v.get("result").is_some() || v.get("error").is_some_and(serde_json::Value::is_object)
}

/// [`answers`], read from the text.
pub(crate) fn is_answer(text: &str) -> bool {
    serde_json::from_str(text).is_ok_and(|v| answers(&v))
}

/// What the shim writes on stdout for Vauban's answer to `request`: one
/// compact JSON-RPC message, or nothing. The stdio transport carries
/// messages only: an empty answer (a notification's) writes nothing,
/// and an answer that is not JSON-RPC never reaches the client; a request
/// with an `id` then gets an error instead of waiting forever. Vauban
/// refuses some requests before it reads their `id` (a visit that ended, too
/// many at once) and answers `"id": null`: the client ties no request to
/// that and would wait, so the shim, which asked, puts the `id` back.
pub fn stdout_frame(request: &serde_json::Value, response: &str) -> Option<String> {
    let response = response.trim();
    let refused = |message: &str| {
        request.get("id").filter(|id| !id.is_null()).map(|id| {
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {"code": -32603, "message": message},
            })
            .to_string()
        })
    };
    if response.is_empty() {
        return refused("vauban_empty_answer");
    }
    match serde_json::from_str::<serde_json::Value>(response) {
        Ok(mut v) => {
            let id = request.get("id").filter(|id| !id.is_null())?;
            if !answers(&v) {
                return refused("vauban_answer_not_json");
            }
            if v.is_object() && v["id"].is_null() {
                v["id"] = id.clone();
            }
            explain::explain(&mut v);
            Some(v.to_string())
        }
        Err(_) => refused("vauban_answer_not_json"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use serde_json::json;

    #[test]
    fn a_notification_answer_writes_nothing() {
        let note = json!({"jsonrpc": "2.0", "method": "notifications/initialized"});
        assert_eq!(stdout_frame(&note, ""), None);
        assert_eq!(stdout_frame(&note, "  \n"), None);
        assert_eq!(stdout_frame(&note, "<html>"), None);
        let refusal = r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32004}}"#;
        assert_eq!(stdout_frame(&note, refusal), None);
    }

    /// As the leaf answers a visit that ended: the client waited until its
    /// own timeout and never read why.
    #[test]
    fn a_refusal_without_an_id_answers_the_request() {
        let refusal = r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32004,"message":"over"}}"#;
        for id in [json!(7), json!("a")] {
            let req = json!({"jsonrpc": "2.0", "id": id, "method": "tools/call"});
            let out: serde_json::Value =
                serde_json::from_str(&stdout_frame(&req, refusal).unwrap()).unwrap();
            assert_eq!(
                out,
                json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32004, "message": "over"}})
            );
        }
    }

    /// A line of exactly the limit goes on, one byte more does not. The
    /// spaces around it do not count.
    #[test]
    fn limit_a_line_of_one_mebibyte_is_the_longest() {
        let line = |long: usize| {
            let empty = json!({"id": 1, "method": "tools/call", "x": ""}).to_string();
            let fill = "y".repeat(long - empty.len());
            let whole = json!({"id": 1, "method": "tools/call", "x": fill}).to_string();
            assert_eq!(whole.len(), long);
            format!("  {whole}\r\n")
        };
        assert!(parse_line(line(MAX_LINE_BYTES).as_bytes()).is_ok());
        let over = parse_line(line(MAX_LINE_BYTES + 1).as_bytes()).unwrap_err();
        assert!(over.contains("over 1 MiB"));
    }

    /// What the client reads of a line that is no request (frozen).
    #[test]
    fn a_bad_line_is_answered() {
        let said = |line: &[u8]| -> serde_json::Value {
            serde_json::from_str(&parse_line(line).unwrap_err()).unwrap()
        };
        let out = said(b"{not json");
        assert_eq!(out["id"], serde_json::Value::Null);
        assert_eq!(out["error"]["code"], -32700);
        assert!(
            out["error"]["message"]
                .as_str()
                .unwrap()
                .starts_with("not a JSON message: ")
        );
        assert_eq!(said(b"\"\xff\"")["error"]["code"], -32700);
        let big = |id: serde_json::Value| {
            json!({"id": id, "method": "tools/call", "x": "y".repeat(MAX_LINE_BYTES)}).to_string()
        };
        assert_eq!(
            said(big(json!(5)).as_bytes()),
            json!({"jsonrpc": "2.0", "id": 5, "error": {"code": -32600,
                "message": "the request is over 1 MiB, the most Vauban relays; it was not sent"}})
        );
        assert_eq!(said(big(json!({})).as_bytes())["id"], json!(null));
        // Vauban would refuse these without an id, and the client would wait.
        assert_eq!(
            said(br#"[{"jsonrpc":"2.0","id":5,"method":"tools/list"}]"#),
            json!({"jsonrpc": "2.0", "id": null, "error": {"code": -32600,
                "message": "batches are not supported: send one request per line; nothing was sent"}})
        );
        for line in ["5", "\"x\"", "null", r#"{"id":null,"method":"tools/list"}"#] {
            assert_eq!(
                said(line.as_bytes()),
                json!({"jsonrpc": "2.0", "id": null, "error": {"code": -32600,
                    "message": "not a JSON-RPC request (an object, its id a string or a number); it was not sent"}})
            );
        }
        // A notification, and the answer to a request of the server, pass.
        for line in [
            r#"{"method":"notifications/initialized"}"#,
            r#"{"id":null,"error":{}}"#,
        ] {
            assert!(parse_line(line.as_bytes()).is_ok(), "{line}");
        }
    }

    #[test]
    fn an_answer_is_one_compact_line() {
        let req = json!({"jsonrpc": "2.0", "id": 4, "method": "tools/list"});
        let out = stdout_frame(
            &req,
            "{\n  \"jsonrpc\": \"2.0\",\n  \"id\": 4,\n  \"result\": {}\n}\n",
        )
        .unwrap();
        assert!(!out.contains('\n'));
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&out).unwrap()["id"],
            4
        );
    }

    #[test]
    fn a_request_never_waits_on_an_empty_or_broken_answer() {
        let req = json!({"jsonrpc": "2.0", "id": "a", "method": "tools/call"});
        for (answer, message) in [
            ("", "vauban_empty_answer"),
            ("Bad Gateway", "vauban_answer_not_json"),
            (r#"{"message":"Bad gateway"}"#, "vauban_answer_not_json"),
            (r#"{"error":"Bad gateway"}"#, "vauban_answer_not_json"),
            ("[]", "vauban_answer_not_json"),
            ("7", "vauban_answer_not_json"),
        ] {
            let out: serde_json::Value =
                serde_json::from_str(&stdout_frame(&req, answer).unwrap()).unwrap();
            assert_eq!(out["id"], "a");
            assert_eq!(out["error"]["code"], -32603);
            assert_eq!(out["error"]["message"], message);
        }
    }

    proptest! {
        /// Whatever Vauban answers, stdout gets at most one line, and it
        /// is JSON.
        #[test]
        fn stdout_gets_one_json_line_or_nothing(answer in "\\PC{0,80}", id in proptest::option::of(0u32..9)) {
            let mut req = json!({"jsonrpc": "2.0", "method": "tools/list"});
            if let Some(id) = id { req["id"] = json!(id); }
            if let Some(out) = stdout_frame(&req, &answer) {
                prop_assert!(!out.contains('\n'));
                prop_assert!(serde_json::from_str::<serde_json::Value>(&out).is_ok());
            }
        }
    }
    use std::sync::{Arc, Barrier};

    proptest! {
        #[test]
        fn random_lines_do_not_panic(raw in "\\PC{0,80}") {
            if let Err(answer) = parse_line(raw.as_bytes()) {
                prop_assert!(serde_json::from_str::<serde_json::Value>(&answer).is_ok());
            }
        }
    }

    #[test]
    fn error_chain_keeps_the_cause() {
        let inner = std::io::Error::other("invalid peer certificate: UnknownIssuer");
        let outer = std::io::Error::new(std::io::ErrorKind::ConnectionRefused, inner);
        assert!(error_chain(&outer).contains("UnknownIssuer"));
    }

    #[test]
    fn empty_line_is_rejected() {
        assert!(parse_line(b"  ").is_err());
    }

    #[test]
    fn json_line_round_trips() {
        let v = parse_line(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}").unwrap();
        assert_eq!(v["method"], "tools/list");
    }

    #[test]
    fn battle_stdio_lines_keep_ids() {
        let barrier = Arc::new(Barrier::new(32));
        let mut joins = Vec::new();
        for i in 0..32 {
            let barrier = Arc::clone(&barrier);
            joins.push(std::thread::spawn(move || {
                barrier.wait();
                let line = format!("{{\"jsonrpc\":\"2.0\",\"id\":{i},\"method\":\"tools/list\"}}");
                let v = parse_line(line.as_bytes()).expect("parse");
                assert_eq!(v["id"], i);
            }));
        }
        for join in joins {
            join.join().expect("thread");
        }
    }
}
