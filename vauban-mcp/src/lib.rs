#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

//! Local MCP shim.
//!
//! Speaks newline-delimited JSON-RPC on stdio. Hop 1 and the inner TLS
//! tunnel live in the binary; this library owns the pieces that must be
//! tested without a network: framing, the SPKI pin compare, and the
//! trust-on-first-use store.

pub mod cli;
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

/// One stdio line. Logs never share this stream.
pub fn parse_line(line: &str) -> Result<serde_json::Value, String> {
    let line = line.trim();
    if line.is_empty() {
        return Err("empty".into());
    }
    if line.len() > 1_048_576 {
        return Err("line too large".into());
    }
    serde_json::from_str(line).map_err(|e| e.to_string())
}

/// What the shim writes on stdout for Vauban's answer to `request`: one
/// compact JSON-RPC message, or nothing. The stdio transport carries
/// messages only: an empty answer (a notification's) writes nothing,
/// and an answer that is not JSON never reaches the client; a request
/// with an `id` then gets an error instead of waiting forever.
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
        Ok(v) => Some(v.to_string()),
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
            let _ = parse_line(&raw);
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
        assert!(parse_line("  ").is_err());
    }

    #[test]
    fn json_line_round_trips() {
        let v = parse_line("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}").unwrap();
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
                let v = parse_line(&line).expect("parse");
                assert_eq!(v["id"], i);
            }));
        }
        for join in joins {
            join.join().expect("thread");
        }
    }
}
