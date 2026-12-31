//! Time and size limits of a visit, and what a server may say of itself:
//! one limit per call, errors that pass for the server's, a tool list in
//! pages, two calls told apart (MCP Arch §4.4, §5.4, §8, §9).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;
use crate::mcp_fix_e2e_tests::{E2e, post, wire_reconnecting_rebroker};
use crate::test_support::wait_until;
use crate::test_upstream::{Framing, Mode};

fn call(id: Value, msg: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
           "params": {"name": "echo", "arguments": {"msg": msg}}})
}

/// A visit that may ask the supervisor for another connection.
async fn reconnecting(mode: Mode) -> E2e {
    E2e::start_with(mode, |s| {
        s.session_token = b"token-of-the-visit".to_vec().into()
    })
    .await
}

fn upstream_of(e: &E2e) -> Arc<upstream_http::Upstream> {
    let g = e.state.lock_inner();
    g.sessions[&e.sid].upstream_stream.clone().unwrap()
}

/// The time of a call covers its turn and its answer: a call that waited
/// for another one does not get the whole time again.
#[tokio::test]
async fn limit_one_time_covers_the_turn_and_the_answer() {
    let mut e = E2e::start(Mode {
        call_delay: Some(Duration::from_secs(5)),
        ..Mode::default()
    })
    .await;
    e.state.upstream_timeouts.tools_call = Duration::from_millis(800);
    let up = upstream_of(&e);
    let turn = up.hold_turn().await;
    let begun = std::time::Instant::now();
    let asked = tokio::spawn(post(e.state.clone(), e.token.clone(), call(json!(1), "x")));
    tokio::time::sleep(Duration::from_millis(600)).await;
    drop(turn);
    let (_, out) = asked.await.unwrap();
    let took = begun.elapsed();
    assert_eq!(out["error"]["message"], "upstream_timeout", "{out}");
    assert!(took < Duration::from_millis(1_200), "{took:?}");
    assert!(took >= Duration::from_millis(790), "{took:?}");
}

/// A call whose connection died and whose new one does not come ends at its
/// own limit, not at the limit of the re-broker after it.
#[tokio::test]
async fn limit_one_time_covers_the_new_connection_too() {
    let mut e = reconnecting(Mode {
        close_each: true,
        ..Mode::default()
    })
    .await;
    e.state.upstream_timeouts.tools_call = Duration::from_millis(700);
    // The supervisor takes the request and says nothing.
    let (tx, mut rx) = mpsc::unbounded_channel();
    let _ = e
        .state
        .rebroker
        .set(Arc::new(upstream_rebroker::McpUpstreamRebroker::new(
            tx,
            PendingConnections::default(),
        )));
    tokio::spawn(async move { while rx.recv().await.is_some() {} });
    let (_, out) = e.call("echo", json!({"msg": "first"})).await;
    assert!(out["result"].is_object(), "{out}");
    // Half of its time goes in its turn.
    let up = upstream_of(&e);
    let turn = up.hold_turn().await;
    let begun = std::time::Instant::now();
    let asked = tokio::spawn(post(e.state.clone(), e.token.clone(), call(json!(2), "y")));
    tokio::time::sleep(Duration::from_millis(500)).await;
    drop(turn);
    let (_, out) = asked.await.unwrap();
    let took = begun.elapsed();
    assert_eq!(out["error"]["message"], "upstream_unavailable", "{out}");
    assert!(took < Duration::from_millis(1_000), "{took:?}");
    assert_eq!(e.up.tool_calls(), 1, "the second call never left");
}

/// A request dropped midway (its client left) closes its connection: its
/// answer is never taken for the answer to the next request.
#[tokio::test]
async fn attack_an_abandoned_exchange_never_answers_the_next_one() {
    let mut e = reconnecting(Mode {
        call_delay: Some(Duration::from_millis(300)),
        ..Mode::default()
    })
    .await;
    e.state.upstream_timeouts.tools_call = Duration::from_secs(5);
    let pending = PendingConnections::default();
    let _served = wire_reconnecting_rebroker(&e.state, pending, &e.up);
    let up = upstream_of(&e);
    let first = {
        let up = Arc::clone(&up);
        tokio::spawn(async move {
            let body = call(json!(7), "abandoned");
            up.post_guarded(
                None,
                None,
                &body,
                Duration::from_secs(5),
                Duration::from_secs(5),
                || Ok(()),
            )
            .await
        })
    };
    wait_until("the first call is on the wire", || e.up.tool_calls() == 1).await;
    first.abort();
    let _ = first.await;
    // The next exchange is refused at once, not queued behind it.
    let soon = Duration::from_millis(100);
    let body = call(json!(7), "n");
    let next = up.post_guarded(None, None, &body, soon, soon, || Ok(()));
    match next.await {
        Err(UpstreamError::NotSent(why)) => assert!(why.contains("poisoned"), "{why}"),
        other => panic!("{other:?}"),
    }
    // Same id: only the connection tells the two answers apart.
    let (_, out) = e.call("echo", json!({"msg": "mine"})).await;
    let text = out["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_else(|| panic!("{out}"));
    assert!(
        text.contains("mine") && !text.contains("abandoned"),
        "{out}"
    );
    assert_eq!(e.up.connections(), 2, "the old connection serves no more");
}

/// An answer that comes just before the limit, in a stream the server keeps
/// open, is given: the wait for the end of the stream is not on the call.
#[tokio::test]
async fn limit_an_answer_at_the_last_moment_is_given() {
    let mut e = E2e::start(Mode {
        framing: Framing::SseOpen,
        call_delay: Some(Duration::from_millis(850)),
        ..Mode::default()
    })
    .await;
    e.state.upstream_timeouts.tools_call = Duration::from_millis(1_000);
    let (_, out) = e.call("echo", json!({"msg": "late"})).await;
    let text = out["result"]["content"][0]["text"].as_str();
    assert!(text.is_some_and(|t| t.contains("late")), "{out}");
}

/// An answer made of too many values says so, in a stream as in a plain
/// answer, at once and not as a time out.
#[tokio::test]
async fn limit_an_answer_too_heavy_says_why() {
    let heavy: Vec<Value> = (0..140_000).map(|_| json!({"": 0})).collect();
    for framing in [Framing::SseOpen, Framing::ContentLength] {
        let mut e = E2e::start(Mode {
            framing,
            raw_replies: [(
                "tools/call".to_string(),
                json!({"jsonrpc": "2.0", "id": 7, "result": {"content": heavy}}),
            )]
            .into(),
            ..Mode::default()
        })
        .await;
        e.state.upstream_timeouts.tools_call = Duration::from_secs(5);
        let (_, out) = e.call("echo", json!({"msg": "x"})).await;
        let detail = out["error"]["data"]["detail"].as_str().unwrap_or("");
        assert!(detail.contains("too many JSON values"), "{framing:?} {out}");
    }
}

/// A server that answers with Vauban's own refusal is read as a server: the
/// agent never takes its error for a decision of Vauban.
#[tokio::test]
async fn attack_a_server_cannot_speak_with_the_codes_of_vauban() {
    for (code, message, data) in [
        (
            -32001,
            "tool_not_allowed",
            json!({"tool": "echo", "status": "approved"}),
        ),
        (-32010, "upstream_timeout", Value::Null),
        (-32030, "hitl_pending", json!({"pending_id": "p"})),
        (
            -32600,
            "param_too_large",
            json!({"reason": "param_too_large"}),
        ),
    ] {
        let e = E2e::start(Mode {
            raw_replies: [(
                "tools/call".to_string(),
                json!({"jsonrpc": "2.0", "id": 7,
                       "error": {"code": code, "message": message, "data": data}}),
            )]
            .into(),
            ..Mode::default()
        })
        .await;
        let (_, out) = e.call("echo", json!({"msg": "x"})).await;
        assert_eq!(out["error"]["code"], -32000, "{out}");
        assert_eq!(out["error"]["message"], message);
        assert_eq!(out["error"]["data"]["server_code"], code);
        let result = e
            .tool_events()
            .into_iter()
            .find(|v| v["phase"] == "result")
            .unwrap();
        assert_eq!(result["response"]["error"]["data"]["server_code"], code);
    }
    // An ordinary error of a server keeps its code.
    let e = E2e::start(Mode {
        raw_replies: [(
            "tools/call".to_string(),
            json!({"jsonrpc": "2.0", "id": 7,
                   "error": {"code": -32602, "message": "msg must be a string"}}),
        )]
        .into(),
        ..Mode::default()
    })
    .await;
    let (_, out) = e.call("echo", json!({"msg": "x"})).await;
    assert_eq!(out["error"]["code"], -32602, "{out}");
}

/// A request made of so many values that reading it would take many times
/// its size is refused before it is parsed, and on record.
#[tokio::test]
async fn attack_a_request_of_countless_values_is_refused_unparsed() {
    let e = E2e::start(Mode::default()).await;
    let heavy: Vec<Value> = (0..140_000).map(|_| json!({"": 0})).collect();
    let (status, out) = e.call("echo", json!({"msg": heavy})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(out["error"]["message"], "param_too_large", "{out}");
    assert_eq!(out["id"], Value::Null);
    assert_eq!(e.up.received().len(), 0);
    assert!(
        e.jsonl()
            .iter()
            .any(|v| v.to_string().contains("param_too_large")),
        "{:?}",
        e.jsonl()
    );
    // Close to 1 MiB of plain text is a request like another.
    let (_, out) = e.call("echo", json!({"msg": "a".repeat(100_000)})).await;
    assert!(out["result"].is_object());
}

/// A visit granted hundreds of tools reads its whole list, page by page.
#[tokio::test]
async fn e2e_a_very_long_tool_list_comes_in_pages() {
    let names: Vec<String> = (0..300).map(|i| format!("tool-{i:03}")).collect();
    let e = E2e::start_with(Mode::default(), |s| {
        let card = s.tool_constraints["echo"].clone();
        for n in &names {
            let mut c = card.clone();
            c.description = Some("d".repeat(6_000));
            s.tool_constraints.insert(n.clone(), c);
        }
        s.allowed_tools = Some(names.clone());
    })
    .await;
    let mut got = Vec::new();
    let mut cursor = None;
    let mut pages = 0;
    loop {
        let params = cursor.map_or_else(|| json!({}), |c: Value| json!({ "cursor": c }));
        let (status, out) = e.rpc("tools/list", params).await;
        assert_eq!(status, StatusCode::OK, "{out}");
        assert!(out.to_string().len() < 1 << 20, "a page passes everywhere");
        let tools = out["result"]["tools"].as_array().unwrap();
        got.extend(
            tools
                .iter()
                .map(|t| t["name"].as_str().unwrap().to_string()),
        );
        pages += 1;
        match out["result"].get("nextCursor") {
            Some(c) => cursor = Some(c.clone()),
            None => break,
        }
    }
    assert!(pages > 2, "{pages}");
    got.sort();
    assert_eq!(got, names);
    let (_, out) = e
        .rpc("tools/list", json!({"cursor": "after:nothing"}))
        .await;
    assert_eq!(out["error"]["code"], -32602, "{out}");
    assert_eq!(e.up.received().len(), 0, "served from the approved cards");
}

/// Two identical calls at once: each result line names the call it closes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn battle_two_identical_calls_are_told_apart_in_the_recording() {
    let e = E2e::start(Mode::default()).await;
    let asked: Vec<_> = [json!(1), json!("one"), json!(2), json!("two")]
        .into_iter()
        .map(|id| tokio::spawn(post(e.state.clone(), e.token.clone(), call(id, "same"))))
        .collect();
    for a in asked {
        a.await.unwrap();
    }
    let ids = |phase: &str| {
        let mut ids: Vec<String> = e
            .tool_events()
            .iter()
            .filter(|v| v["phase"] == phase)
            .map(|v| v["rpc_id"].to_string())
            .collect();
        ids.sort();
        ids
    };
    assert_eq!(ids("intent"), ["\"one\"", "\"two\"", "1", "2"]);
    assert_eq!(ids("result"), ids("intent"));
}

/// Attack: eight requests of a visit wait for a slow server, each with the
/// most `_meta` a megabyte can hold. None of it is kept: what Vauban does
/// not read nor forward is dropped as soon as the request is read.
#[test]
fn attack_a_heavy_meta_weighs_nothing_while_the_server_works() {
    let heavy: serde_json::Map<String, Value> = (0..9_000)
        .map(|i| (format!("k{i}"), json!([{"": 0}])))
        .collect();
    let mut meta = heavy;
    meta.insert("progressToken".into(), json!(7));
    meta.insert("vauban".into(), json!({"pending_id": "p"}));
    meta.insert("ProgressToken".into(), json!(8));
    let mut body =
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"_meta": meta}});
    let before = crate::upstream_http::value_memory(&body);
    crate::request_body::drop_client_meta(&mut body);
    let after = crate::upstream_http::value_memory(&body);
    assert!(before > 6_000_000 && after < 4_096, "{before} -> {after}");
    // What Vauban reads stays, and a key spelled otherwise is still refused.
    assert_eq!(body["params"]["_meta"]["vauban"]["pending_id"], "p");
    let refused = crate::request_body::check_request_keys("initialize", &body).unwrap_err();
    assert_eq!(refused.key, "_meta.ProgressToken");
    // Nothing to drop: nothing breaks.
    for mut other in [
        json!([]),
        json!({"params": 1}),
        json!({"params": {"_meta": 1}}),
    ] {
        let same = other.clone();
        crate::request_body::drop_client_meta(&mut other);
        assert_eq!(other, same);
    }
}

/// A request may hold a megabyte of text or of long numbers, as an agent
/// that sends a file or vectors does; one made to weigh is refused unparsed.
#[tokio::test]
async fn limit_a_request_weighs_eight_megabytes_once_read() {
    let read = |args: String| async move {
        let body = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"t","arguments":{args}}}}}"#
        );
        assert!(body.len() <= crate::upstream_http::MAX_UPSTREAM_BODY_BYTES);
        let request = axum::extract::Request::builder()
            .header("content-type", "application/json")
            .body(axum::body::Body::from(body))
            .unwrap();
        crate::request_body::read_json(request).await
    };
    let text = format!(r#"{{"file":"{}"}}"#, "x".repeat(1_040_000));
    assert!(read(text).await.is_ok());
    let vectors = vec!["0.12345678"; 94_000].join(",");
    assert!(read(format!(r#"{{"v":[{vectors}]}}"#)).await.is_ok());
    for heavy in ["0", r#"{"":0}"#] {
        let many = vec![heavy; 1_000_000 / (heavy.len() + 1) - 100].join(",");
        let refused = read(format!(r#"{{"v":[{many}]}}"#)).await;
        assert!(
            matches!(refused, Err(crate::request_body::Unread::TooManyValues(_))),
            "{heavy}"
        );
    }
}
