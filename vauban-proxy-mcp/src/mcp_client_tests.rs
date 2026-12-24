//! Real clients and real servers: what Claude Code sends, a server that
//! restarts and forgets its sessions, an approval whose call never left
//! (MCP Arch §13.1, §13.4, §13.5).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;
use crate::mcp_fix_e2e_tests::E2e;
use crate::mcp_relay_tests::{approved_classic_call, waiting_call_meets};
use crate::test_upstream::Mode;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn hello() -> Value {
    json!({"protocolVersion": "2025-03-26", "clientInfo": {"name": "t", "version": "1"}})
}

/// (method, `Mcp-Session-Id`) of each request the server received.
fn seen(e: &E2e) -> Vec<(String, Option<String>)> {
    e.up.received()
        .into_iter()
        .map(|r| {
            (
                r.body["method"].as_str().unwrap().to_string(),
                r.headers.get("mcp-session-id").cloned(),
            )
        })
        .collect()
}

fn events(e: &E2e, name: &str) -> usize {
    e.jsonl().iter().filter(|v| v["event"] == name).count()
}

/// The requests Claude Code 2.1.357 writes, as captured on its stdio: its
/// own `_meta` keys made Vauban refuse the tool list and every call.
#[tokio::test]
async fn e2e_the_requests_of_claude_code_are_served() {
    let e = E2e::start(Mode::default()).await;
    // It first asks for a method of a later MCP version, and goes on.
    let probe = json!({"jsonrpc": "2.0", "id": "server-discover-probe-1", "method": "server/discover",
        "params": {"_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28"}}});
    let (_, out) = e.send(probe).await;
    assert_eq!(out["id"], "server-discover-probe-1");
    assert_eq!(out["error"]["code"], -32601, "{out}");
    let frames = [
        json!({"method": "initialize", "params": {"protocolVersion": "2025-11-25",
            "capabilities": {"roots": {"listChanged": true}, "elicitation": {"form": {}, "url": {}}},
            "clientInfo": {"name": "claude-code", "title": "Claude Code", "version": "2.1.357",
                "description": "Anthropic's agentic coding tool",
                "websiteUrl": "https://claude.com/claude-code"}},
            "jsonrpc": "2.0", "id": 0}),
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        json!({"method": "tools/list", "params": {"_meta": {"com.anthropic/tool-search": {}}},
            "jsonrpc": "2.0", "id": 1}),
        json!({"method": "tools/call", "params": {"name": "echo", "arguments": {},
            "_meta": {"claudecode/toolUseId": "toolu_01ARMAGhAMNNskTcs29WhCe5", "progressToken": 2}},
            "jsonrpc": "2.0", "id": 2}),
    ];
    for frame in frames {
        let (status, out) = e.send(frame.clone()).await;
        assert!(status.is_success(), "{frame}: {out}");
        assert!(out.get("error").is_none(), "{frame}: {out}");
        if frame.get("id").is_some() {
            assert_eq!(out["id"], frame["id"]);
        }
    }
    let received = e.up.received();
    let call = received.last().unwrap();
    assert_eq!(call.body["params"]["_meta"], json!({"progressToken": 2}));
    assert!(!call.raw.contains("claudecode"), "{}", call.raw);
}

/// A server that restarted forgot the visit's session: the agent, which
/// said `initialize` once, gets its answer all the same, and the call the
/// server refused with 404 ran once.
#[tokio::test]
async fn e2e_a_restarted_server_gets_the_initialize_again() {
    let e = E2e::start(Mode {
        session_id: Some("one".into()),
        ..Mode::default()
    })
    .await;
    let (_, out) = e.rpc("initialize", hello()).await;
    assert!(out.get("error").is_none(), "{out}");
    e.up.set_mode(|m| m.session_id = Some("two".into()));
    let before = e.up.received().len();
    let (status, out) = e.call("echo", json!({"msg": "after"})).await;
    assert_eq!(status, StatusCode::OK, "{out}");
    assert!(out.get("result").is_some(), "{out}");
    let sid = |s: &str| Some(s.to_string());
    let steps: Vec<_> = seen(&e)[before..]
        .iter()
        .filter(|(m, _)| m != "tools/list")
        .cloned()
        .collect();
    assert_eq!(
        steps,
        [
            ("tools/call".to_string(), sid("one")),
            ("initialize".to_string(), None),
            ("notifications/initialized".to_string(), sid("two")),
            ("tools/call".to_string(), sid("two")),
        ]
    );
    // The same `initialize`, as the server first accepted it.
    let hellos: Vec<Value> =
        e.up.received()
            .into_iter()
            .filter(|r| r.body["method"] == "initialize")
            .map(|r| r.body)
            .collect();
    assert_eq!(hellos[0], hellos[1]);
    assert_eq!(events(&e, "mcp_server_session_renewed"), 1);
    // Later requests go on in the new session.
    let (_, out) = e.call("echo", json!({"msg": "again"})).await;
    assert!(out.get("result").is_some(), "{out}");
    assert_eq!(events(&e, "mcp_server_session_renewed"), 1);
}

/// An `initialize` opens a session, so it names none, and an answer
/// without an id ends the old one.
#[tokio::test]
async fn an_initialize_names_no_session() {
    let e = E2e::start(Mode {
        session_id: Some("one".into()),
        ..Mode::default()
    })
    .await;
    for _ in 0..2 {
        let (_, out) = e.rpc("initialize", hello()).await;
        assert!(out.get("error").is_none(), "{out}");
    }
    e.up.set_mode(|m| m.session_id = None);
    e.rpc("initialize", hello()).await;
    e.call("echo", json!({"msg": "x"})).await;
    for (method, sid) in seen(&e) {
        if method == "initialize" {
            assert_eq!(sid, None);
        }
    }
    let last = seen(&e).into_iter().rfind(|(m, _)| m == "tools/call");
    assert_eq!(last, Some(("tools/call".to_string(), None)));
}

/// A server that comes back in another protocol version is not the one
/// the agent agreed with: nothing is sent to it, and the call may be
/// asked again.
#[tokio::test]
async fn attack_a_server_back_in_another_version_gets_no_call() {
    let e = E2e::start(Mode {
        session_id: Some("one".into()),
        ..Mode::default()
    })
    .await;
    e.rpc("initialize", hello()).await;
    e.up.set_mode(|m| {
        m.session_id = Some("two".into());
        m.raw_replies.insert(
            "initialize".into(),
            json!({"jsonrpc": "2.0", "id": 7, "result": {"protocolVersion": "1999-01-01"}}),
        );
    });
    for _ in 0..2 {
        let (status, out) = e.call("echo", json!({"msg": "x"})).await;
        assert_eq!(status, StatusCode::BAD_GATEWAY);
        assert_eq!(out["error"]["message"], "upstream_unavailable", "{out}");
    }
    // The call that learnt the 404, and none after.
    assert_eq!(e.up.tool_calls(), 1);
}

/// A server on one connection, answering each request in turn.
async fn scripted(answers: Vec<String>) -> (upstream_http::Upstream, Arc<Mutex<Vec<String>>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let got = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&got);
    tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        for answer in answers {
            let mut buf = vec![0u8; 8192];
            let n = s.read(&mut buf).await.unwrap();
            log.lock()
                .unwrap()
                .push(String::from_utf8_lossy(&buf[..n]).into_owned());
            s.write_all(answer.as_bytes()).await.unwrap();
        }
        std::future::pending::<()>().await;
    });
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let up = upstream_http::Upstream::handshake(tcp, "h:1")
        .await
        .unwrap();
    (up, got)
}

fn http(status: &str, sid: &str, body: Value) -> String {
    let body = if body.is_null() {
        String::new()
    } else {
        body.to_string()
    };
    format!(
        "HTTP/1.1 {status}\r\nMcp-Session-Id: {sid}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

fn rpc(id: u64, method: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": method})
}

fn ok(sid: &str, id: u64) -> String {
    http(
        "200 OK",
        sid,
        json!({"jsonrpc": "2.0", "id": id, "result": {"protocolVersion": "v"}}),
    )
}

const LIMIT: Duration = Duration::from_secs(5);

/// The visit ended while the session was being renewed: the call the
/// renewal was for is not sent.
#[tokio::test]
async fn attack_a_visit_cut_during_the_renewal_sends_nothing_more() {
    let gone = http("404 Not Found", "one", Value::Null);
    let (up, got) = scripted(vec![
        ok("one", 1),
        gone,
        ok("two", 1),
        http("202 Accepted", "two", Value::Null),
        ok("two", 2),
    ])
    .await;
    up.post(None, &rpc(1, "initialize"), LIMIT).await.unwrap();
    let asked = AtomicUsize::new(0);
    let live = || match asked.fetch_add(1, Ordering::SeqCst) {
        0 => Ok(()),
        _ => Err(UpstreamError::Cut("terminated")),
    };
    let call = rpc(2, "tools/call");
    let out = up.post_guarded(None, None, &call, LIMIT, LIMIT, live).await;
    assert_eq!(out.unwrap_err(), UpstreamError::Cut("terminated"));
    assert_eq!(got.lock().unwrap().len(), 4);
    assert!(up.take_renewed());
    assert!(!up.take_renewed(), "told once");
}

/// A server that forgets every session at once is asked twice, not for
/// ever; and without an accepted `initialize` there is nothing to repeat.
#[tokio::test]
async fn attack_a_server_that_always_forgets_is_asked_twice() {
    let gone = || http("404 Not Found", "x", Value::Null);
    let (up, got) = scripted(vec![
        ok("one", 1),
        gone(),
        ok("two", 1),
        http("202 Accepted", "two", Value::Null),
        gone(),
    ])
    .await;
    up.post(None, &rpc(1, "initialize"), LIMIT).await.unwrap();
    let out = up.post(None, &rpc(2, "tools/call"), LIMIT).await;
    assert_eq!(out.unwrap_err(), UpstreamError::Http { status: 404 });
    assert_eq!(got.lock().unwrap().len(), 5);

    let (up, got) = scripted(vec![gone()]).await;
    let up = up.with_session_id(Some("one".parse().unwrap()));
    let out = up.post(None, &rpc(2, "tools/call"), LIMIT).await;
    assert_eq!(out.unwrap_err(), UpstreamError::Http { status: 404 });
    assert_eq!(got.lock().unwrap().len(), 1);
}

/// The 404 left the connection unusable: the call was not run, and the
/// session is renewed on the next connection, which carries it.
#[tokio::test]
async fn a_forgotten_session_is_renewed_on_the_next_connection() {
    let event = format!(
        "data: {}\n\n",
        json!({"jsonrpc": "2.0", "id": 2, "error": {}})
    );
    let open = format!(
        "HTTP/1.1 404 Not Found\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{event}\r\n",
        event.len()
    );
    let (up, _) = scripted(vec![ok("one", 1), open]).await;
    up.post(None, &rpc(1, "initialize"), LIMIT).await.unwrap();
    let call = rpc(2, "tools/call");
    let err = up.post(None, &call, LIMIT).await.unwrap_err();
    assert!(err.retry_safe(), "{err}");

    // The next connection is refused the renewal, then given it.
    for (answers, renewed) in [
        (vec![http("500 Oops", "x", Value::Null)], false),
        (
            vec![
                ok("two", 1),
                http("202 Accepted", "two", Value::Null),
                ok("two", 2),
            ],
            true,
        ),
    ] {
        let (next, got) = scripted(answers).await;
        let next = next.with_session(up.mcp_session());
        let out = next.post(None, &call, LIMIT).await;
        assert_eq!(out.is_ok(), renewed, "{out:?}");
        if let Err(e) = out {
            assert!(e.never_sent(), "{e}");
        }
        let first = got.lock().unwrap()[0].to_ascii_lowercase();
        assert!(first.contains("\"initialize\"") && !first.contains("mcp-session-id"));
    }
    // The connection drops between the two: the call was not sent either.
    let (next, _) = scripted(vec![format!("{}junk", ok("two", 1))]).await;
    let next = next.with_session(up.mcp_session());
    let err = next
        .post(None, &call, Duration::from_millis(500))
        .await
        .unwrap_err();
    assert!(!matches!(err, UpstreamError::Http { .. }), "{err}");
}

fn approvals(e: &E2e) -> usize {
    e.state.lock_inner().sessions[&e.sid]
        .hitl_pendings
        .values()
        .filter(|p| p.status == HitlStatus::Approved)
        .count()
}

/// A human approved a call that then could not leave Vauban: the agent's
/// retry runs under the same approval, once.
#[tokio::test]
async fn an_approval_survives_a_call_that_was_not_sent() {
    let args = || json!({"msg": "x"});
    let e = approved_classic_call(Mode::default()).await;
    // No connection at all.
    let stream = e
        .state
        .lock_inner()
        .sessions
        .get_mut(&e.sid)
        .unwrap()
        .upstream_stream
        .take();
    let (_, out) = e.call("echo", args()).await;
    assert_eq!(out["error"]["message"], "upstream_fd_required", "{out}");
    assert_eq!(approvals(&e), 1);
    e.state
        .lock_inner()
        .sessions
        .get_mut(&e.sid)
        .unwrap()
        .upstream_stream = stream;
    // Paused while it waited its turn.
    let out = waiting_call_meets(&e, args(), async |e: &E2e| {
        let mut g = e.state.lock_inner();
        g.sessions.get_mut(&e.sid).unwrap().suspended = true;
    })
    .await;
    assert_eq!(out["error"]["message"], "session_suspended", "{out}");
    assert_eq!(approvals(&e), 1);
    e.state
        .lock_inner()
        .sessions
        .get_mut(&e.sid)
        .unwrap()
        .suspended = false;
    // Sent: spent.
    let (_, out) = e.call("echo", args()).await;
    assert!(out.get("result").is_some(), "{out}");
    assert_eq!((approvals(&e), e.up.tool_calls()), (0, 1));
    let (_, out) = e.call("echo", args()).await;
    assert_eq!(out["error"]["code"], -32030, "{out}");
}

/// A dead connection with no other to replace it: not sent either. A
/// call the server may have run keeps its approval spent.
#[tokio::test]
async fn attack_an_approval_whose_call_may_have_run_is_spent() {
    for (drop_after_call, left) in [(false, 1), (true, 0)] {
        let e = approved_classic_call(Mode {
            drop_after_call,
            ..Mode::default()
        })
        .await;
        if !drop_after_call {
            let up = e.state.lock_inner().sessions[&e.sid]
                .upstream_stream
                .clone()
                .unwrap();
            // An answer that never comes poisons the connection.
            e.up.set_mode(|m| m.list_delay = Some(LIMIT));
            let short = Duration::from_millis(50);
            up.post(None, &rpc(9, "tools/list"), short)
                .await
                .unwrap_err();
        }
        let (status, out) = e.call("echo", json!({"msg": "x"})).await;
        assert_eq!(status, StatusCode::BAD_GATEWAY, "{out}");
        assert_eq!(approvals(&e), left, "{out}");
        assert_eq!(e.up.tool_calls(), u32::from(drop_after_call));
    }
}

/// The intent is written, the audit service refuses its line: the call is
/// not sent, the record says so, and the approval stands.
#[tokio::test]
async fn an_intent_the_audit_refuses_is_closed_as_not_sent() {
    // vauban-audit refuses the events, or its pipe is gone.
    for refuses in [true, false] {
        let mut e = approved_classic_call(Mode::default()).await;
        if refuses {
            e.state.audit.refuse_events();
        } else {
            e.state.audit = McpAudit::with_recording(e.state.audit.recording().clone());
        }
        let (_, out) = e.call("echo", json!({"msg": "x"})).await;
        assert_eq!(out["error"]["message"], "recording_sync_failed", "{out}");
        assert_eq!((approvals(&e), e.up.tool_calls()), (1, 0));
        let lines = e.tool_events();
        let phase = |p: &str| lines.iter().filter(|v| v["phase"] == p).collect::<Vec<_>>();
        assert_eq!(phase("intent").len(), 1);
        let results = phase("result");
        assert_eq!(results.len(), 1, "{lines:?}");
        assert_eq!(results[0]["outcome"], "refused");
        assert_eq!(results[0]["reason_code"], "recording_sync_failed");
    }
}
