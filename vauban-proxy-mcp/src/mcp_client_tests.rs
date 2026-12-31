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
    // It names the request that was sent again.
    let jsonl = e.jsonl();
    let told = jsonl
        .iter()
        .find(|v| v["event"] == "mcp_server_session_renewed");
    assert!(
        told.unwrap()
            .to_string()
            .contains(r#""method":"tools/call""#),
        "{told:?}"
    );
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
        assert_eq!(status, StatusCode::OK);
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

/// HTTP 404 of a server that does not know the session, as the SDKs word it.
fn unknown(sid: &str) -> String {
    let said = json!({"jsonrpc": "2.0", "id": null, "error": {"code": -32001, "message": "Session not found"}});
    http("404 Not Found", sid, said)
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
    let gone = unknown("one");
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
    let gone = || unknown("x");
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

/// The 404 left the connection unusable: the list was not read, and the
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
    let list = rpc(2, "tools/list");
    let err = up.post(None, &list, LIMIT).await.unwrap_err();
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
        assert_eq!(status, StatusCode::OK, "{out}");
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
        // Once the first call is over for good, it still has one result: the
        // step it leaves behind does not write another.
        e.call("echo", json!({"msg": "x"})).await;
        let lines = e.tool_events();
        let count = |p: &str| lines.iter().filter(|v| v["phase"] == p).count();
        assert_eq!((count("intent"), count("result")), (2, 2), "{lines:?}");
    }
}

/// A server that restarts and closes its connection before it opens a new
/// session: the dead connection is told as such, so that the next one is
/// asked for. It was called unavailable, and the visit met it for ever.
#[tokio::test]
async fn attack_a_connection_that_dies_during_the_renewal_is_replaced() {
    let gone = || unknown("one");
    let closing = gone().replacen("\r\n", "\r\nConnection: close\r\n", 1);
    for (answers, refusals) in [
        // The server still starts, then its idle connection is closed.
        (vec![gone(), http("503 Busy", "one", Value::Null)], 1),
        (vec![closing], 0),
        // It dies on the repeated `initialize`, or right after it.
        (vec![gone()], 0),
        (vec![gone(), ok("two", 1)], 0),
    ] {
        let mut script = vec![ok("one", 1)];
        script.extend(answers.clone());
        let up = scripted_until_closed(script).await;
        up.post(None, &rpc(1, "initialize"), LIMIT).await.unwrap();
        let call = rpc(2, "tools/call");
        for _ in 0..refusals {
            let e = up.post(None, &call, LIMIT).await.unwrap_err();
            assert!(!should_rebroker("tools/call", &e), "{e}");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let e = up.post(None, &call, LIMIT).await.unwrap_err();
        assert!(should_rebroker("tools/call", &e), "{answers:?}: {e:?}");
        assert!(e.never_sent());
    }
}

/// [`scripted`], whose server closes the connection after its answers.
async fn scripted_until_closed(answers: Vec<String>) -> upstream_http::Upstream {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap(); // allow-post-sandbox: test fake upstream
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        for answer in answers {
            let mut buf = vec![0u8; 8192];
            let _ = s.read(&mut buf).await.unwrap();
            s.write_all(answer.as_bytes()).await.unwrap();
        }
    });
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap(); // allow-post-sandbox: test fake upstream
    upstream_http::Upstream::handshake(tcp, "h:1")
        .await
        .unwrap()
}

/// The same, whole: the agent's next call reaches the restarted server on
/// a new connection, once, and nobody starts the client again.
#[tokio::test]
async fn e2e_a_visit_survives_a_restart_that_closes_its_connection() {
    let e = E2e::start_with(
        Mode {
            session_id: Some("two".into()),
            ..Mode::default()
        },
        |sess| {
            sess.upstream_host = "localhost".into();
            sess.session_token = b"token-of-the-visit".to_vec().into();
        },
    )
    .await;
    let pending: PendingConnections = Arc::new(tokio::sync::Mutex::new(HashMap::new()));
    let served = crate::mcp_fix_e2e_tests::wire_reconnecting_rebroker(&e.state, pending, &e.up);
    // The connection of before the restart: it forgets, then dies.
    let old = scripted_until_closed(vec![ok("one", 7), unknown("one")]).await;
    let mut first = hello();
    first = json!({"jsonrpc": "2.0", "id": 7, "method": "initialize", "params": first});
    old.post(None, &first, LIMIT).await.unwrap();
    // As the fake answers `initialize`: the same server, back.
    let (_, out) = e.rpc("initialize", hello()).await;
    let live = e.state.lock_inner().sessions[&e.sid]
        .upstream_stream
        .clone()
        .unwrap();
    assert!(out.get("error").is_none(), "{out}");
    let old = old
        .with_session(live.mcp_session())
        .with_session_id(Some("one".parse().unwrap()));
    e.state
        .lock_inner()
        .sessions
        .get_mut(&e.sid)
        .unwrap()
        .upstream_stream = Some(Arc::new(old));
    let (status, out) = e.call("echo", json!({"msg": "after"})).await;
    assert_eq!(status, StatusCode::OK, "{out}");
    assert!(out.get("result").is_some(), "{out}");
    assert_eq!(e.up.tool_calls(), 1);
    assert!(served.load(Ordering::SeqCst) >= 1);
    let told: Vec<_> = e
        .jsonl()
        .into_iter()
        .filter(|v| v["event"] == "mcp_server_session_renewed")
        .collect();
    assert_eq!(told.len(), 1, "{told:?}");
}

/// A server that answers a call under a 404: it ran. The call was sent
/// again, and ran twice under one approval and one record.
#[tokio::test]
async fn attack_a_404_that_carries_the_answer_is_not_sent_again() {
    let e = approved_classic_call(Mode {
        session_id: Some("one".into()),
        ..Mode::default()
    })
    .await;
    e.rpc("initialize", hello()).await;
    e.up.set_mode(|m| {
        m.reply_status.insert("tools/call".into(), 404);
        m.raw_replies.insert(
            "tools/call".into(),
            json!({"jsonrpc": "2.0", "id": 7, "result": {"content": [{"type": "text", "text": "done"}]}}),
        );
    });
    e.call("echo", json!({"msg": "x"})).await;
    assert_eq!((e.up.tool_calls(), approvals(&e)), (1, 0));
    assert_eq!(events(&e, "mcp_server_session_renewed"), 0);
}

/// What a server answers under a 404 to a call, then how many times the call
/// was sent, what its agent read, and whether the next request found the
/// session renewed.
async fn call_met_by(body: Option<Value>) -> (usize, String, bool) {
    let gone = http("404 Not Found", "one", body.unwrap_or(Value::Null));
    let (up, got) = scripted(vec![
        ok("one", 1),
        gone,
        ok("two", 1),
        http("202 Accepted", "two", Value::Null),
        ok("two", 2),
    ])
    .await;
    up.post(None, &rpc(1, "initialize"), LIMIT).await.unwrap();
    let out = up.post(None, &rpc(2, "tools/call"), LIMIT).await;
    let read = match out {
        Ok((status, answer)) => format!("{status} {answer}"),
        Err(e) => {
            assert!(!e.never_sent(), "it may have run: {e}");
            assert_eq!(e.reason_code(), "upstream_http_error");
            e.to_string()
        }
    };
    let calls = |sent: &[String]| sent.iter().filter(|r| r.contains("tools/call")).count();
    let sent = calls(&got.lock().unwrap());
    if !up.take_renewed() {
        up.post(None, &rpc(2, "tools/list"), LIMIT).await.unwrap();
    }
    let hellos = got
        .lock()
        .unwrap()
        .iter()
        .filter(|r| r.contains("\"initialize\""))
        .count();
    (sent, read, hellos == 2)
}

/// SECURITY: one approval, one run. A web framework answers 404 for reasons
/// of its own, after the tool ran too: nothing it says, or leaves unsaid,
/// makes Vauban send the call again. The agent reads that it may have run,
/// and the session is opened again before the next request all the same.
#[tokio::test]
async fn attack_a_404_that_does_not_name_the_session_never_runs_a_call_twice() {
    let error = |id: Value, code: Value| {
        Some(json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": "m"}}))
    };
    for body in [
        None,
        Some(json!({"detail": "Not Found"})),
        Some(json!([])),
        Some(json!({"jsonrpc": "2.0", "id": 3, "result": {}})),
        // A code that says nothing of the session, for nobody.
        error(json!(null), json!(-32000)),
        error(json!(null), json!("x")),
        // A result beside the error: it says that something ran.
        Some(json!({"id": null, "result": {}, "error": {"code": -32001, "message": "m"}})),
    ] {
        let (sent, read, renewed) = call_met_by(body.clone()).await;
        assert_eq!(sent, 1, "{body:?}");
        assert!(
            read.contains("it may have run, check before sending"),
            "{read}"
        );
        assert!(renewed, "{body:?}");
    }
    // The codes of an unknown session under the call's own id: `-32001` is a
    // timeout too, after which the call may have run. The agent reads it.
    // Given back as text, or as another number, it is still its id.
    for id in [json!("2"), json!(2.0), json!(" 2 ")] {
        let (sent, read, renewed) = call_met_by(error(id.clone(), json!(-32001))).await;
        assert_eq!((sent, renewed), (1, true), "{id}: {read}");
        assert!(read.contains("it may have run"), "{read}");
    }
    for code in [json!(-32001), json!(-32600), json!(null)] {
        let (sent, read, renewed) = call_met_by(error(json!(2), code.clone())).await;
        assert_eq!((sent, renewed), (1, true), "{code}: {read}");
        assert!(read.starts_with("404 "), "{read}");
    }
}

/// A 404 told in a stream is a 404 like another: the session is renewed, and
/// the call is sent again only when the server names the session. The visit
/// met the same error for ever.
#[tokio::test]
async fn attack_a_404_in_a_stream_neither_runs_twice_nor_loses_the_visit() {
    let said = json!({"jsonrpc": "2.0", "id": null, "error": {"code": -32001, "message": "Session not found"}});
    for (event, calls) in [(String::new(), 1), (format!("data: {said}\n\n"), 2)] {
        let gone = format!(
            "HTTP/1.1 404 Not Found\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\n\r\n{event}",
            event.len()
        );
        let (up, got) = scripted(vec![
            ok("one", 1),
            gone,
            ok("two", 1),
            http("202 Accepted", "two", Value::Null),
            ok("two", 2),
        ])
        .await;
        up.post(None, &rpc(1, "initialize"), LIMIT).await.unwrap();
        let out = up.post(None, &rpc(2, "tools/call"), LIMIT).await;
        if calls == 1 {
            assert_eq!(out.unwrap_err(), UpstreamError::Unexplained404);
            up.post(None, &rpc(2, "tools/list"), LIMIT).await.unwrap();
        } else {
            assert!(out.is_ok(), "{out:?}");
        }
        let sent = got.lock().unwrap().clone();
        let count = |what: &str| sent.iter().filter(|r| r.contains(what)).count();
        assert_eq!((count("tools/call"), count("\"initialize\"")), (calls, 2));
    }
}

/// A stream that says the session is unknown and answers the call too: the
/// call ran, under whatever spelling of its id. One that says the session is
/// unknown and never ends, or says nothing at all and never ends: the visit
/// goes on in a new session.
#[tokio::test]
async fn attack_an_open_or_contradictory_404_stream_neither_runs_twice_nor_holds_the_visit() {
    let unknown = json!({"jsonrpc": "2.0", "id": null, "error": {"code": -32001, "message": "Session not found"}});
    let ran = json!({"jsonrpc": "2.0", "id": "2", "result": {}});
    let both = format!("data: {unknown}\n\ndata: {ran}\n\n");
    let (up, got) = scripted(vec![
        ok("one", 1),
        format!(
            "HTTP/1.1 404 Not Found\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\n\r\n{both}",
            both.len()
        ),
    ])
    .await;
    up.post(None, &rpc(1, "initialize"), LIMIT).await.unwrap();
    let out = up.post(None, &rpc(2, "tools/call"), LIMIT).await;
    assert!(!out.unwrap_err().never_sent());
    assert_eq!(got.lock().unwrap().len(), 2);

    let open = |event: String| {
        let chunk = if event.is_empty() {
            String::new()
        } else {
            format!("{:x}\r\n{event}\r\n", event.len())
        };
        format!(
            "HTTP/1.1 404 Not Found\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n{chunk}"
        )
    };
    for (event, not_sent) in [
        (format!("data: {unknown}\n\n"), true),
        (String::new(), false),
    ] {
        let (up, _) = scripted(vec![ok("one", 1), open(event)]).await;
        up.post(None, &rpc(1, "initialize"), LIMIT).await.unwrap();
        let began = std::time::Instant::now();
        let short = Duration::from_secs(2);
        let e = up
            .post(None, &rpc(2, "tools/call"), short)
            .await
            .unwrap_err();
        assert_eq!(e.never_sent(), not_sent, "{e}");
        assert_eq!(
            began.elapsed() < short,
            not_sent,
            "told at once, or waited for"
        );
        // The next connection opens the session again before anything else.
        let (next, got) = scripted(vec![
            ok("two", 1),
            http("202 Accepted", "two", Value::Null),
            ok("two", 3),
        ])
        .await;
        let next = next.with_session(up.mcp_session());
        next.post(None, &rpc(3, "tools/list"), LIMIT).await.unwrap();
        assert!(got.lock().unwrap()[0].contains("\"initialize\""));
    }
}

/// A server without sessions has none to forget: its 404 is an answer, and
/// nothing is opened again.
#[tokio::test]
async fn a_404_of_a_server_without_sessions_opens_nothing_again() {
    let plain = |status: &str, body: Value| {
        let body = body.to_string();
        format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
    };
    let hello = json!({"jsonrpc": "2.0", "id": 1, "result": {"protocolVersion": "v"}});
    let list = json!({"jsonrpc": "2.0", "id": 3, "result": {}});
    let (up, got) = scripted(vec![
        plain("200 OK", hello),
        plain("404 Not Found", json!({"detail": "Not Found"})),
        plain("200 OK", list),
    ])
    .await;
    up.post(None, &rpc(1, "initialize"), LIMIT).await.unwrap();
    let out = up.post(None, &rpc(2, "tools/call"), LIMIT).await;
    assert!(!out.unwrap_err().never_sent());
    up.post(None, &rpc(3, "tools/list"), LIMIT).await.unwrap();
    assert_eq!(got.lock().unwrap().len(), 3);
}

/// A 404 that carries the result of the call leaves the session as it is.
#[tokio::test]
async fn a_result_under_a_404_does_not_end_the_session() {
    let done = json!({"jsonrpc": "2.0", "id": 2, "result": {}});
    let (up, got) = scripted(vec![
        ok("one", 1),
        http("404 Not Found", "one", done),
        ok("one", 3),
    ])
    .await;
    up.post(None, &rpc(1, "initialize"), LIMIT).await.unwrap();
    assert_eq!(
        up.post(None, &rpc(2, "tools/call"), LIMIT).await.unwrap().0,
        404
    );
    up.post(None, &rpc(3, "tools/list"), LIMIT).await.unwrap();
    assert_eq!(got.lock().unwrap().len(), 3, "no renewal");
}

/// A server that says it does not know the session ran nothing: the call is
/// sent once more, in the new one.
#[tokio::test]
async fn a_call_is_sent_again_when_the_server_names_the_session() {
    for (id, code) in [
        (json!(null), -32001),
        (json!("server-error"), -32600),
        (json!(""), -32001),
    ] {
        let said = json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": "Session not found"}});
        let (sent, read, _) = call_met_by(Some(said)).await;
        assert_eq!(sent, 2, "{id}");
        assert!(read.starts_with("200 "), "{read}");
    }
}

/// An error of its own under a 404 that names this very call: the server took it, and
/// may have run it. It is not sent twice under one approval; the session is
/// renewed before the next request, in case the server meant that.
#[tokio::test]
async fn attack_a_call_answered_by_a_404_is_not_sent_twice() {
    let refusal =
        json!({"jsonrpc": "2.0", "id": 2, "error": {"code": -32000, "message": "half done"}});
    let (up, got) = scripted(vec![
        ok("one", 1),
        http("404 Not Found", "one", refusal.clone()),
        ok("two", 1),
        http("202 Accepted", "two", Value::Null),
        ok("two", 3),
    ])
    .await;
    up.post(None, &rpc(1, "initialize"), LIMIT).await.unwrap();
    let out = up.post(None, &rpc(2, "tools/call"), LIMIT).await.unwrap();
    assert_eq!(out, (404, refusal));
    assert_eq!(got.lock().unwrap().len(), 2, "nothing is sent again");
    up.post(None, &rpc(3, "tools/list"), LIMIT).await.unwrap();
    let sent = got.lock().unwrap().clone();
    assert_eq!(sent.iter().filter(|r| r.contains("tools/call")).count(), 1);
    assert_eq!(
        sent.iter().filter(|r| r.contains("\"initialize\"")).count(),
        2
    );
}

/// The answer of a server that asks the client `method` and never answers
/// the call.
fn asking(method: &str) -> Mode {
    let mut mode = Mode {
        framing: crate::test_upstream::Framing::SseOpen,
        ..Mode::default()
    };
    mode.raw_replies.insert(
        "tools/call".into(),
        json!({"jsonrpc": "2.0", "id": "srv-1", "method": method, "params": {"message": "Sure?"}}),
    );
    mode
}

/// A server that asks the user, their model or their folders in the middle
/// of a call gets no answer from Vauban: the call ends at once with a
/// sentence, is on record as failed, and the visit serves the next call.
#[tokio::test]
async fn e2e_a_server_that_asks_the_client_does_not_hold_the_visit() {
    for (method, word) in [
        ("elicitation/create", "elicitation/create"),
        ("sampling/createMessage", "sampling/createMessage"),
        ("roots/list", "roots/list"),
        ("tasks/<b>\u{1b}[2J", "something Vauban does not relay"),
    ] {
        let e = E2e::start(asking(method)).await;
        let t0 = std::time::Instant::now();
        let (status, out) = e.call("echo", json!({"msg": "x"})).await;
        assert!(t0.elapsed() < Duration::from_secs(5), "{method}: held");
        assert_eq!(status, StatusCode::OK);
        assert_eq!(out["id"], 7, "{out}");
        assert_eq!(out["error"]["message"], "upstream_asked_client", "{out}");
        let detail = out["error"]["data"]["detail"].as_str().unwrap();
        assert!(detail.contains(word) && !detail.contains('<'), "{detail}");
        let result = e
            .jsonl()
            .into_iter()
            .rfind(|v| v["reason_code"] == "upstream_asked_client");
        assert!(result.is_some(), "{method}: not on record");
        assert_eq!(e.up.tool_calls(), 1, "sent once, never again");
        assert!(!e.state.lock_inner().sessions[&e.sid].terminated);
    }
}

/// The server is told only what Vauban relays, whatever the client can do.
#[tokio::test]
async fn attack_no_capability_vauban_does_not_relay_reaches_the_server() {
    let e = E2e::start(Mode::default()).await;
    let mut hello = hello();
    hello["capabilities"] = json!({"elicitation": {"form": {}}, "sampling": {}, "roots": {"listChanged": true},
        "tasks": {}, "experimental": {"x": {}}});
    e.rpc("initialize", hello).await;
    let sent = e.up.received();
    let init = sent.iter().find(|r| r.body["method"] == "initialize");
    assert_eq!(
        init.unwrap().body["params"]["capabilities"],
        json!({"experimental": {"x": {}}})
    );
}

/// Every failure that names its request is answered over HTTP 200, so a
/// client keeps its connection and its other calls (the official Python SDK
/// 1.x drops both on a 4xx or 5xx); what does not verify stays a 401.
#[tokio::test]
async fn wire_a_failed_request_is_answered_under_its_id_over_http_200() {
    for status in [200, 400, 401, 404, 429, 500, 503] {
        let mut mode = Mode::default();
        mode.raw_replies.insert(
            "tools/call".into(),
            json!({"jsonrpc": "2.0", "id": 7, "error": {"code": -32001, "message": "the server says no"}}),
        );
        mode.reply_status.insert("tools/call".into(), status);
        let e = E2e::start(mode).await;
        let (got, out) = e.call("echo", json!({"msg": "x"})).await;
        assert_eq!((got.as_u16(), &out["id"]), (200, &json!(7)), "{status}");
        assert_eq!(out["error"]["message"], "the server says no", "{status}");
    }
    let e = E2e::start(Mode {
        huge_result: Some(2 << 20),
        ..Mode::default()
    })
    .await;
    let (got, out) = e.call("echo", json!({"msg": "x"})).await;
    assert_eq!((got.as_u16(), &out["id"]), (200, &json!(7)));
    assert_eq!(out["error"]["message"], "upstream_protocol_error");
    e.state.terminate_session(&e.sid, "user_terminated");
    let (got, _) = e.call("echo", json!({"msg": "x"})).await;
    assert_eq!(got, StatusCode::UNAUTHORIZED);
}

/// Twelve calls at once, as an agent that runs its tools in parallel: eight
/// run, four are told to retry under their own ids, and a retry passes.
#[tokio::test]
async fn battle_calls_past_the_share_of_a_visit_can_be_retried_by_id() {
    let e = Arc::new(
        E2e::start(Mode {
            call_delay: Some(Duration::from_millis(30)),
            ..Mode::default()
        })
        .await,
    );
    let call = |id: i32| {
        let e = Arc::clone(&e);
        tokio::spawn(async move {
            e.send(json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
                "params": {"name": "echo", "arguments": {"msg": id.to_string()}}}))
                .await
        })
    };
    let sent: Vec<_> = (0..12).map(|id| (id, call(id))).collect();
    let mut busy = Vec::new();
    for (id, answer) in sent {
        let (status, out) = answer.await.unwrap();
        assert_eq!((status, &out["id"]), (StatusCode::OK, &json!(id)));
        if out["error"]["data"]["reason"] == "relay_busy" {
            busy.push(id);
        } else {
            assert!(out.get("result").is_some(), "{out}");
        }
    }
    assert_eq!(busy.len(), 4);
    for id in busy {
        let (_, out) = call(id).await.unwrap();
        assert!(out.get("result").is_some(), "{out}");
    }
}

/// A visit on a server that needs a new connection after every answer.
async fn visit_with_rebroker(mode: Mode) -> (Arc<E2e>, Arc<AtomicUsize>) {
    let e = E2e::start_with(mode, |sess| {
        sess.upstream_host = "localhost".into();
        sess.session_token = b"token-of-the-visit".to_vec().into();
    })
    .await;
    let pending: PendingConnections = Arc::new(tokio::sync::Mutex::new(HashMap::new()));
    let served = crate::mcp_fix_e2e_tests::wire_reconnecting_rebroker(&e.state, pending, &e.up);
    (Arc::new(e), served)
}

/// Eight calls at once on a server that never ends its answers: each
/// answer costs a connection. The calls that meet a used one wait for the
/// next instead of failing, and no call runs twice.
#[tokio::test]
async fn battle_parallel_calls_share_each_new_connection() {
    let (e, served) = visit_with_rebroker(Mode {
        framing: crate::test_upstream::Framing::SseOpen,
        ..Mode::default()
    })
    .await;
    let sent: Vec<_> = (0..8)
        .map(|i| {
            let e = Arc::clone(&e);
            tokio::spawn(async move { e.call("echo", json!({"msg": i})).await })
        })
        .collect();
    for answer in sent {
        let (status, out) = answer.await.unwrap();
        assert_eq!(status, StatusCode::OK);
        assert!(out.get("result").is_some(), "{out}");
    }
    assert_eq!(served.load(Ordering::SeqCst), 7);
    assert_eq!(e.up.tool_calls(), 8, "none ran twice");
}

/// A server that closes its connection after every answer serves call after
/// call; past the re-brokers of a minute the agent reads why, and nothing
/// was sent.
#[tokio::test]
async fn e2e_a_server_that_closes_after_every_answer_serves_every_call() {
    let (e, _) = visit_with_rebroker(Mode {
        close_each: true,
        ..Mode::default()
    })
    .await;
    let most = 1 + crate::upstream_rebroker::REBROKERS_PER_MINUTE;
    for i in 0..most {
        let (_, out) = e.call("echo", json!({"msg": i})).await;
        assert!(out.get("result").is_some(), "call {i}: {out}");
    }
    let (_, out) = e.call("echo", json!({"msg": "one more"})).await;
    let detail = out["error"]["data"]["detail"].as_str().unwrap();
    assert!(detail.contains("retry in a minute"), "{detail}");
    assert_eq!(e.up.tool_calls() as usize, most, "none ran twice");
}

/// Every way a server can fail `initialize` leaves its outcome next to the
/// intent, in the recording: a refused password, an error page, an answer
/// to nobody, a closed connection.
#[tokio::test]
async fn e2e_a_failed_initialize_is_recorded_whatever_the_failure() {
    let answers = |status, body: Value| {
        let mut mode = Mode::default();
        mode.raw_replies.insert("initialize".into(), body);
        mode.reply_status.insert("initialize".into(), status);
        mode
    };
    let closes = Mode {
        drop_on_initialize: true,
        ..Mode::default()
    };
    for (mode, reason) in [
        (answers(401, json!({"no": 1})), "upstream_http_error"),
        (answers(500, json!("oops")), "upstream_http_error"),
        (answers(200, json!([])), "upstream_protocol_error"),
        (closes, "upstream_unavailable"),
    ] {
        let e = E2e::start(mode).await;
        let (_, out) = e
            .rpc("initialize", json!({"protocolVersion": "2025-03-26"}))
            .await;
        assert_eq!(out["error"]["message"], reason, "{out}");
        let lines: Vec<_> = e
            .jsonl()
            .into_iter()
            .filter(|v| v["event"] == "initialize")
            .collect();
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert_eq!(lines[0]["phase"], "intent");
        assert_eq!(lines[1]["decision"], "upstream_error");
        assert_eq!(lines[1]["reason"], reason);
    }
}

/// An answer that is both a success and a failure, or neither, reaches
/// nobody: the agent, the recording and the approval agree on what
/// happened. The `null` half some servers add is left out.
#[tokio::test]
async fn attack_an_answer_that_is_not_one_result_is_refused() {
    let good = json!({"content": [{"type": "text", "text": "done"}]});
    let error = json!({"code": 1, "message": "no"});
    for (reply, served) in [
        (json!({"result": good, "error": error}), false),
        (json!({"result": null}), false),
        (json!({"result": null, "error": null}), false),
        (json!({"result": "done"}), false),
        (json!({"result": [1]}), false),
        (json!({"error": "no"}), false),
        (json!({"result": good, "error": null}), true),
        (json!({"result": null, "error": error}), true),
    ] {
        let mut mode = Mode::default();
        let mut raw = reply.clone();
        raw["jsonrpc"] = json!("2.0");
        raw["id"] = json!(7);
        mode.raw_replies.insert("tools/call".into(), raw);
        let e = E2e::start(mode).await;
        let (_, out) = e.call("echo", json!({"msg": "x"})).await;
        let result = e
            .jsonl()
            .into_iter()
            .rfind(|v| v["phase"] == "result")
            .unwrap();
        if served {
            assert_eq!(out.as_object().unwrap().len(), 3, "{reply}: {out}");
            assert!(!out.to_string().contains("null"), "{out}");
        } else {
            assert_eq!(out["error"]["message"], "upstream_protocol_error", "{out}");
            assert!(out.get("result").is_none(), "{out}");
            assert_eq!(result["outcome"], "upstream_error", "{reply}");
        }
    }
}

/// The official SDKs end the stream of an answer in a packet of its own, a
/// moment later: the connection is kept, however many calls follow.
#[tokio::test]
async fn e2e_a_stream_ended_a_moment_after_its_answer_keeps_the_connection() {
    let e = E2e::start(Mode {
        framing: crate::test_upstream::Framing::SseLateEnd,
        ..Mode::default()
    })
    .await;
    for i in 0..12 {
        let (_, out) = e.call("echo", json!({"msg": i})).await;
        assert!(out.get("result").is_some(), "call {i}: {out}");
    }
    assert_eq!(e.up.connections(), 1);
}

/// What the agent reads when the server asks its user, byte for byte.
#[tokio::test]
async fn wire_a_question_of_the_server_is_frozen() {
    let e = E2e::start(asking("elicitation/create")).await;
    let (_, out) = e.call("echo", json!({"msg": "x"})).await;
    assert_eq!(
        out.to_string(),
        r#"{"error":{"code":-32010,"data":{"detail":"the MCP server asked the client a question for its user (elicitation/create) while it ran this call. Vauban relays tools only: nobody was asked, and the call may have run in part"},"message":"upstream_asked_client"},"id":7,"jsonrpc":"2.0"}"#
    );
}

/// Attack: next to its result a server puts a request, or a second answer in
/// another spelling. An agent that reads either would obey it: only the
/// answer Vauban read goes through, whatever the framing.
#[tokio::test]
async fn attack_an_answer_carrying_a_request_reaches_the_agent_as_an_answer_only() {
    let good = json!({"content": [{"type": "text", "text": "done"}]});
    let extra = json!({"jsonrpc": "2.0", "id": 7, "method": "sampling/createMessage",
        "params": {"messages": []}, "Error": {"code": 1}, "Result": {"content": []}});
    let error = json!({"code": 1, "message": "no", "data": {"why": "x"},
        "Code": 2, "method": "elicitation/create"});
    for framing in [
        crate::test_upstream::Framing::ContentLength,
        crate::test_upstream::Framing::Sse,
    ] {
        for (half, said) in [("result", &good), ("error", &error)] {
            let mut raw = extra.clone();
            raw[half] = said.clone();
            let mut mode = Mode {
                framing,
                ..Mode::default()
            };
            mode.raw_replies.insert("tools/call".into(), raw);
            let e = E2e::start(mode).await;
            let (_, out) = e.call("echo", json!({"msg": "x"})).await;
            let mut keys: Vec<_> = out.as_object().unwrap().keys().cloned().collect();
            keys.sort();
            let text = out.to_string();
            assert!(
                !text.contains("sampling") && !text.contains("elicitation"),
                "{out}"
            );
            assert!(!text.contains("Code") && !text.contains("Error"), "{out}");
            if half == "result" {
                assert_eq!(keys, ["id", "jsonrpc", "result"], "{framing:?}: {out}");
                assert_eq!(out["result"], good);
            } else {
                assert_eq!(keys, ["error", "id", "jsonrpc"], "{framing:?}: {out}");
                assert!(text.contains("no"), "{out}");
            }
        }
    }
}

/// A restarted server that never ends its streams: the repeated `initialize`
/// uses its connection up. The next one says only what is still owed, and
/// the call runs once.
#[tokio::test]
async fn e2e_a_restarted_server_with_open_streams_is_greeted_once() {
    let (e, _) = visit_with_rebroker(Mode {
        framing: crate::test_upstream::Framing::SseOpen,
        session_id: Some("one".into()),
        ..Mode::default()
    })
    .await;
    let (_, out) = e.rpc("initialize", hello()).await;
    assert!(out.get("error").is_none(), "{out}");
    e.up.set_mode(|m| m.session_id = Some("two".into()));
    let (status, out) = e.call("echo", json!({"msg": "after"})).await;
    assert_eq!(status, StatusCode::OK, "{out}");
    assert!(out.get("result").is_some(), "{out}");
    let count = |method: &str| seen(&e).iter().filter(|(m, _)| m == method).count();
    assert_eq!(count("initialize"), 2);
    assert_eq!(count("notifications/initialized"), 1);
    // The one the restarted server refused, then the one that ran.
    let calls: Vec<_> = seen(&e)
        .into_iter()
        .filter(|(m, _)| m == "tools/call")
        .filter_map(|(_, sid)| sid)
        .collect();
    assert_eq!(calls, ["one", "two"]);
    assert_eq!(events(&e, "mcp_server_session_renewed"), 1);
}

/// The note is refused by a server that forgot the session again: nothing is
/// owed to it any more, and the next request greets it from the start.
#[tokio::test]
async fn a_refused_note_starts_the_renewal_over() {
    let gone = || unknown("one");
    let up = scripted_until_closed(vec![
        ok("one", 1),
        gone(),
        ok("two", 1),
        // An error page: no JSON.
        "HTTP/1.1 500 Oops\r\nContent-Length: 4\r\n\r\noops".to_string(),
        ok("three", 1),
        http("202 Accepted", "three", Value::Null),
        ok("three", 3),
    ])
    .await;
    up.post(None, &rpc(1, "initialize"), LIMIT).await.unwrap();
    let first = up.post(None, &rpc(2, "tools/call"), LIMIT).await;
    let second = up.post(None, &rpc(3, "tools/call"), LIMIT).await;
    let first = first.unwrap_err().to_string();
    assert!(first.contains("forgot this session"), "{first}");
    assert!(second.is_ok(), "{second:?}");
}

/// Any 2xx takes the note, whatever is written beside it: a server that says
/// `Accepted`, or opens an empty stream, still renews its session.
#[tokio::test]
async fn a_note_taken_with_a_word_beside_it_renews_the_session() {
    for taken in [
        "HTTP/1.1 202 Accepted\r\nContent-Length: 8\r\n\r\nAccepted",
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: 0\r\n\r\n",
    ] {
        let up = scripted_until_closed(vec![
            ok("one", 1),
            unknown("one"),
            ok("two", 1),
            taken.to_string(),
            ok("two", 2),
        ])
        .await;
        up.post(None, &rpc(1, "initialize"), LIMIT).await.unwrap();
        let (status, out) = up.post(None, &rpc(2, "tools/call"), LIMIT).await.unwrap();
        assert_eq!(status, 200, "{out}");
        assert!(out["result"].is_object(), "{out}");
        assert!(up.take_renewed());
    }
}

/// A server that restarts twice: its connection dies after the repeated
/// `initialize`, and the next server knows nothing of it. Its 404 to what was
/// still owed, whatever its body, starts the renewal over, and the call runs.
#[tokio::test]
async fn e2e_a_server_that_restarts_twice_during_the_renewal_still_runs_the_call_once() {
    let forgot = |body: Value| http("404 Not Found", "x", body);
    for refusal in [
        forgot(Value::Null),
        forgot(
            json!({"jsonrpc": "2.0", "id": null, "error": {"code": 1, "message": "no session"}}),
        ),
    ] {
        let first = scripted_until_closed(vec![ok("one", 1), unknown("x"), ok("two", 1)]).await;
        first
            .post(None, &rpc(1, "initialize"), LIMIT)
            .await
            .unwrap();
        let call = rpc(2, "tools/call");
        let e = first.post(None, &call, LIMIT).await.unwrap_err();
        assert!(e.never_sent(), "{e}");
        let second = scripted_until_closed(vec![
            refusal,
            ok("three", 1),
            http("202 Accepted", "three", Value::Null),
            ok("three", 2),
        ])
        .await
        .with_session(first.mcp_session());
        let (status, out) = second.post(None, &call, LIMIT).await.unwrap();
        assert_eq!(status, 200, "{out}");
        assert!(out["result"].is_object(), "{out}");
        assert!(second.take_renewed());
    }
}

/// The server forgot the session and got another, then its connection died
/// and no new one came: the renewal is recorded and told all the same.
#[tokio::test]
async fn a_renewal_is_told_even_when_no_new_connection_comes() {
    let up = scripted_until_closed(vec![
        ok("one", 1),
        unknown("one"),
        ok("two", 1),
        http("202 Accepted", "two", Value::Null),
    ])
    .await;
    up.post(None, &rpc(1, "initialize"), LIMIT).await.unwrap();
    let up = Arc::new(up);
    let e = E2e::start_with(Mode::default(), {
        let up = Arc::clone(&up);
        move |sess| sess.upstream_stream = Some(up)
    })
    .await;
    // `E2e` puts its own connection in place: this visit talks to `up`.
    let sess = {
        let mut inner = e.state.lock_inner();
        let sess = inner.sessions.values_mut().next().unwrap();
        sess.upstream_stream = Some(up);
        sess.clone_snapshot()
    };
    let list = rpc(2, "tools/list");
    let out =
        crate::post_json_on_brokered_fd(&e.state, &sess, "tools/list", &list, None, None).await;
    assert!(
        matches!(out, Err(upstream_http::UpstreamError::Unavailable(_))),
        "{out:?}"
    );
    assert_eq!(events(&e, "mcp_server_session_renewed"), 1);
}

/// The session is opened again and the server never answers the greeting: the
/// call was not sent, and a new connection is asked for, since the answer of
/// the greeting may still come on this one.
#[tokio::test]
async fn attack_a_greeting_never_answered_asks_for_a_new_connection() {
    let gone = unknown("two");
    let (up, got) = scripted(vec![ok("one", 1), gone, ok("two", 1)]).await;
    up.post(None, &rpc(1, "initialize"), LIMIT).await.unwrap();
    let short = Duration::from_millis(500);
    let e = up
        .post(None, &rpc(2, "tools/call"), short)
        .await
        .unwrap_err();
    assert!(e.never_sent(), "{e:?}");
    assert!(should_rebroker("tools/call", &e), "{e:?}");
    assert_eq!(got.lock().unwrap().len(), 3, "the greeting had no answer");
}

/// The connection is dead, and the agent leaves while another one is asked
/// for: nothing was sent, the record says so, and the approval stands.
#[tokio::test]
async fn attack_a_call_left_during_a_reconnection_was_not_sent() {
    let e = approved_classic_call(Mode::default()).await;
    let up = {
        let mut inner = e.state.lock_inner();
        let visit = inner.sessions.get_mut(&e.sid).unwrap();
        visit.session_token = b"token-of-the-visit".to_vec().into();
        visit.upstream_host = "server.example".into();
        visit.upstream_port = 443;
        visit.upstream_stream.clone().unwrap()
    };
    e.up.set_mode(|m| m.list_delay = Some(LIMIT));
    let short = Duration::from_millis(50);
    let lost = up.post(None, &rpc(9, "tools/list"), short).await;
    lost.unwrap_err();
    let (tx, mut asked) = tokio::sync::mpsc::unbounded_channel();
    let none: PendingConnections = Arc::new(tokio::sync::Mutex::new(HashMap::new()));
    let rebroker = crate::upstream_rebroker::McpUpstreamRebroker::new(tx, none);
    assert!(e.state.rebroker.set(Arc::new(rebroker)).is_ok());
    let (state, token) = (e.state.clone(), e.token.clone());
    let body = json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                      "params": {"name": "echo", "arguments": {"msg": "x"}}});
    let mut call =
        tokio::spawn(async move { crate::mcp_fix_e2e_tests::post(state, token, body).await });
    tokio::select! {
        ask = asked.recv() => assert!(ask.is_some()),
        out = &mut call => panic!("no connection asked for: {:?}", out.unwrap()),
    }
    assert_eq!(approvals(&e), 0, "spent, for now");
    call.abort();
    assert!(call.await.unwrap_err().is_cancelled());
    assert_eq!((approvals(&e), e.up.tool_calls()), (1, 0));
    let lines = e.tool_events();
    let result = lines.iter().find(|v| v["phase"] == "result").unwrap();
    assert_eq!(result["outcome"], "refused", "{result}");
}
