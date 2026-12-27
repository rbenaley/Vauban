//! The relay under pressure: a call waiting its turn on the upstream
//! connection meets the visit as it is when it gets the connection
//! (MCP Arch §13.4-§13.6).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;
use crate::mcp_fix_e2e_tests::{E2e, post};
use crate::test_support::{wait_for, wait_until};
use crate::test_upstream::Mode;

fn intents(e: &E2e) -> usize {
    e.tool_events()
        .iter()
        .filter(|ev| ev["phase"] == "intent")
        .count()
}

fn call_body(id: u64, tool: &str, arguments: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
           "params": {"name": tool, "arguments": arguments}})
}

fn spawn_call(e: &E2e, id: u64, tool: &str, arguments: Value) -> tokio::task::JoinHandle<Value> {
    let (state, token) = (e.state.clone(), e.token.clone());
    let body = call_body(id, tool, arguments);
    tokio::spawn(async move { post(state, token, body).await.1 })
}

fn upstream_of(e: &E2e) -> Arc<upstream_http::Upstream> {
    e.state.lock_inner().sessions[&e.sid]
        .upstream_stream
        .clone()
        .unwrap()
}

fn live<R>(e: &E2e, f: impl FnOnce(&mut Session) -> R) -> R {
    f(e.state.lock_inner().sessions.get_mut(&e.sid).unwrap())
}

/// A call that waits behind a held connection while `change` lands: the
/// call is answered, and the connection was never written.
pub(crate) async fn waiting_call_meets(
    e: &E2e,
    arguments: Value,
    change: impl AsyncFnOnce(&E2e),
) -> Value {
    let up = upstream_of(e);
    let turn = up.hold_turn().await;
    let queued = spawn_call(e, 41, "echo", arguments);
    // Its intent is written: the call is past every gate and waits for
    // the connection this test holds.
    wait_until("the call waits for the connection", || intents(e) == 1).await;
    change(e).await;
    drop(turn);
    let out = queued.await.unwrap();
    assert_eq!(e.up.tool_calls(), 0, "nothing reached the server: {out}");
    out
}

/// The result line that closes the intent of a call refused while it
/// waited, and the refusal line recorded like the same refusal at the door.
fn refused_lines(e: &E2e) -> (Value, Vec<Value>) {
    let events = e.tool_events();
    let result = events
        .iter()
        .find(|ev| ev["phase"] == "result")
        .cloned()
        .expect("the intent is closed");
    let refusals = events
        .into_iter()
        .filter(|ev| ev.get("phase").is_none())
        .collect();
    (result, refusals)
}

fn update(e: &E2e, allowed: Option<Vec<&str>>, constraints: Value) -> Message {
    Message::McpSessionUpdate {
        request_id: 3,
        session_id: e.sid.clone(),
        allowed_tools: allowed.map(|v| v.into_iter().map(str::to_string).collect()),
        tool_constraints_json: constraints.to_string(),
        envelope_max_calls: 100,
        envelope_window_seconds: 60,
        envelope_on_exceed: String::new(),
        expires_at: None,
    }
}

/// Battle: web narrows the grant while a call waits its turn. The call
/// sends nothing, reads `-32001`, and the recording shows both the closed
/// intent and the refusal.
#[tokio::test]
async fn battle_a_grant_narrowed_while_a_call_waits_sends_nothing() {
    let e = E2e::start(Mode::default()).await;
    let out = waiting_call_meets(&e, json!({"msg": "queued"}), async |e: &E2e| {
        handle_mcp_session_update(&e.state, update(e, Some(vec!["delete_task"]), json!({}))).await;
    })
    .await;
    assert_eq!(out["error"]["code"], rpc_codes::TOOL_NOT_ALLOWED, "{out}");
    assert_eq!(out["error"]["message"], "tool_not_allowed");
    assert_eq!(out["id"], 41);
    let (result, refusals) = refused_lines(&e);
    assert_eq!(result["outcome"], "refused");
    assert_eq!(result["reason_code"], "refused_while_waiting");
    assert_eq!(refusals.len(), 1, "{refusals:?}");
    assert_eq!(refusals[0]["decision"], "deny");
    assert_eq!(refusals[0]["reason_code"], "tool_not_allowed");
}

/// Battle: the tool is quarantined (its card changed on the server) while
/// the call waits: `-32002 quarantined`, nothing sent.
#[tokio::test]
async fn battle_a_quarantine_landing_while_a_call_waits_sends_nothing() {
    let e = E2e::start(Mode::default()).await;
    let out = waiting_call_meets(&e, json!({"msg": "queued"}), async |e: &E2e| {
        live(e, |s| s.quarantined.insert("echo".into()));
    })
    .await;
    assert_eq!(out["error"]["code"], rpc_codes::TOOL_PENDING_OR_DRIFT);
    assert_eq!(out["error"]["data"]["status"], "quarantined");
    let (result, refusals) = refused_lines(&e);
    assert_eq!(result["reason_code"], "refused_while_waiting");
    assert_eq!(refusals[0]["reason_code"], "tool_definition_drift");
}

/// Battle: the server becomes unverifiable while the call waits.
#[tokio::test]
async fn battle_a_server_turning_unverifiable_while_a_call_waits_sends_nothing() {
    let e = E2e::start(Mode::default()).await;
    let out = waiting_call_meets(&e, json!({"msg": "queued"}), async |e: &E2e| {
        e.state.asset_holds.mark_unverifiable("asset-e2e", "test");
    })
    .await;
    assert_eq!(out["error"]["data"]["status"], "unverifiable");
    assert_eq!(refused_lines(&e).1[0]["reason_code"], "server_unverifiable");
}

/// Battle: HITL is turned on for the tool while the call waits. The call
/// meets it as a new call would: a pending opens, web is told, the agent
/// reads `-32030` with its `pending_id`.
#[tokio::test]
async fn battle_hitl_turned_on_while_a_call_waits_opens_an_approval() {
    let mut e = E2e::start(Mode::default()).await;
    let out = waiting_call_meets(&e, json!({"msg": "queued"}), async |e: &E2e| {
        handle_mcp_session_update(&e.state, update(e, None, json!({"echo": {"hitl": true}}))).await;
    })
    .await;
    assert_eq!(out["error"]["code"], rpc_codes::APPROVAL_REQUIRED, "{out}");
    let pid = out["error"]["data"]["pending_id"].as_str().unwrap();
    assert!(live(&e, |s| s.hitl_pendings.contains_key(pid)));
    let notified = wait_for("web hears of the pending", || {
        e.web_rx.try_recv().ok().filter(
            |m| matches!(m, Message::McpHitlPendingNotify { pending_id, .. } if pending_id == pid),
        )
    })
    .await;
    assert!(matches!(notified, Message::McpHitlPendingNotify { .. }));
    let (result, refusals) = refused_lines(&e);
    assert_eq!(result["reason_code"], "refused_while_waiting");
    assert_eq!(refusals[0]["decision"], "hitl_pending");
}

/// Battle: a forbidden key is added while a call carrying it waits.
#[tokio::test]
async fn battle_a_forbidden_key_added_while_a_call_waits_sends_nothing() {
    let e = E2e::start(Mode::default()).await;
    let out = waiting_call_meets(&e, json!({"msg": "queued"}), async |e: &E2e| {
        live(e, |s| {
            s.tool_constraints
                .get_mut("echo")
                .unwrap()
                .forbidden_keys
                .push("msg".into());
        });
    })
    .await;
    assert_eq!(out["error"]["code"], rpc_codes::INVALID_PARAMS, "{out}");
    assert_eq!(refused_lines(&e).1[0]["decision"], "deny");
}

/// Battle: a tightened schema declares a property the call spells
/// another way while it waits: `-32600 unknown_key`, nothing sent.
#[tokio::test]
async fn battle_a_schema_tightened_while_a_call_waits_reads_the_new_spelling() {
    let e = E2e::start(Mode::default()).await;
    let out = waiting_call_meets(&e, json!({"msg": "x", "PATH": "/"}), async |e: &E2e| {
        live(e, |s| {
            let c = s.tool_constraints.get_mut("echo").unwrap();
            c.input_schema["properties"]["path"] = json!({"type": "string"});
            c.compiled = Default::default();
        });
    })
    .await;
    assert_eq!(out["error"]["code"], rpc_codes::INVALID_REQUEST, "{out}");
    assert_eq!(out["error"]["data"]["reason"], "unknown_key");
}

/// Battle: HITL turned on while the call waits, and an approval for that
/// very call already stands: the call passes the new gate, yet it was
/// held back, so it is not sent now; the agent reads a retry.
#[tokio::test]
async fn battle_a_call_the_new_gates_admit_is_held_back_and_retried() {
    let e = E2e::start(Mode::default()).await;
    let args = json!({"msg": "queued"});
    let digest = args_blake3(Some(&args));
    let out = waiting_call_meets(&e, args, async |e: &E2e| {
        live(e, |s| {
            s.tool_constraints.get_mut("echo").unwrap().hitl = true;
            s.hitl_pendings.insert(
                "p-ok".into(),
                HitlPending {
                    pending_id: "p-ok".into(),
                    tool: "echo".into(),
                    args_blake3: digest,
                    expires_at: unix_now() + 600.0,
                    status: HitlStatus::Approved,
                    plan_contract_json: String::new(),
                    plan_story_json: String::new(),
                    mandate_id: String::new(),
                    sealed_digest: String::new(),
                },
            );
        });
    })
    .await;
    assert_eq!(
        out["error"]["code"],
        rpc_codes::UPSTREAM_OR_RECORDING,
        "{out}"
    );
    assert_eq!(out["error"]["data"]["reason"], "refused_while_waiting");
    let (_, refusals) = refused_lines(&e);
    assert_eq!(refusals[0]["reason_code"], "refused_while_waiting");
    // The approval the regate used was not spent: the call was not sent.
    // The agent's retry goes through on it, without a new human approval.
    assert_eq!(
        live(&e, |s| s
            .hitl_pendings
            .get("p-ok")
            .map(|p| p.status.clone())),
        Some(HitlStatus::Approved)
    );
    let (_, out) = e.call("echo", json!({"msg": "queued"})).await;
    assert!(out.get("error").is_none(), "{out}");
    assert_eq!(e.up.tool_calls(), 1);
    assert!(
        live(&e, |s| s.hitl_pendings.is_empty()),
        "spent by the retry"
    );
}

/// A mission sealed for one step `echo {"msg": "x"}` (not started).
fn echo_x_mission(sid: &str) -> mandate::MandateState {
    let contract = mandate::parse_contract(&json!({
        "approval": "mission",
        "steps": [{ "step_id": "1", "operation": "echo", "intent": "Echo one sealed message",
                    "mode": "literal", "arguments": { "msg": "x" } }]
    }))
    .unwrap();
    mandate::seal_mandate("m-relay", sid, "asset-e2e", &contract, unix_now()).unwrap()
}

/// A visit whose `echo` needs a classic approval, with one approved for
/// `echo {"msg": "x"}`.
pub(crate) async fn approved_classic_call(mode: Mode) -> E2e {
    let mut e = E2e::start_with(mode, |s| {
        s.api_key_id = Some("key-e2e".into());
        s.tool_constraints.insert(
            "echo".into(),
            crate::mcp_fix_e2e_tests::hitl_constraint(false),
        );
    })
    .await;
    let pid = crate::mcp_fix_e2e_tests::first_hitl_call(&mut e, json!({"msg": "x"})).await;
    crate::mcp_fix_e2e_tests::decide(&e, &pid, "approve", "admin-e2e").await;
    e
}

/// Battle: a call let through by a classic approval is at the server when
/// a mission starts and sends its step, of the same tool and arguments
/// (same digest). The classic call ends; the mission's step is still in
/// flight, untouched: a classic approval names no step, so it never
/// settles one (it would have stored its own answer as the step's, or
/// given the step back for a replay).
#[tokio::test]
async fn battle_a_classic_approval_never_settles_a_mission_step_of_the_same_digest() {
    let e = approved_classic_call(Mode {
        call_delay: Some(Duration::from_millis(300)),
        ..Mode::default()
    })
    .await;
    let classic = spawn_call(&e, 7, "echo", json!({"msg": "x"}));
    wait_until("the classic call is at the server", || {
        e.up.tool_calls() == 1
    })
    .await;
    let sid = e.sid.clone();
    live(&e, |s| {
        let mut m = echo_x_mission(&sid);
        assert!(matches!(
            mandate::check_step(&mut m, "echo", Some(&json!({"msg": "x"}))),
            mandate::CheckStepOutcome::Allow { .. }
        ));
        s.mandate = Some(m);
    });
    let out = tokio::time::timeout(crate::test_support::WAIT_LIMIT, classic)
        .await
        .unwrap()
        .unwrap();
    assert!(out.get("error").is_none(), "{out}");
    let m = live(&e, |s| s.mandate.clone().unwrap());
    let digest = mandate::digest_call_body("echo", Some(&json!({"msg": "x"})));
    assert_eq!(
        m.inflight,
        Some(("1".to_string(), digest)),
        "still in flight"
    );
    assert!(m.results.is_empty(), "no answer stored for the step");
    assert!(m.steps[0].consumed);
    assert!(m.interrupted.is_none());
}

/// Battle: a call let through by a classic approval waits for the
/// connection while a mission starts. A classic approval does not pass a
/// mission: the call meets it as a step (here the mission's own step, so
/// it is held back for a retry), nothing is sent, the step is given back,
/// and the approval too. The retry runs as the mission's step.
#[tokio::test]
async fn battle_a_classic_approval_waiting_while_a_mission_starts_meets_the_mission() {
    let e = approved_classic_call(Mode::default()).await;
    let out = waiting_call_meets(&e, json!({"msg": "x"}), async |e: &E2e| {
        let sid = e.sid.clone();
        live(e, |s| s.mandate = Some(echo_x_mission(&sid)));
    })
    .await;
    assert_eq!(
        out["error"]["data"]["reason"], "refused_while_waiting",
        "{out}"
    );
    let m = live(&e, |s| s.mandate.clone().unwrap());
    assert!(
        m.inflight.is_none() && !m.steps[0].consumed,
        "step given back"
    );
    assert!(
        live(&e, |s| s
            .hitl_pendings
            .values()
            .any(|p| p.status == HitlStatus::Approved)),
        "the approval is given back"
    );
    // The retry is the mission's step: sent once, its answer kept.
    let (_, out) = e.call("echo", json!({"msg": "x"})).await;
    assert!(out.get("error").is_none(), "{out}");
    assert_eq!(e.up.tool_calls(), 1);
    let m = live(&e, |s| s.mandate.clone().unwrap());
    assert!(m.steps[0].consumed && m.inflight.is_none());
    assert_eq!(m.results.len(), 1);
}

/// A call whose visit ended while it waited: the regate reads the end.
#[tokio::test]
async fn a_regate_on_an_ended_visit_reads_the_end() {
    let e = E2e::start(Mode::default()).await;
    let mut headers = HeaderMap::new();
    headers.insert(
        header::AUTHORIZATION,
        format!("Bearer {}", e.token).parse().unwrap(),
    );
    let sess = live(&e, |s| s.clone_snapshot());
    e.state.terminate_session(&e.sid, "ops");
    let resp = relay_recheck::answer(
        &e.state,
        &headers,
        &sess,
        json!(1),
        "tools/call",
        &json!({"name": "echo"}),
        relay_recheck::Recheck::Regate,
        None,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

/// Unit: the check the relay runs once it holds the connection.
#[tokio::test]
async fn the_recheck_names_what_changed() {
    let e = E2e::start(Mode::default()).await;
    let args = json!({"msg": "x"});
    let call = relay_recheck::CallRecheck::new("echo", Some(&args), false);
    assert!(relay_recheck::recheck(&e.state, &e.sid, &call).is_none());
    assert!(call.check(&e.state, &e.sid).is_ok());
    assert!(call.take().is_none());
    // A gated call is not sent back to HITL.
    live(&e, |s| {
        s.tool_constraints.get_mut("echo").unwrap().hitl = true
    });
    assert!(matches!(
        relay_recheck::recheck(&e.state, &e.sid, &call),
        Some(relay_recheck::Recheck::Regate)
    ));
    let gated = relay_recheck::CallRecheck::new("echo", Some(&args), true);
    assert!(relay_recheck::recheck(&e.state, &e.sid, &gated).is_none());
    // A mission now runs: a call through on a classic approval meets it;
    // a step of it does not.
    let ticketed = relay_recheck::CallRecheck::new("echo", Some(&args), true).with_ticket(true);
    assert!(relay_recheck::recheck(&e.state, &e.sid, &ticketed).is_none());
    let sid = e.sid.clone();
    live(&e, |s| s.mandate = Some(echo_x_mission(&sid)));
    assert!(matches!(
        relay_recheck::recheck(&e.state, &e.sid, &ticketed),
        Some(relay_recheck::Recheck::Regate)
    ));
    assert!(relay_recheck::recheck(&e.state, &e.sid, &gated).is_none());
    live(&e, |s| s.mandate = None);
    // The refusal is kept for the answer.
    live(&e, |s| s.allowed_tools = Some(vec![]));
    assert!(matches!(
        call.check(&e.state, &e.sid),
        Err(UpstreamError::Cut("refused"))
    ));
    assert!(matches!(
        call.take(),
        Some(relay_recheck::Recheck::Refused(_, ref r)) if r == "tool_not_allowed"
    ));
    // A forgotten visit has nothing left to check (still_live ends it).
    e.state.drop_session(&e.sid);
    assert!(relay_recheck::recheck(&e.state, &e.sid, &gated).is_none());
}

/// Unit: the door's HITL gate, shared with the recheck.
#[test]
fn the_hitl_gate_follows_the_seal_and_the_card() {
    let mut s = crate::mcp_fix_e2e_tests::e2e_session("s-gate", "vbw_gate");
    assert_eq!(relay_recheck::hitl_gate(&s, None, "echo"), (false, false));
    s.tool_constraints.get_mut("echo").unwrap().require_plan = true;
    assert_eq!(relay_recheck::hitl_gate(&s, None, "echo"), (false, true));
    s.tool_constraints.get_mut("echo").unwrap().hitl = true;
    assert_eq!(relay_recheck::hitl_gate(&s, None, "echo"), (true, true));
    s.require_seal = true;
    assert_eq!(relay_recheck::hitl_gate(&s, None, "unknown"), (true, true));
}

/// Attack: an agent queues calls behind a slow one, hoping the queue
/// outlives the grant. Web takes the tool away: none of the queued calls
/// is written, each is refused and recorded, and another visit's call to
/// the same server goes through.
#[tokio::test]
async fn attack_queued_calls_outliving_their_grant_are_all_refused() {
    let e = E2e::start(Mode::default()).await;
    let bystander = E2e::start(Mode::default()).await;
    let up = upstream_of(&e);
    let turn = up.hold_turn().await;
    let queued: Vec<_> = (0..4)
        .map(|i| spawn_call(&e, i, "echo", json!({"msg": i.to_string()})))
        .collect();
    wait_until("four calls wait", || intents(&e) == 4).await;
    handle_mcp_session_update(&e.state, update(&e, Some(vec![]), json!({}))).await;
    drop(turn);
    for q in queued {
        let out = q.await.unwrap();
        assert_eq!(out["error"]["code"], rpc_codes::TOOL_NOT_ALLOWED, "{out}");
    }
    assert_eq!(e.up.tool_calls(), 0);
    let events = e.tool_events();
    let refused = events
        .iter()
        .filter(|ev| ev["reason_code"] == "refused_while_waiting")
        .count();
    assert_eq!(refused, 4);
    let (_, out) = bystander.call("echo", json!({"msg": "mine"})).await;
    assert!(out.get("result").is_some(), "{out}");
}

/// Every WORM event the proxy writes from now on goes to the returned
/// receiver (the test reads the shared Audit queue).
fn worm_tap(e: &mut E2e) -> mpsc::Receiver<Message> {
    let (tx, rx) = mpsc::channel(1024);
    e.state.audit = e.state.audit.clone().with_audit_tx(tx);
    rx
}

fn worm_events(rx: &mut mpsc::Receiver<Message>) -> Vec<(shared::messages::AuditEventType, Value)> {
    let mut out = Vec::new();
    while let Ok(Message::AuditEvent {
        event_type,
        details,
        ..
    }) = rx.try_recv()
    {
        out.push((event_type, serde_json::from_str(&details).unwrap()));
    }
    out
}

/// The visit's coalesced WORM line, written when the visit ends; `ts`
/// checked then removed.
async fn coalesced_at_end(
    e: &E2e,
    rx: &mut mpsc::Receiver<Message>,
) -> (shared::messages::AuditEventType, Value) {
    e.state.terminate_session(&e.sid, "user_terminated");
    let (kind, mut d) = wait_for("the coalesced count", || {
        worm_events(rx).into_iter().find(|(_, d)| {
            d["event"]
                .as_str()
                .is_some_and(|ev| ev.ends_with("_coalesced"))
        })
    })
    .await;
    assert!(d["ts"].is_string(), "{d}");
    d.as_object_mut().unwrap().remove("ts");
    (kind, d)
}

/// Attack: an agent retries a throttled call in a tight loop. Only the
/// first ten of the minute reach the WORM queue every proxy shares, and
/// the visit's JSONL; the rest are counted in one
/// `mcp_throttle_coalesced` line, in both, written when the visit ends.
#[tokio::test]
async fn attack_a_throttle_loop_reaches_the_worm_coalesced() {
    let mut e = E2e::start_with(Mode::default(), |s| s.envelope_max = 1).await;
    e.state.audit.clock().freeze(1_000_000.0);
    let mut rx = worm_tap(&mut e);
    let (_, out) = e.call("echo", json!({"msg": "x"})).await;
    assert!(out.get("result").is_some(), "{out}");
    const N: usize = 40;
    for i in 0..N {
        let (_, out) = e.call("echo", json!({"msg": "x"})).await;
        assert_eq!(out["error"]["message"], "rate_limited", "{i}: {out}");
    }
    let throttled = |v: &Value| v["event"] == "tools/call" && v["decision"] == "throttle";
    assert_eq!(
        e.tool_events().iter().filter(|v| throttled(v)).count(),
        10,
        "the visit's record keeps its share"
    );
    let sent = worm_events(&mut rx)
        .into_iter()
        .filter(|(_, d)| throttled(d))
        .count();
    assert_eq!(sent, 10, "the visit's share of the WORM queue");
    assert_eq!(e.up.tool_calls(), 1);
    let (kind, d) = coalesced_at_end(&e, &mut rx).await;
    assert_eq!(kind, shared::messages::AuditEventType::McpToolCallThrottled);
    assert_eq!(
        d,
        json!({"session_id": e.sid, "event": "mcp_throttle_coalesced",
               "suppressed": N - 10, "window_seconds": 60})
    );
    assert_eq!(
        jsonl_coalesced_at_end(&e).await,
        d,
        "the JSONL holds the count"
    );
}

/// Attack: an agent repeats a method Vauban does not relay, or any request
/// before `initialize`. Ten a minute are written one by one, in the WORM
/// log and the visit's JSONL; the rest are counted in one line.
#[tokio::test]
async fn attack_a_loop_of_unknown_methods_or_early_requests_is_coalesced() {
    for (method, reason) in [
        ("resources/list", "method_not_found"),
        ("tools/list", "initialize_required"),
    ] {
        let mut e = E2e::start_with(Mode::default(), |s| s.clientinfo_pin = true).await;
        e.state.audit.clock().freeze(1_000_000.0);
        let mut rx = worm_tap(&mut e);
        const N: usize = 150;
        for i in 0..N {
            let (_, out) = e.rpc(method, json!({})).await;
            assert_eq!(out["error"]["message"], reason, "{i}: {out}");
        }
        let refused = |v: &Value| v["reason"] == reason;
        assert_eq!(e.jsonl().iter().filter(|v| refused(v)).count(), 10);
        let sent = worm_events(&mut rx);
        assert_eq!(sent.iter().filter(|(_, d)| refused(d)).count(), 10);
        let (_, d) = coalesced_at_end(&e, &mut rx).await;
        assert_eq!(d["event"], "mcp_refusals_coalesced", "{d}");
        assert_eq!(d["suppressed"], N - 10, "{d}");
        assert!(e.up.received().is_empty());
    }
}

/// The visit's coalesced JSONL line, once its end is written; `ts`
/// checked then removed.
async fn jsonl_coalesced_at_end(e: &E2e) -> Value {
    let lines = wait_for("the end line", || {
        let lines = e.jsonl();
        lines
            .iter()
            .any(|v| v["event"] == "session_end")
            .then_some(lines)
    })
    .await;
    let mut found: Vec<Value> = lines
        .into_iter()
        .filter(|v| {
            v["event"]
                .as_str()
                .is_some_and(|ev| ev.ends_with("_coalesced"))
        })
        .collect();
    assert_eq!(found.len(), 1, "{found:?}");
    let mut d = found.remove(0);
    assert!(d["ts"].is_string(), "{d}");
    d.as_object_mut().unwrap().remove("ts");
    d
}

/// Attack: an agent retries a quarantined tool and a paused visit in a
/// loop, while another visit on the same proxy is refused once. The
/// looping visit's lines past its share are counted per decision and
/// reason; the other visit's line reaches the WORM queue, its share
/// untouched.
#[tokio::test]
async fn attack_a_refusal_loop_keeps_a_bystanders_worm_share() {
    let mut e = E2e::start(Mode::default()).await;
    e.state.audit.clock().freeze(1_000_000.0);
    let mut rx = worm_tap(&mut e);
    let (by_sid, by_token) = ("s-bystander".to_string(), "vbw_bystander".to_string());
    {
        let mut g = e.state.lock_inner();
        let mut other = g.sessions[&e.sid].clone_snapshot();
        other.session_id = by_sid.clone();
        other.vbw_hash = GatewayState::vbw_hash(&by_token);
        other.suspended = true;
        g.by_hash.insert(other.vbw_hash.clone(), by_sid.clone());
        g.sessions.insert(by_sid.clone(), other);
    }
    live(&e, |s| {
        s.quarantined.insert("delete_task".into());
    });
    for i in 0..20 {
        let (_, out) = e.call("delete_task", json!({"id": "1"})).await;
        assert_eq!(out["error"]["data"]["status"], "quarantined", "{i}: {out}");
    }
    live(&e, |s| s.suspended = true);
    for i in 0..20 {
        let (_, out) = e.call("echo", json!({"msg": "x"})).await;
        assert_eq!(out["error"]["message"], "session_suspended", "{i}: {out}");
    }
    assert_eq!(e.tool_events().len(), 10, "the record keeps its share");
    let (_, out) = post(
        e.state.clone(),
        by_token,
        call_body(9, "echo", json!({"msg": "x"})),
    )
    .await;
    assert_eq!(out["error"]["message"], "session_suspended", "{out}");
    let worm = worm_events(&mut rx);
    let lines_of = |sid: &str| {
        worm.iter()
            .filter(|(_, d)| d["event"] == "tools/call" && d["session_id"] == sid)
            .count()
    };
    assert_eq!(lines_of(&by_sid), 1, "{worm:?}");
    assert_eq!(lines_of(&e.sid), 10);
    let (kind, d) = coalesced_at_end(&e, &mut rx).await;
    assert_eq!(kind, shared::messages::AuditEventType::McpToolCallDenied);
    assert_eq!(
        d,
        json!({"session_id": e.sid, "event": "mcp_refusals_coalesced",
        "suppressed": 30, "window_seconds": 60,
        "counts": [
            {"decision": "deny", "reason": "tool_definition_drift", "suppressed": 10},
            {"decision": "suspended", "reason": "session_suspended", "suppressed": 20}
        ]})
    );
    assert_eq!(
        jsonl_coalesced_at_end(&e).await,
        d,
        "the JSONL holds the count"
    );
}

/// Attack: an agent polls a call that waits for approval in a tight
/// loop. Every poll keeps its JSONL line, only the window's share reaches
/// the WORM queue, and the rest are counted when the visit ends.
#[tokio::test]
async fn attack_polling_a_pending_call_reaches_the_worm_coalesced() {
    let mut e = E2e::start_with(Mode::default(), |s| {
        s.api_key_id = Some("key-e2e".into());
        s.envelope_max = 100_000;
        s.tool_constraints.insert(
            "echo".into(),
            crate::mcp_fix_e2e_tests::hitl_constraint(false),
        );
    })
    .await;
    e.state.audit.clock().freeze(1_000_000.0);
    let mut rx = worm_tap(&mut e);
    const N: usize = 40;
    let pid = crate::mcp_fix_e2e_tests::first_hitl_call(&mut e, json!({"msg": "x"})).await;
    for i in 1..N {
        let (_, out) = e.call("echo", json!({"msg": "x"})).await;
        assert_eq!(out["error"]["message"], "tool_approval_required", "{i}");
        assert_eq!(out["error"]["data"]["pending_id"], pid.as_str());
    }
    let polls = |v: &Value| v["event"] == "tools/call" && v["decision"] == "hitl_pending";
    assert_eq!(e.tool_events().iter().filter(|v| polls(v)).count(), N);
    let sent = worm_events(&mut rx)
        .into_iter()
        .filter(|(_, d)| polls(d))
        .count();
    assert_eq!(sent, 10);
    assert_eq!(e.up.tool_calls(), 0);
    let (kind, d) = coalesced_at_end(&e, &mut rx).await;
    assert_eq!(kind, shared::messages::AuditEventType::McpToolCallDenied);
    assert_eq!(
        d,
        json!({"session_id": e.sid, "event": "mcp_refusals_coalesced",
               "suppressed": N - 10, "window_seconds": 60,
               "counts": [{"decision": "hitl_pending", "reason": "tool_approval_required",
                           "suppressed": N - 10}]})
    );
}

/// Attack: an agent replays a done step in a loop. Each replay is
/// answered from the cache and keeps its JSONL line; only the window's
/// share reaches the WORM queue, the rest are counted when the visit ends.
#[tokio::test]
async fn attack_a_replay_loop_reaches_the_worm_coalesced() {
    let cached = json!({"jsonrpc": "2.0", "id": 0, "result": {}}).to_string();
    let (mut e, _) = crate::mcp_pyramid_tests::mission_with(false, move |_, _| {
        Some(shared::messages::AccessResponse::McpCheckStepReplay {
            step_id: "1".into(),
            cached_json: cached.clone(),
        })
    })
    .await;
    live(&e, |s| s.envelope_max = 100_000);
    e.state.audit.clock().freeze(1_000_000.0);
    let mut rx = worm_tap(&mut e);
    const N: usize = 40;
    for i in 0..N {
        let (_, out) = e.call("echo", json!({"msg": "x"})).await;
        assert!(out.get("result").is_some(), "{i}: {out}");
    }
    let replays = |v: &Value| v["event"] == "tools/call" && v["decision"] == "mandate_replay";
    assert_eq!(e.tool_events().iter().filter(|v| replays(v)).count(), N);
    let sent = worm_events(&mut rx)
        .into_iter()
        .filter(|(_, d)| replays(d))
        .count();
    assert_eq!(sent, 10);
    assert_eq!(e.up.tool_calls(), 0);
    let (_, d) = coalesced_at_end(&e, &mut rx).await;
    assert_eq!(
        d["counts"],
        json!([{"decision": "mandate_replay", "reason": "ok", "suppressed": N - 10}])
    );
}

/// Attack: a policy refusal is never coalesced: an agent probing a tool
/// it was not granted leaves every refusal in the WORM log.
#[tokio::test]
async fn attack_policy_refusals_all_reach_the_worm() {
    let mut e = E2e::start(Mode::default()).await;
    e.state.audit.clock().freeze(1_000_000.0);
    let mut rx = worm_tap(&mut e);
    for i in 0..20 {
        let (_, out) = e.call("not_granted", json!({})).await;
        assert!(out.get("error").is_some(), "{i}: {out}");
    }
    let sent = worm_events(&mut rx)
        .into_iter()
        .filter(|(_, d)| d["event"] == "tools/call" && d["decision"] == "deny")
        .count();
    assert_eq!(sent, 20);
}

// ---- What the server receives beyond the checked fields (M4) ----

/// E2e: an `id` that is not a bounded string or an integer never reaches
/// the server; the agent reads `-32600 invalid_id` with `id: null`, and
/// the refusal is recorded (JSONL and WORM).
#[tokio::test]
async fn e2e_an_unbounded_id_is_refused_and_recorded() {
    let mut e = E2e::start(Mode::default()).await;
    let mut worm = worm_tap(&mut e);
    for id in [
        json!({"blob": "x".repeat(4096)}),
        json!([1]),
        json!(1.5),
        json!(null),
        json!(true),
        json!("i".repeat(129)),
    ] {
        let (st, out) = e
            .send(json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
                         "params": {"name": "echo", "arguments": {"msg": "x"}}}))
            .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{out}");
        assert_eq!(out["id"], Value::Null);
        assert_eq!(out["error"]["code"], rpc_codes::INVALID_REQUEST);
        assert_eq!(out["error"]["data"]["reason"], "invalid_id");
    }
    assert!(e.up.received().is_empty(), "nothing reached the server");
    let denied = e
        .tool_events()
        .into_iter()
        .filter(|ev| ev["reason_code"] == "invalid_id" && ev["decision"] == "deny")
        .count();
    assert_eq!(denied, 6);
    let worm = worm_events(&mut worm);
    assert_eq!(
        worm.iter()
            .filter(|(_, d)| d["reason_code"] == "invalid_id")
            .count(),
        6
    );
    // The longest string and any integer pass, and are recorded.
    for id in [json!("i".repeat(128)), json!(-9), json!(u64::MAX), json!(0)] {
        let (_, out) = e
            .send(json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
                         "params": {"name": "echo", "arguments": {"msg": "x"}}}))
            .await;
        assert!(out.get("result").is_some(), "{out}");
        assert_eq!(out["id"], id);
    }
    let sent: Vec<Value> =
        e.up.received()
            .iter()
            .map(|r| r.body["id"].clone())
            .collect();
    let recorded: Vec<Value> = e
        .tool_events()
        .into_iter()
        .filter(|ev| ev["phase"] == "intent")
        .map(|ev| ev["rpc_id"].clone())
        .collect();
    assert_eq!(sent.len(), 4);
    assert_eq!(sent, recorded, "every id sent is in its intent line");
}

/// Attack: a `tools/call` or an `initialize` without an `id` (a
/// notification the server would still run, whose answer the relay could
/// not tie to the request) never reaches the server: `-32600 missing_id`,
/// `id: null`, recorded in the JSONL and the WORM log. A notification
/// still carries none.
#[tokio::test]
async fn attack_a_call_or_initialize_without_an_id_is_refused_and_recorded() {
    let mut e = E2e::start(Mode::default()).await;
    let mut worm = worm_tap(&mut e);
    for body in [
        json!({"jsonrpc": "2.0", "method": "tools/call",
               "params": {"name": "echo", "arguments": {"msg": "x"}}}),
        json!({"jsonrpc": "2.0", "method": "initialize",
               "params": {"protocolVersion": "2025-03-26",
                          "clientInfo": {"name": "a", "version": "1"}, "capabilities": {}}}),
    ] {
        let (st, out) = e.send(body).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{out}");
        assert_eq!(out["id"], Value::Null);
        assert_eq!(out["error"]["code"], rpc_codes::INVALID_REQUEST);
        assert_eq!(out["error"]["data"]["reason"], "missing_id");
    }
    assert!(e.up.received().is_empty(), "nothing reached the server");
    let jsonl = e.jsonl();
    assert!(
        jsonl
            .iter()
            .any(|v| v["event"] == "tools/call" && v["reason_code"] == "missing_id")
    );
    assert!(jsonl.iter().any(|v| v["event"] == "initialize"
        && v["decision"] == "deny"
        && v["reason"] == "missing_id"));
    let worm = worm_events(&mut worm);
    let refused = worm
        .iter()
        .filter(|(_, d)| d["reason_code"] == "missing_id" || d["reason"] == "missing_id")
        .count();
    assert_eq!(refused, 2, "{worm:?}");
    // The notification that follows initialize carries no id and passes.
    let (st, _) = e
        .send(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))
        .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    assert_eq!(e.up.received().len(), 1);
    assert!(e.up.received()[0].body.get("id").is_none());
}

/// E2e: a `progressToken` over its bound is refused; one within it is
/// sent, and the intent line records it redacted (`***`, a `…Token`).
#[tokio::test]
async fn e2e_a_progress_token_is_bounded_and_recorded() {
    let e = E2e::start(Mode::default()).await;
    let call = |token: Value| json!({"name": "echo", "arguments": {"msg": "x"}, "_meta": {"progressToken": token}});
    for bad in [json!("t".repeat(129)), json!(0.5), json!({"a": 1})] {
        let (st, out) = e.rpc("tools/call", call(bad)).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        assert_eq!(out["error"]["data"]["key"], "_meta.progressToken");
    }
    assert!(e.up.received().is_empty());
    let (_, out) = e.rpc("tools/call", call(json!("t".repeat(128)))).await;
    assert!(out.get("result").is_some(), "{out}");
    let intent = e
        .tool_events()
        .into_iter()
        .find(|ev| ev["phase"] == "intent")
        .unwrap();
    assert_eq!(intent["progress"], "***");
    assert_eq!(intent["rpc_id"], 7);
    assert_eq!(
        e.up.received()[0].body["params"]["_meta"]["progressToken"],
        "t".repeat(128)
    );
}

/// E2e: what `initialize` sends is recorded in its line before it is sent
/// (`clientInfo`, the protocol version the server is asked for, the
/// digest of all its parameters); an oversized `clientInfo` or
/// `capabilities` is refused and recorded.
#[tokio::test]
async fn e2e_initialize_params_are_bounded_and_recorded() {
    let mut e = E2e::start(Mode::default()).await;
    let mut worm = worm_tap(&mut e);
    // A version Vauban does not speak: the server is asked the latest,
    // and that is what the line records.
    let params = json!({"protocolVersion": "2099-01-01",
                        "clientInfo": {"name": "agent", "version": "2", "title": "A"},
                        "capabilities": {"roots": {"listChanged": true}}});
    let (st, out) = e.rpc("initialize", params.clone()).await;
    assert_eq!(st, StatusCode::OK, "{out}");
    assert_eq!(out["result"]["protocolVersion"], protocol_version::LATEST);
    let line = e
        .jsonl()
        .into_iter()
        .find(|v| v["event"] == "initialize")
        .unwrap();
    let sent = &e.up.received()[0].body["params"];
    assert_eq!(sent["protocolVersion"], protocol_version::LATEST);
    assert_eq!(line["phase"], "intent");
    assert_eq!(line["client_info"], params["clientInfo"]);
    assert_eq!(line["protocol_version"], protocol_version::LATEST);
    assert_eq!(line["rpc_id"], 7);
    assert_eq!(line["params_digest"], crate::audit::args_digest(sent));
    for (key, big) in [
        ("clientInfo", json!({"name": "a", "pad": "p".repeat(1100)})),
        ("capabilities", json!({"pad": "p".repeat(4100)})),
    ] {
        let mut p = params.clone();
        p[key] = big;
        let (st, out) = e.rpc("initialize", p).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{out}");
        assert_eq!(out["id"], 7);
        assert_eq!(out["error"]["data"]["reason"], "param_too_large");
        assert_eq!(out["error"]["data"]["key"], format!("params.{key}"));
    }
    assert_eq!(e.up.received().len(), 1, "the oversized ones were not sent");
    let refused = e
        .jsonl()
        .into_iter()
        .filter(|v| {
            v["event"] == "initialize"
                && v["decision"] == "deny"
                && v["reason"] == "param_too_large"
        })
        .count();
    assert_eq!(refused, 2);
    let worm = worm_events(&mut worm);
    assert_eq!(
        worm.iter()
            .filter(
                |(t, d)| *t == shared::messages::AuditEventType::McpToolCallDenied
                    && d["reason"] == "param_too_large"
            )
            .count(),
        2
    );
}

/// E2e: an `initialize` whose line cannot be written is not sent, and
/// the client is not pinned.
#[tokio::test]
async fn e2e_an_initialize_whose_line_fails_is_not_sent() {
    let mut e = E2e::start_with(Mode::default(), |s| s.clientinfo_pin = true).await;
    e.state.audit = McpAudit::with_recording(
        crate::mcp_fix_e2e_tests::refusing_lease_recording_at(e.dir.clone()),
    );
    let (_, out) = e
        .rpc(
            "initialize",
            json!({"protocolVersion": "2025-03-26", "clientInfo": {"name": "a", "version": "1"}}),
        )
        .await;
    assert_eq!(out["error"]["message"], "recording_sync_failed", "{out}");
    assert!(e.up.received().is_empty(), "nothing reached the server");
    assert!(live(&e, |s| s.client_info.is_none()), "not pinned");
}

/// E2e: what the server receives besides the arguments is recorded
/// redacted like them, each field read under its wire name: a credential
/// in `clientInfo` (by its key or its shape) or sent as the
/// `progressToken` (a `…Token` holds a secret, whatever its shape) never
/// reaches the visit's JSONL nor the WORM log, while the server still
/// receives it.
#[tokio::test]
async fn e2e_a_token_in_client_info_or_progress_token_is_recorded_redacted() {
    let mut e = E2e::start(Mode::default()).await;
    let mut worm = worm_tap(&mut e);
    let pat = "ghp_0123456789abcdefghijABCDEFGHIJ012345";
    let (_, out) = e
        .rpc(
            "initialize",
            json!({"protocolVersion": "2025-03-26",
                   "clientInfo": {"name": "agent", "version": "1",
                                  "token": "plain-client-secret", "title": pat}}),
        )
        .await;
    assert!(out.get("result").is_some(), "{out}");
    let (_, out) = e
        .rpc(
            "tools/call",
            json!({"name": "echo", "arguments": {"msg": "x"},
                   "_meta": {"progressToken": format!("Bearer {pat}")}}),
        )
        .await;
    assert!(out.get("result").is_some(), "{out}");
    let (_, out) = e
        .rpc(
            "tools/call",
            json!({"name": "echo", "arguments": {"msg": "y"},
                   "_meta": {"progressToken": "opaque-progress-secret"}}),
        )
        .await;
    assert!(out.get("result").is_some(), "{out}");
    let rel = crate::mcp_recording::compute_jsonl_relative_path(&e.sid, e.open_unix);
    let raw = std::fs::read_to_string(e.dir.join(rel)).unwrap();
    let worm = format!("{:?}", worm_events(&mut worm));
    for secret in [pat, "plain-client-secret", "opaque-progress-secret"] {
        assert!(!raw.contains(secret), "JSONL holds {secret}: {raw}");
        assert!(!worm.contains(secret), "WORM holds {secret}: {worm}");
    }
    let sent = format!("{:?}", e.up.received());
    assert!(sent.contains(pat) && sent.contains("plain-client-secret"));
    assert!(sent.contains("opaque-progress-secret"));
    let intents: Vec<Value> = e
        .tool_events()
        .into_iter()
        .filter(|v| v["phase"] == "intent")
        .collect();
    assert!(
        intents.iter().all(|v| v["progress"] == "***"),
        "{intents:?}"
    );
    let intent = e
        .jsonl()
        .into_iter()
        .find(|v| v["event"] == "initialize" && v["phase"] == "intent")
        .unwrap();
    assert_eq!(intent["client_info"]["token"], "***", "{intent}");
    assert_eq!(intent["client_info"]["name"], "agent", "{intent}");
}

/// E2e (M4): the line written before `initialize` is sent is its intent
/// and claims no decision; the outcome is recorded once the answer is
/// checked. An answer Vauban refuses (no result object, a version it
/// does not speak) leaves no `allow` line next to the refusal; an
/// accepted one adds a `result` line with `decision` `allow`.
#[tokio::test]
async fn e2e_an_initialize_line_claims_allow_only_once_the_answer_passed() {
    for reply in [
        json!({"jsonrpc": "2.0", "id": 7, "result": "not an object"}),
        json!({"jsonrpc": "2.0", "id": 7, "result": {"protocolVersion": "1999-01-01"}}),
    ] {
        let mut raw = std::collections::HashMap::new();
        raw.insert("initialize".to_string(), reply.clone());
        let e = E2e::start(Mode {
            raw_replies: raw,
            ..Mode::default()
        })
        .await;
        let (_, out) = e
            .rpc("initialize", json!({"protocolVersion": "2025-03-26"}))
            .await;
        assert_eq!(
            out["error"]["message"], "upstream_protocol_error",
            "{reply}"
        );
        let inits: Vec<Value> = e
            .jsonl()
            .into_iter()
            .filter(|v| v["event"] == "initialize")
            .collect();
        assert!(
            !inits.iter().any(|v| v["decision"] == "allow"),
            "{reply}: {inits:?}"
        );
        assert_eq!(inits[0]["phase"], "intent", "{inits:?}");
        assert!(inits[0].get("decision").is_none(), "{inits:?}");
        assert_eq!(inits[1]["decision"], "upstream_error", "{inits:?}");
    }
    let e = E2e::start(Mode::default()).await;
    let (_, out) = e
        .rpc("initialize", json!({"protocolVersion": "2025-03-26"}))
        .await;
    assert!(out.get("result").is_some(), "{out}");
    let inits: Vec<Value> = e
        .jsonl()
        .into_iter()
        .filter(|v| v["event"] == "initialize")
        .collect();
    assert_eq!(inits.len(), 2, "{inits:?}");
    assert_eq!(inits[0]["phase"], "intent");
    assert!(inits[0].get("decision").is_none(), "{inits:?}");
    assert_eq!(inits[1]["phase"], "result");
    assert_eq!(inits[1]["decision"], "allow");
    assert_eq!(inits[1]["outcome"], "ok");
    assert_eq!(inits[1]["rpc_id"], 7);

    // A server's JSON-RPC error is relayed as is: allowed, its outcome
    // the server's error.
    let mut raw = std::collections::HashMap::new();
    raw.insert(
        "initialize".to_string(),
        json!({"jsonrpc": "2.0", "id": 7, "error": {"code": -32602, "message": "bad"}}),
    );
    let e = E2e::start(Mode {
        raw_replies: raw,
        ..Mode::default()
    })
    .await;
    let (_, out) = e
        .rpc("initialize", json!({"protocolVersion": "2025-03-26"}))
        .await;
    assert_eq!(out["error"]["message"], "bad", "{out}");
    let result = e
        .jsonl()
        .into_iter()
        .find(|v| v["event"] == "initialize" && v["phase"] == "result")
        .unwrap();
    assert_eq!(
        (&result["decision"], &result["outcome"]),
        (&json!("allow"), &json!("upstream_error"))
    );
}

/// E2e (M4): an `initialize` whose result line cannot be written (the
/// recording is full) answers `recording_limit`, never the server's
/// answer.
#[tokio::test]
async fn e2e_an_initialize_whose_result_line_fails_is_not_answered() {
    let probe = E2e::start(Mode::default()).await;
    probe
        .rpc("initialize", json!({"protocolVersion": "2025-03-26"}))
        .await;
    let rel = crate::mcp_recording::compute_jsonl_relative_path(&probe.sid, probe.open_unix);
    let raw = std::fs::read_to_string(probe.dir.join(rel)).unwrap();
    let sizes: Vec<u64> = raw.lines().map(|l| l.len() as u64 + 1).collect();
    // Room for the open and the intent, not for the result.
    let cap = sizes[0] + sizes[1] + sizes[2] / 2;
    let e = E2e::start_capped(Mode::default(), |_| {}, cap).await;
    let (_, out) = e
        .rpc("initialize", json!({"protocolVersion": "2025-03-26"}))
        .await;
    assert_eq!(out["error"]["data"]["reason"], "recording_limit", "{out}");
    assert_eq!(
        e.up.received().len(),
        1,
        "the intent was written, then sent"
    );
    let inits: Vec<Value> = e
        .jsonl()
        .into_iter()
        .filter(|v| v["event"] == "initialize")
        .collect();
    assert_eq!(inits.len(), 1, "{inits:?}");
    assert_eq!(inits[0]["phase"], "intent");
}

/// E2e: a server that answers `initialize` with no result object, or
/// with a protocol version Vauban does not speak: the refusal is recorded
/// (JSONL and WORM) as the server's error.
#[tokio::test]
async fn e2e_an_initialize_the_server_answers_wrong_is_recorded() {
    for reply in [
        json!({"jsonrpc": "2.0", "id": 7, "result": "not an object"}),
        json!({"jsonrpc": "2.0", "id": 7, "result": {"protocolVersion": "1999-01-01"}}),
    ] {
        let mut raw = std::collections::HashMap::new();
        raw.insert("initialize".to_string(), reply.clone());
        let mut e = E2e::start(Mode {
            raw_replies: raw,
            ..Mode::default()
        })
        .await;
        let mut worm = worm_tap(&mut e);
        let (st, out) = e
            .rpc("initialize", json!({"protocolVersion": "2025-03-26"}))
            .await;
        assert_eq!(st, StatusCode::OK, "{reply}");
        assert_eq!(out["error"]["message"], "upstream_protocol_error");
        let line = e
            .jsonl()
            .into_iter()
            .find(|v| v["reason"] == "upstream_protocol_error")
            .unwrap_or_else(|| panic!("{reply}: no line"));
        assert_eq!(line["event"], "initialize");
        assert_eq!(line["decision"], "upstream_error");
        let worm = worm_events(&mut worm);
        assert!(
            worm.iter().any(|(t, d)| {
                *t == shared::messages::AuditEventType::McpToolCallUpstreamFailed
                    && d["reason"] == "upstream_protocol_error"
            }),
            "{reply}: {worm:?}"
        );
    }
}

/// E2e: a tunnel visit reached directly is refused and recorded, a
/// `tools/call` as a refused call, any other method as a refused request.
#[tokio::test]
async fn e2e_a_tunnel_visit_reached_directly_is_recorded() {
    let mut e = E2e::start_with(Mode::default(), |s| s.transport = "tunnel".into()).await;
    let mut worm = worm_tap(&mut e);
    let (st, out) = e.rpc("tools/list", json!({})).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_eq!(out["error"]["message"], "tunnel_required");
    assert_eq!(out["id"], 7);
    let (st, _) = e.call("echo", json!({"msg": "x"})).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let lines = e.jsonl();
    let list = lines
        .iter()
        .find(|v| v["reason"] == "tunnel_required")
        .unwrap();
    assert_eq!(list["event"], "tools/list");
    assert_eq!(list["decision"], "deny");
    assert!(lines.iter().any(|v| v["event"] == "tools/call"
        && v["decision"] == "deny"
        && v["reason_code"] == "tunnel_required"));
    let worm = worm_events(&mut worm);
    assert_eq!(
        worm.iter()
            .filter(
                |(_, d)| d["reason"] == "tunnel_required" || d["reason_code"] == "tunnel_required"
            )
            .count(),
        2,
        "{worm:?}"
    );
    assert!(e.up.received().is_empty());
}

/// Attack: a tunnel visit reached on the direct door is refused
/// `tunnel_required` before anything else reads the request: an `id` or
/// a bound Vauban would refuse never turns into a policy refusal (a
/// hundred and one of them end nothing), a visit holding its eight slots
/// is not answered `relay_busy` and no slot is taken. A bounded `id` is
/// echoed, any other is answered `null`.
#[tokio::test]
async fn attack_the_direct_door_of_a_tunnel_visit_is_refused_before_bounds_and_slots() {
    let e = E2e::start_with(Mode::default(), |s| s.transport = "tunnel".into()).await;
    for i in 0..=crate::refusal_flood::REFUSAL_FLOOD_MAX {
        let (st, out) = e
            .send(
                json!({"jsonrpc": "2.0", "id": {"probe": i}, "method": "tools/call",
                         "params": {"name": "echo", "arguments": {}}}),
            )
            .await;
        assert_eq!(st, StatusCode::UNAUTHORIZED, "{i}: {out}");
        assert_eq!(out["error"]["message"], "tunnel_required", "{i}: {out}");
        assert_eq!(out["id"], Value::Null, "{i}: {out}");
    }
    let (_, out) = e
        .send(json!({"jsonrpc": "2.0", "method": "tools/call",
                     "params": {"name": "echo", "arguments": {}}}))
        .await;
    assert_eq!(
        out["error"]["message"], "tunnel_required",
        "missing id: {out}"
    );
    {
        let g = e.state.lock_inner();
        let sess = &g.sessions[&e.sid];
        assert!(!sess.terminated, "no refusal flood");
        assert!(sess.policy_refusals.is_empty(), "no policy refusal");
    }
    let held: Vec<_> = (0..crate::relay_busy::MAX_INFLIGHT_PER_VISIT)
        .map(|_| e.state.visit_slots.take(&e.sid).unwrap())
        .collect();
    let (st, out) = e.rpc("tools/list", json!({})).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{out}");
    assert_eq!(out["error"]["message"], "tunnel_required", "{out}");
    assert_eq!(out["id"], 7, "{out}");
    assert_eq!(
        e.state.visit_slots.held(&e.sid),
        crate::relay_busy::MAX_INFLIGHT_PER_VISIT
    );
    drop(held);
    assert_eq!(e.state.visit_slots.held(&e.sid), 0, "no slot was taken");
    assert!(e.up.received().is_empty());
    assert!(
        !e.jsonl()
            .iter()
            .any(|v| v["reason"] == "invalid_id" || v["reason_code"] == "invalid_id"),
        "the bound was never read"
    );
}

/// E2e: a method Vauban does not relay, and a request before `initialize`
/// on a pinned visit, are recorded (JSONL and WORM). A long or
/// unprintable method is recorded as its digest.
#[tokio::test]
async fn e2e_unknown_methods_and_requests_before_initialize_are_recorded() {
    let mut e = E2e::start_with(Mode::default(), |s| s.clientinfo_pin = true).await;
    let mut worm = worm_tap(&mut e);
    let (st, out) = e.rpc("resources/list", json!({})).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(out["error"]["code"], rpc_codes::METHOD_NOT_FOUND);
    let long = "m".repeat(65);
    e.rpc(&long, json!({})).await;
    e.rpc("bad\nmethod", json!({})).await;
    let (st, out) = e.rpc("tools/list", json!({})).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(out["error"]["message"], "initialize_required");
    let lines = e.jsonl();
    let unknown: Vec<&Value> = lines
        .iter()
        .filter(|v| v["event"] == "unknown_method")
        .collect();
    assert_eq!(unknown.len(), 3);
    assert_eq!(unknown[0]["method"], "resources/list");
    assert_eq!(unknown[0]["decision"], "deny");
    assert_eq!(unknown[0]["reason"], "method_not_found");
    assert_eq!(
        unknown[1]["method"],
        crate::audit::args_digest(&json!(long))
    );
    assert_eq!(
        unknown[2]["method"],
        crate::audit::args_digest(&json!("bad\nmethod"))
    );
    assert!(lines.iter().any(|v| v["event"] == "tools/list"
        && v["decision"] == "deny"
        && v["reason"] == "initialize_required"));
    let worm = worm_events(&mut worm);
    assert_eq!(
        worm.iter()
            .filter(|(_, d)| d["event"] == "unknown_method")
            .count(),
        3
    );
    assert!(
        worm.iter()
            .any(|(_, d)| d["reason"] == "initialize_required")
    );
    assert!(e.up.received().is_empty());
}

/// E2e: a refused request other than `tools/call` (a key the server
/// could read differently, a paused visit) reaches the WORM log too.
#[tokio::test]
async fn e2e_refused_requests_other_than_calls_reach_the_worm() {
    let mut e = E2e::start(Mode::default()).await;
    let mut worm = worm_tap(&mut e);
    let (st, _) = e
        .send(json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "paramſ": {}}))
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    live(&e, |s| s.suspended = true);
    let (_, out) = e.rpc("tools/list", json!({})).await;
    assert_eq!(out["error"]["code"], rpc_codes::SESSION_SUSPENDED);
    let worm = worm_events(&mut worm);
    assert!(
        worm.iter().any(
            |(t, d)| *t == shared::messages::AuditEventType::McpToolCallDenied
                && d["event"] == "tools/list"
                && d["reason"] == "unknown_key"
        ),
        "{worm:?}"
    );
    assert!(
        worm.iter().any(|(_, d)| d["event"] == "tools/list"
            && d["decision"] == "suspended"
            && d["reason"] == "session_suspended"),
        "{worm:?}"
    );
}

/// E2e: an `initialize` refused for its version or a missing
/// `clientInfo` (both end the visit) is recorded first.
#[tokio::test]
async fn e2e_an_initialize_that_ends_the_visit_is_recorded() {
    let e = E2e::start(Mode::default()).await;
    let (st, out) = e.rpc("initialize", json!({"protocolVersion": 5})).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(out["error"]["message"], "unsupported_protocol_version");
    let e2 = E2e::start_with(Mode::default(), |s| s.clientinfo_pin = true).await;
    let (_, out) = e2
        .rpc("initialize", json!({"protocolVersion": "2025-03-26"}))
        .await;
    assert_eq!(out["error"]["message"], "missing_client_info");
    for (e, reason) in [
        (&e, "unsupported_protocol_version"),
        (&e2, "missing_client_info"),
    ] {
        let line = wait_for(reason, || {
            let lines = e.jsonl();
            lines
                .iter()
                .any(|v| v["event"] == "session_end")
                .then(|| lines.into_iter().find(|v| v["reason"] == reason))
                .flatten()
        })
        .await;
        assert_eq!(
            (&line["event"], &line["decision"]),
            (&json!("initialize"), &json!("deny"))
        );
        assert!(e.up.received().is_empty());
    }
}

/// E2e (fail closed): a refusal whose record the WORM log refuses is
/// answered `recording_sync_failed`, and nothing reaches the server
/// beyond what was already recorded.
#[tokio::test]
async fn e2e_a_refusal_that_cannot_be_recorded_fails_closed() {
    /// A visit whose audit has no WORM pipe: JSONL lines are written, a
    /// line that needs the WORM log fails.
    async fn worm_less(mode: Mode, tweak: impl FnOnce(&mut Session)) -> E2e {
        let mut e = E2e::start_with(mode, tweak).await;
        e.state.audit = McpAudit::with_recording(e.state.audit.recording().clone());
        e
    }
    let failed = |out: &Value| out["error"]["message"] == "recording_sync_failed";
    let e = worm_less(Mode::default(), |_| {}).await;
    let (_, out) = e
        .send(json!({"jsonrpc": "2.0", "id": [1], "method": "tools/call",
                     "params": {"name": "echo", "arguments": {}}}))
        .await;
    assert!(failed(&out), "{out}");
    let (_, out) = e.rpc("bogus/method", json!({})).await;
    assert!(failed(&out), "{out}");
    live(&e, |s| s.suspended = true);
    let (_, out) = e.rpc("tools/list", json!({})).await;
    assert!(failed(&out), "{out}");
    let (_, out) = e.rpc("initialize", json!({"protocolVersion": 5})).await;
    assert!(failed(&out), "{out}");
    let e = worm_less(Mode::default(), |s| s.clientinfo_pin = true).await;
    let (_, out) = e
        .rpc("initialize", json!({"protocolVersion": "2025-03-26"}))
        .await;
    assert!(failed(&out), "{out}");
    assert!(e.up.received().is_empty());
    for reply in [
        json!({"jsonrpc": "2.0", "id": 7, "result": "not an object"}),
        json!({"jsonrpc": "2.0", "id": 7, "result": {"protocolVersion": "1999-01-01"}}),
    ] {
        let mut raw = std::collections::HashMap::new();
        raw.insert("initialize".to_string(), reply.clone());
        let e = worm_less(
            Mode {
                raw_replies: raw,
                ..Mode::default()
            },
            |_| {},
        )
        .await;
        let (_, out) = e
            .rpc("initialize", json!({"protocolVersion": "2025-03-26"}))
            .await;
        assert!(failed(&out), "{reply}: {out}");
    }
}

/// Battle: thirty-two requests over a bound racing on one visit (ids,
/// missing ids, unknown methods, interleaved with good calls): every
/// refusal has its line, every good call its intent with its own id, and
/// the server got only the good calls.
#[tokio::test]
async fn battle_refused_requests_racing_good_calls_are_all_recorded() {
    let e = E2e::start(Mode::default()).await;
    let mut tasks = Vec::new();
    for i in 0..32u64 {
        let body = match i % 4 {
            0 => json!({"jsonrpc": "2.0", "id": [i], "method": "tools/call",
                        "params": {"name": "echo", "arguments": {}}}),
            1 => json!({"jsonrpc": "2.0", "method": "tools/call",
                        "params": {"name": "echo", "arguments": {}}}),
            2 => json!({"jsonrpc": "2.0", "id": i, "method": format!("bogus/{i}")}),
            _ => call_body(1000 + i, "echo", json!({"msg": "ok"})),
        };
        let (state, token) = (e.state.clone(), e.token.clone());
        tasks.push(tokio::spawn(async move { post(state, token, body).await }));
    }
    for t in tasks {
        let (_, out) = t.await.unwrap();
        assert!(
            out.get("result").is_some() || out.get("error").is_some(),
            "{out}"
        );
    }
    let lines = e.jsonl();
    let count = |f: &dyn Fn(&Value) -> bool| lines.iter().filter(|v| f(v)).count();
    assert_eq!(count(&|v| v["reason_code"] == "invalid_id"), 8);
    assert_eq!(count(&|v| v["reason_code"] == "missing_id"), 8);
    assert_eq!(count(&|v| v["event"] == "unknown_method"), 8);
    let mut sent: Vec<Value> =
        e.up.received()
            .iter()
            .map(|r| r.body["id"].clone())
            .collect();
    let mut intents: Vec<Value> = lines
        .iter()
        .filter(|v| v["phase"] == "intent")
        .map(|v| v["rpc_id"].clone())
        .collect();
    sent.sort_by_key(|v| v.as_u64());
    intents.sort_by_key(|v| v.as_u64());
    assert_eq!(sent.len(), 8);
    assert_eq!(sent, intents);
}

/// Audit: an approval of one call still passed after the tool was changed
/// to Require plan. It is withdrawn (on record), the call is asked for a
/// plan even when it names the approval, and nothing is sent.
#[tokio::test]
async fn attack_an_old_approval_does_not_pass_a_tool_that_now_requires_a_plan() {
    let e = approved_classic_call(Mode::default()).await;
    let pid = live(&e, |s| {
        s.tool_constraints.get_mut("echo").unwrap().require_plan = true;
        s.hitl_pendings.keys().next().unwrap().clone()
    });
    let call = json!({"name": "echo", "arguments": {"msg": "x"}});
    let mut naming_it = call.clone();
    naming_it["_meta"] = json!({"vauban": {"pending_id": pid}});
    for params in [naming_it, call] {
        let (_, out) = e.rpc("tools/call", params).await;
        assert!(
            out["error"].to_string().contains("arguments.vauban.story"),
            "{out}"
        );
    }
    assert_eq!(e.up.tool_calls(), 0);
    assert!(live(&e, |s| s.hitl_pendings.is_empty()));
    let withdrawn = e
        .jsonl()
        .iter()
        .filter(|v| v["event"] == "mcp_hitl_expired" && v["pending_id"] == pid.as_str())
        .count();
    assert_eq!(withdrawn, 1);
}

/// Audit: a step checked before its mission expired ran after it, once it
/// had waited for the connection. The same when another call already
/// cleared the expired mission.
#[tokio::test]
async fn attack_a_step_waiting_past_the_end_of_its_mission_is_not_sent() {
    for cleared in [false, true] {
        let e = approved_classic_call(Mode::default()).await;
        let sid = e.sid.clone();
        live(&e, |s| {
            s.hitl_pendings.clear();
            s.mandate = Some(echo_x_mission(&sid));
        });
        let out = waiting_call_meets(&e, json!({"msg": "x"}), async |e: &E2e| {
            live(e, |s| {
                if cleared {
                    s.mandate = None;
                } else {
                    s.mandate.as_mut().unwrap().expires_at = unix_now() - 1.0;
                }
            });
        })
        .await;
        // Without a mission, the tool's own rule asks a human.
        let want = if cleared {
            "tool_approval_required"
        } else {
            "mission_expired"
        };
        assert_eq!(out["error"]["message"], want, "{cleared}: {out}");
        let (closed, _) = refused_lines(&e);
        assert_eq!(closed["reason_code"], "refused_while_waiting");
    }
}

/// Audit: an agent that closes its connection after the send left an
/// intent without a result, and nothing said so. The call may have run:
/// its line says `unknown`, in the visit's recording and in the WORM log.
#[tokio::test]
async fn attack_a_call_its_agent_leaves_is_recorded_as_unknown() {
    let mut e = E2e::start(Mode {
        call_delay: Some(Duration::from_secs(5)),
        ..Mode::default()
    })
    .await;
    let mut worm = worm_tap(&mut e);
    let call = spawn_call(&e, 7, "echo", json!({"msg": "x"}));
    wait_until("the call is at the server", || e.up.tool_calls() == 1).await;
    call.abort();
    let line = wait_for("the result line", || {
        e.tool_events().into_iter().find(|v| v["phase"] == "result")
    })
    .await;
    assert_eq!(line["outcome"], "unknown", "{line}");
    assert_eq!(line["reason_code"], "request_dropped");
    assert_eq!(line["tool_name"], "echo");
    let mut seen = Vec::new();
    wait_until("the WORM line", || {
        seen.extend(worm_events(&mut worm));
        seen.iter().any(|(kind, v)| {
            *kind == shared::messages::AuditEventType::McpToolCallUpstreamFailed
                && v["reason_code"] == "request_dropped"
        })
    })
    .await;
    let results = e
        .tool_events()
        .iter()
        .filter(|v| v["phase"] == "result")
        .count();
    assert_eq!(results, 1, "one result per intent");
}

/// Attack: the agent leaves while its call waits for an audit service that
/// refuses events. The intent is written already: one result says the call
/// was not sent.
#[tokio::test]
async fn attack_a_call_left_while_the_audit_is_waited_for_has_its_result() {
    let mut e = E2e::start(Mode::default()).await;
    let _worm = worm_tap(&mut e);
    e.state.audit.refuse_events();
    e.state.audit.set_worm_send_timeout(Duration::from_secs(60));
    let call = spawn_call(&e, 7, "echo", json!({"msg": "x"}));
    wait_until("the intent is written", || {
        e.tool_events().iter().any(|v| v["phase"] == "intent")
    })
    .await;
    call.abort();
    let line = wait_for("the result line", || {
        e.tool_events().into_iter().find(|v| v["phase"] == "result")
    })
    .await;
    assert_eq!(line["outcome"], "refused", "{line}");
    assert_eq!(line["reason_code"], "request_dropped");
    assert_eq!((e.tool_events().len(), e.up.tool_calls()), (2, 0));
}

/// The audit pipe breaks while a call is at the server, then its agent
/// leaves: the visit's recording still says what became of the call.
#[tokio::test]
async fn a_call_left_with_the_audit_down_is_still_in_the_recording() {
    let mut e = E2e::start(Mode {
        call_delay: Some(Duration::from_secs(5)),
        ..Mode::default()
    })
    .await;
    let worm = worm_tap(&mut e);
    let call = spawn_call(&e, 7, "echo", json!({"msg": "x"}));
    wait_until("the call is at the server", || e.up.tool_calls() == 1).await;
    drop(worm);
    call.abort();
    let line = wait_for("the result line", || {
        e.tool_events().into_iter().find(|v| v["phase"] == "result")
    })
    .await;
    assert_eq!(line["outcome"], "unknown", "{line}");
    assert_eq!(line["reason_code"], "request_dropped");
}
