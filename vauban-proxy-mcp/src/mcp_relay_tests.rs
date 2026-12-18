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
async fn waiting_call_meets(e: &E2e, arguments: Value, change: impl AsyncFnOnce(&E2e)) -> Value {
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
async fn approved_classic_call(mode: Mode) -> E2e {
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
        relay_recheck::Recheck::Regate(None),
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
        Some(relay_recheck::Recheck::Regate(None))
    ));
    let gated = relay_recheck::CallRecheck::new("echo", Some(&args), true);
    assert!(relay_recheck::recheck(&e.state, &e.sid, &gated).is_none());
    // A mission now runs: a call through on a classic approval meets it
    // (and keeps the approval to give back); a step of it does not.
    let ticket = HitlPending {
        pending_id: "p-door".into(),
        tool: "echo".into(),
        args_blake3: args_blake3(Some(&args)),
        expires_at: unix_now() + 600.0,
        status: HitlStatus::Approved,
        plan_contract_json: String::new(),
        plan_story_json: String::new(),
        mandate_id: String::new(),
        sealed_digest: String::new(),
    };
    let ticketed =
        relay_recheck::CallRecheck::new("echo", Some(&args), true).with_ticket(Some(ticket));
    assert!(relay_recheck::recheck(&e.state, &e.sid, &ticketed).is_none());
    let sid = e.sid.clone();
    live(&e, |s| s.mandate = Some(echo_x_mission(&sid)));
    assert!(matches!(
        relay_recheck::recheck(&e.state, &e.sid, &ticketed),
        Some(relay_recheck::Recheck::Regate(Some(ref t))) if t.pending_id == "p-door"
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

/// Attack: an agent retries a throttled call in a tight loop. Every
/// request keeps its JSONL line, but only the first ten of the minute
/// reach the WORM queue every proxy shares; the rest are counted in one
/// `mcp_throttle_coalesced` line written when the visit ends.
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
        N,
        "the visit's record keeps every request"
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
    assert_eq!(e.tool_events().len(), 40, "the record keeps every request");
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
