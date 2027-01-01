//! Missions and waiting requests from one end to the other: what a decision
//! really did, what comes late, what was asked before a mission, and what a
//! drift does when nobody waits for its answer (MCP Arch §6.4, §6.5, §13).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;
use crate::mcp_fix_e2e_tests::{E2e, decide, first_hitl_call, hitl_constraint, post};
use crate::mcp_relay_tests::{approved_classic_call, waiting_call_meets};
use crate::test_support::{wait_for, wait_until};
use crate::test_upstream::Mode;
use shared::messages::{AccessRequest, AccessResponse};

/// Mission `id`: one echo per message, in any order.
fn mission(id: &str, sid: &str, messages: &[&str]) -> mandate::MandateState {
    let contract = mandate::parse_contract(&contract(messages)).unwrap();
    mandate::seal_mandate(id, sid, "asset-e2e", &contract, unix_now()).unwrap()
}

fn contract(messages: &[&str]) -> Value {
    let steps: Vec<Value> = messages
        .iter()
        .map(|m| {
            json!({"step_id": m, "operation": "echo", "intent": "Echo one sealed message",
                   "mode": "literal", "arguments": {"msg": m}})
        })
        .collect();
    json!({"approval": "mission", "edges": [], "steps": steps})
}

/// `echo` arguments with the plan a supervisor reads.
fn planned(msg: &str, messages: &[&str]) -> Value {
    let mut args = json!({"msg": msg,
        "vauban": crate::mcp_fix_e2e_tests::echo_mission("Echo the messages of the plan.")});
    args["vauban"]["contract"] = contract(messages);
    args
}

/// A visit whose `echo` is allowed, in mission `m-1` when `messages` is not
/// empty.
async fn visit(mode: Mode, messages: &[&str]) -> E2e {
    E2e::start_with(mode, |s| {
        s.api_key_id = Some("key-e2e".into());
        s.session_token = b"token".to_vec().into();
        if !messages.is_empty() {
            s.mandate = Some(mission("m-1", &s.session_id, messages));
        }
    })
    .await
}

fn live<R>(e: &E2e, f: impl FnOnce(&mut Session) -> R) -> R {
    f(e.state.lock_inner().sessions.get_mut(&e.sid).unwrap())
}

fn spawn_echo(e: &E2e, msg: &str) -> tokio::task::JoinHandle<Value> {
    let (state, token) = (e.state.clone(), e.token.clone());
    let body = json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                      "params": {"name": "echo", "arguments": {"msg": msg}}});
    tokio::spawn(async move { post(state, token, body).await.1 })
}

fn told(e: &mut E2e) -> Vec<Message> {
    std::iter::from_fn(|| e.web_rx.try_recv().ok()).collect()
}

/// `(pending, outcome, reason, still_pending)` of what web was told.
fn outcomes(e: &mut E2e) -> Vec<(String, String, String, bool)> {
    told(e)
        .into_iter()
        .filter_map(|m| match m {
            Message::McpHitlOutcome {
                pending_id,
                outcome,
                reason,
                still_pending,
                ..
            } => Some((pending_id, outcome, reason, still_pending)),
            _ => None,
        })
        .collect()
}

fn drifts(messages: &[Message]) -> usize {
    messages
        .iter()
        .filter(|m| matches!(m, Message::McpMandateDriftNotify { .. }))
        .count()
}

fn reason(out: &Value) -> &str {
    out["error"]["data"]["reason"].as_str().unwrap_or_default()
}

fn status_of(e: &E2e, pid: &str) -> Option<HitlStatus> {
    live(e, |s| s.hitl_pendings.get(pid).map(|p| p.status.clone()))
}

// ---- an approval, and what became of it -------------------------------------

/// The agent closes its connection while its approved call waits its turn:
/// nothing was sent, the approval still stands. Once the call holds the
/// connection it may have run, and the approval is spent.
#[tokio::test]
async fn attack_an_agent_leaving_before_the_send_keeps_its_approval() {
    let e = approved_classic_call(Mode::default()).await;
    let approved = |e: &E2e| {
        live(e, |s| {
            let of = |p: &&HitlPending| p.status == HitlStatus::Approved;
            s.hitl_pendings.values().filter(of).count()
        })
    };
    let up = live(&e, |s| s.upstream_stream.clone().unwrap());
    let turn = up.hold_turn().await;
    let call = spawn_echo(&e, "x");
    wait_until("the call waits for the connection", || {
        e.tool_events().iter().any(|v| v["phase"] == "intent")
    })
    .await;
    assert_eq!(approved(&e), 0, "spent at the door");
    call.abort();
    wait_until("the approval is given back", || approved(&e) == 1).await;
    drop(turn);
    e.up.set_mode(|m| m.call_delay = Some(Duration::from_secs(5)));
    let call = spawn_echo(&e, "x");
    wait_until("the call is at the server", || e.up.tool_calls() == 1).await;
    call.abort();
    wait_until("the call's end is recorded", || {
        e.tool_events()
            .iter()
            .filter(|v| v["reason_code"] == "request_dropped")
            .count()
            == 2
    })
    .await;
    assert_eq!(approved(&e), 0, "it may have run: spent");
}

/// Every end of a decision is told to web as it is.
#[tokio::test]
async fn gwt_a_decision_is_reported_as_what_it_did() {
    let mut e = crate::mcp_fix_e2e_tests::hitl_session(false).await;
    let pid = first_hitl_call(&mut e, json!({"msg": "a"})).await;
    let say = async |e: &mut E2e, pid: &str, what: &str, who: &str| {
        decide(e, pid, what, who).await;
        let mut all = outcomes(e);
        assert_eq!(all.len(), 1, "one report per decision: {all:?}");
        let (p, outcome, reason, still) = all.remove(0);
        assert_eq!(p, pid);
        format!("{outcome}/{reason}/{still}")
    };
    // The agent's own person, and no one, decide nothing.
    for who in ["user-e2e", "key-e2e", ""] {
        assert_eq!(
            say(&mut e, &pid, "approve", who).await,
            "not_applied/not_allowed/true"
        );
    }
    assert_eq!(
        say(&mut e, &pid, "maybe", "admin").await,
        "not_applied/not_allowed/true"
    );
    assert_eq!(status_of(&e, &pid), Some(HitlStatus::Pending));
    assert_eq!(
        say(&mut e, &pid, "approve", "admin").await,
        "approved//false"
    );
    assert_eq!(
        say(&mut e, &pid, "deny", "admin").await,
        "not_applied/already_decided/false"
    );
    let (_, out) = e.call("echo", json!({"msg": "a"})).await;
    assert!(out.get("result").is_some(), "{out}");
    assert_eq!(
        say(&mut e, &pid, "approve", "admin").await,
        "not_applied/not_waiting/false"
    );
    let ask = async |e: &E2e, msg: &str| {
        let (_, out) = e.call("echo", json!({"msg": msg})).await;
        out["error"]["data"]["pending_id"]
            .as_str()
            .unwrap()
            .to_string()
    };
    let pid = ask(&e, "b").await;
    assert_eq!(say(&mut e, &pid, "deny", "admin").await, "denied//false");
    let pid = ask(&e, "c").await;
    live(&e, |s| {
        s.hitl_pendings.get_mut(&pid).unwrap().expires_at = 1.0
    });
    assert_eq!(
        say(&mut e, &pid, "approve", "admin").await,
        "not_applied/expired/false"
    );
    let pid = ask(&e, "d").await;
    assert_eq!(
        outcomes(&mut e).len(),
        1,
        "the expired one closed as the next call came"
    );
    e.state.terminate_session(&e.sid, "user_terminated");
    assert_eq!(
        outcomes(&mut e),
        [(
            pid.clone(),
            "closed".to_string(),
            "visit_ended".to_string(),
            false
        )],
        "only the request nobody decided, and once"
    );
    assert_eq!(
        say(&mut e, &pid, "approve", "admin").await,
        "not_applied/visit_ended/false"
    );
}

/// A decision its audit refuses, or whose mission access does not install,
/// changes nothing: the request is open again, and web knows. An approval
/// refused for another mission is a denial.
#[tokio::test]
async fn attack_a_decision_not_applied_goes_back_to_the_supervisors() {
    // The audit is gone.
    let mut e = crate::mcp_fix_e2e_tests::hitl_session(false).await;
    let pid = first_hitl_call(&mut e, json!({"msg": "a"})).await;
    let (tx, rx) = mpsc::channel(1);
    drop(rx);
    let good = e.state.audit.clone();
    e.state.audit = good.clone().with_audit_tx(tx);
    decide(&e, &pid, "approve", "admin").await;
    let said = outcomes(&mut e);
    assert_eq!(
        (said[0].1.as_str(), said[0].2.as_str(), said[0].3),
        ("not_applied", "audit_refused", true)
    );
    assert_eq!(status_of(&e, &pid), Some(HitlStatus::Pending));

    // Access does not take the mission: no call runs under half of one.
    let mut e = crate::mcp_fix_e2e_tests::hitl_session(true).await;
    let pid = first_hitl_call(&mut e, planned("a", &["a"])).await;
    e.state.access_guard = Some(crate::mcp_fix_e2e_tests::scripted_access_guard(|_| {
        AccessResponse::Error("store down".into())
    }));
    decide(&e, &pid, "approve", "admin").await;
    let said = outcomes(&mut e);
    assert_eq!(
        (said[0].1.as_str(), said[0].2.as_str(), said[0].3),
        ("not_applied", "mission_not_installed", true)
    );
    assert_eq!(status_of(&e, &pid), Some(HitlStatus::Pending));
    assert!(live(&e, |s| s.mandate.is_none()));

    // Decided again, over a mission that runs: a denial, and web knows.
    e.state.access_guard = None;
    let sid = e.sid.clone();
    live(&e, |s| s.mandate = Some(mission("m-run", &sid, &["z"])));
    decide(&e, &pid, "approve", "admin").await;
    let said = outcomes(&mut e);
    assert_eq!(
        (said[0].1.as_str(), said[0].2.as_str(), said[0].3),
        ("denied", "mission_active", false)
    );
}

/// The visit ends while access installs the mission: the decision is not
/// applied, and access is asked to forget the mission.
#[tokio::test]
async fn battle_a_visit_ending_while_its_mission_is_installed_leaves_none() {
    let mut e = crate::mcp_fix_e2e_tests::hitl_session(true).await;
    let pid = first_hitl_call(&mut e, planned("a", &["a"])).await;
    let verbs = Arc::new(Mutex::new(Vec::new()));
    let (seen, state, sid) = (Arc::clone(&verbs), e.state.clone(), e.sid.clone());
    let rt = tokio::runtime::Handle::current();
    e.state.access_guard = Some(crate::mcp_fix_e2e_tests::scripted_access_guard(
        move |req| {
            let seal = matches!(req, AccessRequest::SealMcpMandate { .. });
            if seal {
                let _rt = rt.enter();
                state.terminate_session(&sid, "user_terminated");
            }
            if seal || matches!(req, AccessRequest::ClearMcpMandate { .. }) {
                seen.lock().unwrap().push(seal);
            }
            if seal {
                return AccessResponse::McpMandateSealed {
                    sealed_digest: "d".into(),
                    expires_at: unix_now() + 900.0,
                };
            }
            AccessResponse::McpMandateAck
        },
    ));
    decide(&e, &pid, "approve", "admin").await;
    let said = outcomes(&mut e);
    let last = said.last().unwrap();
    assert_eq!(
        (last.1.as_str(), last.2.as_str()),
        ("not_applied", "visit_ended")
    );
    assert_eq!(
        verbs.lock().unwrap().as_slice(),
        [true, false],
        "installed, then taken back"
    );
}

// ---- one mission is never judged by another ---------------------------------

/// The plan of a mission that is over left its approval unused: the next
/// mission's calls are not judged by it, nor it by the next mission.
#[tokio::test]
async fn attack_the_approval_of_a_finished_mission_never_meets_the_next() {
    let mut e = crate::mcp_fix_e2e_tests::hitl_session(true).await;
    let old = first_hitl_call(&mut e, planned("a", &["a"])).await;
    decide(&e, &old, "approve", "admin").await;
    // Its mission is over, the ticket was not used.
    live(&e, |s| s.mandate = None);
    let (_, out) = e.call("echo", planned("b", &["b"])).await;
    let next = out["error"]["data"]["pending_id"]
        .as_str()
        .unwrap()
        .to_string();
    decide(&e, &next, "approve", "admin").await;
    assert_eq!(status_of(&e, &old), None, "gone with its mission");
    // Even held back by a race, the old ticket opens nothing.
    let sid = e.sid.clone();
    live(&e, |s| {
        let mut t = s.hitl_pendings[&next].clone();
        t.pending_id = "p-old".into();
        t.args_blake3 = args_blake3(Some(&json!({"msg": "a"})));
        t.mandate_id = "m-old".into();
        s.hitl_pendings.insert("p-old".into(), t);
        let mut done = mission("m-done", &sid, &["b"]);
        done.steps[0].consumed = true;
        s.mandate = Some(done);
    });
    let (_, out) = e.call("echo", json!({"msg": "a"})).await;
    assert_eq!(reason(&out), "require_plan_story_for_human", "{out}");
    assert_eq!(e.up.tool_calls(), 0);
    assert_eq!(drifts(&told(&mut e)), 0);
}

/// A second plan for a call that already waits: the agent is told that
/// nobody reads it. The same plan again is no news.
#[tokio::test]
async fn gwt_another_plan_for_a_waiting_call_is_said_not_read() {
    let mut e = crate::mcp_fix_e2e_tests::hitl_session(true).await;
    first_hitl_call(&mut e, planned("a", &["a"])).await;
    let (_, same) = e.call("echo", planned("a", &["a"])).await;
    assert_eq!(same["error"]["code"], -32030, "{same}");
    assert!(same["error"]["data"].get("plan").is_none(), "{same}");
    let (_, other) = e.call("echo", planned("a", &["a", "b"])).await;
    assert_eq!(other["error"]["data"]["plan"], "not_read", "{other}");
    assert_eq!(
        other["error"]["data"]["pending_id"],
        same["error"]["data"]["pending_id"]
    );
}

/// The answer of a step comes after its mission was replaced by one that
/// holds the same call, in flight too: the next mission is untouched.
#[tokio::test]
async fn attack_a_late_answer_never_settles_the_next_mission() {
    let e = visit(
        Mode {
            call_delay: Some(Duration::from_millis(400)),
            ..Mode::default()
        },
        &["a"],
    )
    .await;
    let call = spawn_echo(&e, "a");
    wait_until("the step is at the server", || e.up.tool_calls() == 1).await;
    let sid = e.sid.clone();
    live(&e, |s| {
        let mut next = mission("m-2", &sid, &["a"]);
        let args = json!({"msg": "a"});
        assert!(matches!(
            mandate::check_run(&mut next, "m-2", "run-2", "echo", Some(&args)),
            mandate::CheckStepOutcome::Allow { .. }
        ));
        s.mandate = Some(next);
    });
    let out = call.await.unwrap();
    assert!(out.get("result").is_some(), "{out}");
    live(&e, |s| {
        let m = s.mandate.as_ref().unwrap();
        assert_eq!(m.inflight_run, "run-2", "still its own to settle");
        assert!(m.results.is_empty() && m.interrupted.is_none());
    });
}

/// A visit in mission `m-1` whose access answers a step check with
/// `answer` after `wait`; the verbs it receives are kept.
async fn supervised(
    wait: Duration,
    answer: AccessResponse,
) -> (E2e, Arc<Mutex<Vec<AccessRequest>>>) {
    let mut e = visit(Mode::default(), &["a"]).await;
    let seen = Arc::new(Mutex::new(Vec::new()));
    let kept = Arc::clone(&seen);
    e.state.access_guard = Some(crate::mcp_fix_e2e_tests::scripted_access_guard(
        move |req| {
            kept.lock().unwrap().push(req.clone());
            if matches!(req, AccessRequest::CheckStepAuthorized { .. }) {
                std::thread::sleep(wait);
                answer.clone()
            } else {
                AccessResponse::McpMandateAck
            }
        },
    ));
    (e, seen)
}

fn checked(seen: &Mutex<Vec<AccessRequest>>) -> bool {
    let all = seen.lock().unwrap();
    all.iter()
        .any(|r| matches!(r, AccessRequest::CheckStepAuthorized { .. }))
}

/// Access allows a step to an agent that left, or never says whether it
/// did: that run, and no other, is given back.
#[tokio::test]
async fn attack_a_step_granted_to_nobody_is_given_back() {
    for (left, answer) in [
        (
            true,
            AccessResponse::McpCheckStepAllowed {
                step_id: "a".into(),
                call_digest: "d".into(),
            },
        ),
        (false, AccessResponse::Error("no answer in time".into())),
    ] {
        let (e, seen) = supervised(Duration::from_millis(200), answer).await;
        let call = spawn_echo(&e, "a");
        wait_until("access is asked", || checked(&seen)).await;
        if left {
            call.abort();
        } else {
            let out = call.await.unwrap();
            assert_eq!(reason(&out), "pdp_unavailable", "{out}");
        }
        let (asked, settled) = wait_for("the step is given back", || {
            let all = seen.lock().unwrap();
            let run = |r: &AccessRequest| match r {
                AccessRequest::CheckStepAuthorized {
                    mandate_id, run_id, ..
                } => Some((mandate_id.clone(), run_id.clone(), String::new())),
                AccessRequest::SettleMcpMandateStep {
                    mandate_id,
                    run_id,
                    outcome,
                    ..
                } => Some((mandate_id.clone(), run_id.clone(), outcome.clone())),
                _ => None,
            };
            let runs: Vec<_> = all.iter().filter_map(run).collect();
            (runs.len() == 2).then(|| (runs[0].clone(), runs[1].clone()))
        })
        .await;
        assert_eq!((&asked.0, &asked.1), (&settled.0, &settled.1));
        assert_eq!(
            (settled.0.as_str(), settled.2.as_str()),
            ("m-1", "not_sent")
        );
        assert!(!settled.1.is_empty());
        assert_eq!(e.up.tool_calls(), 0);
    }
}

/// An audit pipe that takes nothing until it is read.
fn slow_audit(e: &mut E2e) -> mpsc::Receiver<Message> {
    let (tx, rx) = mpsc::channel(1);
    tx.try_send(Message::McpProxyReady).unwrap();
    e.state.audit = e.state.audit.clone().with_audit_tx(tx);
    rx
}

/// The visit pauses by itself (its envelope) while the audit is slow, and an
/// administrator pauses it meanwhile. The audit then refuses the first
/// pause: the second one holds. Alone, or with another of its own kind, a
/// refused pause is undone.
#[tokio::test]
async fn battle_an_admin_pause_during_a_refused_envelope_pause_holds() {
    for (second, holds) in [
        (None, false),
        (Some(None), false),
        (Some(Some("admin")), true),
    ] {
        let mut e = E2e::start(Mode::default()).await;
        let rx = slow_audit(&mut e);
        let (state, sid) = (e.state.clone(), e.sid.clone());
        let first =
            tokio::spawn(async move { state.suspend_session(&sid, "envelope", None).await });
        wait_until("the first pause is asked", || {
            e.state.lock_inner().sessions[&e.sid].suspended
        })
        .await;
        if let Some(by) = second {
            assert!(!e.state.suspend_session(&e.sid, "review", by).await);
        }
        // The audit is gone: the first pause is refused.
        drop(rx);
        assert!(!first.await.unwrap(), "refused");
        let paused = e.state.lock_inner().sessions[&e.sid].suspended;
        assert_eq!(paused, holds, "{second:?}");
        if holds {
            wait_until("the administrator is on record", || {
                e.jsonl()
                    .iter()
                    .any(|v| v["event"] == "mcp_session_suspended" && v["actor_user_id"] == "admin")
            })
            .await;
        }
    }
}

/// A pause is lifted and asked again while the first is still being
/// recorded: the refusal of the first does not undo the second.
#[tokio::test]
async fn battle_a_late_refusal_undoes_only_its_own_pause() {
    let mut e = E2e::start(Mode::default()).await;
    let rx = slow_audit(&mut e);
    let pause = |by: Option<&'static str>| {
        let (state, sid) = (e.state.clone(), e.sid.clone());
        tokio::spawn(async move { state.suspend_session(&sid, "x", by).await })
    };
    let paused = || e.state.lock_inner().sessions[&e.sid].suspended;
    let first = pause(None);
    wait_until("the first pause", paused).await;
    e.state
        .lock_inner()
        .sessions
        .get_mut(&e.sid)
        .unwrap()
        .suspended = false;
    let mut other = e.state.clone();
    let (tx, _written) = mpsc::channel(8);
    let recording = crate::mcp_recording::McpRecording::with_storage_base(e.dir.clone());
    other.audit = McpAudit::with_recording(recording).with_audit_tx(tx);
    let accepted = other.suspend_session(&e.sid, "review", Some("admin")).await;
    drop(rx);
    assert!(!first.await.unwrap(), "refused");
    assert_eq!(paused(), accepted, "only the second pause decides");
    assert!(accepted);
}

/// The visit pauses by itself and the audit refuses the line, which may be
/// written later all the same: the visit goes on, and the record says so.
#[tokio::test]
async fn attack_a_pause_that_did_not_hold_is_not_left_on_record() {
    let mut e = E2e::start(Mode::default()).await;
    let (tx, rx) = mpsc::channel(1);
    drop(rx);
    e.state.audit = e.state.audit.clone().with_audit_tx(tx);
    assert!(!e.state.suspend_session(&e.sid, "envelope", None).await);
    assert!(!e.state.lock_inner().sessions[&e.sid].suspended);
    let said: Vec<_> = e
        .jsonl()
        .iter()
        .filter_map(|v| v["event"].as_str().map(str::to_string))
        .filter(|event| event.contains("suspend"))
        .collect();
    assert_eq!(
        said,
        ["mcp_session_suspended", "mcp_session_suspend_not_applied"]
    );
    // Web, which may show the pause it asked for, is told.
    assert!(told(&mut e).iter().any(|m| {
        matches!(m, Message::McpSessionStateNotify { status, .. } if status == "active")
    }));
}

fn read_all(mut rx: mpsc::Receiver<Message>) {
    tokio::spawn(async move { while rx.recv().await.is_some() {} });
}

async fn recorded(e: &E2e, event: &str) {
    wait_until("the line is written", || {
        e.jsonl().iter().any(|v| v["event"] == event)
    })
    .await;
}

/// The visit ends while its new request is being recorded: web never lists
/// it, and the agent hears that the visit is over.
#[tokio::test]
async fn attack_a_request_of_a_visit_that_ends_meanwhile_is_never_listed() {
    let mut e = crate::mcp_fix_e2e_tests::hitl_session(false).await;
    let gate = slow_audit(&mut e);
    let call = spawn_echo(&e, "a");
    recorded(&e, "mcp_hitl_pending").await;
    e.state.terminate_session(&e.sid, "user_terminated");
    read_all(gate);
    let out = call.await.unwrap();
    assert!(out["error"]["data"].get("pending_id").is_none(), "{out}");
    assert!(
        !told(&mut e)
            .iter()
            .any(|m| matches!(m, Message::McpHitlPendingNotify { .. }))
    );
}

/// A call past the door when its visit is cut opens no request in it.
#[tokio::test]
async fn attack_a_cut_visit_opens_no_request() {
    let mut e = crate::mcp_fix_e2e_tests::hitl_session(false).await;
    let pid = first_hitl_call(&mut e, json!({"msg": "old"})).await;
    live(&e, |s| {
        s.hitl_pendings.get_mut(&pid).unwrap().expires_at = 1.0
    });
    let gate = slow_audit(&mut e);
    let call = spawn_echo(&e, "a");
    recorded(&e, "mcp_hitl_expired").await;
    e.state.terminate_session(&e.sid, "user_terminated");
    told(&mut e);
    read_all(gate);
    let out = call.await.unwrap();
    assert_eq!(out["error"]["code"], rpc_codes::SESSION_TERMINATED, "{out}");
    assert!(live(&e, |s| s.hitl_pendings.is_empty()));
    // Only the digests of its recording may still come.
    let after = told(&mut e);
    assert!(
        after
            .iter()
            .all(|m| matches!(m, Message::McpRecordingSealed { .. })),
        "{after:?}"
    );
}

/// The visit ends at any moment around the opening of its request: web is
/// told of the end after the opening, or of no opening at all.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn battle_a_request_never_opens_after_the_end_that_closed_it() {
    let (mut before, mut after) = (0, 0);
    let mut opening = Duration::ZERO;
    for turn in 0..40u32 {
        let mut e = crate::mcp_fix_e2e_tests::hitl_session(false).await;
        let mut all = Vec::new();
        let started = std::time::Instant::now();
        let call = spawn_echo(&e, "a");
        if turn == 0 {
            // Ended once web is told of the opening: how long one takes.
            while !matches!(all.last(), Some(Message::McpHitlPendingNotify { .. })) {
                all.push(e.web_rx.recv().await.unwrap());
            }
            opening = started.elapsed();
        } else {
            // From before the call to a little after its opening.
            // Counted here: a timer of tokio is a millisecond late, and the
            // opening of a fast machine is over by then.
            while started.elapsed() < opening * (turn - 1) / 30 {
                tokio::task::yield_now().await;
            }
        }
        e.state.terminate_session(&e.sid, "user_terminated");
        call.await.unwrap();
        all.extend(told(&mut e));
        let at = |f: fn(&Message) -> bool| all.iter().position(f);
        let opened = at(|m| matches!(m, Message::McpHitlPendingNotify { .. }));
        let closed = at(|m| matches!(m, Message::McpHitlOutcome { .. }));
        if let Some(opened) = opened {
            assert!(closed.is_some_and(|c| c > opened), "turn {turn}: {all:?}");
            after += 1;
        } else {
            before += 1;
        }
    }
    assert!(before > 0 && after > 0, "{before} before, {after} after");
}

/// vauban-audit at the other end of the visit's pipe: what it answers each
/// event, by name (`None`: nothing), and the events it received.
fn answered_by(
    e: &mut E2e,
    answer: impl Fn(&str) -> Option<bool> + Send + 'static,
) -> mpsc::UnboundedReceiver<Value> {
    let (pipe, audit_side) = shared::ipc::IpcChannel::pair().unwrap();
    let writer = crate::audit::spawn_audit_writer(pipe, &e.state.audit);
    e.state.audit = e.state.audit.clone().with_audit_tx(writer);
    let (tx, rx) = mpsc::unbounded_channel();
    std::thread::spawn(move || {
        while let Ok(msg) = audit_side.recv() {
            let Message::AuditEvent {
                timestamp, details, ..
            } = msg
            else {
                continue;
            };
            let event: Value = serde_json::from_str(&details).unwrap();
            let written = answer(event["event"].as_str().unwrap_or_default());
            let _ = tx.send(event);
            let reply = match written {
                Some(true) => Message::AuditAck { timestamp },
                Some(false) => Message::AuditNack {
                    timestamp,
                    error: "disk full".into(),
                },
                None => continue,
            };
            if audit_side.send(&reply).is_err() {
                return;
            }
        }
    });
    rx
}

/// Attack: vauban-audit takes the line of an approval and does not write it,
/// or says nothing. Nothing is approved, the call still waits, the reviewer
/// is told so, and the line is corrected in case it comes late.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attack_no_decision_is_applied_unless_vauban_audit_wrote_it() {
    for silent in [false, true] {
        let mut e = crate::mcp_fix_e2e_tests::hitl_session(false).await;
        let pid = first_hitl_call(&mut e, json!({"msg": "a"})).await;
        let mut worm = answered_by(&mut e, move |event| match event {
            "mcp_hitl_decided" if silent => None,
            "mcp_hitl_decided" => Some(false),
            _ => Some(true),
        });
        decide(&e, &pid, "approve", "admin").await;
        let said = outcomes(&mut e);
        let refused = (
            pid.clone(),
            "not_applied".into(),
            "audit_refused".into(),
            true,
        );
        assert_eq!(said, [refused], "silent: {silent}");
        let status = crate::mcp_fix_e2e_tests::pending_status(&e, &pid);
        assert_eq!(status, Some(HitlStatus::Pending));
        let mut seen = Vec::new();
        while seen.last() != Some(&json!("mcp_hitl_decided_not_applied")) {
            seen.push(worm.recv().await.unwrap()["event"].clone());
        }
        assert!(seen.contains(&json!("mcp_hitl_decided")));
        assert_eq!(e.up.tool_calls(), 0);
    }
}

/// The same for a resume: the visit stays paused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attack_no_visit_resumes_unless_vauban_audit_wrote_it() {
    let mut e = crate::mcp_fix_e2e_tests::hitl_session(false).await;
    live(&e, |s| s.suspended = true);
    let mut worm = answered_by(&mut e, |event| Some(event != "mcp_session_resumed"));
    assert!(!e.state.resume_session(&e.sid, "admin").await);
    assert!(live(&e, |s| s.suspended));
    assert_eq!(worm.recv().await.unwrap()["event"], "mcp_session_resumed");
    assert_eq!(
        worm.recv().await.unwrap()["event"],
        "mcp_session_resume_not_applied"
    );
}

/// Battle: thirty-two calls meet the envelope of a visit at once. One pauses
/// it; all read that it is paused, and the log gives no other cause.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn battle_calls_racing_into_an_envelope_pause_all_read_it_paused() {
    let e = crate::mcp_fix_e2e_tests::hitl_session(false).await;
    live(&e, |s| {
        s.envelope_max = 0;
        s.on_exceed = "suspend".into();
    });
    // As many as one visit may have in flight: one more is `relay_busy`.
    let calls: Vec<_> = (0..crate::relay_busy::MAX_INFLIGHT_PER_VISIT)
        .map(|i| spawn_echo(&e, &format!("{i}")))
        .collect();
    for call in calls {
        let out = call.await.unwrap();
        assert_eq!(out["error"]["message"], "session_suspended", "{out}");
    }
    let lines = e.jsonl();
    let refused = lines.iter().filter(|v| v["event"] == "tools/call");
    assert!(refused.clone().count() > 0, "{lines:?}");
    for line in refused {
        assert_eq!(line["decision"], "suspended", "{line}");
        assert_eq!(line["reason_code"], "session_suspended", "{line}");
    }
    assert_eq!(e.up.tool_calls(), 0);
}

/// What a call past the envelope is told, and what is recorded: a visit
/// already paused, one ended meanwhile, a pause the audit refuses.
#[tokio::test]
async fn an_envelope_pause_that_fails_says_its_own_cause() {
    for (case, message, decision) in [
        ("paused", "session_suspended", "suspended"),
        ("ended", "session_terminated", "deny"),
        ("no audit", "recording_sync_failed", "throttle"),
    ] {
        let mut e = crate::mcp_fix_e2e_tests::hitl_session(false).await;
        let mut snapshot = live(&e, |s| {
            s.envelope_max = 0;
            s.on_exceed = "suspend".into();
            s.clone_snapshot()
        });
        match case {
            "paused" => live(&e, |s| s.suspended = true),
            "ended" => {
                e.state.terminate_session(&e.sid, "user_terminated");
            }
            _ => {
                let (tx, _) = mpsc::channel(1);
                e.state.audit = e.state.audit.clone().with_audit_tx(tx);
            }
        }
        let answer = crate::check_envelope(&e.state, &mut snapshot)
            .await
            .unwrap();
        assert_eq!(answer["error"]["message"], message, "{case}");
        let label = crate::envelope_label(&answer);
        assert_eq!(label, (decision, message.to_string()), "{case}");
    }
}

/// The request runs out of time while its decision is recorded: it is
/// told as expired, not as the end of the visit, and nothing is approved.
#[tokio::test]
async fn attack_a_request_expiring_during_its_decision_is_not_approved() {
    let mut e = crate::mcp_fix_e2e_tests::hitl_session(false).await;
    let pid = first_hitl_call(&mut e, json!({"msg": "a"})).await;
    // As the sweep leaves it: gone, its time over.
    live(&e, |s| {
        s.hitl_pendings.get_mut(&pid).unwrap().expires_at = unix_now() + 0.2;
    });
    let gate = slow_audit(&mut e);
    let deciding = decide(&e, &pid, "approve", "admin");
    let expire = async {
        recorded(&e, "mcp_hitl_decided").await;
        tokio::time::sleep(Duration::from_millis(250)).await;
        live(&e, |s| s.hitl_pendings.remove(&pid));
        read_all(gate);
    };
    tokio::join!(deciding, expire);
    let said = outcomes(&mut e);
    assert_eq!(said, [(pid, "not_applied".into(), "expired".into(), false)]);
    recorded(&e, "mcp_hitl_decided_not_applied").await;
}

/// A plan approved over a mission whose time is over: what that mission
/// already ran is held back in the new one, never punished.
#[tokio::test]
async fn a_step_of_a_replaced_mission_is_no_drift_of_the_next() {
    let mut e = crate::mcp_fix_e2e_tests::hitl_session(true).await;
    let pid = first_hitl_call(&mut e, planned("a", &["a"])).await;
    let sid = e.sid.clone();
    live(&e, |s| {
        let mut old = mission("m-old", &sid, &["b"]);
        old.steps[0].consumed = true;
        old.expires_at = 1.0;
        s.mandate = Some(old);
    });
    decide(&e, &pid, "approve", "admin").await;
    assert_ne!(
        live(&e, |s| s.mandate.as_ref().unwrap().mandate_id.clone()),
        "m-old"
    );
    let out = spawn_echo(&e, "b").await.unwrap();
    assert_eq!(reason(&out), "mission_in_progress", "{out}");
    assert_eq!(drifts(&told(&mut e)), 0);
    assert_eq!(e.up.tool_calls(), 0);
}

/// The end of one mission, told late, leaves the next one in place; a visit
/// that is gone holds no call back.
#[tokio::test]
async fn the_end_of_a_mission_never_ends_the_next() {
    let e = visit(Mode::default(), &["a"]).await;
    live(&e, |s| {
        assert_eq!(clear_local_mandate(s, "m-0"), 0);
        assert_eq!(s.mandate.as_ref().unwrap().mandate_id, "m-1");
        clear_local_mandate(s, "m-1");
        assert!(s.mandate.is_none());
    });
    let sess = e.state.lock_inner().sessions.remove(&e.sid).unwrap();
    let key = mission_memory::key("echo", None);
    assert!(!mission_memory::held_back(&e.state, &sess, &key, "m-1"));
}

// ---- requests nobody decides ------------------------------------------------

/// The agent says nothing more: its request closes on time all the same,
/// web is told and the audit has its line. A decided one is not expired.
#[tokio::test]
async fn gwt_a_request_of_a_silent_agent_closes_on_time() {
    let mut e = crate::mcp_fix_e2e_tests::hitl_session(false).await;
    let pid = first_hitl_call(&mut e, json!({"msg": "a"})).await;
    live(&e, |s| {
        let mut refused = s.hitl_pendings[&pid].clone();
        refused.pending_id = "p-refused".into();
        refused.status = HitlStatus::Denied;
        s.hitl_pendings.insert("p-refused".into(), refused);
        for p in s.hitl_pendings.values_mut() {
            p.expires_at = unix_now() - 1.0;
        }
    });
    let sweep = spawn_ended_visit_sweep(e.state.clone(), Duration::from_millis(20));
    let line = wait_for("the expiry line", || {
        e.jsonl()
            .into_iter()
            .find(|v| v["event"] == "mcp_hitl_expired")
    })
    .await;
    sweep.abort();
    assert_eq!(line["pending_id"], pid.as_str());
    assert_eq!(
        outcomes(&mut e),
        [(pid, "closed".into(), "expired".into(), false)]
    );
    assert!(!live(&e, |s| s.terminated), "the visit goes on");
}

/// A tool that now requires a plan drops the requests made before. A
/// refused one was decided: no line says it expired.
#[tokio::test]
async fn attack_a_refused_request_is_never_recorded_as_expired() {
    let mut e = crate::mcp_fix_e2e_tests::hitl_session(false).await;
    let refused = first_hitl_call(&mut e, json!({"msg": "a"})).await;
    decide(&e, &refused, "deny", "admin").await;
    let waiting = first_hitl_call(&mut e, json!({"msg": "b"})).await;
    live(&e, |s| {
        s.tool_constraints
            .insert("echo".into(), hitl_constraint(true));
    });
    let (_, out) = e.call("echo", json!({"msg": "c"})).await;
    assert_eq!(reason(&out), "require_plan_story_for_human", "{out}");
    let expired: Vec<Value> = e
        .jsonl()
        .into_iter()
        .filter(|v| v["event"] == "mcp_hitl_expired")
        .collect();
    assert_eq!(expired.len(), 1, "{expired:?}");
    assert_eq!(expired[0]["pending_id"], waiting.as_str());
    assert_eq!(status_of(&e, &refused), None);
}

// ---- a call that may have run -----------------------------------------------

/// The call that stopped its mission does not run again, though its tool
/// needs no approval: not alone, not because a plan came with it, only once
/// a human approved that plan.
#[tokio::test]
async fn attack_the_call_that_stopped_a_mission_runs_only_under_a_new_plan() {
    let e = visit(
        Mode {
            drop_after_call: true,
            ..Mode::default()
        },
        &["a", "b"],
    )
    .await;
    crate::mcp_fix_e2e_tests::wire_reconnecting_rebroker(&e.state, Default::default(), &e.up);
    let (_, out) = e.call("echo", json!({"msg": "a"})).await;
    assert_eq!(out["error"]["data"]["mission"], "interrupted", "{out}");
    assert_eq!(e.up.tool_calls(), 1);
    e.up.set_mode(|m| m.drop_after_call = false);
    // The stopped mission still answers; then it is gone.
    for gone in [false, true] {
        if gone {
            live(&e, |s| clear_local_mandate(s, "m-1"));
        }
        let (_, out) = e.call("echo", json!({"msg": "a"})).await;
        assert_eq!(reason(&out), "mission_interrupted", "{gone}: {out}");
        assert_eq!(e.up.tool_calls(), 1);
    }
    // The tool's other calls are free again.
    let (_, out) = e.call("echo", json!({"msg": "free"})).await;
    assert!(out.get("result").is_some(), "{out}");
    let (_, out) = e.call("echo", planned("a", &["a"])).await;
    let pid = out["error"]["data"]["pending_id"]
        .as_str()
        .unwrap()
        .to_string();
    let (_, out) = e.call("echo", json!({"msg": "a"})).await;
    assert_eq!(
        out["error"]["code"], -32030,
        "a plan sent is no plan approved"
    );
    assert_eq!(e.up.tool_calls(), 2);
    decide(&e, &pid, "approve", "admin").await;
    let (_, out) = e.call("echo", json!({"msg": "a"})).await;
    assert!(out.get("result").is_some(), "{out}");
    assert_eq!(e.up.tool_calls(), 3);
}

/// The mission expires while its step is at the server: the same call is
/// held back until its answer says that it ended.
#[tokio::test]
async fn attack_a_step_outliving_its_mission_does_not_run_twice() {
    let e = visit(
        Mode {
            call_delay: Some(Duration::from_millis(500)),
            ..Mode::default()
        },
        &["a"],
    )
    .await;
    let call = spawn_echo(&e, "a");
    wait_until("the step is at the server", || e.up.tool_calls() == 1).await;
    live(&e, |s| s.mandate.as_mut().unwrap().expires_at = 1.0);
    let (_, out) = e.call("echo", json!({"msg": "a"})).await;
    assert_eq!(out["error"]["message"], "mission_expired", "{out}");
    let (_, out) = e.call("echo", json!({"msg": "a"})).await;
    assert_eq!(reason(&out), "mission_interrupted", "{out}");
    assert!(call.await.unwrap().get("result").is_some());
    let (_, out) = e.call("echo", json!({"msg": "a"})).await;
    assert!(out.get("result").is_some(), "its end is known: {out}");
    assert_eq!(e.up.tool_calls(), 2);
}

/// A finished mission past its time says nothing: the next call follows
/// the tool's own rule.
#[tokio::test]
async fn a_finished_mission_is_never_announced_as_expired() {
    let e = visit(Mode::default(), &["a"]).await;
    let (_, out) = e.call("echo", json!({"msg": "a"})).await;
    assert!(out.get("result").is_some(), "{out}");
    live(&e, |s| {
        s.mandate.as_mut().unwrap().expires_at = 1.0;
        s.tool_constraints
            .insert("echo".into(), hitl_constraint(false));
    });
    let (_, out) = e.call("echo", json!({"msg": "other"})).await;
    assert_eq!(out["error"]["code"], -32030, "{out}");
}

// ---- drifts -----------------------------------------------------------------

fn outside() -> AccessResponse {
    AccessResponse::McpCheckStepDenied {
        reason: "step_not_in_contract".into(),
    }
}

/// The agent closes its connection, or the visit ends, while access finds
/// the drift: the sanction runs all the same.
#[tokio::test]
async fn attack_leaving_during_the_check_escapes_no_sanction() {
    for ended in [false, true] {
        let (mut e, seen) = supervised(Duration::from_millis(200), outside()).await;
        let call = spawn_echo(&e, "outside");
        wait_until("access is asked", || checked(&seen)).await;
        if ended {
            e.state.terminate_session(&e.sid, "session_expired");
        }
        call.abort();
        let mut all = Vec::new();
        wait_until("web gets the drift", || {
            all.extend(told(&mut e));
            drifts(&all) == 1
        })
        .await;
        assert!(live(&e, |s| s.terminated));
        assert_eq!(e.up.tool_calls(), 0);
    }
}

/// Several calls outside the mission, sent together: one drift, one notice.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn battle_calls_outside_a_mission_sent_together_make_one_drift() {
    for guarded in [false, true] {
        let mut e = if guarded {
            supervised(Duration::from_millis(5), outside()).await.0
        } else {
            visit(Mode::default(), &["a"]).await
        };
        let calls: Vec<_> = (0..12)
            .map(|i| spawn_echo(&e, &format!("out-{i}")))
            .collect();
        for call in calls {
            let out = call.await.unwrap();
            assert!(out.get("error").is_some(), "{out}");
        }
        let mut all = Vec::new();
        wait_until("web gets the drift", || {
            all.extend(told(&mut e));
            drifts(&all) >= 1
        })
        .await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        all.extend(told(&mut e));
        assert_eq!(drifts(&all), 1, "guarded: {guarded}");
        let lines = e
            .tool_events()
            .iter()
            .filter(|v| mandate::is_perimeter_drift(v["reason_code"].as_str().unwrap_or("")))
            .count();
        assert_eq!(lines, 1, "guarded: {guarded}");
        assert_eq!(e.up.tool_calls(), 0);
    }
}

/// A call sent before the mission started, still waiting its turn: held
/// back, not punished. Sent again during the mission, still so.
#[tokio::test]
async fn battle_a_call_sent_before_a_mission_is_held_back() {
    let mut e = visit(Mode::default(), &[]).await;
    let out = waiting_call_meets(&e, json!({"msg": "early"}), async |e: &E2e| {
        let sid = e.sid.clone();
        live(e, |s| s.mandate = Some(mission("m-1", &sid, &["a"])));
    })
    .await;
    assert_eq!(reason(&out), "mission_in_progress", "{out}");
    let (_, out) = e.call("echo", json!({"msg": "early"})).await;
    assert_eq!(reason(&out), "mission_in_progress", "{out}");
    assert!(!live(&e, |s| s.terminated));
    assert_eq!(drifts(&told(&mut e)), 0);
    // The mission ends: the call runs.
    let (_, out) = e.call("echo", json!({"msg": "a"})).await;
    assert!(out.get("result").is_some(), "{out}");
    let (_, out) = e.call("echo", json!({"msg": "early"})).await;
    assert!(out.get("result").is_some(), "{out}");
}

/// A body that comes when the test says so.
struct SlowBody(Option<tokio::sync::oneshot::Receiver<Value>>);

impl hyper::body::Body for SlowBody {
    type Data = bytes::Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        let Some(rx) = self.0.as_mut() else {
            return std::task::Poll::Ready(None);
        };
        let sent = std::task::ready!(std::pin::Pin::new(rx).poll(cx)).unwrap();
        self.0 = None;
        let frame = hyper::body::Frame::data(sent.to_string().into());
        std::task::Poll::Ready(Some(Ok(frame)))
    }
}

/// A request opened before the mission whose body comes during it was not
/// sent before it: a call outside the mission is a drift.
#[tokio::test]
async fn attack_a_request_kept_open_since_before_a_mission_is_judged_by_it() {
    let mut e = visit(Mode::default(), &[]).await;
    let (send, body) = tokio::sync::oneshot::channel();
    let request = axum::http::Request::post("/mcp")
        .header("content-type", "application/json")
        .body(axum::body::Body::new(SlowBody(Some(body))))
        .unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        header::AUTHORIZATION,
        format!("Bearer {}", e.token).parse().unwrap(),
    );
    let ingress = Some(crate::mcp_fix_e2e_tests::direct_ingress());
    let mut opened = Box::pin(handle_mcp(
        State(e.state.clone()),
        headers,
        ingress,
        None,
        request,
    ));
    let early = tokio::time::timeout(Duration::from_millis(50), &mut opened).await;
    assert!(early.is_err(), "the body is awaited");
    let sid = e.sid.clone();
    live(&e, |s| s.mandate = Some(mission("m-1", &sid, &["a"])));
    send.send(json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                     "params": {"name": "echo", "arguments": {"msg": "probe"}}}))
        .unwrap();
    opened.await;
    assert_eq!(drifts(&told(&mut e)), 1);
    assert_eq!(e.up.tool_calls(), 0);
}

/// A call asked for before the mission and still waiting for a human is
/// held back during it. Refused by that human, it is a drift.
#[tokio::test]
async fn attack_only_a_call_nobody_refused_is_held_back() {
    let mut e = crate::mcp_fix_e2e_tests::hitl_session(false).await;
    let pid = first_hitl_call(&mut e, json!({"msg": "early"})).await;
    let sid = e.sid.clone();
    live(&e, |s| s.mandate = Some(mission("m-1", &sid, &["a"])));
    let (_, out) = e.call("echo", json!({"msg": "early"})).await;
    assert_eq!(reason(&out), "mission_in_progress", "{out}");
    decide(&e, &pid, "deny", "admin").await;
    assert_eq!(drifts(&told(&mut e)), 0);
    let (_, out) = e.call("echo", json!({"msg": "early"})).await;
    assert!(mandate::is_perimeter_drift(reason(&out)), "{out}");
    assert_eq!(drifts(&told(&mut e)), 1);
    assert!(live(&e, |s| s.terminated));
}

/// Access finishes the mission while a call is on its way: the call is
/// sent again, it is no drift.
#[tokio::test]
async fn battle_a_call_meeting_the_end_of_its_mission_is_no_drift() {
    let done = AccessResponse::McpCheckStepDenied {
        reason: mandate::REASON_MISSION_DONE.into(),
    };
    let (mut e, _) = supervised(Duration::ZERO, done).await;
    let (_, out) = e.call("echo", json!({"msg": "next"})).await;
    assert_eq!(reason(&out), "refused_while_waiting", "{out}");
    assert_eq!(drifts(&told(&mut e)), 0);
    assert!(!live(&e, |s| s.terminated));
    assert_eq!(e.up.tool_calls(), 0);
    // Sent again, it meets the access rule alone, as it was told.
    let (_, out) = e.call("echo", json!({"msg": "next"})).await;
    assert!(out.get("error").is_none(), "{out}");
    assert_eq!(e.up.tool_calls(), 1);
}

/// Access says the mission was interrupted, and the visit's own copy missed
/// it: it is over there too, so a new plan can be asked for.
#[tokio::test]
async fn attack_a_copy_that_missed_the_interruption_never_blocks_the_visit() {
    let over = AccessResponse::McpCheckStepDenied {
        reason: mandate::REASON_MISSION_INTERRUPTED.into(),
    };
    let (mut e, _) = supervised(Duration::ZERO, over).await;
    assert!(!live(&e, |s| mandate::all_steps_done(
        s.mandate.as_ref().unwrap()
    )));
    let (_, out) = e.call("echo", json!({"msg": "a"})).await;
    assert_eq!(reason(&out), mandate::REASON_MISSION_INTERRUPTED, "{out}");
    let step = live(&e, |s| s.mandate.as_ref().unwrap().interrupted.clone());
    assert_eq!(step.as_deref(), Some("a"), "the step not answered");
    assert_eq!((drifts(&told(&mut e)), e.up.tool_calls()), (0, 0));
    // Another mission, or a visit that is gone, is left alone.
    crate::end_local_copy(&e.state, "gone", "m-1", mandate::REASON_MISSION_DONE);
    crate::end_local_copy(&e.state, &e.sid, "other", mandate::REASON_MISSION_DONE);
    assert!(live(&e, |s| s.mandate.is_some()));
}

/// The agent leaves while the audit has no room for its line: what must
/// follow the line follows all the same.
#[tokio::test]
async fn attack_an_agent_that_leaves_during_the_audit_leaves_nothing_half_done() {
    for case in ["approval", "client", "pause", "refusal", "method"] {
        let mut e = crate::mcp_fix_e2e_tests::hitl_session(false).await;
        live(&e, |s| {
            s.clientinfo_pin = true;
            s.client_info = ClientInfo::from_params(&json!({"clientInfo": {"name": "a"}}));
            if case == "pause" {
                (s.envelope_max, s.on_exceed) = (0, "suspend".into());
            }
        });
        let mut audit = slow_audit(&mut e);
        let (method, params) = match case {
            "client" => ("initialize", json!({"clientInfo": {"name": "b"}})),
            "refusal" => ("tools/call", json!({"name": "unknown", "arguments": {}})),
            "method" => ("tools/list", json!({})),
            _ => (
                "tools/call",
                json!({"name": "echo", "arguments": {"msg": "x"}}),
            ),
        };
        // Not a call: refused for its `id`.
        let id = if case == "method" {
            json!([3])
        } else {
            json!(3)
        };
        let body = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        let mut request = std::pin::pin!(post(e.state.clone(), e.token.clone(), body));
        // Asked as far as the audit, which has no room.
        assert!(
            tokio::time::timeout(Duration::from_millis(300), &mut request)
                .await
                .is_err(),
            "{case}"
        );
        if case == "approval" {
            assert_eq!(live(&e, |s| s.hitl_pendings.len()), 1);
        }
        request.set(post(e.state.clone(), "gone".into(), json!({})));
        match case {
            // Nobody was told of it: the call sent again opens another.
            "approval" => {
                assert!(live(&e, |s| s.hitl_pendings.is_empty()));
                assert!(told(&mut e).is_empty());
                // On record, the request does not stay open for ever.
                recorded(&e, "mcp_hitl_pending_not_opened").await;
                let ids: Vec<_> = e
                    .jsonl()
                    .iter()
                    .filter(|v| {
                        let event = v["event"].as_str().unwrap_or("");
                        event.starts_with("mcp_hitl_pending")
                    })
                    .map(|v| v["pending_id"].clone())
                    .collect();
                assert_eq!(ids.len(), 2);
                assert_eq!(ids[0], ids[1]);
            }
            "client" => assert!(live(&e, |s| s.terminated)),
            "pause" => {
                while !matches!(audit.recv().await, Some(Message::AuditEvent { .. })) {}
                let paused = |m: &Message| {
                    matches!(m, Message::McpSessionStateNotify { status, .. }
                        if status == "suspended")
                };
                let mut all = Vec::new();
                let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
                while !all.iter().any(paused) {
                    assert!(
                        tokio::time::Instant::now() < deadline,
                        "web is told: {all:?}"
                    );
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    all.extend(told(&mut e));
                }
            }
            _ => assert_eq!(live(&e, |s| s.policy_refusals.len()), 1),
        }
    }
}

/// A call through on a classic approval waits for the connection while its
/// tool starts to ask for a plan: it is asked for one like a new call.
#[tokio::test]
async fn attack_an_approved_call_meets_a_plan_asked_since() {
    let e = approved_classic_call(Mode::default()).await;
    let out = waiting_call_meets(&e, json!({"msg": "x"}), async |e: &E2e| {
        live(e, |s| {
            s.tool_constraints.get_mut("echo").unwrap().require_plan = true
        });
    })
    .await;
    assert_eq!(reason(&out), "require_plan_story_for_human", "{out}");
}

/// The answer of access was sent to a request that was dropped before it
/// read it: the step is given back like one granted to an agent that left.
#[tokio::test]
async fn an_answer_nobody_read_is_given_back() {
    let answer = AccessResponse::McpCheckStepAllowed {
        step_id: "a".into(),
        call_digest: "d".into(),
    };
    let (e, seen) = supervised(Duration::ZERO, answer).await;
    let guard = Arc::clone(e.state.access_guard.as_ref().unwrap());
    let sess = live(&e, |s| s.clone_snapshot());
    let args = json!({"msg": "a"});
    let step = sealed_step::RunningStep::new("m-1", "echo", Some(&args));
    let settled = || {
        let all = seen.lock().unwrap();
        all.iter().any(|r| {
            matches!(r, AccessRequest::SettleMcpMandateStep { run_id, outcome, .. }
                if *run_id == step.run_id && outcome == "not_sent")
        })
    };
    {
        let owned = check_step_owned(&e.state, &guard, &sess, &step, Some(&args), "", unix_now());
        let mut owned = std::pin::pin!(owned);
        // Asked once and never again: whatever is sent stays unread.
        let waits =
            std::future::poll_fn(|cx| std::task::Poll::Ready(owned.as_mut().poll(cx).is_pending()));
        assert!(waits.await);
        wait_until("access is asked", || checked(&seen)).await;
        // The answer crosses its pipe and is sent to this request.
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!settled(), "the request may still read it");
    }
    wait_until("the step is given back", settled).await;
}

/// Access does not answer a step, nor take it back; it then holds the step
/// for a run nobody waits for. The mission ends as interrupted, so the agent
/// can ask for a new plan instead of reading `step_inflight` until it expires.
#[tokio::test]
async fn attack_a_step_that_cannot_be_given_back_never_blocks_the_visit() {
    let mut e = visit(Mode::default(), &["a"]).await;
    let down = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let is_down = Arc::clone(&down);
    e.state.access_guard = Some(crate::mcp_fix_e2e_tests::scripted_access_guard(
        move |req| {
            if is_down.load(std::sync::atomic::Ordering::SeqCst) {
                AccessResponse::Error("access send queue full".into())
            } else if matches!(req, AccessRequest::CheckStepAuthorized { .. }) {
                AccessResponse::McpCheckStepDenied {
                    reason: "step_inflight".into(),
                }
            } else {
                AccessResponse::McpMandateAck
            }
        },
    ));
    let (_, out) = e.call("echo", json!({"msg": "a"})).await;
    assert_eq!(reason(&out), "pdp_unavailable", "{out}");
    wait_until("the mission is interrupted", || {
        live(&e, |s| s.mandate.as_ref().unwrap().interrupted.is_some())
    })
    .await;
    down.store(false, std::sync::atomic::Ordering::SeqCst);
    // A mission that is not the visit's any more bars nothing.
    let args = json!({"msg": "b"});
    let other = sealed_step::RunningStep::new("m-0", "echo", Some(&args));
    crate::step_not_given_back(&e.state, &e.sid, &other, Some(&args), 0);
    crate::step_not_given_back(&e.state, "gone", &other, Some(&args), 0);
    assert!(!live(&e, |s| s.memory.is_barred(&other.key)));
    let (_, out) = e.call("echo", json!({"msg": "a"})).await;
    assert_eq!(reason(&out), mandate::REASON_MISSION_INTERRUPTED, "{out}");
    assert!(!live(&e, |s| s.terminated));
    assert_eq!(e.up.tool_calls(), 0);
}

/// Access never said that it took a call back. The mission goes on when
/// access holds nothing of it: another step runs, one was allowed since, or
/// the mission would not have allowed the call (done already, or none of its
/// steps). Else it is interrupted, at that step.
#[tokio::test]
async fn a_call_access_cannot_hold_keeps_its_mission() {
    let allowed = AccessResponse::McpCheckStepAllowed {
        step_id: "a".into(),
        call_digest: "d".into(),
    };
    let (e, _) = supervised(Duration::ZERO, allowed).await;
    live(&e, |s| {
        s.mandate = Some(mission("m-1", &s.session_id, &["a", "b"]));
    });
    let known = || live(&e, |s| crate::runs_known(s.mandate.as_ref().unwrap()));
    // The step the mission stops at when `msg`, asked at `answered`, is lost.
    let stops_at = |msg: &str, answered: usize| {
        let args = json!({"msg": msg});
        let step = sealed_step::RunningStep::new("m-1", "echo", Some(&args));
        crate::step_not_given_back(&e.state, &e.sid, &step, Some(&args), answered);
        live(&e, |s| {
            let at = s.mandate.as_ref().unwrap().interrupted.clone();
            assert_eq!(s.memory.is_barred(&step.key), at.is_some(), "{msg}");
            at
        })
    };
    assert_eq!(known(), 0);
    live(&e, |s| {
        s.mandate.as_mut().unwrap().inflight = Some(("a".into(), "d".into()));
    });
    assert_eq!(stops_at("a", 0), None, "it runs");
    // The answer of this one will say nothing of a call sent meanwhile.
    let sent_meanwhile = known();
    live(&e, |s| s.mandate.as_mut().unwrap().inflight = None);
    let (_, out) = e.call("echo", json!({"msg": "a"})).await;
    assert!(out.get("error").is_none(), "{out}");
    assert_eq!((known(), sent_meanwhile), (1, 1));
    assert_eq!(stops_at("a", 1), None, "done already");
    assert_eq!(stops_at("other", 1), None, "none of its steps");
    assert_eq!(stops_at("b", 0), None, "a step was allowed since");
    assert_eq!(stops_at("b", sent_meanwhile).as_deref(), Some("b"));
}

/// A call too large for any plan is outside the mission like any other: it
/// was answered as an outage of access, that the agent could repeat. At the
/// limit access is still asked, and while a step runs the call waits.
#[tokio::test]
async fn attack_a_huge_call_outside_the_mission_is_a_drift() {
    let sized = |bytes: usize| {
        let around = json!({"msg": ""}).to_string().len();
        json!({"msg": "x".repeat(bytes - around)})
    };
    let deny = AccessResponse::Error("never asked".into());
    let limit = sealed_step::MAX_PLAN_BYTES;
    for (bytes, runs, want) in [
        (limit, false, "pdp_unavailable"),
        (limit + 1, true, "step_inflight"),
        (limit + 1, false, "args_mismatch_or_precedence"),
        (300 * 1024, false, "args_mismatch_or_precedence"),
    ] {
        let (e, seen) = supervised(Duration::ZERO, deny.clone()).await;
        live(&e, |s| {
            let mut m = mission("m-1", &s.session_id, &["a", "b"]);
            m.inflight = runs.then(|| ("a".into(), "d".into()));
            s.mandate = Some(m);
        });
        let (_, out) = e.call("echo", sized(bytes)).await;
        assert_eq!(reason(&out), want, "{bytes}");
        assert_eq!(checked(&seen), bytes == limit, "{bytes}");
        let drift = mandate::is_perimeter_drift(want);
        assert_eq!(live(&e, |s| s.terminated), drift, "{bytes}");
        assert_eq!(e.up.tool_calls(), 0);
    }
}
